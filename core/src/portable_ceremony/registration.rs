use super::{
    allow_ids, b64, bounded, rp_valid, vault_source, Engine, Error, Item, Path, Result, Secret,
    View, BASE64URL_NOPAD, MAX_REQUEST,
};
use crate::portable_import::{Plan, PortableEntry, PortableLogin, PortablePasskey, Report, Uri};
use p256::{
    elliptic_curve::sec1::ToSec1Point,
    pkcs8::{EncodePrivateKey, EncodePublicKey},
    PublicKey, SecretKey,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Create {
    origin: String,
    rp_id: String,
    client_data_hash: String,
    user_handle: String,
    username: Option<String>,
    exclude_credential_ids: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PublicCredential {
    credential_id: String,
    public_key: String,
    client_data_hash: String,
}

struct Material {
    rp_id: String,
    username: Option<String>,
    handle: Vec<u8>,
    excluded: Vec<Vec<u8>>,
}
impl Material {
    fn parse(
        rp_id: String,
        username: Option<String>,
        handle: &str,
        exclude: &[String],
    ) -> Result<Self> {
        if !rp_valid(&rp_id)
            || username
                .as_ref()
                .is_some_and(|v| v.len() > 1024 || v.chars().any(char::is_control))
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            rp_id,
            username,
            handle: b64(handle, 1, 64)?,
            excluded: allow_ids(exclude)?,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct DesktopWire {
    origin: String,
    rp_id: String,
    challenge: String,
    exclude_credential_ids: Vec<String>,
    user_handle: String,
    username: String,
}

pub(crate) struct DesktopCreate {
    material: Material,
    client_data: Vec<u8>,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Created {
    credential_id: String,
    #[serde(rename = "clientDataJSON")]
    client_data_json: String,
    authenticator_data: String,
    attestation_object: String,
    public_key: String,
}
impl DesktopCreate {
    pub(crate) fn parse(raw: &[u8]) -> Result<Self> {
        if raw.len() > MAX_REQUEST {
            return Err(Error::TooLarge);
        }
        let req: DesktopWire = serde_json::from_slice(raw).map_err(|_| Error::Invalid)?;
        if !super::web_origin(&req.origin, &req.rp_id) {
            return Err(Error::Authentication);
        }
        b64(&req.challenge, 16, 1024)?;
        #[derive(Serialize)]
        struct ClientData {
            #[serde(rename = "type")]
            kind: &'static str,
            challenge: String,
            origin: String,
            #[serde(rename = "crossOrigin")]
            cross_origin: bool,
        }
        let client_data = serde_json::to_vec(&ClientData {
            kind: "webauthn.create",
            challenge: req.challenge,
            origin: req.origin,
            cross_origin: false,
        })
        .map_err(|_| Error::Invalid)?;
        let material = Material::parse(
            req.rp_id,
            Some(req.username),
            &req.user_handle,
            &req.exclude_credential_ids,
        )?;
        Ok(Self {
            material,
            client_data,
        })
    }
    pub(crate) fn register(
        self,
        engine: &mut Engine,
        path: &Path,
        password: &[u8],
        fence: impl FnOnce() -> Result<()>,
    ) -> Result<Secret> {
        let (registration,reply)=self.prepare_desktop(engine,path,password)?;
        registration.publish_after_platform_uv(engine,path,fence)?;
        Ok(reply)
    }
    pub(crate) fn prepare_desktop(self,engine:&impl crate::engine::VaultRead,path:&Path,password:&[u8])
        ->Result<(Registration,Secret)>{
        use sha2::{Digest, Sha256};
        engine.verify_local_password(path, password)?;
        let rp_hash = Sha256::digest(self.material.rp_id.as_bytes());
        // A credential already known to the RP is a registration refusal,
        // not a stale vault snapshot (which would revoke the actor).
        let (registration, id, public) =
            Registration::generate(engine, self.material).map_err(|e| {
                if e == Error::Conflict {
                    Error::ImportConflict
                } else {
                    e
                }
            })?;
        let mut auth = Vec::with_capacity(164);
        auth.extend_from_slice(&rp_hash);
        auth.push(0x4d); // UP, UV, backup eligible and attested credential data.
        auth.extend_from_slice(&[0; 20]); // counter and anonymous AAGUID
        auth.extend_from_slice(&(id.len() as u16).to_be_bytes());
        auth.extend_from_slice(&id);
        // RFC 9053 EC2 / ES256 / P-256, canonical CBOR, uncompressed X and Y.
        let point = public.to_sec1_point(false);
        auth.extend_from_slice(&[0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32]);
        auth.extend_from_slice(point.x().ok_or(Error::Invalid)?);
        auth.extend_from_slice(&[0x22, 0x58, 32]);
        auth.extend_from_slice(point.y().ok_or(Error::Invalid)?);
        // Fixed-size none attestation map. No certificate or identifying metadata.
        let mut attestation = b"\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x58".to_vec();
        attestation.push(u8::try_from(auth.len()).map_err(|_| Error::Invalid)?);
        attestation.extend_from_slice(&auth);
        let reply = bounded(&Created {
            credential_id: BASE64URL_NOPAD.encode(&id),
            client_data_json: BASE64URL_NOPAD.encode(&self.client_data),
            authenticator_data: BASE64URL_NOPAD.encode(&auth),
            attestation_object: BASE64URL_NOPAD.encode(&attestation),
            public_key: BASE64URL_NOPAD.encode(
                public
                    .to_public_key_der()
                    .map_err(|_| Error::Invalid)?
                    .as_bytes(),
            ),
        })?;
        Ok((registration,reply))
    }
}

/// Only the dedicated app-private actor can stage a key. Dropping this state
/// on cancellation or EOF wipes the key and leaves the vault untouched.
pub(crate) struct Registration {
    snapshot: crate::engine::CurrentProof,
    plan: Plan,
}

impl Registration {
    pub(crate) fn prepare(engine: &impl crate::engine::VaultRead, raw: &[u8]) -> Result<(Self, Secret)> {
        if raw.len() > MAX_REQUEST {
            return Err(Error::TooLarge);
        }
        let req: Create = serde_json::from_slice(raw).map_err(|_| Error::Invalid)?;
        if !super::platform_origin(&req.origin, &req.rp_id) {
            return Err(Error::Authentication);
        }
        b64(&req.client_data_hash, 32, 32)?;
        let material = Material::parse(
            req.rp_id,
            req.username,
            &req.user_handle,
            &req.exclude_credential_ids,
        )?;
        let (staged, id, public) = Self::generate(engine, material)?;
        let reply = bounded(&PublicCredential {
            credential_id: BASE64URL_NOPAD.encode(&id),
            public_key: BASE64URL_NOPAD.encode(
                public
                    .to_public_key_der()
                    .map_err(|_| Error::Invalid)?
                    .as_bytes(),
            ),
            client_data_hash: req.client_data_hash,
        })?;
        Ok((staged, reply))
    }

    fn generate(engine: &impl crate::engine::VaultRead, req: Material) -> Result<(Self, [u8; 32], PublicKey)> {
        for (_, item) in engine.history().preview_heads(View::Live) {
            let Item::Portable { entry } = item else {
                continue;
            };
            if entry.login.as_ref().is_some_and(|l| {
                l.passkeys
                    .iter()
                    .any(|k| k.rp_id == req.rp_id && req.excluded.contains(&k.credential_id))
            }) {
                return Err(Error::Conflict);
            }
        }
        let id = crate::crypto::random::<32>()?;
        // Independent unbiased scalar. Invalid values fail closed.
        let bytes = Zeroizing::new(crate::crypto::random::<32>()?);
        let secret = SecretKey::from_slice(&bytes[..]).map_err(|_| Error::Random)?;
        let public = secret.public_key();
        let der = secret.to_pkcs8_der().map_err(|_| Error::Invalid)?;
        let key = PortablePasskey {
            credential_id: id.to_vec(),
            rp_id: req.rp_id.clone(),
            rp_name: None,
            username: req.username.clone(),
            display_name: None,
            user_handle: req.handle,
            private_key_pkcs8: der.as_bytes().to_vec(),
            created: None,
            requires_credential_id: false,
        };
        let login = PortableLogin {
            username: req.username,
            password: None,
            totp: None,
            password_revision_date: None,
            http_authentication_enabled: None,
            passkeys: vec![key],
            urls: vec![Uri {
                uri: Some(format!("https://{}", req.rp_id)),
                match_mode: Some(1),
            }],
        };
        let entry = PortableEntry {
            source_account: vault_source(),
            id: crate::token()?,
            source_default_match: None,
            title: req.rp_id,
            folder_id: None,
            folder_name: None,
            notes: None,
            favorite: false,
            reprompt: false,
            created: None,
            modified: None,
            deleted: None,
            archived: None,
            fields: vec![],
            password_history: vec![],
            login: Some(login),
            supplement: None,
        };
        let report = Report {
            records: 1,
            accepted: 1,
            passkeys: 1,
            ..Default::default()
        };
        let plan = Plan {
            entries: vec![entry],
            report,
        };
        Ok((
            Self {
                snapshot: engine.current_proof(),
                plan,
            },
            id,
            public,
        ))
    }

    pub(crate) fn publish_native_after_uv<G>(self,engine:&mut crate::engine::operation::NativeVault,
        owner:impl FnOnce()->Result<G>)->Result<()>{
        if !self.snapshot.same(&crate::engine::VaultRead::current_proof(engine)){return Err(Error::Conflict);}
        engine.insert_portable_single(&self.plan,owner)?;
        Ok(())
    }
    pub(crate) fn publish_native_account_after_uv<G>(self,engine:&mut crate::engine::operation::NativeVault,
        writer:crate::history::operation::progress::Writer,
        seal:impl FnOnce(Option<crate::history::operation::progress::Cursor>,&[u8])->Result<crate::engine::operation::SealedOrigin>,
        owner:impl FnOnce()->Result<G>,on_offer:impl FnOnce(crate::engine::operation::CommittedOffer))->Result<()>{
        if !self.snapshot.same(&crate::engine::VaultRead::current_proof(engine)){return Err(Error::Conflict);}
        engine.insert_portable_single_account(&self.plan,writer,seal,owner,on_offer)?;
        Ok(())
    }
    pub(crate) fn publish_after_platform_uv(
        self,
        engine: &mut Engine,
        path: &Path,
        fence: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        if !self.snapshot.same(&crate::engine::VaultRead::current_proof(engine)) {
            return Err(Error::Conflict);
        }
        // Only serialized widths matter for the account and owner here.
        #[cfg(feature = "centeral")]
        const WIDTH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
        #[cfg(feature = "centeral")]
        let vault = engine.id();
        let n = engine.import_portable_checked(
            path,
            &self.plan,
            |_history| {
                #[cfg(feature = "centeral")]
                crate::sync::portable::check_size(
                    WIDTH,
                    WIDTH,
                    vault,
                    &_history.portable_records()?,
                )?;
                Ok(())
            },
            fence,
        )?;
        if n != 1 {
            return Err(Error::Conflict);
        }
        Ok(())
    }
}

#[cfg(all(test, feature = "centeral"))]
mod tests {
    use super::*;
    use crate::portable_ceremony::{
        desktop_assert, native_assert_after_platform_uv, native_discover, DesktopRequest,
        NativeRequest,
    };
    use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
    use p256::pkcs8::DecodePublicKey;
    use serde_json::{json, Value};
    use sha2::{Digest, Sha256};
    const PASS: &[u8] = b"fixture local vault";
    fn request() -> Value {
        json!({"origin":format!("android:apk-key-hash:{}",BASE64URL_NOPAD.encode(&[41;32])),
            "rpId":"example.org","userHandle":"AQID","username":"synthetic",
            "clientDataHash":BASE64URL_NOPAD.encode(&[42;32]),"excludeCredentialIds":[]})
    }
    fn decode(v: &Value) -> Vec<u8> {
        BASE64URL_NOPAD
            .decode(v.as_str().unwrap().as_bytes())
            .unwrap()
    }
    #[test]
    fn native_operation_registration_and_assertion_exact_current_proof(){
        use crate::engine::operation::{NativeVault,PortableMutation};
        use crate::portable_edit::{Edit,Grant,Selector};
        let dir=tempfile::tempdir().unwrap();let path=dir.path().join("native");
        let mut phone=NativeVault::create(&path,PASS,[1;16],||Ok(())).unwrap();
        let req=request();let raw=req.to_string();
        let (stale,_)=Registration::prepare(&phone,raw.as_bytes()).unwrap();
        let (registration,public)=Registration::prepare(&phone,raw.as_bytes()).unwrap();
        let result:Value=serde_json::from_slice(&public).unwrap();
        let key=VerifyingKey::from_public_key_der(&decode(&result["publicKey"])).unwrap();
        let id=decode(&result["credentialId"]);
        registration.publish_native_after_uv(&mut phone,||Ok(())).unwrap();
        assert!(matches!(stale.publish_native_after_uv(&mut phone,|| -> Result<()> {panic!("stale registration write")}),Err(Error::Conflict)));
        let item=phone.history().summaries(View::Live)[0].item;
        let (grant,body)=Grant::prepare(&phone,&path,item,Selector::Title,None).unwrap();
        let view:Value=serde_json::from_slice(&body).unwrap();
        let grant_id=decode(&view["grant"]).try_into().unwrap();
        let edit=Edit::Title{value:"native edited".into()};
        let updated=phone.edit_portable_local(crate::token().unwrap(),item,PortableMutation::Edit(&edit),||panic!(),||Ok(())).unwrap().unwrap();
        assert!(matches!(grant.admit(&phone,item,grant_id,&Selector::Title),Err(Error::StaleItem)));
        drop(phone);
        let phone=NativeVault::unlock(&path,PASS,None,|_,_|panic!(),||Ok(())).unwrap();
        let q=json!({"origin":"https://example.org","rpId":"example.org","challenge":BASE64URL_NOPAD.encode(&[46;32]),"allowCredentialIds":[result["credentialId"]]});
        let web=DesktopRequest::parse(q.to_string().as_bytes()).unwrap();
        let signed=desktop_assert(&phone,&path,&web,updated.item,&id,PASS).unwrap();
        let response:Value=serde_json::from_slice(&signed).unwrap();
        let mut auth=decode(&response["authenticatorData"]);
        auth.extend_from_slice(&Sha256::digest(decode(&response["clientDataJSON"])));
        let signature=Signature::from_der(&decode(&response["signature"])).unwrap();
        key.verify(&auth,&signature).unwrap();
        auth[0]^=1;assert!(key.verify(&auth,&signature).is_err());
    }

    #[test]
    fn registered_android_key_survives_reopen_and_portable_peer_sync() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("phone");
        let mut phone = Engine::create(&path, PASS, [1; 16], || Ok(())).unwrap();
        let mut req = request();
        let (staged, public) = Registration::prepare(&phone, req.to_string().as_bytes()).unwrap();
        let result: Value = serde_json::from_slice(&public).unwrap();
        assert_eq!(result.as_object().unwrap().len(), 3);
        assert_eq!(req["clientDataHash"], result["clientDataHash"]);
        let key = VerifyingKey::from_public_key_der(&decode(&result["publicKey"])).unwrap();
        let id = decode(&result["credentialId"]);
        assert_eq!(id.len(), 32);
        assert_eq!(phone.history().count(), 0);
        staged
            .publish_after_platform_uv(&mut phone, &path, || Ok(()))
            .unwrap();
        drop(phone);
        let mut phone = Engine::unlock(&path, PASS, None).unwrap();
        req["excludeCredentialIds"] = json!([result["credentialId"]]);
        assert!(matches!(
            Registration::prepare(&phone, req.to_string().as_bytes()),
            Err(Error::Conflict)
        ));
        req["excludeCredentialIds"] = json!([]);
        let (second, _) = Registration::prepare(&phone, req.to_string().as_bytes()).unwrap();
        second
            .publish_after_platform_uv(&mut phone, &path, || Ok(()))
            .unwrap();
        assert_eq!(phone.history().count(), 2);
        let client=json!({"type":"webauthn.get","origin":req["origin"],"challenge":BASE64URL_NOPAD.encode(&[45;32]),
            "crossOrigin":false,"androidPackageName":"org.example.test"}).to_string();
        let hash = Sha256::digest(client.as_bytes());
        let query = json!({"origin":req["origin"],"rpId":"example.org","clientDataHash":BASE64URL_NOPAD.encode(&hash),
            "allowCredentialIds":[result["credentialId"]]});
        let native = NativeRequest::parse_verified_origin(query.to_string().as_bytes()).unwrap();
        let rows: Value =
            serde_json::from_slice(&native_discover(&phone, &native).unwrap()).unwrap();
        assert_eq!(rows.as_array().unwrap().len(), 1);
        assert_eq!(rows[0]["username"], "synthetic");
        let item = crate::history::ItemRef {
            id: decode(&rows[0]["itemId"]).try_into().unwrap(),
            revision: decode(&rows[0]["revisionId"]).try_into().unwrap(),
        };
        let signed =
            native_assert_after_platform_uv(&phone, &path, &native, item, &id, None).unwrap();
        let verify = |signed: &[u8], hash: &[u8]| {
            let response: Value = serde_json::from_slice(signed).unwrap();
            let mut auth = decode(&response["authenticatorData"]);
            assert_eq!(&auth[32..], &[0x0d, 0, 0, 0, 0]);
            assert_eq!(&auth[..32], &Sha256::digest(b"example.org")[..]);
            auth.extend_from_slice(hash);
            let signature = Signature::from_der(&decode(&response["signature"])).unwrap();
            key.verify(&auth, &signature).unwrap();
            auth[0] ^= 1;
            assert!(key.verify(&auth, &signature).is_err());
        };
        verify(&signed, &hash);
        let other = dir.path().join("desktop");
        let mut desktop = Engine::create(&other, PASS, [2; 16], || Ok(())).unwrap();
        desktop
            .accept_portable(&other, &phone.history().portable_records().unwrap(), || {
                Ok(())
            })
            .unwrap();
        let q = json!({"origin":"https://example.org","rpId":"example.org","challenge":BASE64URL_NOPAD.encode(&[46;32]),
            "allowCredentialIds":[result["credentialId"]]});
        let web = DesktopRequest::parse(q.to_string().as_bytes()).unwrap();
        let signed = desktop_assert(&desktop, &other, &web, item, &id, PASS).unwrap();
        let response: Value = serde_json::from_slice(&signed).unwrap();
        verify(
            &signed,
            &Sha256::digest(decode(&response["clientDataJSON"])),
        );
    }

    #[test]
    fn desktop_registration_canceled_at_publication() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fixture");
        let mut engine = Engine::create(&path, PASS, [1; 16], || Ok(())).unwrap();
        let before = engine.snapshot();
        let wire = json!({"origin":"https://example.org","rpId":"example.org","challenge":BASE64URL_NOPAD.encode(&[42;32]),
            "userHandle":"AQID","username":"fixture","excludeCredentialIds":[]});
        let request = DesktopCreate::parse(wire.to_string().as_bytes()).unwrap();
        assert!(matches!(
            request.register(&mut engine, &path, PASS, || Err(Error::Canceled)),
            Err(Error::Canceled)
        ));
        assert!(Arc::ptr_eq(&before, &engine.snapshot()));
        assert_eq!(&std::fs::read(&path).unwrap(), before.as_ref());
    }
    #[test]
    fn delegated_android_registration_binds_the_browser_origin_and_client_hash() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("phone");
        let phone = Engine::create(&path, PASS, [1; 16], || Ok(())).unwrap();
        let mut req = request();
        req["origin"] = json!("https://login.example.org");
        let (_, public) = Registration::prepare(&phone, req.to_string().as_bytes()).unwrap();
        let result: Value = serde_json::from_slice(&public).unwrap();
        assert_eq!(result["clientDataHash"], req["clientDataHash"]);
        assert_eq!(phone.history().count(), 0);
        for origin in ["https://otherexample.org", "https://example.org/page", "http://example.org",
            "https://example.org.example.net", "android:apk-key-hash:AQID"] {
            req["origin"] = json!(origin);
            assert!(Registration::prepare(&phone, req.to_string().as_bytes()).is_err());
        }
    }
    #[test]
    fn canceled_invalid_or_stale_creation_cannot_change_existing_vault() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("phone");
        let mut phone = Engine::create(&path, PASS, [1; 16], || Ok(())).unwrap();
        let before = phone.snapshot();
        let req = request();
        for (name, value) in [
            ("origin", json!("https://other.example")),
            ("clientDataHash", json!("AQID")),
            ("uv", json!(true)),
            ("userHandle", json!("")),
            ("rpId", json!("com")),
        ] {
            let mut bad = req.clone();
            bad[name] = value;
            assert!(Registration::prepare(&phone, bad.to_string().as_bytes()).is_err());
        }
        drop(Registration::prepare(&phone, req.to_string().as_bytes()).unwrap());
        let (pending, _) = Registration::prepare(&phone, req.to_string().as_bytes()).unwrap();
        assert_eq!(
            pending.publish_after_platform_uv(&mut phone, &path, || Err(Error::Canceled)),
            Err(Error::Canceled)
        );
        assert!(Arc::ptr_eq(&before, &phone.snapshot()));
        assert_eq!(&std::fs::read(&path).unwrap(), before.as_ref());
        let (stale, _) = Registration::prepare(&phone, req.to_string().as_bytes()).unwrap();
        let mut other = Engine::unlock(&path, PASS, None).unwrap();
        let (pending, _) = Registration::prepare(&other, req.to_string().as_bytes()).unwrap();
        pending
            .publish_after_platform_uv(&mut other, &path, || Ok(()))
            .unwrap();
        assert!(stale
            .publish_after_platform_uv(&mut phone, &path, || Ok(()))
            .is_err());
        assert_eq!(&std::fs::read(&path).unwrap(), other.snapshot().as_ref());
    }
}
