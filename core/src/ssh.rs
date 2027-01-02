//! Linux agent operations. The actor fences both replies against the current snapshot.
use crate::{engine::{Engine,VaultRead}, history::{ItemRef, View}, portable_import::{PortableSshKey, PortableSupplement},
    Error, Item, Result, Secret};
use data_encoding::{BASE64, HEXLOWER};
use openssl::{bn::BigNum, hash::MessageDigest, pkey::{Id, PKey, Private}, rsa::RsaPrivateKeyBuilder, sign::Signer};
use ssh_key::{private::KeypairData, Mpint, PrivateKey, PublicKey};
use std::{collections::HashSet, path::Path};
use zeroize::Zeroizing;

fn ssh(item: &Item) -> Option<&PortableSshKey> {
    let Item::Portable {entry} = item else { return None };
    let PortableSupplement::Ssh(key) = entry.supplement.as_ref()? else { return None };
    Some(key)
}

fn number(value: &Mpint) -> Option<BigNum> {
    let bytes = value.as_positive_bytes()?;
    if bytes.is_empty() || bytes.len() > 1024 { return None; }
    BigNum::from_slice(bytes).ok()
}

fn parse(key: &PortableSshKey) -> Option<(PublicKey, PKey<Private>)> {
    let public = PublicKey::from_openssh(key.public_key.trim()).ok()?;
    let private = PrivateKey::from_openssh(key.private_key.as_bytes()).ok()?;
    if public.key_data() != private.public_key().key_data() { return None; }
    let signer = match private.key_data() {
        KeypairData::Ed25519(pair) => {
            let sk = PKey::private_key_from_raw_bytes(pair.private.as_ref(), Id::ED25519).ok()?;
            if sk.raw_public_key().ok()? != pair.public.0 { return None; }
            sk
        }
        KeypairData::Rsa(pair) => {
            let n = number(&pair.public.n)?;
            if n.num_bits() < 2048 || pair.public.e.as_positive_bytes()?.len() > 4 { return None; }
            let sk = &pair.private;
            let rsa = RsaPrivateKeyBuilder::new(n, number(&pair.public.e)?, number(&sk.d)?).ok()?
                .set_factors(number(&sk.p)?, number(&sk.q)?).ok()?.build();
            PKey::from_rsa(rsa).ok()?
        }
        _ => return None,
    };
    Some((public, signer))
}

pub(super) fn identities(engine: &impl VaultRead) -> Result<Secret> {
    let archived = engine.history().archived_ids();
    let mut seen = HashSet::new();
    let mut rows = Vec::new();
    for (s,item) in engine.history().preview_heads(View::Live) {
        if s.conflict || archived.contains(&s.item.id) { continue; }
        let Some((public,_)) = ssh(item).and_then(parse) else { continue };
        let blob = public.to_bytes().map_err(|_| Error::Invalid)?;
        let key = BASE64.encode(&blob);
        if !seen.insert(blob) { continue; }
        let reference = HEXLOWER.encode(&s.item.id) + &HEXLOWER.encode(&s.item.revision);
        rows.push(serde_json::json!({"ref":reference,"key":key}));
    }
    let out = serde_json::to_vec(&rows).map_err(|_| Error::Invalid)?;
    if out.len() > crate::wire::MAX_REQUEST { return Err(Error::TooLarge); }
    Ok(Zeroizing::new(out))
}

pub(super) fn sign(engine: &impl VaultRead, path: &Path, item: ItemRef, flags: u32,
                   data: &[u8], password: &[u8]) -> Result<Secret> {
    let key = engine.history().current_head(item, View::Live).and_then(ssh)
        .filter(|_| !engine.history().archived_ids().contains(&item.id)).ok_or(Error::StaleItem)?;
    engine.verify_local_password(path, password)?;
    let _guard=engine.current_proof().current(path)?;
    let (_,sk) = parse(key).ok_or(Error::Invalid)?;
    let (name,mut signer) = match (sk.id(),flags) {
        (Id::ED25519,0) => ("ssh-ed25519",Signer::new_without_digest(&sk)),
        (Id::RSA,2|4) => {
            if !sk.rsa().and_then(|r| r.check_key()).unwrap_or(false) { return Err(Error::Invalid); }
            let (alg,md) = if flags==2 { ("rsa-sha2-256",MessageDigest::sha256()) }
                else { ("rsa-sha2-512",MessageDigest::sha512()) };
            (alg,Signer::new(md,&sk))
        }
        _ => return Err(Error::Invalid),
    };
    let sig = signer.as_mut().map_err(|_| Error::Unavailable)?
        .sign_oneshot_to_vec(data).map_err(|_| Error::Unavailable)?;
    let mut out = Zeroizing::new(Vec::new());
    for field in [name.as_bytes(),sig.as_slice()] {
        out.extend_from_slice(&(field.len() as u32).to_be_bytes());
        out.extend_from_slice(field);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{Op, Request};
    use openssl::sign::Verifier;
    use serde_json::{json, Value};
    use std::{fs,process::Command};

    // Genuine independent test keys with existing system OpenSSL + ssh-key
    // serializer. No external ssh-keygen executable dependency, no
    // production crypto changes or static fixture private keys.
    fn generated(dir: &Path, kind: &str) -> PortableSshKey {
        use ssh_key::{private::{Ed25519Keypair,Ed25519PrivateKey,RsaKeypair,RsaPrivateKey},
            public::{Ed25519PublicKey,RsaPublicKey},LineEnding};
        let data=match kind{
            "ed25519"=>{
                let key=PKey::generate_ed25519().unwrap();
                let raw=Zeroizing::new(key.raw_private_key().unwrap());
                let public=Ed25519PublicKey(key.raw_public_key().unwrap().try_into().unwrap());
                KeypairData::Ed25519(Ed25519Keypair{public,private:Ed25519PrivateKey::try_from(raw.as_slice()).unwrap()})
            }
            "rsa"=>{
                let key=openssl::rsa::Rsa::generate(2048).unwrap();
                let int=|n:&openssl::bn::BigNumRef|Mpint::from_positive_bytes(&Zeroizing::new(n.to_vec())).unwrap();
                KeypairData::Rsa(RsaKeypair{public:RsaPublicKey{e:int(key.e()),n:int(key.n())},
                    private:RsaPrivateKey{d:int(key.d()),iqmp:int(key.iqmp().unwrap()),p:int(key.p().unwrap()),q:int(key.q().unwrap())}})
            }
            _=>panic!("unknown synthetic SSH key kind"),
        };
        let key=PrivateKey::new(data,"fixture").unwrap();
        let public_key=key.public_key().to_openssh().unwrap();
        // The genuine OpenSSH linked fixture needs the corresponding public
        // files for list comparison and ssh-add -T. Never write private keys.
        fs::write(dir.join(format!("{kind}.pub")),format!("{public_key}\n")).unwrap();
        PortableSshKey{private_key:key.to_openssh(LineEnding::LF).unwrap().to_string(),
            public_key,key_fingerprint:"synthetic".into()}
    }

    #[test]
    fn generated_keys_require_current_item_and_fresh_password() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::Builder::new().prefix("mypass-ssh-test.").tempdir().unwrap();
        fs::set_permissions(temp.path(),fs::Permissions::from_mode(0o700)).unwrap();
        let path = temp.path().join("vault");
        let password = b"only synthetic";
        let mut engine = Engine::create(&path,password,[1;16],||Ok(())).unwrap();
        let ed = generated(temp.path(),"ed25519");
        let rsa = generated(temp.path(),"rsa");
        let mut bad = ed.clone();
        bad.public_key = rsa.public_key.clone();
        assert!(parse(&bad).is_none());
        let input: Vec<_> = [&ed,&rsa,&ed,&bad].into_iter().enumerate().map(|(i,key)|json!({
            "object":"item","id":format!("00112233-4455-6677-8899-aabbccddee0{i}"),
            "name":"fixture","type":5,"favorite":false,"reprompt":1,
            "sshKey":{"privateKey":key.private_key,"publicKey":key.public_key,"keyFingerprint":"fixture"}
        })).collect();
        let plan = crate::portable_import::prepare_cli(&serde_json::to_vec(&input).unwrap(),[7;32]).unwrap();
        engine.import_portable(&path,&plan,||Ok(())).unwrap();
        let rows: Vec<Value> = serde_json::from_slice(&identities(&engine).unwrap()).unwrap();
        assert_eq!(rows.len(),2);
        if let Some(check) = std::env::var_os("MYPASS_TEST_SSH_UI") {
            let mut child = Command::new(check);
            for name in ["HOME","XDG_CONFIG_HOME","XDG_DATA_HOME","XDG_RUNTIME_DIR","XDG_CACHE_HOME","XDG_STATE_HOME"] {
                child.env(name,temp.path());
            }
            assert!(child.args(["--ssh-agent","-platform","offscreen"])
                .env_remove("SSH_AUTH_SOCK").env_remove("SSH_AGENT_PID")
                .env("DBUS_SESSION_BUS_ADDRESS","unix:path=/dev/null")
                .status().unwrap().success());
        }
        let data = b"synthetic approval";
        for (key,flags,name) in [(&ed,0,"ssh-ed25519"),(&rsa,2,"rsa-sha2-256"),(&rsa,4,"rsa-sha2-512")] {
            let encoded = key.public_key.split_whitespace().nth(1).unwrap();
            let row = rows.iter().find(|r| r["key"]==encoded).unwrap();
            let raw = HEXLOWER.decode(row["ref"].as_str().unwrap().as_bytes()).unwrap();
            let item = ItemRef{id:raw[..16].try_into().unwrap(),revision:raw[16..].try_into().unwrap()};
            let out = sign(&engine,&path,item,flags,data,password).unwrap();
            let (_,sk) = parse(key).unwrap();
            let mut verifier = match flags {
                0 => Verifier::new_without_digest(&sk),
                2 => Verifier::new(MessageDigest::sha256(),&sk),
                _ => Verifier::new(MessageDigest::sha512(),&sk),
            }.unwrap();
            assert_eq!(&out[..4],&(name.len() as u32).to_be_bytes());
            assert_eq!(&out[4..4+name.len()],name.as_bytes());
            let sig = &out[8+name.len()..];
            assert_eq!(&out[4+name.len()..8+name.len()],&(sig.len() as u32).to_be_bytes());
            assert!(verifier.verify_oneshot(sig,data).unwrap());
            if flags==0 {
                assert!(sign(&engine,&path,item,0,data,b"wrong").is_err());
                assert!(sign(&engine,&path,item,2,data,password).is_err());
                let stale = ItemRef{revision:[9;16],..item};
                assert!(sign(&engine,&path,stale,0,data,password).is_err());
                engine.archive(&path,[8;16],item,true,||Ok(())).unwrap();
                assert!(sign(&engine,&path,item,0,data,password).is_err());
            }
        }
    }

    #[test]
    fn sign_wire_requires_exact_length_and_utf8_approval() {
        let frame = |flags:u32,n:u32,body:&[u8]| {
            let mut bytes=vec![2,0];
            bytes.extend([1;16]);
            bytes.extend([2;16]);
            bytes.extend((crate::wire::now()+30000).to_le_bytes());
            bytes.push(53);
            bytes.extend([0;16]);
            bytes.extend([3;32]);
            bytes.extend(flags.to_le_bytes());
            bytes.extend(n.to_le_bytes());
            bytes.extend(body);
            Request::parse(&bytes)
        };
        assert!(matches!(frame(0,2,b"abpass").unwrap().op,Op::SshSign(_,0,data,pass)
            if *data==b"ab" && *pass==b"pass"));
        assert!(frame(0,2,b"ab").is_err());
        assert!(frame(0,u32::MAX,b"abc").is_err());
        assert!(frame(6,2,b"abc").is_err());
        assert!(frame(0,2,b"ab\xff").is_err());
    }
}
