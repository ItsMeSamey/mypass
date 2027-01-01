//! Private portable WebAuthn credential ceremony. Neither the browser nor the
//! generic local item API receives private key bytes or a raw signing oracle.
use crate::{engine::{Engine,VaultRead},history::{History,ItemRef,View},model::Item,Error,Result,Secret};
use data_encoding::BASE64URL_NOPAD;
use serde::{Deserialize,Serialize};
use sha2::{Digest,Sha256};
use std::{collections::BTreeSet,path::Path};
use zeroize::Zeroizing;

const MAX_REQUEST:usize=64*1024;
const MAX_ALLOW:usize=128;
const MAX_DESCRIPTORS:usize=256;

fn b64(s:&str,minimum:usize,maximum:usize)->Result<Vec<u8>>{
    if s.len()>maximum.saturating_mul(2){return Err(Error::Invalid);}
    let bytes=BASE64URL_NOPAD.decode(s.as_bytes()).map_err(|_|Error::Invalid)?;
    if !(minimum..=maximum).contains(&bytes.len()){return Err(Error::Invalid);}
    Ok(bytes)
}
fn rp_valid(rp:&str)->bool{
    rp.len()<=253&&!rp.is_empty()&&rp.is_ascii()&&rp.bytes().all(|b|!b.is_ascii_uppercase())&&
    rp.split('.').all(|label|!label.is_empty()&&label.len()<=63&&!label.starts_with('-')&&
        !label.ends_with('-')&&label.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'))&&
    psl::domain_str(rp).is_some()
}
/// Browser sender metadata, not page-supplied origin, must supply this origin.
/// Check canonical HTTPS origin including any nondefault port and registrable
/// RP suffix with real PSL (including private suffixes).
fn web_origin(origin:&str,rp:&str)->bool{
    if !rp_valid(rp)||origin.len()>300{return false;}
    let Ok(url)=url::Url::parse(origin)else{return false;};
    if url.scheme()!="https"||url.origin().ascii_serialization()!=origin{return false;}
    let Some(url::Host::Domain(host))=url.host()else{return false;};
    host==rp||host.strip_suffix(rp).is_some_and(|p|p.ends_with('.')&&p.len()>1)
}
/// After Android verifies app association or the approved browser's origin,
/// registration and sign-in apply the same origin and relying-party rules.
fn platform_origin(origin:&str,rp:&str)->bool{
    match origin.strip_prefix("android:apk-key-hash:"){
        Some(signer)=>b64(signer,32,32).is_ok()&&rp_valid(rp),
        None=>web_origin(origin,rp),
    }
}
fn allow_ids(input:&[String])->Result<Vec<Vec<u8>>>{
    if input.len()>MAX_ALLOW{return Err(Error::TooLarge);}
    let mut ids=Vec::new();let mut seen=BTreeSet::new();
    for s in input{let id=b64(s,1,1023)?;if !seen.insert(id.clone()){return Err(Error::Invalid);}ids.push(id);}
    Ok(ids)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
struct DesktopWire{origin:String,rp_id:String,challenge:String,allow_credential_ids:Vec<String>}
pub(crate) struct DesktopRequest{origin:String,rp_id:String,challenge:String,allow:Vec<Vec<u8>>}
impl DesktopRequest{
    pub(crate) fn parse(bytes:&[u8])->Result<Self>{
        if bytes.len()>MAX_REQUEST{return Err(Error::TooLarge);}
        let w:DesktopWire=serde_json::from_slice(bytes).map_err(|_|Error::Invalid)?;
        if !web_origin(&w.origin,&w.rp_id){return Err(Error::Authentication);}
        b64(&w.challenge,16,1024)?;
        let allow=allow_ids(&w.allow_credential_ids)?;
        Ok(Self{origin:w.origin,rp_id:w.rp_id,challenge:w.challenge,allow})
    }
    fn client_data(&self)->Result<Vec<u8>>{
        #[derive(Serialize)]#[serde(rename_all="camelCase")]
        struct Data<'a>{#[serde(rename="type")]kind:&'a str,challenge:&'a str,origin:&'a str,cross_origin:bool}
        serde_json::to_vec(&Data{kind:"webauthn.get",challenge:&self.challenge,origin:&self.origin,cross_origin:false})
            .map_err(|_|Error::Invalid)
    }
}
/// Android calling-app and browser origin ownership must already have been
/// authenticated by its real CredentialProviderService and OS association.
/// No desktop/native-message host may invoke this path. Android supplies the
/// exact clientDataHash from the platform; do not generate or reinterpret it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
struct NativeWire{origin:String,rp_id:String,client_data_hash:String,allow_credential_ids:Vec<String>}
pub(crate) struct NativeRequest{rp_id:String,client_hash:[u8;32],allow:Vec<Vec<u8>>}
impl NativeRequest{
    pub(crate) fn parse_verified_origin(bytes:&[u8])->Result<Self>{
        if bytes.len()>MAX_REQUEST{return Err(Error::TooLarge);}
        let w:NativeWire=serde_json::from_slice(bytes).map_err(|_|Error::Invalid)?;
        if !platform_origin(&w.origin,&w.rp_id){return Err(Error::Authentication);}
        let client_hash=b64(&w.client_data_hash,32,32)?.try_into().map_err(|_|Error::Invalid)?;
        let allow=allow_ids(&w.allow_credential_ids)?;
        Ok(Self{rp_id:w.rp_id,client_hash,allow})
    }
}
#[derive(Serialize)]
#[serde(rename_all="camelCase")]
struct Descriptor<'a>{
    item_id:String,revision_id:String,credential_id:String,user_handle:String,
    rp_id:&'a str,username:Option<&'a str>,display_name:Option<&'a str>,reprompt:bool,
}
fn permitted(allow:&[Vec<u8>],id:&[u8])->bool{allow.is_empty()||allow.iter().any(|a|a==id)}
fn descriptors(history:&History,rp:&str,allow:&[Vec<u8>])->Result<Secret>{
    let mut rows=Vec::new();
    for (summary,item) in history.preview_heads(View::Live){
        if summary.conflict{continue;}
        let Item::Portable{entry}=item else{continue;};
        let Some(login)=entry.login.as_ref()else{continue;};
        for key in &login.passkeys{
            if (key.requires_credential_id && allow.is_empty())||key.rp_id!=rp||!permitted(allow,&key.credential_id){continue;}
            if rows.len()==MAX_DESCRIPTORS{return Err(Error::TooLarge);}
            rows.push(Descriptor{item_id:BASE64URL_NOPAD.encode(&summary.item.id),
                revision_id:BASE64URL_NOPAD.encode(&summary.item.revision),
                credential_id:BASE64URL_NOPAD.encode(&key.credential_id),
                user_handle:BASE64URL_NOPAD.encode(&key.user_handle),rp_id:&key.rp_id,
                username:key.username.as_deref(),display_name:key.display_name.as_deref(),reprompt:entry.reprompt});
        }
    }
    // Local native chooser only; the browser never receives descriptors.
    bounded(&rows)
}
fn bounded(value:&impl Serialize)->Result<Secret>{
    let mut bytes=Zeroizing::new(vec![0;crate::wire::MAX_REQUEST]);
    let mut writer=std::io::Cursor::new(&mut bytes[..]);
    serde_json::to_writer(&mut writer,value).map_err(|_|Error::TooLarge)?;
    let n=writer.position() as usize;bytes.truncate(n);Ok(bytes)
}
#[derive(Serialize)]
#[serde(rename_all="camelCase")]
struct Assertion{
    credential_id:String,user_handle:String,authenticator_data:String,signature:String,
    #[serde(rename="clientDataJSON",skip_serializing_if="Option::is_none")]
    client_data_json:Option<String>,
}
fn selected<'a>(engine:&'a impl VaultRead,item:ItemRef,rp:&str,allow:&[Vec<u8>],id:&[u8])
    ->Result<(&'a crate::portable_import::PortableEntry,&'a crate::portable_import::PortablePasskey)>{
    if !permitted(allow,id){return Err(Error::Authentication);}
    let Some(Item::Portable{entry})=engine.history().current_head(item,View::Live)else{return Err(Error::StaleItem);};
    let login=entry.login.as_ref().ok_or(Error::Unavailable)?;
    let key=login.passkeys.iter().find(|k|k.rp_id==rp&&k.credential_id==id).ok_or(Error::Authentication)?;
    if key.requires_credential_id && allow.is_empty(){return Err(Error::Authentication);}
    Ok((entry,key))
}
pub(crate) fn desktop_discover(engine:&impl VaultRead,request:&DesktopRequest)->Result<Secret>{
    descriptors(engine.history(),&request.rp_id,&request.allow)
}
pub(crate) fn desktop_assert(engine:&impl VaultRead,path:&Path,request:&DesktopRequest,item:ItemRef,
    credential_id:&[u8],local_password:&[u8])->Result<Secret>{
    let (entry,key)=selected(engine,item,&request.rp_id,&request.allow,credential_id)?;
    // Genuine authenticator UV: the native password prompt verifies this
    // exact current local vault, not a browser-provided UV flag or click.
    engine.verify_local_password(path,local_password)?;
    let snapshot=engine.current_proof();
    let _guard=snapshot.current(path)?;
    let data=request.client_data()?;
    let hash:[u8;32]=Sha256::digest(&data).into();
    let (auth,signature)=key.assertion_for_source(&entry.source_account,&request.rp_id,credential_id,&hash)?;
    bounded(&Assertion{credential_id:BASE64URL_NOPAD.encode(credential_id),
        user_handle:BASE64URL_NOPAD.encode(&key.user_handle),authenticator_data:BASE64URL_NOPAD.encode(&auth),
        signature:BASE64URL_NOPAD.encode(&signature),client_data_json:Some(BASE64URL_NOPAD.encode(&data))})
}
pub(crate) fn native_discover(engine:&impl VaultRead,request:&NativeRequest)->Result<Secret>{
    descriptors(engine.history(),&request.rp_id,&request.allow)
}
/// Only a native app after genuine platform UV may call this internal method.
/// Never accept an external sender's boolean as proof; the Android adapter
/// must bind the OS callback to this precise owned request and selection.
pub(crate) fn native_assert_after_platform_uv(engine:&impl VaultRead,path:&Path,request:&NativeRequest,
    item:ItemRef,credential_id:&[u8],reprompt_password:Option<&[u8]>)->Result<Secret>{
    let (entry,key)=selected(engine,item,&request.rp_id,&request.allow,credential_id)?;
    if entry.reprompt{
        engine.verify_local_password(path,reprompt_password.ok_or(Error::Authentication)?)?;
    }else if reprompt_password.is_some(){return Err(Error::Invalid);}
    let snapshot=engine.current_proof();
    let _guard=snapshot.current(path)?;
    let (auth,signature)=key.assertion_for_source(&entry.source_account,&request.rp_id,credential_id,&request.client_hash)?;
    bounded(&Assertion{credential_id:BASE64URL_NOPAD.encode(credential_id),
        user_handle:BASE64URL_NOPAD.encode(&key.user_handle),authenticator_data:BASE64URL_NOPAD.encode(&auth),
        signature:BASE64URL_NOPAD.encode(&signature),client_data_json:None})
}

// Domain separated from Bitwarden source identities. A fresh random item
// ID under this namespace always creates a distinct login on every peer.
pub(crate) fn vault_source() -> [u8;32] {
    Sha256::digest(b"MyPass/native-vault-passkeys/v1").into()
}

mod registration;
pub(crate) use registration::DesktopCreate;
#[cfg(feature="centeral")]
pub(crate) use registration::Registration;

#[cfg(test)]
mod tests{
    use super::*;
    use crate::{portable_import::prepare_cli,history::Change};
    use p256::{SecretKey,pkcs8::EncodePrivateKey,ecdsa::{signature::Verifier,Signature,VerifyingKey}};
    use serde_json::{json,Value};
    const PASS:&[u8]=b"synthetic authenticator password";
    fn request(origin:&str,rp:&str,allow:Vec<&str>)->Result<DesktopRequest>{
        let q=json!({"origin":origin,"rpId":rp,"challenge":BASE64URL_NOPAD.encode(&[8;32]),"allowCredentialIds":allow});
        DesktopRequest::parse(&serde_json::to_vec(&q).unwrap())
    }
    #[test]fn exact_origin_psl_and_challenge_validation(){
        assert!(request("https://login.example.com","example.com",vec![]).is_ok());
        assert!(request("https://login.example.com:8443","example.com",vec![]).is_ok());
        for (origin,rp) in [("https://evil-example.com","example.com"),("https://example.com.evil.invalid","example.com"),
            ("https://user.github.io","github.io"),("https://example.com","com"),("http://example.com","example.com"),
            ("https://example.com/path","example.com"),("https://example.com:443","example.com"),
            ("https://user@example.com","example.com"),("https://example.com","EXAMPLE.com")] {
            assert!(matches!(request(origin,rp,vec![]),Err(Error::Authentication)));
        }
        assert!(request("https://rp.invalid","rp.invalid",vec!["AQID","AQID"]).is_err());
    }
    #[test]fn non_discoverable_requires_explicit_id_even_after_reopen(){
        let dir=tempfile::tempdir().unwrap();let path=dir.path().join("synthetic-vault");
        let mut engine=Engine::create(&path,PASS,[1;16],||Ok(())).unwrap();
        let private=SecretKey::from_slice(&[17;32]).unwrap();let der=private.to_pkcs8_der().unwrap();
        let item=json!({"object":"item","id":"00112233-4455-6677-8899-aabbccddeeff","type":1,
            "name":"fixture","favorite":false,"login":{"username":"fake","password":"synthetic",
                "fido2Credentials":[{"credentialId":"b64.AQIDBA","keyType":"public-key","keyAlgorithm":"ECDSA",
                    "keyCurve":"P-256","keyValue":BASE64URL_NOPAD.encode(der.as_bytes()),"rpId":"rp.invalid",
                    "counter":"0","discoverable":"false"}]}});
        let plan=prepare_cli(&serde_json::to_vec(&vec![item]).unwrap(),[7;32]).unwrap();
        assert_eq!(plan.report.passkeys,1);
        engine.import_portable(&path,&plan,||Ok(())).unwrap();
        drop(engine);
        let engine=Engine::unlock(&path,PASS,None).unwrap();
        let target=engine.history().summaries(View::Live)[0].item;
        for allow in [vec![],vec!["AQIDBQ"]]{
            let q=request("https://login.rp.invalid","rp.invalid",allow).unwrap();
            assert_eq!(&**desktop_discover(&engine,&q).unwrap(),b"[]");
            assert!(matches!(desktop_assert(&engine,&path,&q,target,&[1,2,3,4],PASS),Err(Error::Authentication)));
        }
        let q=request("https://login.rp.invalid","rp.invalid",vec!["AQIDBA"]).unwrap();
        let bytes=desktop_assert(&engine,&path,&q,target,&[1,2,3,4],PASS).unwrap();
        let value:Value=serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value["userHandle"],"");
    }
    #[test]fn desktop_native_uv_exact_original_public_key_and_no_private_disclosure(){
        let dir=tempfile::tempdir().unwrap();let path=dir.path().join("synthetic-vault");
        let mut engine=Engine::create(&path,PASS,[1;16],||Ok(())).unwrap();
        let private=SecretKey::from_slice(&[17;32]).unwrap();let der=private.to_pkcs8_der().unwrap();
        let item=json!({"object":"item","id":"00112233-4455-6677-8899-aabbccddeeff","type":1,
            "name":"fixture","favorite":false,"login":{"username":"fake","password":"synthetic",
                "fido2Credentials":[{"credentialId":"b64.AQIDBA","keyType":"public-key","keyAlgorithm":"ECDSA",
                    "keyCurve":"P-256","keyValue":BASE64URL_NOPAD.encode(der.as_bytes()),"rpId":"rp.invalid",
                    "userHandle":"BQYH","counter":"0","discoverable":"true"}]}});
        let plan=prepare_cli(&serde_json::to_vec(&vec![item]).unwrap(),[7;32]).unwrap();
        engine.import_portable(&path,&plan,||Ok(())).unwrap();
        let request=request("https://login.rp.invalid","rp.invalid",vec!["AQIDBA"]).unwrap();
        let meta=desktop_discover(&engine,&request).unwrap();
        let rows:Vec<Value>=serde_json::from_slice(&meta).unwrap();
        assert_eq!(rows.len(),1);assert_eq!(rows[0]["credentialId"],"AQIDBA");
        assert!(!meta.windows(der.as_bytes().len()).any(|x|x==der.as_bytes()));
        let target=engine.history().summaries(View::Live)[0].item;
        assert!(matches!(desktop_assert(&engine,&path,&request,target,&[1,2,3,4],b"bad"),Err(Error::Authentication)));
        assert!(matches!(desktop_assert(&engine,&path,&request,target,&[1,2,3,5],PASS),Err(Error::Authentication)));
        let bytes=desktop_assert(&engine,&path,&request,target,&[1,2,3,4],PASS).unwrap();
        let value:Value=serde_json::from_slice(&bytes).unwrap();
        let auth=b64(value["authenticatorData"].as_str().unwrap(),37,37).unwrap();
        let client=b64(value["clientDataJSON"].as_str().unwrap(),1,4096).unwrap();
        let data:Value=serde_json::from_slice(&client).unwrap();
        assert_eq!(data["type"],"webauthn.get");assert_eq!(data["origin"],"https://login.rp.invalid");
        assert_eq!(data["challenge"],BASE64URL_NOPAD.encode(&[8;32]));assert_eq!(data["crossOrigin"],false);
        assert_eq!(&auth[32..],&[0x1d,0,0,0,0]);
        let mut signed=auth;signed.extend_from_slice(&Sha256::digest(&client));
        let sig=b64(value["signature"].as_str().unwrap(),1,80).unwrap();
        let vk=VerifyingKey::from(private.public_key());vk.verify(&signed,&Signature::from_der(&sig).unwrap()).unwrap();
        let native=NativeRequest::parse_verified_origin(&serde_json::to_vec(&json!({
            "origin":"https://login.rp.invalid","rpId":"rp.invalid",
            "clientDataHash":BASE64URL_NOPAD.encode(&[11;32]),"allowCredentialIds":[] })).unwrap()).unwrap();
        let result=native_assert_after_platform_uv(&engine,&path,&native,target,&[1,2,3,4],None).unwrap();
        let native_value:Value=serde_json::from_slice(&result).unwrap();
        assert!(native_value.get("clientDataJSON").is_none());
        let mut data=b64(native_value["authenticatorData"].as_str().unwrap(),37,37).unwrap();
        data.extend_from_slice(&[11;32]);
        let sig=b64(native_value["signature"].as_str().unwrap(),1,80).unwrap();
        vk.verify(&data,&Signature::from_der(&sig).unwrap()).unwrap();
        let origin=format!("android:apk-key-hash:{}", BASE64URL_NOPAD.encode(&[7;32]));
        let client=serde_json::to_vec(&json!({"type":"webauthn.get","challenge":BASE64URL_NOPAD.encode(&[9;32]),
            "origin":origin,"crossOrigin":false,"androidPackageName":"org.example.test"})).unwrap();
        let hash=Sha256::digest(&client);
        let android=NativeRequest::parse_verified_origin(&serde_json::to_vec(&json!({
            "origin":origin,"rpId":"rp.invalid","clientDataHash":BASE64URL_NOPAD.encode(&hash),
            "allowCredentialIds":["AQIDBA"]})).unwrap()).unwrap();
        let candidates:Value=serde_json::from_slice(&native_discover(&engine,&android).unwrap()).unwrap();
        assert_eq!(candidates[0]["credentialId"],"AQIDBA");
        let signed=native_assert_after_platform_uv(&engine,&path,&android,target,&[1,2,3,4],None).unwrap();
        let assertion:Value=serde_json::from_slice(&signed).unwrap();
        let mut verified=b64(assertion["authenticatorData"].as_str().unwrap(),37,37).unwrap();
        verified.extend_from_slice(&hash);
        let der=b64(assertion["signature"].as_str().unwrap(),8,80).unwrap();
        vk.verify(&verified,&Signature::from_der(&der).unwrap()).unwrap();
        engine.change(&path,[2;16],Change::Delete(target),||Ok(())).unwrap();
        assert!(matches!(desktop_assert(&engine,&path,&request,target,&[1,2,3,4],PASS),Err(Error::StaleItem)));
        assert!(matches!(native_assert_after_platform_uv(&engine,&path,&android,target,&[1,2,3,4],None),Err(Error::StaleItem)));
    }
}
