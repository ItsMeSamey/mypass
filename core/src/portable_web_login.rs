//! Narrow imported website login use. Only the trusted native provider may
//! supply origin and full current URL, after exact virtual form verification.
//! No generic Portable serialization, seed, private key or other item fields.
use crate::{engine::{Engine,VaultRead},history::{ItemRef,View},portable_import::{PortableEntry,Uri},model::Item,Error,Result,Secret};
use serde::{Deserialize,Serialize};
use data_encoding::BASE64URL_NOPAD;
use std::path::Path;
use url::{Host,Url};
use zeroize::Zeroizing;

const MAX_QUERY:usize=16*1024;
const MAX_ROWS:usize=256;

#[derive(Deserialize)]
#[serde(rename_all="camelCase",deny_unknown_fields)]
struct WireQuery {origin:String,document_url:Option<String>,username:bool,password:bool}
pub(crate) struct Query {origin:Url,document:Option<String>,username:bool,password:bool}
impl Query {
    pub(crate) fn parse_verified_origin(bytes:&[u8])->Result<Self>{
        if bytes.len()>MAX_QUERY{return Err(Error::TooLarge);}
        let wire:WireQuery=serde_json::from_slice(bytes).map_err(|_|Error::Invalid)?;
        if !wire.username&&!wire.password{return Err(Error::Invalid);}
        let origin=Url::parse(&wire.origin).map_err(|_|Error::Invalid)?;
        if origin.scheme()!="https"||origin.origin().ascii_serialization()!=wire.origin||origin.host().is_none(){return Err(Error::Authentication);}
        if let Some(raw)=wire.document_url.as_ref(){
            if raw.len()>8192||raw.chars().any(|c|c.is_control()||c.is_whitespace()){return Err(Error::Invalid);}
            let url=Url::parse(raw).map_err(|_|Error::Invalid)?;
            if url.scheme()!="https"||!url.username().is_empty()||url.password().is_some()||url.origin()!=origin.origin(){return Err(Error::Authentication);}
        }
        Ok(Self{origin,document:wire.document_url,username:wire.username,password:wire.password})
    }
}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum Match {Yes,No,Unsupported}
pub(crate) fn stored_url(raw:&str)->Option<(Url,Option<u16>)>{
    if raw.is_empty()||raw.len()>8192||raw.chars().any(|c|c.is_control()||c.is_whitespace()){return None;}
    // Bitwarden treats a missing scheme as HTTP, not an arbitrary scheme.
    let input=if raw.contains("://"){raw.to_owned()}else{format!("http://{raw}")};
    let url=Url::parse(&input).ok()?;
    if !matches!(url.scheme(),"http"|"https")||url.host().is_none()||!url.username().is_empty()||url.password().is_some(){return None;}
    // Url normalizes an explicitly written default port away. Host matching
    // must remember whether the source URI explicitly specified a port.
    let authority=input.split_once("://")?.1.split(['/', '?', '#']).next()?;
    let explicit=if authority.starts_with('['){
        let (_,suffix)=authority.split_once(']')?;
        if suffix.is_empty(){None}else{Some(suffix.strip_prefix(':')?.parse::<u16>().ok()?)}
    }else if let Some((_,port))=authority.rsplit_once(':'){Some(port.parse::<u16>().ok()?)}else{None};
    if explicit==Some(0){return None;}
    Some((url,explicit))
}
// Never put URL paths, query values or re-prompt protected metadata in a list.
pub(crate) fn list_identity(entry:&PortableEntry)->(&str,String){
    let Some(login)=entry.login.as_ref().filter(|_|!entry.reprompt) else{return ("",String::new())};
    let user=login.username.as_deref().filter(|u|u.len()<=1024 && !u.chars().any(char::is_control)).unwrap_or("");
    let host=login.urls.iter().filter(|u|u.match_mode.or(entry.source_default_match)!=Some(4))
        .find_map(|rule| {
            let (url,_)=stored_url(rule.uri.as_deref()?)?;
            url.host_str().filter(|h|h.len()<=253).map(str::to_owned)
        }).or_else(||login.passkeys.first().map(|k|k.rp_id.clone())).unwrap_or_default();
    (user,host)
}

fn reg_domain(url:&Url)->Option<&str>{
    let Host::Domain(host)=url.host()?else{return None;};
    psl::domain_str(host)
}
fn uri_match(rule:&Uri,source_default:Option<u8>,query:&Query)->Match {
    let Some(mode)=rule.match_mode.or(source_default)else{return Match::Unsupported;};
    let Some(raw)=rule.uri.as_deref()else{return Match::No;};
    match mode {
        // Never is explicit and applies even to identical current URLs.
        5=>Match::No,
        // Full JavaScript-style regular expressions are not silently replaced
        // with a different engine or partial-domain rule.
        4=>Match::Unsupported,
        0=>{
            let Some((saved,_))=stored_url(raw)else{return Match::No;};
            match (reg_domain(&saved),reg_domain(&query.origin)){
                (Some(a),Some(b)) if a==b=>Match::Yes,_=>Match::No,
            }
        }
        1=>{
            let Some((saved,port))=stored_url(raw)else{return Match::No;};
            if saved.host()!=query.origin.host(){return Match::No;}
            // Bitwarden Host compares port only when explicitly specified.
            if port.is_some() && port!=query.origin.port_or_known_default(){return Match::No;}
            Match::Yes
        }
        2|3=>{
            let Some(document)=query.document.as_deref()else{return Match::Unsupported;};
            let Some((saved,_))=stored_url(raw)else{return Match::No;};
            // No cross-origin textual prefix: https://example.com must not
            // match https://example.com.evil. Match literal full address only
            // within the verified origin, preserving path/query case and bytes.
            if saved.origin()!=query.origin.origin(){return Match::No;}
            if (mode==2 && document.starts_with(raw))||(mode==3 && document==raw){Match::Yes}else{Match::No}
        }
        _=>Match::Unsupported,
    }
}
fn matches(entry:&PortableEntry,query:&Query)->(bool,bool){
    let Some(login)=entry.login.as_ref()else{return (false,false);};
    if (query.username&&login.username.as_ref().is_none_or(|u|u.is_empty())) ||
       (query.password&&login.password.is_none()){return (false,false);}
    let mut matched=false;let mut unsupported=false;
    for rule in &login.urls {
        match uri_match(rule,entry.source_default_match,query){Match::Yes=>matched=true,Match::Unsupported=>unsupported=true,Match::No=>{}}
    }
    (matched,unsupported)
}
#[derive(Serialize)]#[serde(rename_all="camelCase")]
struct Descriptor<'a>{item_id:String,revision_id:String,title:&'a str,username:Option<&'a str>,reprompt:bool}
#[derive(Serialize)]
struct Offer<'a>{rows:Vec<Descriptor<'a>>,unsupported:bool}
fn bounded(value:&impl Serialize)->Result<Secret>{
    // Count into a size-only sink, then reserve exact final bytes. No
    // maximum-sized buffer for one short row, and no secret-bearing realloc.
    let size=crate::history::serialized_size(value)?;
    if size>crate::wire::MAX_REQUEST{return Err(Error::TooLarge);}
    let mut bytes=Zeroizing::new(Vec::new());
    bytes.try_reserve_exact(size).map_err(|_|Error::Resource)?;
    serde_json::to_writer(&mut *bytes,value).map_err(|_|Error::Invalid)?;
    if bytes.len()!=size{return Err(Error::Invalid);}
    Ok(bytes)
}
pub(crate) fn discover(engine:&impl VaultRead,query:&Query)->Result<Secret>{
    let mut rows=Vec::new();let mut unsupported=false;
    for (summary,item) in engine.history().preview_heads(View::Live){
        if summary.conflict{continue;}
        let Item::Portable{entry}=item else{continue;};
        let (matched,unknown)=matches(entry,query);
        unsupported|=unknown;
        if !matched{continue;}
        if rows.len()==MAX_ROWS{return Err(Error::TooLarge);}
        let login=entry.login.as_ref().ok_or(Error::Invalid)?;
        rows.push(Descriptor{item_id:BASE64URL_NOPAD.encode(&summary.item.id),revision_id:BASE64URL_NOPAD.encode(&summary.item.revision),
            title:&entry.title,username:login.username.as_deref(),reprompt:entry.reprompt});
    }
    bounded(&Offer{rows,unsupported})
}
#[derive(Serialize)]
struct Selected<'a>{username:Option<&'a str>,password:Option<&'a str>}
pub(crate) fn reveal(engine:&impl VaultRead,path:&Path,query:&Query,item:ItemRef,reprompt_password:Option<&[u8]>)->Result<Secret>{
    let Some(Item::Portable{entry})=engine.history().current_head(item,View::Live)else{return Err(Error::StaleItem);};
    if !matches(entry,query).0{return Err(Error::Authentication);}
    if entry.reprompt {engine.verify_local_password(path,reprompt_password.ok_or(Error::Authentication)?)?;}
    else if reprompt_password.is_some(){return Err(Error::Invalid);}
    let login=entry.login.as_ref().ok_or(Error::Unavailable)?;
    // Recheck the real current durable generation after any KDF; retain
    // exclusion through bounded serialization of only the requested fields.
    let _guard=engine.current_proof().current(path)?;
    bounded(&Selected{username:if query.username{login.username.as_deref()}else{None},
        password:if query.password{login.password.as_deref()}else{None}})
}

/// Desktop browser's exact native request includes legacy and imported entries
/// in one chooser; Android's existing separate legacy path is unchanged.
fn legacy_matches(origin:&str,username:&str,password:&str,query:&Query)->bool{
    // Preserve the established desktop legacy rule: do not normalize a
    // malformed stored backslash/whitespace address into a valid origin.
    if origin.trim()!=origin||origin.contains('\\'){return false;}
    let Ok(url)=Url::parse(origin)else{return false;};
    url.scheme()=="https"&&url.origin()==query.origin.origin()&&
        url.username().is_empty()&&url.password().is_none()&&
        (!query.username||!username.is_empty())&&(!query.password||!password.is_empty())
}
pub(crate) fn desktop_discover(engine:&impl VaultRead,query:&Query)->Result<Secret>{
    let mut rows=Vec::new();let mut unsupported=false;
    for (summary,item) in engine.history().preview_heads(View::Live){
        if summary.conflict{continue;}
        let (title,username,reprompt)=match item{
            Item::Login{title,origin,username,password,..} if legacy_matches(origin,username,password,query)=>(title.as_str(),Some(username.as_str()),false),
            Item::Portable{entry}=>{
                let (matched,unknown)=matches(entry,query);unsupported|=unknown;
                if !matched{continue;}
                let login=entry.login.as_ref().ok_or(Error::Invalid)?;
                (entry.title.as_str(),login.username.as_deref(),entry.reprompt)
            }, _=>continue,
        };
        if rows.len()==MAX_ROWS{return Err(Error::TooLarge);}
        rows.push(Descriptor{item_id:BASE64URL_NOPAD.encode(&summary.item.id),revision_id:BASE64URL_NOPAD.encode(&summary.item.revision),title,username,reprompt});
    }
    bounded(&Offer{rows,unsupported})
}
pub(crate) fn desktop_reveal(engine:&impl VaultRead,path:&Path,query:&Query,item:ItemRef,proof:Option<&[u8]>)->Result<Secret>{
    match engine.history().current_head(item,View::Live){
        Some(Item::Portable{..})=>reveal(engine,path,query,item,proof),
        Some(Item::Login{origin,username,password,..}) if legacy_matches(origin,username,password,query)&&proof.is_none()=>{
            let _guard=engine.current_proof().current(path)?;
            bounded(&Selected{username:query.username.then_some(username.as_str()),password:query.password.then_some(password.as_str())})
        },_=>Err(Error::Authentication),
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    fn query(origin:&str,document:Option<&str>,username:bool,password:bool)->Query{
        Query::parse_verified_origin(&serde_json::to_vec(&serde_json::json!({"origin":origin,"documentUrl":document,"username":username,"password":password})).unwrap()).unwrap()
    }
    fn rule(uri:&str,mode:Option<u8>)->Uri{Uri{uri:Some(uri.into()),match_mode:mode}}
    #[test]fn explicit_domain_uses_real_psl_and_never_implicit_default(){
        let q=query("https://login.example.co.uk:8443",None,true,true);
        assert_eq!(uri_match(&rule("https://example.co.uk",Some(0)),None,&q),Match::Yes);
        assert_eq!(uri_match(&rule("https://evil-example.co.uk",Some(0)),None,&q),Match::No);
        assert_eq!(uri_match(&rule("https://example.co.uk",None),None,&q),Match::Unsupported);
        assert_eq!(uri_match(&rule("https://example.co.uk",None),Some(0),&q),Match::Yes);
        assert_eq!(uri_match(&rule("https://example.co.uk",Some(5)),Some(0),&q),Match::No);
        let q=query("https://user2.github.io",None,true,true);
        assert_eq!(uri_match(&rule("https://user1.github.io",Some(0)),None,&q),Match::No);
    }
    #[test]fn host_respects_explicit_port_and_exact_hostname(){
        let q=query("https://login.example.com:8443",None,true,true);
        assert_eq!(uri_match(&rule("http://login.example.com",Some(1)),None,&q),Match::Yes);
        assert_eq!(uri_match(&rule("https://login.example.com:8443/path",Some(1)),None,&q),Match::Yes);
        assert_eq!(uri_match(&rule("https://login.example.com:443",Some(1)),None,&q),Match::No);
        assert_eq!(uri_match(&rule("https://example.com",Some(1)),None,&q),Match::No);
        let default=query("https://login.example.com",None,true,true);
        assert_eq!(uri_match(&rule("https://login.example.com:443",Some(1)),None,&default),Match::Yes);
    }
    #[test]fn exact_and_prefix_need_verified_full_address_never_cross_origin(){
        let q=query("https://example.com",Some("https://example.com/path?a=1"),true,true);
        assert_eq!(uri_match(&rule("https://example.com/path?",Some(2)),None,&q),Match::Yes);
        assert_eq!(uri_match(&rule("https://example.com/path?a=1",Some(3)),None,&q),Match::Yes);
        assert_eq!(uri_match(&rule("https://example.com/path?a=2",Some(3)),None,&q),Match::No);
        assert_eq!(uri_match(&rule("https://example.com/path",Some(4)),None,&q),Match::Unsupported);
        let missing=query("https://example.com",None,true,true);
        assert_eq!(uri_match(&rule("https://example.com/path",Some(2)),None,&missing),Match::Unsupported);
        let evil=query("https://example.com.evil.org",Some("https://example.com.evil.org/path"),true,true);
        assert_eq!(uri_match(&rule("https://example.com",Some(2)),None,&evil),Match::No);
        assert!(Query::parse_verified_origin(br#"{"origin":"https://example.com","documentUrl":"https://example.com:8443/path","username":true,"password":true}"#).is_err());
    }
    #[test]fn exact_selected_portable_record_reprompts_without_revealing_other_values(){
        use crate::{portable_import::prepare_cli,history::Change};
        let dir=tempfile::tempdir().unwrap();let path=dir.path().join("synthetic-vault");let pass=b"synthetic master password";
        let mut engine=Engine::create(&path,pass,[1;16],||Ok(())).unwrap();
        let item=serde_json::json!({"object":"item","id":"00112233-4455-6677-8899-aabbccddeeff","type":1,
            "name":"fixture","favorite":false,"reprompt":1,"notes":"synthetic private note",
            "login":{"username":"synthetic-user","password":"synthetic-password","totp":"otpauth://totp/Fixture?secret=AAAAAAAAAAAAAAAA",
                "uris":[{"uri":"https://login.example.com:8443/path","match":1}]}});
        let plan=prepare_cli(&serde_json::to_vec(&vec![item]).unwrap(),[7;32]).unwrap();assert!(plan.complete());
        engine.import_portable(&path,&plan,||Ok(())).unwrap();
        let q=query("https://login.example.com:8443",None,true,true);
        let bytes=discover(&engine,&q).unwrap();let offer:serde_json::Value=serde_json::from_slice(&bytes).unwrap();
        assert_eq!(offer["rows"].as_array().unwrap().len(),1);assert_eq!(offer["rows"][0]["reprompt"],true);
        for secret in [b"synthetic-password".as_slice(),b"synthetic private note".as_slice(),b"AAAAAAAAAAAAAAAA".as_slice()]{assert!(!bytes.windows(secret.len()).any(|x|x==secret));}
        let item=engine.history().summaries(View::Live)[0].item;
        assert!(matches!(reveal(&engine,&path,&q,item,None),Err(Error::Authentication)));
        assert!(matches!(reveal(&engine,&path,&q,item,Some(b"wrong")),Err(Error::Authentication)));
        let bytes=reveal(&engine,&path,&q,item,Some(pass)).unwrap();let selected:serde_json::Value=serde_json::from_slice(&bytes).unwrap();
        assert_eq!(selected,serde_json::json!({"username":"synthetic-user","password":"synthetic-password"}));
        let username=query("https://login.example.com:8443",None,true,false);
        let value:serde_json::Value=serde_json::from_slice(&reveal(&engine,&path,&username,item,Some(pass)).unwrap()).unwrap();
        assert_eq!(value,serde_json::json!({"username":"synthetic-user","password":null}));
        let wrong=query("https://login.example.com:9443",None,true,true);
        assert!(matches!(reveal(&engine,&path,&wrong,item,Some(pass)),Err(Error::Authentication)));
        engine.change(&path,[2;16],Change::Delete(item),||Ok(())).unwrap();
        assert!(matches!(reveal(&engine,&path,&q,item,Some(pass)),Err(Error::StaleItem)));
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&discover(&engine,&q).unwrap()).unwrap()["rows"].as_array().unwrap().len(),0);
    }

    #[test]fn desktop_native_chooser_includes_both_current_legacy_and_imported_rows(){
        use crate::{portable_import::prepare_cli,history::Change};
        let dir=tempfile::tempdir().unwrap();let path=dir.path().join("synthetic-vault");let pass=b"synthetic master password";
        let mut engine=Engine::create(&path,pass,[3;16],||Ok(())).unwrap();
        engine.change(&path,[4;16],Change::Insert(Item::Login{notes:None,totp:None,title:"ordinary".into(),origin:"https://login.example.com/".into(),username:"ordinary-user".into(),password:"ordinary-secret".into()}),||Ok(())).unwrap();
        let source=serde_json::json!({"object":"item","id":"00112233-4455-6677-8899-aabbccddeeff","type":1,"name":"imported","favorite":false,"reprompt":1,
            "login":{"username":"imported-user","password":"imported-secret","uris":[{"uri":"https://login.example.com/signin?a=1","match":3}]}});
        let plan=prepare_cli(&serde_json::to_vec(&vec![source]).unwrap(),[7;32]).unwrap();assert!(plan.complete());
        engine.import_portable(&path,&plan,||Ok(())).unwrap();
        let q=query("https://login.example.com",Some("https://login.example.com/signin?a=1"),true,true);
        let offer=desktop_discover(&engine,&q).unwrap();
        assert!(!offer.windows(15).any(|x|x==b"ordinary-secret"));assert!(!offer.windows(15).any(|x|x==b"imported-secret"));
        let value:serde_json::Value=serde_json::from_slice(&offer).unwrap();assert_eq!(value["rows"].as_array().unwrap().len(),2);
        let items=engine.history().preview_heads(View::Live);
        let ordinary=items.iter().find(|(_,item)|matches!(item,Item::Login{..})).unwrap().0.item;
        let imported=items.iter().find(|(_,item)|matches!(item,Item::Portable{..})).unwrap().0.item;
        assert!(desktop_reveal(&engine,&path,&q,ordinary,None).is_ok());
        assert!(desktop_reveal(&engine,&path,&q,ordinary,Some(pass)).is_err());
        assert!(desktop_reveal(&engine,&path,&q,imported,None).is_err());
        assert!(desktop_reveal(&engine,&path,&q,imported,Some(pass)).is_ok());
        let other=query("https://login.example.com",Some("https://login.example.com/signin?a=2"),true,true);
        assert!(desktop_reveal(&engine,&path,&other,imported,Some(pass)).is_err());
        assert!(desktop_reveal(&engine,&path,&other,ordinary,None).is_ok());
        assert!(!legacy_matches(" https://login.example.com/","u","p",&q));
        assert!(!legacy_matches("https://login.example.com\\evil","u","p",&q));
    }

}
