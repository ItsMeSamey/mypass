//! Popup-only metadata owner. One current actor, one exact cursor and bounded
//! native frame. Never serialize an item's secret, notes or complete URI.
use crate::{engine::Engine,history::View,model::Item,Error,Id,Result,Secret,token};
use serde::Serialize;
use std::collections::VecDeque;
use zeroize::{Zeroize,ZeroizeOnDrop,Zeroizing};

const PAGE_MAX:usize=48*1024;
const PAGE_ROWS:usize=64;
fn hex(bytes:&[u8])->String {
    const CHARS:&[u8;16]=b"0123456789abcdef";
    let mut s=String::with_capacity(bytes.len()*2);
    for b in bytes{s.push(CHARS[(b>>4)as usize]as char);s.push(CHARS[(b&15)as usize]as char);}
    s
}
#[derive(Serialize,Zeroize,ZeroizeOnDrop)]
struct Row {
    reference:String,
    title:String,
    username:String,
    domain:String,
}
pub(super) struct Owner {
    id:Id,
    next:u32,
    rows:VecDeque<Row>,
}
impl Owner {
    fn capture(engine:&Engine)->Result<Self>{
        let archived=engine.history().archived_ids();
        let mut rows=VecDeque::new();
        for(summary,item) in engine.history().preview_heads(View::Live){
            if summary.conflict||summary.deleted.is_some()||archived.contains(&summary.item.id){continue;}
            let (title,username,domain)=match item{
                Item::Login{title,username,origin,..}=>{
                    let domain=crate::portable_web_login::stored_url(origin).and_then(|(url,_)|
                        url.host_str().filter(|host|host.len()<=253).map(str::to_owned)).unwrap_or_default();
                    (title.as_str(),username.as_str(),domain)
                }
                Item::Portable{entry} if crate::portable_local::category(entry)=="login"=>{
                    let (username,domain)=crate::portable_web_login::list_identity(entry);
                    (entry.title.as_str(),username,domain)
                }
                _=>continue
            };
            if title.len()>512||username.len()>1024||domain.len()>253{return Err(Error::Invalid);}
            let mut reference=hex(&summary.item.id);reference.push_str(&hex(&summary.item.revision));
            rows.push_back(Row{reference,title:title.to_owned(),username:username.to_owned(),domain});
        }
        Ok(Self{id:token()?,next:0,rows})
    }
    pub(super) fn page(owner:&mut Option<Self>,engine:&Engine,id:Id,offset:u32)->Result<Secret>{
        if id==[0;16]&&offset==0{*owner=Some(Self::capture(engine)?);}
        let current=owner.as_mut().ok_or(Error::Canceled)?;
        if (offset!=0&&id!=current.id)||offset!=current.next{return Err(Error::Canceled);}
        let mut body=Zeroizing::new(Vec::with_capacity(PAGE_MAX));
        body.extend_from_slice(b"{\"rows\":[");
        let mut count=0;
        while count<PAGE_ROWS{
            let Some(row)=current.rows.front()else{break;};
            let encoded=Zeroizing::new(serde_json::to_vec(row).map_err(|_|Error::Invalid)?);
            // Leave fixed ample room for exact token/offset/status trailer.
            if body.len()+encoded.len()+256>PAGE_MAX{
                if count==0{return Err(Error::TooLarge);}
                break;
            }
            if count!=0{body.push(b',');}
            body.extend_from_slice(&encoded);current.rows.pop_front();count+=1;
        }
        let next=current.next.checked_add(u32::try_from(count).map_err(|_|Error::Resource)?).ok_or(Error::Resource)?;
        let more=!current.rows.is_empty();
        use std::io::Write;
        write!(&mut *body,"],\"status\":\"ready\",\"token\":\"{}\",\"offset\":{},\"next\":",hex(&current.id),offset).map_err(|_|Error::Io)?;
        if more{write!(&mut *body,"{}",next).map_err(|_|Error::Io)?;}else{body.extend_from_slice(b"null");}
        body.push(b'}');current.next=next;
        if !more{*owner=None;}
        Ok(body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::history::Change;
    #[test]
    fn exact_popup_metadata_paging_normal_imported_masked_others_absent(){
        let dir=tempfile::tempdir().unwrap();let path=dir.path().join("vault");
        let mut engine=Engine::create(&path,b"synthetic", [80;16],||Ok(())).unwrap();
        for n in 1u8..=70{
            let login=Item::Login{title:format!("Login {n}"),origin:"https://normal.example.test/private?q=never-leak".into(),
                username:"synthetic-user".into(),password:"synthetic-password".into(),notes:Some("synthetic-note".into()),totp:None};
            engine.change(&path,[n;16],Change::Insert(login),||Ok(())).unwrap();
        }
        let note=engine.change(&path,[71;16],Change::Insert(Item::SecureNote{title:"not a login".into(),body:"private body".into()}),||Ok(())).unwrap();
        assert_ne!(note.item.id,[0;16]);
        let imported=serde_json::json!({"object":"item","id":"00112233-4455-6677-8899-aabbccddeeff","type":1,
            "name":"Imported","favorite":false,"reprompt":1,"notes":"imported private note","login":{"username":"masked-user",
            "password":"masked-password","uris":[{"uri":"https://masked.example.test/private","match":1}]}});
        let plan=crate::portable_import::prepare_cli(&serde_json::to_vec(&vec![imported]).unwrap(),[7;32]).unwrap();
        assert!(plan.complete());engine.import_portable(&path,&plan,||Ok(())).unwrap();
        let mut owner=None;
        let first=Owner::page(&mut owner,&engine,[0;16],0).unwrap();
        let state=owner.as_ref().unwrap();let token=state.id;let next=state.next;
        assert_eq!(next,64);assert!(Owner::page(&mut owner,&engine,[8;16],next).is_err());
        assert!(Owner::page(&mut owner,&engine,token,next-1).is_err());
        let second=Owner::page(&mut owner,&engine,token,next).unwrap();assert!(owner.is_none());
        assert!(Owner::page(&mut owner,&engine,token,next).is_err());
        let mut rows=Vec::new();
        for bytes in [&first,&second] {
            for secret in [b"synthetic-password".as_slice(),b"synthetic-note",b"never-leak",b"masked-user",b"masked-password",b"masked.example.test",b"private body",b"not a login"]{
                assert!(!bytes.windows(secret.len()).any(|x|x==secret));
            }
            let value:serde_json::Value=serde_json::from_slice(bytes).unwrap();
            rows.extend(value["rows"].as_array().unwrap().iter().cloned());
        }
        assert_eq!(rows.len(),71);
        assert_eq!(rows.iter().filter(|r|r["domain"]=="normal.example.test").count(),70);
        let masked=rows.iter().find(|r|r["title"]=="Imported").unwrap();
        assert_eq!(masked["domain"],"");assert_eq!(masked["username"],"");
    }
}
