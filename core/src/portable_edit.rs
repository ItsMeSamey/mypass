//! Explicit native editing of selected imported fields. Original source
//! identity, private passkey/SSH material and unrelated fields never leave
//! the encrypted history. A caller cannot submit a whole imported record.
use crate::{portable_import::{Field,PortableEntry,PortableSupplement,PreviousPassword,Uri},portable_local,Error,Result,Secret};
use serde::{Deserialize,Serialize};
use zeroize::{Zeroize,ZeroizeOnDrop,Zeroizing};

#[derive(Clone,Debug,PartialEq,Eq,PartialOrd,Ord,Deserialize,Serialize)]
#[serde(tag="type",rename_all="snake_case",deny_unknown_fields)]
pub(crate) enum Selector {
    Title,
    Field{kind:u8,index:u16},
    Website{index:u16},
    Custom{index:u16},
    Totp,
    Favorite,
}
#[derive(Deserialize,Zeroize,ZeroizeOnDrop)]
#[serde(tag="type",rename_all="snake_case",deny_unknown_fields)]
pub(crate) enum Edit {
    Title{value:String},
    Field{kind:u8,index:u16,value:Option<String>},
    Website{index:u16,uri:Option<String>,match_mode:Option<u8>},
    Custom{index:u16,name:Option<String>,value:Option<String>,field_type:Option<u8>,remove:bool,preserve_value:bool},
    Totp{value:Option<String>},
    Favorite{value:bool},
}
impl Edit {
    pub(crate) fn selector(&self)->Selector{match self{
        Self::Title{..}=>Selector::Title,Self::Field{kind,index,..}=>Selector::Field{kind:*kind,index:*index},
        Self::Website{index,..}=>Selector::Website{index:*index},Self::Custom{index,..}=>Selector::Custom{index:*index},
        Self::Totp{..}=>Selector::Totp,Self::Favorite{..}=>Selector::Favorite,
    }}
    pub(crate) fn parse(bytes:&[u8])->Result<Self>{
        if bytes.is_empty()||bytes.len()>crate::wire::MAX_REQUEST{return Err(Error::TooLarge);}
        serde_json::from_slice(bytes).map_err(|_|Error::Invalid)
    }
}
impl Selector {
    pub(crate) fn parse(bytes:&[u8])->Result<Self>{
        if bytes.is_empty()||bytes.len()>256{return Err(Error::Invalid);}
        serde_json::from_slice(bytes).map_err(|_|Error::Invalid)
    }
}
#[derive(Serialize)]
struct EditView<'a>{
    label:&'a str,value:Option<&'a str>,present:bool,concealed:bool,
    name:Option<&'a str>,match_mode:Option<u8>,default_match:Option<u8>,field_type:Option<u8>,flag:Option<bool>,
}
fn selected<'a>(entry:&'a PortableEntry,selector:&Selector)->Result<EditView<'a>>{
    let mut view=EditView{label:"",value:None,present:false,concealed:false,name:None,match_mode:None,default_match:None,field_type:None,flag:None};
    match selector{
        Selector::Title=>{view.label="Title";view.value=Some(&entry.title);view.present=true;}
        Selector::Field{kind:1,index:0}=>{view.label="Notes";view.value=entry.notes.as_deref();view.present=entry.notes.is_some();}
        Selector::Field{kind:2,index:0}=>{let l=entry.login.as_ref().ok_or(Error::Unavailable)?;view.label="Username";view.value=l.username.as_deref();view.present=l.username.is_some();}
        Selector::Field{kind:3,index:0}=>{let l=entry.login.as_ref().ok_or(Error::Unavailable)?;view.label="Password";view.present=l.password.is_some();view.concealed=true;}
        Selector::Field{kind:5,index}=>{let f=entry.fields.get(*index as usize).ok_or(Error::Missing)?;if f.kind==3||f.linked_id.is_some(){return Err(Error::Unavailable);}view.label=f.name.as_deref().unwrap_or("Custom field");view.present=f.value.is_some();view.concealed=f.kind==1;view.value=if view.concealed{None}else{f.value.as_deref()};}
        Selector::Field{kind:7,index}=>{
            if matches!(entry.supplement,Some(PortableSupplement::Ssh(_))){return Err(Error::Unavailable);}
            let (label,value,secret)=portable_local::supplemental(entry).get(*index as usize).copied().ok_or(Error::Missing)?;
            view.label=label;view.present=value.is_some();view.concealed=secret;view.value=if secret{None}else{value};
        }
        Selector::Website{index}=>{let l=entry.login.as_ref().ok_or(Error::Unavailable)?;let i=*index as usize;view.label="Website";view.default_match=entry.source_default_match;
            if let Some(u)=l.urls.get(i){view.value=u.uri.as_deref();view.present=true;view.match_mode=u.match_mode;}
            else if i!=l.urls.len()||i>=1024{return Err(Error::Missing);}
        }
        Selector::Custom{index}=>{let i=*index as usize;view.label="Custom field";
            if let Some(f)=entry.fields.get(i){if f.kind==3||f.linked_id.is_some(){return Err(Error::Unavailable);}view.name=f.name.as_deref();view.present=true;view.field_type=Some(f.kind);view.concealed=f.kind==1;view.value=if view.concealed{None}else{f.value.as_deref()};}
            else if i!=entry.fields.len()||i>=1024{return Err(Error::Missing);}
        }
        Selector::Totp=>{let l=entry.login.as_ref().ok_or(Error::Unavailable)?;view.label="Authenticator setup key";view.present=l.totp.is_some();view.concealed=true;}
        Selector::Favorite=>{view.label="Favorite";view.flag=Some(entry.favorite);view.present=true;}
        _=>return Err(Error::Unavailable),
    }
    Ok(view)
}
#[derive(Serialize)]
pub(crate) struct Editor<'a>{selector:Selector,label:&'a str}
pub(crate) fn editors<'a>(entry:&'a PortableEntry)->Vec<Editor<'a>>{
    let mut out:Vec<Editor<'a>>=Vec::new();
    let mut add=|selector:Selector,label:&'a str|out.push(Editor{selector,label});
    add(Selector::Title,"Title");
    add(Selector::Favorite,"Favorite");
    add(Selector::Field{kind:1,index:0},"Notes");
    if let Some(login)=&entry.login{
        add(Selector::Field{kind:2,index:0},"Username");
        add(Selector::Field{kind:3,index:0},"Password");
        add(Selector::Totp,"Authenticator setup key");
        for i in 0..login.urls.len(){add(Selector::Website{index:i as u16},"Website");}
        if login.urls.len()<1024{add(Selector::Website{index:login.urls.len() as u16},"Add website");}
    }
    for (i,f) in entry.fields.iter().enumerate(){
        if f.kind!=3&&f.linked_id.is_none(){add(Selector::Custom{index:i as u16},f.name.as_deref().unwrap_or("Custom field"));}
    }
    if entry.fields.len()<1024{add(Selector::Custom{index:entry.fields.len() as u16},"Add custom field");}
    if !matches!(entry.supplement,Some(PortableSupplement::Ssh(_))){
        for (i,(label,_,_)) in portable_local::supplemental(entry).into_iter().enumerate(){add(Selector::Field{kind:7,index:i as u16},label);}
    }
    out
}
#[derive(Serialize)]
struct Prepared<'a>{grant:String,view:EditView<'a>}
/// One exact unlocked generation, selected revision and selector. The
/// password proof is verified only for original reprompt entries, and never
/// stored in this grant. A failed/mismatched attempt consumes it.
pub(crate) struct Grant {
    id:crate::Id, item:crate::history::ItemRef, selector:Option<Selector>,
    snapshot:crate::engine::CurrentProof, at:u64,
}
impl Grant {
    pub(crate) fn prepare(engine:&impl crate::engine::VaultRead,path:&std::path::Path,
        item:crate::history::ItemRef,selector:Selector,proof:Option<&[u8]>)->Result<(Self,Secret)>{
        Self::prepare_scoped(engine,path,item,Some(selector),proof)
    }
    pub(crate) fn prepare_form(engine:&impl crate::engine::VaultRead,path:&std::path::Path,
        item:crate::history::ItemRef,proof:Option<&[u8]>)->Result<(Self,Secret)>{
        Self::prepare_scoped(engine,path,item,None,proof)
    }
    fn prepare_scoped(engine:&impl crate::engine::VaultRead,path:&std::path::Path,
        item:crate::history::ItemRef,selector:Option<Selector>,proof:Option<&[u8]>)->Result<(Self,Secret)>{
        let Some(crate::Item::Portable{entry})=engine.history().current_head(item,crate::history::View::Live) else{return Err(Error::StaleItem);};
        if entry.reprompt {let password=proof.filter(|p|(1..=1024).contains(&p.len())).ok_or(Error::Authentication)?;engine.verify_local_password(path,password)?;}
        else if proof.is_some(){return Err(Error::Invalid);}
        let snapshot=engine.current_proof();let _guard=snapshot.current(path)?;
        let id=crate::token()?;let body=match &selector {
            Some(field)=>preview(entry,field,id)?,
            None=>form(entry,id)?,
        };
        Ok((Self{id,item,selector,snapshot,at:crate::wire::now()},body))
    }
    pub(crate) fn admit(self,engine:&impl crate::engine::VaultRead,item:crate::history::ItemRef,
        id:crate::Id,selector:&Selector)->Result<()>{
        self.admit_scoped(engine,item,id,Some(selector))
    }
    pub(crate) fn admit_form(self,engine:&impl crate::engine::VaultRead,item:crate::history::ItemRef,
        id:crate::Id)->Result<()>{
        self.admit_scoped(engine,item,id,None)
    }
    fn admit_scoped(self,engine:&impl crate::engine::VaultRead,item:crate::history::ItemRef,
        id:crate::Id,selector:Option<&Selector>)->Result<()>{
        if self.id!=id||self.item!=item||self.selector.as_ref()!=selector||
           !self.snapshot.same(&engine.current_proof())||
           crate::wire::now().saturating_sub(self.at)>120_000{return Err(Error::StaleItem);}
        Ok(())
    }
}
pub(crate) fn preview(entry:&PortableEntry,selector:&Selector,grant:crate::Id)->Result<Secret>{
    let value=Prepared{grant:data_encoding::BASE64URL_NOPAD.encode(&grant),view:selected(entry,selector)?};
    encode_view(value)
}

// Only the approved public values and protected-field presence flags reach
// the form. In particular there is no generic PortableEntry round trip.
fn form(entry:&PortableEntry,grant:crate::Id)->Result<Secret>{
    #[derive(Serialize)]
    struct Row<'a>{selector:Selector,label:&'a str,view:EditView<'a>}
    #[derive(Serialize)]
    struct Form<'a>{grant:String,editors:Vec<Row<'a>>}
    let editors=editors(entry).into_iter().map(|Editor{selector,label}|{
        Ok(Row{view:selected(entry,&selector)?,selector,label})
    }).collect::<Result<Vec<_>>>()?;
    encode_view(Form{grant:data_encoding::BASE64URL_NOPAD.encode(&grant),editors})
}

fn encode_view(value:impl Serialize)->Result<Secret>{
    let size=crate::history::serialized_size(&value)?;if size>crate::wire::MAX_REQUEST{return Err(Error::TooLarge);}
    let mut bytes=Zeroizing::new(Vec::new());bytes.try_reserve_exact(size).map_err(|_|Error::Resource)?;
    serde_json::to_writer(&mut *bytes,&value).map_err(|_|Error::Invalid)?;if bytes.len()!=size{return Err(Error::Invalid);}Ok(bytes)
}
fn replace(value:&mut Option<String>,next:&Option<String>,limit:usize)->Result<()>{
    if next.as_ref().is_some_and(|s|s.len()>limit){return Err(Error::TooLarge);}
    if value!=next{value.zeroize();*value=next.clone();}Ok(())
}
fn timestamp()->Result<String>{
    let seconds=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(|_|Error::Clock)?.as_secs();
    let dt=time::OffsetDateTime::from_unix_timestamp(i64::try_from(seconds).map_err(|_|Error::Clock)?).map_err(|_|Error::Clock)?;
    Ok(format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",dt.year(),dt.month() as u8,dt.day(),dt.hour(),dt.minute(),dt.second()))
}
/// Prior password remains in the original revision and is appended to the
/// current explicit history; no destructive overwrite or silent trimming.
fn change_password(entry:&mut PortableEntry,next:&Option<String>)->Result<()>{
    let l=entry.login.as_mut().ok_or(Error::Unavailable)?;
    if next.as_ref().is_some_and(|s|s.len()>65_536){return Err(Error::TooLarge);}
    if l.password==*next{return Ok(());}
    if let Some(old)=l.password.as_ref(){
        if entry.password_history.len()>=1024{return Err(Error::TooLarge);}
        entry.password_history.push(PreviousPassword{password:old.clone(),last_used_date:Some(timestamp()?)});
    }
    replace(&mut l.password,next,65_536)
}
macro_rules! fields {($v:ident,$index:expr,$next:expr;$($f:ident),+)=>{{
    let values=[$(&mut $v.$f),+];let value=values.into_iter().nth($index).ok_or(Error::Missing)?;
    replace(value,$next,65_536)
}};}
fn supplement(entry:&mut PortableEntry,index:usize,value:&Option<String>)->Result<()>{
    match entry.supplement.as_mut(){
        Some(PortableSupplement::Card(v))=>fields!(v,index,value;cardholder_name,brand,number,exp_month,exp_year,code),
        Some(PortableSupplement::Identity(v))=>fields!(v,index,value;title,first_name,middle_name,last_name,address1,address2,address3,city,state,postal_code,country,company,email,phone,ssn,username,passport_number,license_number),
        Some(PortableSupplement::Bank(v))=>fields!(v,index,value;bank_name,name_on_account,account_type,account_number,routing_number,branch_number,pin,swift_code,iban,bank_contact_phone),
        Some(PortableSupplement::DriverLicense(v))=>fields!(v,index,value;first_name,middle_name,last_name,date_of_birth,license_number,issuing_country,issuing_state,issue_date,expiration_date,issuing_authority,license_class),
        Some(PortableSupplement::Passport(v))=>fields!(v,index,value;surname,given_name,date_of_birth,sex,birth_place,nationality,issuing_country,passport_number,passport_type,national_identification_number,issuing_authority,issue_date,expiration_date),
        _=>Err(Error::Unavailable),
    }
}
pub(crate) fn apply(entry:&mut PortableEntry,edit:&Edit)->Result<()>{
    apply_field(entry,edit)?;
    entry.validate()
}

// Edits address the original revision. Additions and updates precede
// removals, and removals go in reverse index order to avoid shifting rows.
pub(crate) fn batch(entry:&PortableEntry,edits:&[Edit])->Result<Option<PortableEntry>>{
    use std::collections::BTreeSet;
    if edits.is_empty(){return Err(Error::Invalid);}
    let mut allowed=editors(entry).into_iter().map(|e|e.selector).collect::<BTreeSet<_>>();
    let mut next=entry.clone();
    let mut removals=Vec::new();
    for edit in edits{
        if !allowed.remove(&edit.selector()){return Err(Error::Invalid);}
        match edit{
            Edit::Custom{index,remove:true,..} | Edit::Website{index,uri:None,..}=>removals.push((*index,edit)),
            _=>apply_field(&mut next,edit)?,
        }
    }
    removals.sort_unstable_by_key(|(index,_)|std::cmp::Reverse(*index));
    for (_,edit) in removals{apply_field(&mut next,edit)?;}
    next.validate()?;
    Ok((&next!=entry).then_some(next))
}

fn apply_field(entry:&mut PortableEntry,edit:&Edit)->Result<()>{
    // The exact same selector must have been admitted by the actor. Recheck
    // semantic field ownership on the current data before mutating it.
    selected(entry,&edit.selector())?;
    match edit{
        Edit::Title{value}=>{if value.trim().is_empty()||value.len()>512{return Err(Error::Invalid);}if entry.title!=*value{entry.title.zeroize();entry.title=value.clone();}}
        Edit::Field{kind:1,index:0,value}=>replace(&mut entry.notes,value,65_536)?,
        Edit::Field{kind:2,index:0,value}=>replace(&mut entry.login.as_mut().ok_or(Error::Unavailable)?.username,value,65_536)?,
        Edit::Field{kind:3,index:0,value}=>change_password(entry,value)?,
        Edit::Field{kind:5,index,value}=>{let f=entry.fields.get_mut(*index as usize).ok_or(Error::Missing)?;if f.kind==3||f.linked_id.is_some(){return Err(Error::Unavailable);}replace(&mut f.value,value,65_536)?;}
        Edit::Field{kind:7,index,value}=>supplement(entry,*index as usize,value)?,
        Edit::Website{index,uri,match_mode}=>{
            let l=entry.login.as_mut().ok_or(Error::Unavailable)?;let i=*index as usize;
            if let Some(raw)=uri{
                if raw.is_empty()||raw.len()>8192||match_mode.is_some_and(|m|m>5)||match_mode.is_none()&&entry.source_default_match.is_none(){return Err(Error::Invalid);}
                let next=Uri{uri:Some(raw.clone()),match_mode:*match_mode};
                if i==l.urls.len(){if l.urls.len()>=1024{return Err(Error::TooLarge);}l.urls.push(next);}
                else if let Some(current)=l.urls.get_mut(i){if *current!=next{*current=next;}}
                else{return Err(Error::Missing);}
            }else{if match_mode.is_some()||i>=l.urls.len(){return Err(Error::Invalid);}l.urls.remove(i);}
        }
        Edit::Custom{index,name,value,field_type,remove,preserve_value}=>{
            let i=*index as usize;
            if *remove{if *preserve_value||name.is_some()||value.is_some()||field_type.is_some()||i>=entry.fields.len(){return Err(Error::Invalid);}entry.fields.remove(i);}
            else{
                let kind=field_type.filter(|v|*v<=2).ok_or(Error::Invalid)?;
                if name.as_ref().is_some_and(|s|s.len()>4096)||value.as_ref().is_some_and(|s|s.len()>65_536){return Err(Error::TooLarge);}
                let value=if *preserve_value{
                    if value.is_some(){return Err(Error::Invalid);}
                    entry.fields.get(i).ok_or(Error::Missing)?.value.clone()
                }else{value.clone()};
                let next=Field{name:name.clone(),value,kind,linked_id:None};
                if i==entry.fields.len(){if i>=1024{return Err(Error::TooLarge);}entry.fields.push(next);}
                else if let Some(current)=entry.fields.get_mut(i){if current.kind==3||current.linked_id.is_some(){return Err(Error::Unavailable);}if *current!=next{*current=next;}}
                else{return Err(Error::Missing);}
            }
        }
        Edit::Totp{value}=>{
            let l=entry.login.as_mut().ok_or(Error::Unavailable)?;replace(&mut l.totp,value,8192)?;
            if value.is_some(){portable_local::validate_totp_replacement(entry)?;}
        }
        Edit::Favorite{value}=>entry.favorite=*value,
        _=>return Err(Error::Unavailable),
    }
    Ok(())
}

/// The immutable original fields are also enforced on authenticated peer
/// merges; callers cannot manufacture portable roots or change private keys.
pub(crate) fn same_lineage(prior:&PortableEntry,next:&PortableEntry)->bool{
    prior.source_account==next.source_account&&prior.id==next.id&&prior.source_default_match==next.source_default_match&&
    prior.folder_id==next.folder_id&&prior.folder_name==next.folder_name&&prior.reprompt==next.reprompt&&
    prior.created==next.created&&prior.modified==next.modified&&prior.deleted==next.deleted&&prior.archived==next.archived&&
    next.password_history.starts_with(&prior.password_history)&&
    prior.fields.iter().filter(|f|f.kind==3||f.linked_id.is_some()).eq(
        next.fields.iter().filter(|f|f.kind==3||f.linked_id.is_some()))&&
    match (&prior.login,&next.login){
        (None,None)=>true,(Some(a),Some(b))=>a.passkeys==b.passkeys&&a.password_revision_date==b.password_revision_date&&a.http_authentication_enabled==b.http_authentication_enabled&&
            (a.password==b.password||a.password.as_ref().is_none_or(|old|
                next.password_history.get(prior.password_history.len()).is_some_and(|p|&p.password==old))),_=>false,
    }&&match (&prior.supplement,&next.supplement){
        (None,None)=>true,(Some(PortableSupplement::Ssh(a)),Some(PortableSupplement::Ssh(b)))=>a==b,
        (Some(a),Some(b))=>std::mem::discriminant(a)==std::mem::discriminant(b),_=>false,
    }
}
/// Undo reverts only the exact current revision. Preserve accumulated password
/// history (including the password that is being undone) and immutable keys.
pub(crate) fn undo(current:&PortableEntry,previous:&PortableEntry)->Result<PortableEntry>{
    if !same_lineage(previous,current){return Err(Error::Authentication);}
    let mut next=previous.clone();next.password_history.zeroize();next.password_history=current.password_history.clone();
    if let (Some(a),Some(b))=(&current.login,&previous.login){if a.password!=b.password{
        if let Some(old)=&a.password{if next.password_history.len()>=1024{return Err(Error::TooLarge);}next.password_history.push(PreviousPassword{password:old.clone(),last_used_date:Some(timestamp()?)});}
    }}
    if !same_lineage(current,&next){return Err(Error::Authentication);}next.validate()?;Ok(next)
}

#[cfg(test)]
mod tests{
    use super::*;
    use crate::{engine::Engine,history::View,Item};
    use serde_json::json;
    #[test]
    fn exact_selected_edit_noop_undo_and_immutable_source(){
        let dir=tempfile::tempdir().unwrap();let path=dir.path().join("vault");
        let pass=b"synthetic target password";
        let mut engine=Engine::create(&path,pass,[3;16],||Ok(())).unwrap();
        let data=json!([{"object":"item","id":"00112233-4455-6677-8899-aabbccddeeff","type":1,"name":"Fixture","favorite":false,
          "reprompt":1,"notes":"synthetic note","fields":[{"type":1,"name":"Hidden","value":"synthetic hidden"}],
          "login":{"username":"fake","password":"old-password","uris":[{"uri":"https://example.invalid","match":3}]}}]);
        let plan=crate::portable_import::prepare_cli(&serde_json::to_vec(&data).unwrap(),[7;32]).unwrap();
        engine.import_portable(&path,&plan,||Ok(())).unwrap();
        let base=engine.history().preview_heads(View::Live)[0].0.item;
        let old=std::fs::read(&path).unwrap();let snapshot=engine.snapshot();
        assert!(matches!(Grant::prepare(&engine,&path,base,Selector::Title,None),Err(Error::Authentication)));
        let (grant,view)=Grant::prepare(&engine,&path,base,Selector::Field{kind:3,index:0},Some(pass)).unwrap();
        let json:serde_json::Value=serde_json::from_slice(&view).unwrap();
        assert_eq!(json["view"]["concealed"],true);assert!(json["view"]["value"].is_null());
        let id=data_encoding::BASE64URL_NOPAD.decode(json["grant"].as_str().unwrap().as_bytes()).unwrap().try_into().unwrap();
        assert!(matches!(grant.admit(&engine,base,id,&Selector::Title),Err(Error::StaleItem)));
        let no=Edit::Field{kind:3,index:0,value:Some("old-password".into())};
        assert!(engine.edit_portable(&path,[4;16],base,&no,None,||panic!("no-op must not publish")).unwrap().is_none());
        assert_eq!(old,std::fs::read(&path).unwrap());assert!(std::sync::Arc::ptr_eq(&snapshot,&engine.snapshot()));
        let edit=Edit::Field{kind:3,index:0,value:Some("new-password".into())};
        let receipt=engine.edit_portable(&path,[5;16],base,&edit,None,||Ok(())).unwrap().unwrap();
        assert_eq!(base.id,receipt.item.id);assert_ne!(base.revision,receipt.item.revision);
        let Some(Item::Portable{entry})=engine.history().current_head(receipt.item,View::Live)else{panic!("missing");};
        assert_eq!(entry.login.as_ref().unwrap().password.as_deref(),Some("new-password"));
        assert_eq!(entry.password_history.last().unwrap().password,"old-password");
        let mut tampered=entry.clone();tampered.source_account=[9;32];assert!(!same_lineage(entry,&tampered));
        let mut tampered=entry.clone();tampered.password_history.clear();assert!(!same_lineage(entry,&tampered));
        assert!(matches!(engine.edit_portable(&path,[6;16],base,&edit,None,||Ok(())),Err(Error::StaleItem)));
        let undo=engine.undo_portable(&path,[7;16],receipt.item,None,||Ok(())).unwrap().unwrap();
        let Some(Item::Portable{entry})=engine.history().current_head(undo.item,View::Live)else{panic!("missing");};
        assert_eq!(entry.login.as_ref().unwrap().password.as_deref(),Some("old-password"));
        assert_eq!(entry.password_history.iter().map(|p|p.password.as_str()).collect::<Vec<_>>(),["old-password","new-password"]);
        assert_eq!(engine.import_portable(&path,&plan,||Ok(())).unwrap(),0);
        let reopened=Engine::unlock(&path,pass,None).unwrap();
        assert!(reopened.history().current_head(undo.item,View::Live).is_some());
    }
}
