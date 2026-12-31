//! Selected entry display and deliberate access to one protected field. Never serialize the
//! imported record, private passkey/SSH key, TOTP seed, or other credentials.
use crate::{portable_import::{PortableEntry,PortableSupplement},Error,Result,Secret};
use serde::Serialize;
use zeroize::Zeroizing;

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) struct FieldId {pub kind:u8,pub index:u16}
impl FieldId {pub(crate) fn parse(b:&[u8])->Result<Self>{
    if b.len()!=3||!(1..=7).contains(&b[0]){return Err(Error::Invalid);}
    Ok(Self{kind:b[0],index:u16::from_le_bytes([b[1],b[2]])})
}}
#[derive(Serialize)]
struct Field<'a>{
    kind:u8,index:u16,label:&'a str,concealed:bool,
    #[serde(skip_serializing_if="Option::is_none")]
    value:Option<&'a str>,
}
#[derive(Serialize)]
struct Passkey<'a>{rp_id:&'a str,username:Option<&'a str>,display_name:Option<&'a str>}
#[derive(Serialize)]
struct Preview<'a>{
    category:&'a str,title:&'a str,folder:Option<&'a str>,reprompt:bool,
    favorite:bool,archived:bool,totp:bool,totp_present:bool,fields:Vec<Field<'a>>,passkeys:Vec<Passkey<'a>>,editors:Vec<crate::portable_edit::Editor<'a>>,
}
pub(crate) type Value<'a>=(&'a str,Option<&'a str>,bool);
macro_rules! values {
    ($obj:ident; $($label:literal,$field:ident,$secret:literal);* $(;)?)=>{
        vec![$(($label,$obj.$field.as_deref(),$secret),)*]
    }
}
pub(crate) fn supplemental(entry:&PortableEntry)->Vec<Value<'_>>{
    match entry.supplement.as_ref(){
        Some(PortableSupplement::Card(v))=>values!(v;
            "Cardholder",cardholder_name,false;"Brand",brand,false;"Number",number,true;
            "Expiry month",exp_month,false;"Expiry year",exp_year,false;"Security code",code,true),
        Some(PortableSupplement::Identity(v))=>values!(v;
            "Title",title,false;"First name",first_name,false;"Middle name",middle_name,false;
            "Last name",last_name,false;"Address line 1",address1,false;"Address line 2",address2,false;
            "Address line 3",address3,false;"City",city,false;"State",state,false;"Postal code",postal_code,false;
            "Country",country,false;"Company",company,false;"Email",email,false;"Phone",phone,false;
            "SSN",ssn,true;"Username",username,false;"Passport number",passport_number,true;
            "Licence number",license_number,true),
        Some(PortableSupplement::Ssh(v))=>vec![("Public key",Some(&v.public_key),false),
            ("Fingerprint",Some(&v.key_fingerprint),false)],
        Some(PortableSupplement::Bank(v))=>values!(v;
            "Bank",bank_name,false;"Account name",name_on_account,false;"Account type",account_type,false;
            "Account number",account_number,true;"Routing number",routing_number,true;"Branch number",branch_number,false;
            "PIN",pin,true;"SWIFT",swift_code,false;"IBAN",iban,true;"Phone",bank_contact_phone,false),
        Some(PortableSupplement::DriverLicense(v))=>values!(v;
            "First name",first_name,false;"Middle name",middle_name,false;"Last name",last_name,false;
            "Date of birth",date_of_birth,true;"Licence number",license_number,true;
            "Country",issuing_country,false;"State",issuing_state,false;"Issued",issue_date,false;
            "Expiry",expiration_date,false;"Authority",issuing_authority,false;"Class",license_class,false),
        Some(PortableSupplement::Passport(v))=>values!(v;
            "Surname",surname,false;"Given name",given_name,false;"Date of birth",date_of_birth,true;
            "Sex",sex,false;"Birth place",birth_place,true;"Nationality",nationality,false;
            "Country",issuing_country,false;"Passport number",passport_number,true;"Type",passport_type,false;
            "National ID",national_identification_number,true;"Authority",issuing_authority,false;
            "Issued",issue_date,false;"Expiry",expiration_date,false),
        None=>Vec::new(),
    }
}
pub(crate) fn category(entry:&PortableEntry)->&'static str {
    if entry.login.is_some(){return "login";}
    match &entry.supplement{
        None=>"note",Some(PortableSupplement::Card(_))=>"card",
        Some(PortableSupplement::Identity(_))=>"identity",Some(PortableSupplement::Ssh(_))=>"ssh",
        Some(PortableSupplement::Bank(_))=>"bank",Some(PortableSupplement::DriverLicense(_))=>"driver_license",
        Some(PortableSupplement::Passport(_))=>"passport",
    }
}
pub(crate) fn preview<'a>(entry:&'a PortableEntry,live:bool)->Result<Secret>{
    let mut fields=Vec::new();
    let show=live && !entry.reprompt;
    let mut add=|kind,index,label:&'a str,value:Option<&'a str>,secret:bool| {
        if let Some(text)=value {
            let concealed=secret || !show;
            fields.push(Field{kind,index,label,concealed,value:(!concealed).then_some(text)});
        }
    };
    let mut passkeys=Vec::new();
    if let Some(login)=&entry.login{
        add(2,0,"Username",login.username.as_deref(),false);
        add(3,0,"Password",login.password.as_deref(),true);
        for (i,u) in login.urls.iter().enumerate(){
            add(4,i as u16,"Website",u.uri.as_deref(),false);
        }
        for key in &login.passkeys{passkeys.push(Passkey{rp_id:&key.rp_id,
            username:key.username.as_deref().filter(|_|show),
            display_name:key.display_name.as_deref().filter(|_|show)});}
    }
    for (i,(label,value,secret)) in supplemental(entry).into_iter().enumerate(){
        add(7,i as u16,label,value,secret);
    }
    add(1,0,"Notes",entry.notes.as_deref(),false);
    for (i,f) in entry.fields.iter().enumerate(){
        add(5,i as u16,f.name.as_deref().unwrap_or("Custom field"),f.value.as_deref(),f.kind==1 || f.linked_id.is_some());
    }
    for (i,p) in entry.password_history.iter().enumerate(){
        add(6,i as u16,p.last_used_date.as_deref().unwrap_or("Previous password"),Some(p.password.as_str()),true);
    }
    let view=Preview{category:category(entry),title:&entry.title,folder:entry.folder_name.as_deref(),
        reprompt:entry.reprompt,favorite:entry.favorite,archived:entry.archived.is_some(),
        totp:totp_item(entry).is_ok(),totp_present:entry.login.as_ref().is_some_and(|l|l.totp.is_some()),fields,passkeys,editors:crate::portable_edit::editors(entry)};
    // Exact-sized bounded metadata output, no maximum-sized allocation for
    // a short selected record and no generic complete item serialization.
    let n=crate::history::serialized_size(&view)?;if n>crate::wire::MAX_REQUEST{return Err(Error::TooLarge);}
    let mut bytes=Zeroizing::new(Vec::new());bytes.try_reserve_exact(n).map_err(|_|Error::Resource)?;
    serde_json::to_writer(&mut *bytes,&view).map_err(|_|Error::Invalid)?;if bytes.len()!=n{return Err(Error::Invalid);}Ok(bytes)
}
pub(crate) fn field(entry:&PortableEntry,id:FieldId,reauthenticated:bool)->Result<Secret>{
    // Source re-prompt survives import; only the actor's exact one-operation
    // reauthentication proof may authorize the selected field.
    if entry.reprompt&&!reauthenticated {return Err(Error::Authentication);}
    let i=id.index as usize;
    let value=match id.kind{
        1 if i==0=>entry.notes.as_deref(),
        2 if i==0=>entry.login.as_ref().and_then(|l|l.username.as_deref()),
        3 if i==0=>entry.login.as_ref().and_then(|l|l.password.as_deref()),
        4=>entry.login.as_ref().and_then(|l|l.urls.get(i)).and_then(|u|u.uri.as_deref()),
        5=>entry.fields.get(i).and_then(|f|f.value.as_deref()),
        6=>entry.password_history.get(i).map(|p|p.password.as_str()),
        7=>supplemental(entry).get(i).and_then(|(_,v,_)|*v),
        _=>return Err(Error::Invalid),
    }.ok_or(Error::Missing)?;
    if value.len()>crate::wire::MAX_REQUEST{return Err(Error::TooLarge);}
    Ok(Zeroizing::new(value.as_bytes().to_vec()))
}

fn seed(raw:&str)->Result<Zeroizing<String>>{
    if raw.len()>4096{return Err(Error::Invalid);}
    let mut canonical=Zeroizing::new(String::with_capacity(raw.len()));
    let mut padding=false;
    for b in raw.bytes(){
        if b.is_ascii_whitespace(){continue;}
        if b==b'=' {padding=true;continue;}
        if padding{return Err(Error::Invalid);}
        let b=b.to_ascii_uppercase();
        if !(b'A'..=b'Z').contains(&b)&&!(b'2'..=b'7').contains(&b){return Err(Error::Invalid);}
        canonical.push(b as char);
    }
    if !crate::model::base32(&canonical){return Err(Error::Invalid);}
    Ok(canonical)
}
fn totp_item(entry:&PortableEntry)->Result<crate::Item>{
    let raw=entry.login.as_ref().and_then(|l|l.totp.as_deref()).ok_or(Error::Missing)?;
    setup(raw)
}
pub(crate) fn setup(raw:&str)->Result<crate::Item>{
    let mut algorithm="SHA1".to_owned();let mut digits=6u8;let mut period=30u32;
    let seed=if let Some(uri)=raw.strip_prefix("otpauth://totp/"){
        let (_,query)=uri.split_once('?').ok_or(Error::Invalid)?;
        if query.contains('#'){return Err(Error::Invalid);}
        let mut secret=None;let mut seen=std::collections::BTreeSet::new();
        for (key,value) in form_urlencoded::parse(query.as_bytes()){
            let value=Zeroizing::new(value.into_owned());
            if !seen.insert(key.to_string()){return Err(Error::Invalid);}
            match key.as_ref(){
                "secret"=>secret=Some(seed(&value)?),
                "algorithm"=>algorithm=value.to_ascii_uppercase(),
                "digits"=>digits=value.parse().map_err(|_|Error::Invalid)?,
                "period"=>period=value.parse().map_err(|_|Error::Invalid)?,
                "issuer"=>{},
                _=>return Err(Error::Unavailable),
            }
        }
        secret.ok_or(Error::Invalid)?
    } else if raw.contains("://"){return Err(Error::Unavailable);}
    else{seed(raw)?};
    let item=crate::Item::Totp{title:"Authenticator".into(),issuer:String::new(),account:"Login".into(),
        secret_base32:seed.to_string(),algorithm,digits,period};
    item.validate()?;Ok(item)
}
pub(crate) fn validate_totp_replacement(entry:&PortableEntry)->Result<()>{totp_item(entry).map(|_|())}
pub(crate) fn totp(entry:&PortableEntry,reauthenticated:bool)->Result<(Secret,crate::totp::Window)>{
    if entry.reprompt&&!reauthenticated{return Err(Error::Authentication);}
    crate::totp::current(&totp_item(entry)?)
}

#[cfg(test)]
mod tests{
    use super::*;
    use crate::portable_import::prepare_cli;
    use serde_json::json;
    #[test]fn field_only_preview_reprompt_and_totp(){
        let make=|reprompt| {
            let item=json!({"object":"item","id":"00112233-4455-6677-8899-aabbccddeeff",
                "type":1,"name":"fixture","favorite":false,"reprompt":reprompt,
                "notes":"PRIVATE_NOTE_MARKER","fields":[{"name":"hidden","value":"PRIVATE_CUSTOM_MARKER","type":1}],
                "login":{"username":"fake","password":"PRIVATE_PASSWORD_MARKER",
                    "totp":"otpauth://totp/Fixture?secret=JBSWY3DPEHPK3PXP&algorithm=SHA1&digits=6&period=30",
                    "uris":[{"uri":"https://rp.invalid","match":3}]}});
            prepare_cli(&serde_json::to_vec(&vec![item]).unwrap(),[7;32]).unwrap()
        };
        let p=make(0);assert!(p.complete());let entry=&p.entries[0];
        let meta=preview(entry,true).unwrap();
        let data:serde_json::Value=serde_json::from_slice(&meta).unwrap();
        let fields=data["fields"].as_array().unwrap();
        for (kind,value) in [(1,"PRIVATE_NOTE_MARKER"),(2,"fake"),(4,"https://rp.invalid")] {
            assert!(fields.iter().any(|f|f["kind"]==kind && f["value"]==value));
        }
        let trash:serde_json::Value=serde_json::from_slice(&preview(entry,false).unwrap()).unwrap();
        assert!(trash["fields"].as_array().unwrap().iter().all(|f|f.get("value").is_none()));
        for marker in [b"PRIVATE_CUSTOM_MARKER".as_slice(),b"PRIVATE_PASSWORD_MARKER",b"JBSWY3DPEHPK3PXP"]{
            assert!(!meta.windows(marker.len()).any(|x|x==marker));
        }
        assert_eq!(&*field(entry,FieldId{kind:3,index:0},false).unwrap(),b"PRIVATE_PASSWORD_MARKER");
        assert!(matches!(field(entry,FieldId{kind:8,index:0},false),Err(Error::Invalid)));
        let (code,_)=totp(entry,false).unwrap();assert_eq!(code.len(),23);
        let protected=make(1);let entry=&protected.entries[0];
        let locked:serde_json::Value=serde_json::from_slice(&preview(entry,true).unwrap()).unwrap();
        assert!(locked["fields"].as_array().unwrap().iter().all(|f|f.get("value").is_none()));
        assert!(matches!(field(entry,FieldId{kind:3,index:0},false),Err(Error::Authentication)));
        assert!(matches!(totp(entry,false),Err(Error::Authentication)));
        assert_eq!(&*field(entry,FieldId{kind:3,index:0},true).unwrap(),b"PRIVATE_PASSWORD_MARKER");
        assert!(totp(entry,true).is_ok());
    }
    #[test]fn ssh_private_key_never_in_native_field_or_preview(){
        let item=json!({"object":"item","id":"00112233-4455-6677-8899-aabbccddeeff",
          "type":5,"name":"fixture","favorite":false,"sshKey":{"privateKey":"PRIVATE_SSH_MARKER",
          "publicKey":"fixture-public","keyFingerprint":"fixture-fingerprint"}});
        let p=prepare_cli(&serde_json::to_vec(&vec![item]).unwrap(),[7;32]).unwrap();
        let entry=&p.entries[0];let meta=preview(entry,true).unwrap();
        assert!(!meta.windows(18).any(|x|x==b"PRIVATE_SSH_MARKER"));
        assert_eq!(&*field(entry,FieldId{kind:7,index:0},false).unwrap(),b"fixture-public");
        assert!(matches!(field(entry,FieldId{kind:7,index:2},false),Err(Error::Missing)));
    }
}
