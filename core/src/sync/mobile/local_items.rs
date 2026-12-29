//! Explicit local-only Android Card and Identity operations. No generic item
//! serialization, no provider/sync scope. Externally tagged input dispatch
//! avoids buffering an untyped object of sensitive fields before selecting a kind.
use super::*;
use crate::history::{Change, History, ItemRef, View, LIMIT};
use zeroize::ZeroizeOnDrop;
use std::sync::Arc;

#[derive(Clone, Copy, Deserialize, Serialize, Zeroize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Kind { Card, Identity }

impl Kind {
    fn matches(self, item: &Item) -> bool {
        matches!((self,item), (Self::Card,Item::Card{..}) | (Self::Identity,Item::Identity{..}))
    }
}

#[derive(Clone, Copy, Deserialize, Serialize, Zeroize)]
#[serde(rename_all = "snake_case")]
enum Field { Holder, Number, Expiry, Cvv, Name, Email, Phone, Address }

// Wipe completed individual fields even if deserializing a later field fails.
// The surrounding request and original input byte buffer are also zeroized.
#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(transparent)]
struct Text(String);

impl Text {
    fn take(&mut self) -> String { std::mem::take(&mut self.0) }
}

#[derive(Deserialize, Zeroize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum SecretEdit {
    Keep,
    Set { value: Text },
    Clear,
}

impl SecretEdit {
    fn resolve(&mut self, prior: Option<&str>, allow_clear: bool) -> Result<String> {
        match self {
            Self::Keep => prior.map(str::to_owned).ok_or(Error::Invalid),
            Self::Set { value } if !value.0.is_empty() => Ok(value.take()),
            Self::Clear if allow_clear => Ok(String::new()),
            _ => Err(Error::Invalid),
        }
    }
}

#[derive(Deserialize, Zeroize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Edit {
    Card {
        title: Text, holder: Text, number: SecretEdit,
        expiry_month: u8, expiry_year: u16, cvv: SecretEdit,
    },
    Identity {
        title: Text, name: Text, email: Text, phone: Text, address: Text,
    },
}

impl Edit {
    fn kind(&self) -> Kind {
        match self { Self::Card{..} => Kind::Card, Self::Identity{..} => Kind::Identity }
    }
    fn materialize(&mut self, prior: Option<&Item>) -> Result<Item> {
        if prior.is_some_and(|p| !self.kind().matches(p)) { return Err(Error::Invalid); }
        let item = match self {
            Self::Card{title,holder,number,expiry_month,expiry_year,cvv} => {
                let (old_number,old_cvv) = match prior {
                    Some(Item::Card{number,cvv,..}) => (Some(number.as_str()),Some(cvv.as_str())),
                    None => (None,None),
                    _ => return Err(Error::Invalid),
                };
                // If the second sensitive field is invalid, wipe the first
                // temporary before returning. Neither field becomes a mutation.
                let mut number = Zeroizing::new(number.resolve(old_number,false)?);
                let mut cvv = Zeroizing::new(cvv.resolve(old_cvv,true)?);
                Item::Card {
                    title:title.take(),holder:holder.take(),number:std::mem::take(&mut *number),
                    expiry_month:*expiry_month,expiry_year:*expiry_year,cvv:std::mem::take(&mut *cvv),
                }
            }
            Self::Identity{title,name,email,phone,address} => Item::Identity {
                title:title.take(),name:name.take(),email:email.take(),
                phone:phone.take(),address:address.take(),
            },
        };
        item.validate()?;
        Ok(item)
    }
}

#[derive(Deserialize, Zeroize)]
#[serde(transparent)]
pub(super) struct Request(LocalRequest);

#[derive(Deserialize, Zeroize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum LocalRequest {
    List { kind: Kind, offset: u32, #[serde(default,deserialize_with="parse_cursor")] cursor: Option<String> },
    Create { item: Edit },
    Edit { id: String, item: Edit },
    EditFields { id: String, kind: Kind },
    Reveal { id: String, kind: Kind, field: Field },
    Trash { id: String, kind: Kind },
    Restore { id: String, kind: Kind },
}

#[derive(Serialize)]
struct Row<'a> {
    id: String,
    kind: Kind,
    title: &'a str,
    deleted: bool,
    conflict: bool,
}

fn parse_cursor<'de,D:serde::Deserializer<'de>>(d:D)->std::result::Result<Option<String>,D::Error>{
    String::deserialize(d).map(Some)
}

const PAGE_ROWS: usize = 128;
const MAX_REPLY: usize = 512*1024;

// Keep even temporary sensitive reply bytes bounded and wiped. The storage
// lock covers serialization of the selected snapshot, not a blocking pipe.
struct Frame(Zeroizing<Vec<u8>>);
impl Write for Frame {
    fn write(&mut self,bytes:&[u8])->io::Result<usize> {
        if bytes.len()>MAX_REPLY-self.0.len(){return Err(io::Error::from(io::ErrorKind::WriteZero));}
        self.0.extend_from_slice(bytes);Ok(bytes.len())
    }
    fn flush(&mut self)->io::Result<()> {Ok(())}
}
fn encode(value:&impl Serialize)->Result<Frame> {
    let mut frame=Frame(Zeroizing::new(Vec::new()));
    serde_json::to_writer(&mut frame,value).map_err(|_|Error::TooLarge)?;
    Ok(frame)
}
fn output(out:&mut impl Write,frame:Frame)->Result<()> {
    out.write_all(frame.0.as_slice()).and_then(|_|out.write_all(b"\n"))
        .and_then(|_|out.flush()).map_err(|_|Error::Io)
}
fn protected_send(engine:&Engine,path:&std::path::Path,out:&mut impl Write,value:&impl Serialize)->Result<()> {
    let snapshot=engine.snapshot();
    let lock=storage::current(path,&snapshot)?;
    let frame=encode(value)?;
    drop(lock);output(out,frame)
}


#[derive(Serialize)]
struct Page<'a> {
    kind: Kind,
    offset: u32,
    total: u32,
    cursor: String,
    rows: Vec<Row<'a>>,
}

// Only metadata for one selected kind and at most 128 rows are allocated.
// A 512-byte title escaping to six chars/byte still fits the local line bound.
fn page(history: &History, kind: Kind, offset: u32,cursor: String) -> Result<Page<'_>> {
    let offset_usize=usize::try_from(offset).map_err(|_| Error::Invalid)?;
    if offset_usize>LIMIT{return Err(Error::Invalid);}
    let mut rows=Vec::with_capacity(PAGE_ROWS);
    let mut total=0usize;
    for view in [View::Live,View::Trash] {
        for (s,item) in history.preview_heads(view) {
            let title = match (kind,item) {
                (Kind::Card,Item::Card{title,..}) | (Kind::Identity,Item::Identity{title,..}) => title,
                _ => continue,
            };
            if total>=offset_usize && rows.len()<PAGE_ROWS {
                rows.push(Row {
                    id:HEXLOWER.encode(&[s.item.id,s.item.revision].concat()),kind,title,
                    deleted:s.deleted.is_some(),conflict:s.conflict,
                });
            }
            total+=1;
        }
    }
    if offset_usize>total || total>LIMIT{return Err(Error::Invalid);}
    Ok(Page{kind,offset,total:u32::try_from(total).map_err(|_| Error::Invalid)?,cursor,rows})
}

// One nonsecret process-owned page sequence. Arc identity, not just a
// matching count, proves the exact immutable authenticated generation.
struct Cursor { token: Id, kind: Kind, next_offset: u32, snapshot: Arc<Vec<u8>> }
#[derive(Default)]
pub(super) struct Pages { active: Option<Cursor> }
impl Pages {
    pub(super) fn retire(&mut self){self.active=None;}
    fn list(&mut self,engine:&Engine,path:&std::path::Path,kind:Kind,offset:u32,supplied:Option<&str>,
            out:&mut impl Write)->Result<()> {
        let snapshot=engine.snapshot();
        let lock=storage::current(path,&snapshot)?;
        let token=if offset==0 {
            self.retire();
            if supplied.is_some(){return Err(Error::Invalid);}
            token()?
        } else {
            let raw=HEXLOWER.decode(supplied.ok_or(Error::Invalid)?.as_bytes()).map_err(|_|Error::Invalid)?;
            let asked:Id=raw.as_slice().try_into().map_err(|_|Error::Invalid)?;
            if asked==[0;16]||offset as usize>LIMIT{return Err(Error::Invalid);}
            let cursor=self.active.take();
            let Some(cursor)=cursor.filter(|c| c.token==asked && c.kind==kind &&
                c.next_offset==offset && Arc::ptr_eq(&c.snapshot,&snapshot)) else {
                let frame=encode(&[json!({"error":"stale_local_page"})])?;
                drop(lock);return output(out,frame);
            };
            cursor.token
        };
        let page=page(engine.history(),kind,offset,HEXLOWER.encode(&token))?;
        let next=offset+page.rows.len() as u32;
        let frame=encode(&[&page])?;
        if next<page.total {
            self.active=Some(Cursor{token,kind,next_offset:next,snapshot});
        }
        drop(lock);
        output(out,frame)
    }
}

fn current(engine: &Engine, id: ItemRef, kind: Kind, view: View) -> Option<&Item> {
    engine.history().current_head(id,view).filter(|item| kind.matches(item))
}

fn stale(engine: &Engine,path: &std::path::Path,out: &mut impl Write) -> Result<()> {
    protected_send(engine,path,out,&[json!({"error":"stale_local"})])
}

fn invalid(engine: &Engine,path: &std::path::Path,out: &mut impl Write) -> Result<()> {
    // Exact current actor, no field or mutation on validation refusal.
    protected_send(engine,path,out,&[json!({"error":"invalid_local"})])
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum EditFields<'a> {
    Card {
        title: &'a str, holder: &'a str, expiry_month: u8, expiry_year: u16,
        last_four: &'a str, has_cvv: bool,
    },
    Identity {
        title: &'a str, name: &'a str, email: &'a str, phone: &'a str, address: &'a str,
    },
}

fn edit_fields(item: &Item,engine:&Engine,path:&std::path::Path,out: &mut impl Write) -> Result<()> {
    let details = match item {
        Item::Card{title,holder,number,expiry_month,expiry_year,cvv} => EditFields::Card{
            title,holder,expiry_month:*expiry_month,expiry_year:*expiry_year,
            last_four:number.get(number.len().checked_sub(4).ok_or(Error::Invalid)?..).ok_or(Error::Invalid)?,
            has_cvv:!cvv.is_empty(),
        },
        Item::Identity{title,name,email,phone,address} => EditFields::Identity{title,name,email,phone,address},
        _ => return Err(Error::Invalid),
    };
    protected_send(engine,path,out,&[details])
}

#[derive(Serialize)]
struct FieldValue<'a> { field: Field, value: &'a str }

fn reveal(item: &Item,field: Field,engine:&Engine,path:&std::path::Path,out: &mut impl Write) -> Result<()> {
    let value: &str = match (item,field) {
        (Item::Card{holder,..},Field::Holder) => holder,
        (Item::Card{number,..},Field::Number) => number,
        (Item::Card{expiry_month,expiry_year,..},Field::Expiry) => {
            let display=Zeroizing::new(format!("{:02}/{}",expiry_month,expiry_year));
            return protected_send(engine,path,out,&[FieldValue{field,value:&display}]);
        }
        (Item::Card{cvv,..},Field::Cvv) => cvv,
        (Item::Identity{name,..},Field::Name) => name,
        (Item::Identity{email,..},Field::Email) => email,
        (Item::Identity{phone,..},Field::Phone) => phone,
        (Item::Identity{address,..},Field::Address) => address,
        _ => return Err(Error::Invalid),
    };
    // Borrow the exact selected field; bounded protected serialization wipes
    // its temporary bytes and never constructs a generic JSON record.
    protected_send(engine,path,out,&[FieldValue{field,value}])
}

pub(super) fn execute(request: &mut Request,pages:&mut Pages,engine: &mut Engine,path: &std::path::Path,out: &mut impl Write) -> Result<()> {
    if let LocalRequest::List{kind,offset,cursor}= &request.0 {
        return pages.list(engine,path,*kind,*offset,cursor.as_deref(),out);
    }
    pages.retire();
    // Exact read-only current check. Mutations still pass the existing
    // durable guarded Engine::change writer before any new list response.
    drop(storage::current(path,&engine.snapshot())?);
    match &mut request.0 {
        LocalRequest::List{..} => unreachable!(),
        LocalRequest::Create{item} => {
            let kind=item.kind();
            let next=match item.materialize(None) {Ok(i)=>i,Err(Error::Invalid)=>return invalid(engine,path,out),Err(e)=>return Err(e)};
            engine.change(path,token()?,Change::Insert(next),|| Ok(()))?;
            pages.list(engine,path,kind,0,None,out)
        }
        LocalRequest::Edit{id,item} => {
            let id=nonzero_reference(id)?;let kind=item.kind();
            let Some(prior)=current(engine,id,kind,View::Live) else {return stale(engine,path,out)};
            let next=match item.materialize(Some(prior)) {Ok(i)=>i,Err(Error::Invalid)=>return invalid(engine,path,out),Err(e)=>return Err(e)};
            engine.change(path,token()?,Change::Replace(id,next),|| Ok(()))?;
            pages.list(engine,path,kind,0,None,out)
        }
        LocalRequest::EditFields{id,kind} => {
            let Some(item)=current(engine,nonzero_reference(id)?,*kind,View::Live) else {return stale(engine,path,out)};
            edit_fields(item,engine,path,out)
        }
        LocalRequest::Reveal{id,kind,field} => {
            let Some(item)=current(engine,nonzero_reference(id)?,*kind,View::Live) else {return stale(engine,path,out)};
            reveal(item,*field,engine,path,out)
        }
        LocalRequest::Trash{id,kind} => {
            let id=nonzero_reference(id)?;
            if current(engine,id,*kind,View::Live).is_none() {return stale(engine,path,out);}
            engine.change(path,token()?,Change::Delete(id),|| Ok(()))?;
            pages.list(engine,path,*kind,0,None,out)
        }
        LocalRequest::Restore{id,kind} => {
            let id=nonzero_reference(id)?;
            if current(engine,id,*kind,View::Trash).is_none() {return stale(engine,path,out);}
            engine.change(path,token()?,Change::Restore(id),|| Ok(()))?;
            pages.list(engine,path,*kind,0,None,out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    fn parses(value: Value) -> bool {
        let mut raw=serde_json::to_vec(&value).unwrap();raw.push(b'\n');
        super::super::read_command(&mut std::io::Cursor::new(raw)).is_ok()
    }
    fn command(request:Value)->Value {json!({"op":"local","local":request})}
    fn card()->Value {json!({"card":{"title":"Fixture","holder":"Synthetic","number":{"set":{"value":"00000001"}},
        "expiry_month":1,"expiry_year":2030,"cvv":"clear"}})}

    #[test]
    fn exact_local_command_rejects_ambiguous_or_untyped_fields() {
        assert!(parses(command(json!({"list":{"kind":"card","offset":0}}))));
        assert!(parses(command(json!({"create":{"item":card()}}))));
        assert!(parses(command(json!({"edit":{"id":"a".repeat(64),"item":card()}}))));
        for command in [
            json!({"op":"local"}),json!({"op":"local","local":null}),
            json!({"op":"save","local":{"list":{"kind":"card","offset":0}}}),
            json!({"op":"local","local":{"list":{"kind":"card","offset":0}},"password":"synthetic"}),
            command(json!({"list":{"kind":"login","offset":0}})),command(json!({"list":{"kind":"totp","offset":0}})),
            command(json!({"list":{"kind":"passkey","offset":0}})),command(json!({"list":{"kind":"ssh","offset":0}})),
            command(json!({"list":{"kind":"card","offset":0,"all":true}})),
            command(json!({"list":{"kind":"card"}})),
            command(json!({"list":{"kind":"card","offset":-1}})),
            command(json!({"list":{"kind":"card","offset":"0"}})),
            command(json!({"list":{"kind":"card","offset":0,"cursor":null}})),
            command(json!({"reveal":{"id":"a".repeat(64),"kind":"card","field":"secret_base32"}})),
        ] { assert!(!parses(command)); }
        for (key,value) in [
            ("number",json!(null)),("number",json!({"set":{"value":1}})),
            ("number",json!({"set":{"value":"00000001","extra":true}})),
            ("cvv",json!(null)),("expiry_month",json!("1")),("expiry_year",json!(-1)),
            ("holder",json!(null)),("extra",json!("synthetic")),
        ] {
            let mut edit=card();edit["card"][key]=value;
            assert!(!parses(command(json!({"create":{"item":edit}}))));
        }
        let mut missing=card();missing["card"].as_object_mut().unwrap().remove("cvv");
        assert!(!parses(command(json!({"create":{"item":missing}}))));
    }

    #[test]
    fn local_page_exact_count_order_and_wire_bound_without_disk_writes() {
        let mut h=History::new();
        // Deliberate escaped-title maximum and more than a single page.
        let title="\u{0001}".repeat(512);
        for n in 1u16..=130 {
            let mut request=[0u8;16];request[..2].copy_from_slice(&n.to_le_bytes());
            h.apply(request,Change::Insert(Item::Identity{
                title:title.clone(),name:"synthetic name".into(),email:"fixture@example.test".into(),
                phone:"0000".into(),address:"synthetic".into(),
            })).unwrap();
        }
        let first=page(&h,Kind::Identity,0,"a".repeat(32)).unwrap();
        let second=page(&h,Kind::Identity,128,"a".repeat(32)).unwrap();
        assert_eq!((first.total,first.rows.len(),second.total,second.rows.len()),(130,128,130,2));
        assert_eq!((first.offset,second.offset),(0,128));
        let unique:std::collections::HashSet<_>=first.rows.iter().chain(&second.rows).map(|r|r.id.as_str()).collect();
        assert_eq!(unique.len(),130);
        let response=serde_json::to_vec(&[first]).unwrap();
        assert!(response.len()<512*1024);
        assert!(!response.windows(b"fixture@example.test".len()).any(|p|p==b"fixture@example.test"));
        assert!(matches!(page(&h,Kind::Identity,131,"a".repeat(32)),Err(Error::Invalid)));
        assert!(matches!(page(&h,Kind::Identity,LIMIT as u32+1,"a".repeat(32)),Err(Error::Invalid)));
        assert!(page(&h,Kind::Card,0,"a".repeat(32)).unwrap().rows.is_empty());
    }


    #[test]
    fn actual_encrypted_page_cursor_never_mixes_snapshot_or_replays_consumed_page() {
        use crate::{crypto::Session,model::Record};
        use std::fs;
        use std::os::unix::fs::MetadataExt;
        #[derive(Serialize)]
        struct Legacy {schema:u8,records:Vec<Record>}
        let dir=tempfile::tempdir().unwrap();
        let source=dir.path().join("old");let path=dir.path().join("personal.mypass");
        let pass=b"synthetic local cursor test";
        let records=(1u16..=130).map(|n|{
            let mut id=[0;16];id[..2].copy_from_slice(&n.to_le_bytes());
            Record{id,deleted:None,item:Item::Identity{
                title:format!("Fixture {n}"),name:"synthetic".into(),email:String::new(),
                phone:String::new(),address:String::new(),
            }}
        }).collect();
        let mut raw=Zeroizing::new(serde_json::to_vec(&Legacy{schema:1,records}).unwrap());
        let old=Session::derive(pass,[3;16]).unwrap().seal_version(&mut raw,1).unwrap();
        storage::write(&source,None,&old).unwrap();
        Engine::migrate(&source,&path,pass,[4;16],||Ok(())).unwrap();
        let mut engine=Engine::unlock(&path,pass,None).unwrap();
        let mut pages=Pages::default();
        fn fingerprint(path:&std::path::Path)->(Vec<u8>,u64,i64,i64){
            let m=fs::metadata(path).unwrap();(fs::read(path).unwrap(),m.ino(),m.mtime(),m.mtime_nsec())
        }
        fn read(pages:&mut Pages,engine:&Engine,path:&std::path::Path,offset:u32,cursor:Option<&str>)->Value{
            let mut out=Vec::new();pages.list(engine,path,Kind::Identity,offset,cursor,&mut out).unwrap();
            serde_json::from_slice(&out).unwrap()
        }
        let before=fingerprint(&path);
        let first=read(&mut pages,&engine,&path,0,None);
        let cursor=first[0]["cursor"].as_str().unwrap().to_owned();
        assert_eq!(first[0]["total"],130);assert_eq!(first[0]["rows"].as_array().unwrap().len(),128);
        let last=read(&mut pages,&engine,&path,128,Some(&cursor));
        assert_eq!(last[0]["cursor"],cursor);assert_eq!(last[0]["total"],130);
        assert_eq!(last[0]["rows"].as_array().unwrap().len(),2);
        let unique:std::collections::HashSet<_>=first[0]["rows"].as_array().unwrap().iter()
            .chain(last[0]["rows"].as_array().unwrap()).map(|r|r["id"].as_str().unwrap()).collect();
        assert_eq!(unique.len(),130);assert_eq!(fingerprint(&path),before);
        let stale=json!([{"error":"stale_local_page"}]);
        assert_eq!(read(&mut pages,&engine,&path,128,Some(&cursor)),stale);
        let first=read(&mut pages,&engine,&path,0,None);
        let cursor=first[0]["cursor"].as_str().unwrap().to_owned();
        assert_eq!(read(&mut pages,&engine,&path,127,Some(&cursor)),stale);
        let first=read(&mut pages,&engine,&path,0,None);
        let cursor=first[0]["cursor"].as_str().unwrap().to_owned();
        // A different kind mutation changes the exact authenticated generation
        // without changing the identity count: offset alone must not succeed.
        engine.change(&path,token().unwrap(),Change::Insert(Item::SecureNote{
            title:"synthetic note".into(),body:"synthetic".into()}),||Ok(())).unwrap();
        let after=fingerprint(&path);
        assert_eq!(read(&mut pages,&engine,&path,128,Some(&cursor)),stale);
        assert_eq!(fingerprint(&path),after);
        let first=read(&mut pages,&engine,&path,0,None);
        let cursor=first[0]["cursor"].as_str().unwrap().to_owned();
        let mut other=Engine::unlock(&path,pass,None).unwrap();
        other.change(&path,token().unwrap(),Change::Insert(Item::SecureNote{
            title:"synthetic external".into(),body:"fixture".into()}),||Ok(())).unwrap();
        let after=fingerprint(&path);let mut out=Vec::new();
        assert!(pages.list(&engine,&path,Kind::Identity,128,Some(&cursor),&mut out).is_err());
        assert!(out.is_empty());assert_eq!(fingerprint(&path),after);
    }

}
