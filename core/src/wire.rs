use crate::{Secret, Error, Id, Item, Result, model::WireItem,
    history::{Change, ItemRef, Receipt, Summary, View}};
use std::{path::PathBuf, time::Instant, sync::OnceLock, io::Cursor};

use zeroize::Zeroizing;
use crate::supplemental::{Kind,Field,Edit};

pub const FILE_FRAME: usize = 1536*1024;
pub const MAX_REQUEST: usize = 512 * 1024;
pub const MAX_REPLY: usize = MAX_REQUEST + 64;
const _: () = assert!(crate::history::LIMIT * 41 + 36 <= MAX_REPLY);
pub fn now() -> u64 {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    EPOCH.get_or_init(Instant::now).elapsed().as_millis() as u64
}

pub enum Op {
    #[cfg(target_os="linux")]
    UnlockBoot(Id,Secret),
    #[cfg(target_os="linux")]
    BootMaterial,
    #[cfg(target_os="linux")]
    BrowserList(Id,u32),
    #[cfg(target_os="linux")]
    SshIdentities,
    #[cfg(target_os="linux")]
    SshSign(ItemRef,u32,Secret,Secret),
    Create(Secret), Unlock(Secret,Option<(String,Id)>), List(View), Read(ItemRef), Preview(View, usize),
    Edit(Change), Receipt(Id), Backup(PathBuf),
    LoginNotes(ItemRef), CleanDuplicates, TrashBatch(Vec<ItemRef>), Duplicates, Archive(ItemRef,bool), Attachments(ItemRef), Attach(ItemRef,crate::attachments::Upload), ReadAttachment(ItemRef,ItemRef),
    #[cfg(all(feature = "centeral",target_os = "linux"))]
    Exchange(String),
    #[cfg(all(feature = "centeral",target_os = "linux"))]
    ExchangePortable(String),
    TotpOptions(ItemRef), TotpMetadata(ItemRef,TotpMetadata),
    TotpCode(ItemRef), EditTotp(Change), PreviewTotp(View, usize),
    SupplementalField(ItemRef,Kind,Field), SupplementalPreview(ItemRef,Kind),
    SupplementalEdit(Option<ItemRef>,Edit),
    // Native trusted foreground importer only; never decoded from raw wire.
    ImportPlan(crate::portable_import::Plan),
    PortablePreview(ItemRef,View), PortableField(ItemRef,crate::portable_local::FieldId,Option<Secret>),
    PortableTotp(ItemRef,Option<Secret>),
    PreviewPortable(View,usize),
    PortableEditForm(ItemRef,Option<Secret>),
    PortableEditBatch(ItemRef,Id,Vec<crate::portable_edit::Edit>),
    PortableEditPrepare(ItemRef,crate::portable_edit::Selector,Option<Secret>),
    PortableEditCommit(ItemRef,Id,crate::portable_edit::Edit),
    PortableUndo(ItemRef,Option<Secret>),
    DesktopPasskeyCreate(crate::portable_ceremony::DesktopCreate,Secret),
    DesktopPasskeyDiscover(crate::portable_ceremony::DesktopRequest),
    DesktopFillDiscover(crate::portable_web_login::Query),
    DesktopFillSelected(crate::portable_web_login::Query,ItemRef,Option<Secret>),
    DesktopPasskeyAssert(crate::portable_ceremony::DesktopRequest,ItemRef,Vec<u8>,Secret),
}
impl Op {
    pub(crate) fn auth_gate(&self)->bool{
        #[cfg(target_os="linux")]
        if matches!(self,Self::UnlockBoot(..)){return true;}
        matches!(self,Self::Unlock(..)|Self::Create(_))
    }
    pub(crate) fn boot_disclosure(&self)->bool{
        #[cfg(target_os="linux")]
        {matches!(self,Self::UnlockBoot(..)|Self::BootMaterial|Self::BrowserList(..))}
        #[cfg(not(target_os="linux"))]
        {false}
    }
}
pub struct Request {
    pub id: Id, pub durable: Id, pub expected: Id, pub deadline: u64, pub op: Op,
}
pub fn path(bytes: &[u8]) -> Result<PathBuf> {
    if bytes.is_empty() || bytes.len() > 4096 || bytes.contains(&0) {
        return Err(Error::Invalid);
    }
    let p = PathBuf::from(std::str::from_utf8(bytes).map_err(|_| Error::Invalid)?);
    if !p.is_absolute() || p.file_name().is_none() ||
        p.components().any(|c| c == std::path::Component::ParentDir) {
        return Err(Error::Invalid);
    }
    Ok(p)
}
fn id(bytes: &[u8]) -> Result<Id> {
    let value: Id = bytes.try_into().map_err(|_| Error::Invalid)?;
    if value == [0;16] { Err(Error::Invalid) } else { Ok(value) }
}
fn reference(b: &[u8]) -> Result<ItemRef> {
    if b.len() != 32 { return Err(Error::Invalid); }
    Ok(ItemRef { id: id(&b[..16])?, revision: id(&b[16..])? })
}
fn item(b: &[u8]) -> Result<Item> {
    let mut decoder = serde_json::Deserializer::from_slice(b);
    let value = WireItem::deserialize(&mut decoder).map_err(|_| Error::Invalid)?;
    decoder.end().map_err(|_| Error::Invalid)?;
    if matches!(&value, Item::Totp {..} | Item::Portable {..} | Item::Attachment {..} | Item::Archive {..}) { return Err(Error::Unavailable); }
    value.validate()?;
    Ok(value)
}

// Dedicated binary seed submission: algorithm (1=SHA1/2=SHA256/3=SHA512),
// digits, period u32 LE, then four u16-LE-length UTF-8 fields
// (title, issuer, account, canonical unpadded Base32 seed).
// All framing and non-secret fields are checked before allocating the seed.
pub struct TotpMetadata {
    title:String, issuer:String, account:String, algorithm:&'static str, digits:u8, period:u32,
}
impl TotpMetadata {
    pub fn with_seed(self,seed:&str)->Result<Item>{
        let item=Item::Totp {title:self.title,issuer:self.issuer,account:self.account,
            secret_base32:seed.into(),algorithm:self.algorithm.into(),digits:self.digits,period:self.period};
        item.validate()?;
        Ok(item)
    }
}

fn totp_fields(mut bytes: &[u8]) -> Result<(TotpMetadata,&str)> {
    if bytes.len() < 6 { return Err(Error::Invalid); }
    let algorithm = match bytes[0] { 1=>"SHA1", 2=>"SHA256", 3=>"SHA512", _=>return Err(Error::Invalid) };
    let digits = bytes[1];
    let period = u32::from_le_bytes(bytes[2..6].try_into().map_err(|_| Error::Invalid)?);
    if !matches!(digits, 6|8) || !(1..=300).contains(&period) { return Err(Error::Invalid); }
    bytes = &bytes[6..];
    fn field<'a>(bytes: &mut &'a [u8], limit: usize) -> Result<&'a str> {
        if bytes.len() < 2 { return Err(Error::Invalid); }
        let len = u16::from_le_bytes([bytes[0],bytes[1]]) as usize;
        if len > limit || bytes.len() < 2 + len { return Err(Error::Invalid); }
        let v = std::str::from_utf8(&bytes[2..2+len]).map_err(|_| Error::Invalid)?;
        *bytes = &bytes[2+len..];
        Ok(v)
    }
    let title = field(&mut bytes,512)?;
    let issuer = field(&mut bytes,512)?;
    let account = field(&mut bytes,512)?;
    let seed = field(&mut bytes,205)?;
    if !bytes.is_empty() || title.trim().is_empty() || account.trim().is_empty() {
        return Err(Error::Invalid);
    }
    Ok((TotpMetadata{title:title.into(),issuer:issuer.into(),account:account.into(),algorithm,digits,period},seed))
}
fn totp_item(bytes:&[u8])->Result<Item>{
    let (metadata,seed)=totp_fields(bytes)?;
    if !crate::model::base32(seed){return Err(Error::Invalid);}
    metadata.with_seed(seed)
}

impl Request {
    pub fn parse(b: &[u8]) -> Result<Self> {
        if !(59..=FILE_FRAME).contains(&b.len()) || (b.len()>MAX_REQUEST && b[42]!=40) || b[..2] != [2,0] {
            return Err(Error::Invalid);
        }
        let deadline = u64::from_le_bytes(b[34..42].try_into().map_err(|_| Error::Invalid)?);
        if !(1..=120_000).contains(&deadline.saturating_sub(now())) {
            return Err(Error::Invalid);
        }
        let request = id(&b[2..18])?;
        let expected = id(&b[18..34])?;
        let durable: Id = b[43..59].try_into().map_err(|_| Error::Invalid)?;
        let persistent = matches!(b[42], 1 | 6..=9 | 16 | 17 | 24 | 25 | 37 | 38 | 40 | 42 | 44 | 49 | 51);
        if persistent != (durable != [0;16]) || durable == request {
            return Err(Error::Invalid);
        }
        let p = &b[59..];
        let op = match b[42] {
            #[cfg(target_os="linux")]
            54 if matches!(p.len(),64|176) => {
                if p.len()==176&&!p[64..128].iter().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase()){
                    return Err(Error::Invalid);
                }
                Op::UnlockBoot(id(&p[..16])?,Zeroizing::new(p[16..].to_vec()))
            }
            #[cfg(target_os="linux")]
            55 if p.is_empty()=>Op::BootMaterial,
            #[cfg(target_os="linux")]
            56 if p.len()==20=>{
                let owner:Id=p[..16].try_into().map_err(|_|Error::Invalid)?;
                let offset=u32::from_le_bytes(p[16..].try_into().map_err(|_|Error::Invalid)?);
                if (owner==[0;16])!=(offset==0)||offset>crate::history::LIMIT as u32{return Err(Error::Invalid);}
                Op::BrowserList(owner,offset)
            }
            1 | 2 if (1..=1024).contains(&p.len()) => {
                let pass = Zeroizing::new(p.to_vec());
                if b[42] == 1 { Op::Create(pass) } else { Op::Unlock(pass,None) }
            }
            #[cfg(all(feature = "centeral",target_os = "linux"))]
            20 if (81..=1104).contains(&p.len()) => {
                let account = std::str::from_utf8(&p[..64]).map_err(|_| Error::Invalid)?;
                if !account.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) {
                    return Err(Error::Invalid);
                }
                Op::Unlock(Zeroizing::new(p[80..].to_vec()),Some((account.to_string(),id(&p[64..80])?)))
            }
            #[cfg(all(feature = "centeral",target_os = "linux"))]
            21 if p.len() == 64 && p.iter().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) =>
                Op::Exchange(std::str::from_utf8(p).map_err(|_| Error::Invalid)?.to_owned()),
            #[cfg(all(feature = "centeral",target_os = "linux"))]
            28 if p.len()==64&&p.iter().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase()) =>
                Op::ExchangePortable(std::str::from_utf8(p).map_err(|_|Error::Invalid)?.to_owned()),
            3 if p.is_empty() => Op::List(View::Live),
            4 if p.is_empty() => Op::List(View::Trash),
            5 => Op::Read(reference(p)?),
            6 => Op::Edit(Change::Insert(item(p)?)),
            7 if p.len() > 32 => Op::Edit(Change::Replace(reference(&p[..32])?, item(&p[32..])?)),
            8 => Op::Edit(Change::Delete(reference(p)?)),
            9 => Op::Edit(Change::Restore(reference(p)?)),
            10 => Op::Receipt(id(p)?),
            11 => Op::Backup(path(p)?),
            13 | 14 if p.len() == 4 => {
                let offset = u32::from_le_bytes(p.try_into().map_err(|_| Error::Invalid)?) as usize;
                if offset > crate::history::LIMIT { return Err(Error::Invalid); }
                Op::Preview(if b[42] == 13 { View::Live } else { View::Trash }, offset)
            }
            15 => Op::TotpCode(reference(p)?),
            #[cfg(target_os="linux")]
            52 if p.is_empty() => Op::SshIdentities,
            #[cfg(target_os="linux")]
            53 if p.len() >= 41 => {
                let flags = u32::from_le_bytes(p[32..36].try_into().unwrap());
                let n = u32::from_le_bytes(p[36..40].try_into().unwrap()) as usize;
                if !matches!(flags,0|2|4) || n > p.len()-40 {return Err(Error::Invalid);}
                let (data,password) = p[40..].split_at(n);
                if !(1..=1024).contains(&password.len()) || std::str::from_utf8(password).is_err() {
                    return Err(Error::Invalid);
                }
                Op::SshSign(reference(&p[..32])?,flags,Zeroizing::new(data.to_vec()),Zeroizing::new(password.to_vec()))
            }
            50 => Op::TotpOptions(reference(p)?),
            51 if p.len()>32=>{
                let (metadata,seed)=totp_fields(&p[32..])?;
                if !seed.is_empty(){return Err(Error::Invalid);}
                Op::TotpMetadata(reference(&p[..32])?,metadata)
            }
            22 if p.len()==34 => {
                let kind=Kind::local_byte(p[32])?;
                Op::SupplementalField(reference(&p[..32])?,kind,Field::local_byte(kind,p[33])?)
            }
            23 if p.len()==33 => Op::SupplementalPreview(reference(&p[..32])?,Kind::local_byte(p[32])?),
            24 => Op::SupplementalEdit(None,serde_json::from_slice(p).map_err(|_|Error::Invalid)?),
            25 if p.len()>32 => Op::SupplementalEdit(Some(reference(&p[..32])?),
                serde_json::from_slice(&p[32..]).map_err(|_|Error::Invalid)?),
            16 => Op::EditTotp(Change::Insert(totp_item(p)?)),
            17 if p.len() > 32 => Op::EditTotp(Change::Replace(reference(&p[..32])?,totp_item(&p[32..])?)),
            18 | 19 if p.len() == 4 => {
                let offset = u32::from_le_bytes(p.try_into().map_err(|_| Error::Invalid)?) as usize;
                if offset > crate::history::LIMIT { return Err(Error::Invalid); }
                Op::PreviewTotp(if b[42] == 18 { View::Live } else { View::Trash }, offset)
            }
            26 if p.len()==33&&p[32]<=1=>Op::PortablePreview(reference(&p[..32])?,
                if p[32]==0{View::Live}else{View::Trash}),
            27 if (35..=1059).contains(&p.len())=>Op::PortableField(reference(&p[..32])?,
                crate::portable_local::FieldId::parse(&p[32..35])?,
                (p.len()>35).then(||Zeroizing::new(p[35..].to_vec()))),
            31 if (32..=1056).contains(&p.len())=>Op::PortableTotp(reference(&p[..32])?,
                (p.len()>32).then(||Zeroizing::new(p[32..].to_vec()))),
            29|30 if p.len()==4=>{
                let offset=u32::from_le_bytes(p.try_into().map_err(|_|Error::Invalid)?) as usize;
                if offset>crate::history::LIMIT{return Err(Error::Invalid);}
                Op::PreviewPortable(if b[42]==29{View::Live}else{View::Trash},offset)
            }
            #[cfg(target_os="linux")]
            32=>Op::DesktopPasskeyDiscover(crate::portable_ceremony::DesktopRequest::parse(p)?),
            #[cfg(target_os="linux")]
            33 if p.len()>=40=>{
                let n=u32::from_le_bytes(p[..4].try_into().map_err(|_|Error::Invalid)?) as usize;
                if !(1..=65536).contains(&n)||p.len()<4+n+35{return Err(Error::Invalid);}
                let request=crate::portable_ceremony::DesktopRequest::parse(&p[4..4+n])?;
                let item=reference(&p[4+n..36+n])?;
                let k=u16::from_le_bytes(p[36+n..38+n].try_into().map_err(|_|Error::Invalid)?) as usize;
                if !(1..=1023).contains(&k)||p.len()<38+n+k+1||p.len()>38+n+k+1024{return Err(Error::Invalid);}
                Op::DesktopPasskeyAssert(request,item,p[38+n..38+n+k].to_vec(),Zeroizing::new(p[38+n+k..].to_vec()))
            }
            #[cfg(target_os="linux")]
            34=>Op::DesktopFillDiscover(crate::portable_web_login::Query::parse_verified_origin(p)?),
            #[cfg(target_os="linux")]
            35 if p.len()>=37=>{
                let n=u32::from_le_bytes(p[..4].try_into().map_err(|_|Error::Invalid)?) as usize;
                if !(1..=16384).contains(&n)||p.len()<36+n||p.len()>36+n+1024{return Err(Error::Invalid);}
                let query=crate::portable_web_login::Query::parse_verified_origin(&p[4..4+n])?;
                let item=reference(&p[4+n..36+n])?;
                Op::DesktopFillSelected(query,item,(p.len()>36+n).then(||Zeroizing::new(p[36+n..].to_vec())))
            }
            46 => Op::LoginNotes(reference(p)?),
            #[cfg(target_os="linux")]
            47 if p.len()>=6=>{
                let n=u32::from_le_bytes(p[..4].try_into().map_err(|_|Error::Invalid)?) as usize;
                if !(1..=65536).contains(&n) || !(5+n..=1028+n).contains(&p.len()){return Err(Error::Invalid);}
                let password=&p[4+n..];
                std::str::from_utf8(password).map_err(|_|Error::Invalid)?;
                let request=crate::portable_ceremony::DesktopCreate::parse(&p[4..4+n])?;
                Op::DesktopPasskeyCreate(request,Zeroizing::new(password.to_vec()))
            }
            45 if p.is_empty()=>Op::CleanDuplicates,
            44 if (32..=4096*32).contains(&p.len()) && p.len()%32==0 =>
                Op::TrashBatch(p.chunks_exact(32).map(reference).collect::<Result<Vec<_>>>()?),
            43 if p.is_empty()=>Op::Duplicates,
            42 if p.len()==33 && p[32]<=1=>Op::Archive(reference(&p[..32])?,p[32]!=0),
            39=>Op::Attachments(reference(p)?),
            40 if p.len()>32=>Op::Attach(reference(&p[..32])?,serde_json::from_slice(&p[32..]).map_err(|_|Error::Invalid)?),
            41 if p.len()==64=>Op::ReadAttachment(reference(&p[..32])?,reference(&p[32..])?),
            48 if (32..=1056).contains(&p.len())=>{
                std::str::from_utf8(&p[32..]).map_err(|_|Error::Invalid)?;
                Op::PortableEditForm(reference(&p[..32])?,(p.len()>32).then(||Zeroizing::new(p[32..].to_vec())))
            }
            49 if p.len()>48=>Op::PortableEditBatch(reference(&p[..32])?,id(&p[32..48])?,
                serde_json::from_slice(&p[48..]).map_err(|_|Error::Invalid)?),
            36 if p.len()>=35=>{
                let n=u16::from_le_bytes([p[32],p[33]]) as usize;
                if !(1..=256).contains(&n)||p.len()<34+n||p.len()>34+n+1024{return Err(Error::Invalid);}
                Op::PortableEditPrepare(reference(&p[..32])?,crate::portable_edit::Selector::parse(&p[34..34+n])?,
                    (p.len()>34+n).then(||Zeroizing::new(p[34+n..].to_vec())))
            }
            37 if p.len()>48=>Op::PortableEditCommit(reference(&p[..32])?,id(&p[32..48])?,
                crate::portable_edit::Edit::parse(&p[48..])?),
            38 if (32..=1056).contains(&p.len())=>Op::PortableUndo(reference(&p[..32])?,
                (p.len()>32).then(||Zeroizing::new(p[32..].to_vec()))),
            _ => return Err(Error::Invalid),
        };
        Ok(Self { id: request, durable, expected, deadline, op })
    }
}

pub fn summaries(values: Vec<Summary>) -> Secret {
    let mut b = Zeroizing::new(Vec::with_capacity(values.len()*41));
    for s in values {
        b.extend_from_slice(&s.item.id);
        b.extend_from_slice(&s.item.revision);
        b.push((s.deleted.is_some() as u8) | ((s.conflict as u8) << 1));
        b.extend_from_slice(&s.deleted.unwrap_or(0).to_le_bytes());
    }
    b
}
// Only local human-readable list metadata, never complete item records.
// Bounded pages fit the existing reply ABI even at maximum field lengths.
pub const PREVIEW_PAGE: usize = 128;
const PREVIEW_ROW_MAX: usize = 41 + 1 + 6 + 512 + 1024 + 2048;
const _: () = assert!(8 + PREVIEW_PAGE * PREVIEW_ROW_MAX + 36 <= MAX_REPLY);
pub fn previews(values: Vec<(Summary, &Item)>, offset: usize) -> Result<Secret> {
    previews_with_totp(values,offset,false)
}
// New opt-in operation: older preview clients still see kind 0 for TOTP.
pub fn previews_with_totp(values: Vec<(Summary, &Item)>, offset: usize, totp: bool) -> Result<Secret> {
    previews_inner(values,offset,totp,None)
}
pub fn previews_portable(history:&crate::history::History,view:crate::history::View,offset:usize)->Result<Secret>{
    previews_inner(history.preview_heads(view),offset,true,Some(history))
}
fn preview_fields(item: &Item, totp: bool, portable: bool) -> Result<(u8, &str, &str, std::borrow::Cow<'_, str>)> {
    use std::borrow::Cow;
    let (kind, title, username, origin) = match item {
        Item::Login { title, username, origin, .. } => (1, title.as_str(), username.as_str(), Cow::Borrowed(origin.as_str())),
        Item::SecureNote { title, .. } => (2, title.as_str(), "", Cow::Borrowed("")),
        Item::Card { title, .. } => (3, title.as_str(), "", Cow::Borrowed("")),
        Item::Identity { title, .. } => (4, title.as_str(), "", Cow::Borrowed("")),
        Item::Totp { title, account, issuer, .. } if totp => (5, title.as_str(), account.as_str(), Cow::Borrowed(issuer.as_str())),
        Item::Portable { entry } if portable => {
            let (user, host) = crate::portable_web_login::list_identity(entry);
            let kind = match crate::portable_local::category(entry) {
                "login"=>6,"note"=>7,"card"=>8,"identity"=>9,"ssh"=>10,"bank"=>11,
                "driver_license"=>12,"passport"=>13,_=>return Err(Error::Invalid),
            };
            (kind, entry.title.as_str(), user, Cow::Owned(host))
        }
        _ => (0, "", "", Cow::Borrowed("")),
    };
    if title.len() > 512 || username.len() > 1024 || origin.len() > 2048 {
        return Err(Error::Invalid);
    }
    Ok((kind, title, username, origin))
}
fn previews_inner(values:Vec<(Summary,&Item)>,offset:usize,totp:bool,history:Option<&crate::history::History>)->Result<Secret>{
    let portable=history.is_some();
    let files=history.map(|h|h.attachment_parents()).unwrap_or_default();
    let archived=history.map(|h|h.archived_ids()).unwrap_or_default();
    if offset > values.len() || values.len() > crate::history::LIMIT { return Err(Error::Invalid); }
    let total = values.len();
    let page = &values[offset..offset + (total - offset).min(PREVIEW_PAGE)];
    // Size exactly before writing any metadata. Zeroizing<Vec<u8>> wipes
    // its entire capacity and reallocations cannot wipe the old allocation.
    let mut capacity = 8usize;
    let mut rows = Vec::with_capacity(page.len());
    for (summary, item) in page {
        let (kind, title, username, origin) = preview_fields(item, totp, portable)?;
        let fields = [title, username, origin.as_ref()];
        capacity = capacity.checked_add(41 + 1 + 6).ok_or(Error::TooLarge)?;
        for field in fields {
            capacity = capacity.checked_add(field.len()).ok_or(Error::TooLarge)?;
        }
        rows.push((summary, *item, kind, title, username, origin));
    }
    let mut b = Zeroizing::new(Vec::with_capacity(capacity));
    b.extend_from_slice(&(total as u32).to_le_bytes());
    b.extend_from_slice(&(offset as u32).to_le_bytes());
    for (s, item, kind, title, username, origin) in rows {
        b.extend_from_slice(&s.item.id);
        b.extend_from_slice(&s.item.revision);
        let passkey=portable && !s.conflict && s.deleted.is_none() && matches!(item,Item::Portable{entry} if !entry.reprompt && entry.login.as_ref().is_some_and(|l|!l.passkeys.is_empty()));
        let password=portable && !s.conflict && s.deleted.is_none() && matches!(item,Item::Portable{entry} if !entry.reprompt &&
            entry.login.as_ref().is_some_and(|l|l.password.is_some()));
        let linked=portable && match item {
            Item::Login{totp,..}=>totp.is_some(),
            Item::Portable{entry}=>entry.login.as_ref().is_some_and(|l|l.totp.as_ref().is_some_and(|s|!s.is_empty())),
            _=>false,
        };
        let notes=portable && matches!(item,Item::Login{notes:Some(_),..});
        b.push(u8::from(s.deleted.is_some()) | (u8::from(s.conflict)<<1) |
            (u8::from(files.contains(&s.item.id))<<2) | (u8::from(archived.contains(&s.item.id))<<3) | (u8::from(linked)<<4) | (u8::from(password)<<5) | (u8::from(passkey)<<6) | (u8::from(notes)<<7));
        b.extend_from_slice(&s.deleted.unwrap_or(0).to_le_bytes());
        b.push(kind);
        for field in [title, username, origin.as_ref()] {
            b.extend_from_slice(&(field.len() as u16).to_le_bytes());
            b.extend_from_slice(field.as_bytes());
        }
    }
    debug_assert_eq!(b.len(), capacity);
    Ok(b)
}
pub fn receipt(r: Option<Receipt>) -> Secret {
    let mut b = Zeroizing::new(Vec::with_capacity(49));
    if let Some(r) = r {
        b.extend_from_slice(&r.request);
        b.extend_from_slice(&r.item.id);
        b.extend_from_slice(&r.item.revision);
        b.push(r.conflict as u8);
    }
    b
}
// The largest validated typed identity projection is 5760 UTF-8 bytes,
// at worst 6x JSON-escaped plus fixed keys. Avoid reallocating a secret buffer.
pub fn supplemental_copy(value:&impl serde::Serialize)->Result<Secret> {
    let mut b=Zeroizing::new(vec![0;36*1024]);
    let mut cursor=Cursor::new(&mut b[..]);
    serde_json::to_writer(&mut cursor,value).map_err(|_|Error::TooLarge)?;
    let n=cursor.position() as usize;b.truncate(n);Ok(b)
}

pub fn local_copy(item: &Item) -> Result<Secret> {
    if matches!(item, Item::Totp {..} | Item::Passkey {..} | Item::Ssh {..} | Item::Portable {..} | Item::Attachment {..} | Item::Archive {..}) {
        return Err(Error::Unavailable);
    }
    let mut b = Zeroizing::new(vec![0;MAX_REQUEST]);
    let mut cursor = Cursor::new(&mut b[..]);
    if let Item::Login{title,origin,username,password,notes,totp}=item {
        // Never include the authenticator seed in generic local reads.
        #[derive(serde::Serialize)]
        struct Login<'a>{
            title:&'a str, origin:&'a str, username:&'a str, password:&'a str,
            #[serde(skip_serializing_if="Option::is_none")]
            notes:Option<&'a str>, has_totp:bool,
        }
        #[derive(serde::Serialize)]
        struct Reply<'a>{login:Login<'a>}
        let login=Login{title,origin,username,password,notes:notes.as_deref(),has_totp:totp.is_some()};
        serde_json::to_writer(&mut cursor,&Reply{login}).map_err(|_|Error::TooLarge)?;
    }else{
        WireItem::serialize(item,&mut serde_json::Serializer::new(&mut cursor)).map_err(|_|Error::TooLarge)?;
    }
    let n = cursor.position() as usize;
    b.truncate(n);
    Ok(b)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn supplemental_frames_are_exact_and_reject_other_kind_or_durable_id() {
        let mut frame=vec![1;59];frame[..2].copy_from_slice(&[2,0]);
        frame[18..34].fill(2);frame[34..42].copy_from_slice(&(now()+10_000).to_le_bytes());frame[43..59].fill(0);
        frame[42]=22;frame.extend([3;32]);frame.extend([3,2]);
        assert!(matches!(Request::parse(&frame).unwrap().op,Op::SupplementalField(_,Kind::Card,Field::Number)));
        frame[92]=6;assert!(Request::parse(&frame).is_err()); // card with identity email
        frame[91]=4;assert!(matches!(Request::parse(&frame).unwrap().op,Op::SupplementalField(_,Kind::Identity,Field::Email)));
        frame[91]=1;assert!(Request::parse(&frame).is_err()); // generic login kind
        frame[91]=4;frame[43]=1;assert!(Request::parse(&frame).is_err());frame[43]=0;
        frame[59..75].fill(0);assert!(Request::parse(&frame).is_err());frame[59..75].fill(3);
        frame.push(0);assert!(Request::parse(&frame).is_err());frame.pop();
        frame[42]=23;frame.pop();assert!(matches!(Request::parse(&frame).unwrap().op,Op::SupplementalPreview(_,Kind::Identity)));
        frame.push(0);assert!(Request::parse(&frame).is_err());
        frame.truncate(59);frame[42]=24;frame[43..59].fill(8);
        let edit=br#"{"card":{"title":"Owned","holder":"","number":{"set":{"value":"00000001"}},"expiry_month":12,"expiry_year":2030,"cvv":"clear"}}"#;
        frame.extend_from_slice(edit);
        assert!(matches!(Request::parse(&frame).unwrap().op,Op::SupplementalEdit(None,_)));
        frame[43..59].fill(0);assert!(Request::parse(&frame).is_err());frame[43..59].fill(8);
        frame.push(b'x');assert!(Request::parse(&frame).is_err());frame.pop();
        frame.truncate(59);frame[42]=25;frame.extend([3;32]);frame.extend_from_slice(edit);
        assert!(matches!(Request::parse(&frame).unwrap().op,Op::SupplementalEdit(Some(_),_)));
        frame[59..75].fill(0);assert!(Request::parse(&frame).is_err());frame[59..75].fill(3);
        frame.truncate(91);frame.extend(br#"{"login":{"title":"Owned"}}"#);assert!(Request::parse(&frame).is_err());
    }
    #[test]
    fn preview_frames_are_bounded_and_never_serialize_secret_fields() {
        let login = Item::Login {notes:None,totp:None,title:"Human title".into(), username:"User name".into(),
            origin:"https://example.invalid".into(), password:"SYNTHETIC_SECRET".into()};
        let note = Item::SecureNote {title:"Note title".into(),body:"SYNTHETIC_BODY".into()};
        let card = Item::Card {title:"Card title".into(),holder:"SYNTHETIC_HOLDER".into(),
            number:"0000000000000000".into(), expiry_month:1,expiry_year:2030,cvv:"123".into()};
        let identity = Item::Identity {title:"Identity title".into(),name:"SYNTHETIC_NAME".into(),
            email:"SYNTHETIC_EMAIL".into(),phone:"SYNTHETIC_PHONE".into(),address:"SYNTHETIC_ADDRESS".into()};
        let totp = Item::Totp {title:"SYNTHETIC_TOTP_TITLE".into(),issuer:"Issuer".into(),
            account:"Account".into(),secret_base32:"JBSWY3DPEHPK3PXP".into(),algorithm:"SHA1".into(),digits:6,period:30};
        let summary = |n: u16| Summary { item: ItemRef { id: {
            let mut x = [1;16]; x[..2].copy_from_slice(&n.to_be_bytes()); x
        }, revision:[2;16]}, deleted:None, conflict:false };
        let mut values: Vec<_> = (0..128).map(|n| (summary(n), &login)).collect();
        for (i, item) in [&note,&card,&identity,&totp].into_iter().enumerate() {
            values.push((summary(128+i as u16),item));
        }
        let page = previews(values.clone(),0).unwrap();
        assert_eq!(&page[..8], &[132,0,0,0,0,0,0,0]);
        assert_eq!(page.capacity(), page.len());
        assert!(page.windows(11).any(|w| w == b"Human title"));
        assert!(!page.windows(16).any(|w| w == b"SYNTHETIC_SECRET"));
        let second = previews(values.clone(),128).unwrap();
        assert_eq!(&second[..8], &[132,0,0,0,128,0,0,0]);
        assert_eq!(second.capacity(), second.len());
        assert!(!second.windows(9).any(|w| w == b"SYNTHETIC"));
        assert!(!second.windows(16).any(|w| w == b"0000000000000000"));
        let typed = previews_with_totp(values.clone(),131,true).unwrap();
        assert_eq!(typed[49],5);
        assert_eq!(typed.capacity(), typed.len());
        assert!(typed.windows(20).any(|w|w==b"SYNTHETIC_TOTP_TITLE"));
        assert!(typed.windows(7).any(|w|w==b"Account"));
        assert!(typed.windows(6).any(|w|w==b"Issuer"));
        assert!(!typed.windows(16).any(|w|w==b"JBSWY3DPEHPK3PXP"));
        assert!(previews(values.clone(),133).is_err());
        assert_eq!(previews(values,132).unwrap().len(),8);
        let mut frame = vec![1;63];
        frame[..2].copy_from_slice(&[2,0]);
        frame[34..42].copy_from_slice(&(now()+10000).to_le_bytes());
        frame[42] = 13; frame[43..59].fill(0);
        frame[59..].copy_from_slice(&128u32.to_le_bytes());
        assert!(matches!(Request::parse(&frame).unwrap().op,Op::Preview(View::Live,128)));
        frame[42] = 14;
        assert!(matches!(Request::parse(&frame).unwrap().op,Op::Preview(View::Trash,128)));
        frame[59..].copy_from_slice(&12289u32.to_le_bytes());
        assert!(Request::parse(&frame).is_err());
    }
    #[test]
    fn preview_uses_exact_capacity_for_mixed_pages_and_field_limits() {
        let summary = |n: u16| Summary { item: ItemRef { id: {
            let mut x = [1; 16]; x[..2].copy_from_slice(&n.to_be_bytes()); x
        }, revision: [2; 16] }, deleted: Some(9), conflict: true };
        let login = Item::Login { notes: None, totp: None, title: "Human title".into(), username: "User name".into(),
            origin: "https://example.invalid".into(), password: "SYNTHETIC_SECRET".into() };
        let max = Item::Login { notes: None, totp: None, title: "x".repeat(512), username: "y".repeat(1024),
            origin: "z".repeat(2048), password: "SYNTHETIC_SECRET".into() };
        let invalid = Item::Login { notes: None, totp: None, title: "x".repeat(513), username: String::new(),
            origin: String::new(), password: "SYNTHETIC_SECRET".into() };
        for item in [&login, &max] {
            let values: Vec<_> = (0..132).map(|n| (summary(n), item)).collect();
            for offset in [0, 1, 127, 128, 131, 132] {
                let page = previews(values.clone(), offset).unwrap();
                let row = 48 + match item {
                    Item::Login { title, username, origin, .. } => title.len() + username.len() + origin.len(),
                    _ => unreachable!(),
                };
                assert_eq!(page.len(), 8 + (132 - offset).min(PREVIEW_PAGE) * row);
                assert_eq!(page.capacity(), page.len());
                assert_eq!(&page[..4], &(132u32).to_le_bytes());
                assert_eq!(&page[4..8], &(offset as u32).to_le_bytes());
                assert!(!page.windows(16).any(|w| w == b"SYNTHETIC_SECRET"));
                if offset < 132 {
                    assert_eq!(&page[8..24], &summary(offset as u16).item.id);
                    assert_eq!(&page[24..40], &[2;16]);
                    assert_eq!(page[40], 3);
                    assert_eq!(&page[41..49], &9u64.to_le_bytes());
                    assert_eq!(page[49], 1);
                }
            }
        }
        // An invalid later entry must not change the preceding valid page.
        let mut values: Vec<_> = (0..128).map(|n| (summary(n), &login)).collect();
        values.push((summary(128), &invalid));
        assert!(previews(values.clone(), 0).is_ok());
        assert!(matches!(previews(values.clone(), 1), Err(Error::Invalid)));
        assert!(matches!(previews(values.clone(), 128), Err(Error::Invalid)));
        assert_eq!(previews(values.clone(), 129).unwrap().capacity(), 8);
        assert!(matches!(previews(values, 130), Err(Error::Invalid)));
        assert!(matches!(previews(vec![(summary(0), &login); crate::history::LIMIT + 1], 0), Err(Error::Invalid)));
    }
    #[test]
    fn typed_totp_frames_and_generic_secret_gate() {
        let mut data = vec![1,6,30,0,0,0];
        for field in ["Fixture","Issuer","User","AAAAAAAAAAAAAAAA"] {
            data.extend_from_slice(&(field.len() as u16).to_le_bytes());
            data.extend_from_slice(field.as_bytes());
        }
        assert!(matches!(totp_item(&data).unwrap(),Item::Totp {digits:6,period:30,..}));
        for end in 0..data.len() { assert!(totp_item(&data[..end]).is_err()); }
        let mut extra = data.clone();
        extra.push(0);
        assert!(totp_item(&extra).is_err());
        let mut lower = data.clone();
        *lower.last_mut().unwrap() = b'a';
        assert!(totp_item(&lower).is_err());
        let mut frame = vec![1;59];
        frame[..2].copy_from_slice(&[2,0]);
        frame[34..42].copy_from_slice(&(now()+10000).to_le_bytes());
        frame[42] = 16;
        frame[43..59].fill(2);
        frame.extend_from_slice(&data);
        assert!(matches!(Request::parse(&frame).unwrap().op,Op::EditTotp(Change::Insert(_))));
        frame[43..59].fill(0);
        assert!(Request::parse(&frame).is_err());
        frame.truncate(59);
        frame[42] = 15;
        frame.extend_from_slice(&[3;32]);
        assert!(matches!(Request::parse(&frame).unwrap().op,Op::TotpCode(_)));
        assert!(matches!(local_copy(&totp_item(&data).unwrap()),Err(Error::Unavailable)));
    }

    #[test]
    fn native_login_setup_survives_unrelated_edits_without_exporting_the_seed() {
        let mut history = crate::history::History::new();
        let initial = item(br#"{"login":{"title":"Fixture","username":"user","origin":"","password":"sample","notes":"example","totp":"JBSWY3DPEHPK3PXP"}}"#).unwrap();
        let base=history.apply([1;16],Change::Insert(initial)).unwrap().item;
        let ordinary=item(br#"{"login":{"title":"New name","username":"user","origin":"","password":"sample"}}"#).unwrap();
        let latest=history.apply([2;16],Change::Replace(base,ordinary)).unwrap().item;
        let selected=history.current_head(latest,View::Live).unwrap();
        assert_eq!(crate::totp::current(selected).unwrap().0.len(),23);
        let output=local_copy(selected).unwrap();
        let decoded:serde_json::Value=serde_json::from_slice(&output).unwrap();
        assert!(decoded["login"]["has_totp"]==true && decoded["login"]["notes"]=="example");
        assert!(!decoded.to_string().contains("JBSWY"));
        assert_eq!(previews_portable(&history,View::Live,0).unwrap()[40],128|16);
        let removed=item(br#"{"login":{"title":"New name","username":"user","origin":"","password":"sample","notes":"","totp":""}}"#).unwrap();
        let latest=history.apply([3;16],Change::Replace(latest,removed)).unwrap().item;
        assert!(matches!(history.current_head(latest,View::Live),Some(Item::Login{notes:None,totp:None,..})));
        assert!(item(br#"{"login":{"title":"Bad","username":"u","origin":"","password":"sample","totp":"broken"}}"#).is_err());
    }

    #[test]
    fn password_slot_is_metadata_only_and_respects_reprompt() {
        for (reprompt, password, slot) in [(0,Some("secret-fixture"),32),(1,Some("secret-fixture"),0),(0,None,0)] {
            let input=serde_json::json!([{
                "id":"00112233-4455-6677-8899-aabbccddeeff", "type":1, "favorite":false,
                "name":"Example","reprompt":reprompt,
                "login":{"username":"test","password":password}
            }]);
            let plan=crate::portable_import::prepare_cli(&serde_json::to_vec(&input).unwrap(),[1;32]).unwrap();
            let mut h=crate::history::History::new();
            assert_eq!(h.import_portable(&plan).unwrap(),1);
            let rows=previews_portable(&h,crate::history::View::Live,0).unwrap();
            assert_eq!(rows[8+32]&32,slot);
            assert!(!rows.windows(14).any(|w|w==b"secret-fixture"));
        }
    }

    #[test]
    fn framing() {
        let mut b = vec![1;59];
        b[..2].copy_from_slice(&2u16.to_le_bytes());
        b[34..42].copy_from_slice(&(now()+10000).to_le_bytes());
        b[42]=3;
        b[43..59].fill(0);
        for end in 0..59 { assert!(Request::parse(&b[..end]).is_err()); }
        assert!(Request::parse(&b).is_ok());
        for opcode in 12..=255 {
            b[42]=opcode;
            if opcode==45 { assert!(matches!(Request::parse(&b).unwrap().op,Op::CleanDuplicates)); continue; }
            if opcode==43 { assert!(matches!(Request::parse(&b).unwrap().op,Op::Duplicates)); continue; }
            #[cfg(target_os="linux")]
            if opcode==52 { assert!(matches!(Request::parse(&b).unwrap().op,Op::SshIdentities)); continue; }
            #[cfg(target_os="linux")]
            if opcode==55 {
                let req=Request::parse(&b).unwrap();
                assert!(matches!(&req.op,Op::BootMaterial)&&req.op.boot_disclosure());
                continue;
            }
            assert!(Request::parse(&b).is_err());
        }
        #[cfg(target_os="linux")]
        {
            b[42]=55;
            let mut trailing=b.clone();
            trailing.push(0);
            assert!(Request::parse(&trailing).is_err());
            let mut durable=b.clone();
            durable[43]=1;
            assert!(Request::parse(&durable).is_err());
        }
        b[42]=4;
        b[34..42].fill(0);
        assert!(Request::parse(&b).is_err());
        assert!(Request::parse(&vec![0;MAX_REQUEST+1]).is_err());
    }
}

#[cfg(test)]
mod retired_opcode_tests {
    use super::*;
    #[test]
    fn retired_migration_opcode_rejects_even_a_previously_valid_frame() {
        let mut frame = vec![7;59];
        frame[..2].copy_from_slice(&2u16.to_le_bytes());
        frame[34..42].copy_from_slice(&(now()+10000).to_le_bytes());
        frame[42]=12;
        frame.extend_from_slice(b"\x01\0x/tmp/synthetic");
        // Formerly recognized persistent operation and an otherwise valid
        // nonpersistent envelope both fail before any worker is admitted.
        frame[43..59].fill(8);
        assert!(matches!(Request::parse(&frame),Err(Error::Invalid)));
        frame[43..59].fill(0);
        assert!(matches!(Request::parse(&frame),Err(Error::Invalid)));
    }
}
