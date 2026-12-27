use crate::{Secret, Error, Id, Item, Result, model::WireItem,
    history::{Change, ItemRef, Receipt, Summary, View}};
use std::{path::PathBuf, time::Instant, sync::OnceLock, io::Cursor};

use zeroize::Zeroizing;

pub const MAX_REQUEST: usize = 512 * 1024;
pub const MAX_REPLY: usize = MAX_REQUEST + 64;
const _: () = assert!(crate::history::LIMIT * 41 + 36 <= MAX_REPLY);
pub fn now() -> u64 {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    EPOCH.get_or_init(Instant::now).elapsed().as_millis() as u64
}

pub enum Op {
    Create(Secret), Unlock(Secret), List(View), Read(ItemRef), Preview(View, usize),
    Edit(Change), Receipt(Id), Backup(PathBuf), Migrate(Secret, PathBuf),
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
    if matches!(&value, Item::Totp {..}) { return Err(Error::Unavailable); }
    value.validate()?;
    Ok(value)
}

impl Request {
    pub fn parse(b: &[u8]) -> Result<Self> {
        if !(59..=MAX_REQUEST).contains(&b.len()) || b[..2] != [2,0] {
            return Err(Error::Invalid);
        }
        let deadline = u64::from_le_bytes(b[34..42].try_into().map_err(|_| Error::Invalid)?);
        if !(1..=120_000).contains(&deadline.saturating_sub(now())) {
            return Err(Error::Invalid);
        }
        let request = id(&b[2..18])?;
        let expected = id(&b[18..34])?;
        let durable: Id = b[43..59].try_into().map_err(|_| Error::Invalid)?;
        let persistent = matches!(b[42], 1 | 6..=9 | 12);
        if persistent != (durable != [0;16]) || durable == request {
            return Err(Error::Invalid);
        }
        let p = &b[59..];
        let op = match b[42] {
            1 | 2 if (1..=1024).contains(&p.len()) => {
                let pass = Zeroizing::new(p.to_vec());
                if b[42] == 1 { Op::Create(pass) } else { Op::Unlock(pass) }
            }
            3 if p.is_empty() => Op::List(View::Live),
            4 if p.is_empty() => Op::List(View::Trash),
            5 => Op::Read(reference(p)?),
            6 => Op::Edit(Change::Insert(item(p)?)),
            7 if p.len() > 32 => Op::Edit(Change::Replace(reference(&p[..32])?, item(&p[32..])?)),
            8 => Op::Edit(Change::Delete(reference(p)?)),
            9 => Op::Edit(Change::Restore(reference(p)?)),
            10 => Op::Receipt(id(p)?),
            11 => Op::Backup(path(p)?),
            12 if p.len() >= 4 => {
                let n = u16::from_le_bytes([p[0],p[1]]) as usize;
                if !(1..=1024).contains(&n) || p.len() <= n+2 { return Err(Error::Invalid); }
                let destination = path(&p[n+2..])?;
                Op::Migrate(Zeroizing::new(p[2..n+2].to_vec()), destination)
            }
            13 | 14 if p.len() == 4 => {
                let offset = u32::from_le_bytes(p.try_into().map_err(|_| Error::Invalid)?) as usize;
                if offset > crate::history::LIMIT { return Err(Error::Invalid); }
                Op::Preview(if b[42] == 13 { View::Live } else { View::Trash }, offset)
            }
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
    if offset > values.len() || values.len() > crate::history::LIMIT { return Err(Error::Invalid); }
    let mut b = Zeroizing::new(Vec::with_capacity(8 + (values.len() - offset).min(PREVIEW_PAGE) * PREVIEW_ROW_MAX));
    b.extend_from_slice(&(values.len() as u32).to_le_bytes());
    b.extend_from_slice(&(offset as u32).to_le_bytes());
    for (s, item) in values.into_iter().skip(offset).take(PREVIEW_PAGE) {
        b.extend_from_slice(&s.item.id);
        b.extend_from_slice(&s.item.revision);
        b.push((s.deleted.is_some() as u8) | ((s.conflict as u8) << 1));
        b.extend_from_slice(&s.deleted.unwrap_or(0).to_le_bytes());
        let (kind, title, username, origin): (u8, &str, &str, &str) = match item {
            Item::Login { title, username, origin, .. } => (1, title, username, origin),
            Item::SecureNote { title, .. } => (2, title, "", ""),
            Item::Card { title, .. } => (3, title, "", ""),
            Item::Identity { title, .. } => (4, title, "", ""),
            _ => (0, "", "", ""),
        };
        b.push(kind);
        for (field, limit) in [(title, 512), (username, 1024), (origin, 2048)] {
            if field.len() > limit { return Err(Error::Invalid); }
            b.extend_from_slice(&(field.len() as u16).to_le_bytes());
            b.extend_from_slice(field.as_bytes());
        }
    }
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
pub fn local_copy(item: &Item) -> Result<Secret> {
    if matches!(item, Item::Totp {..} | Item::Passkey {..} | Item::Ssh {..}) {
        return Err(Error::Unavailable);
    }
    let mut b = Zeroizing::new(vec![0;MAX_REQUEST]);
    let mut cursor = Cursor::new(&mut b[..]);
    WireItem::serialize(item, &mut serde_json::Serializer::new(&mut cursor))
        .map_err(|_| Error::TooLarge)?;
    let n = cursor.position() as usize;
    b.truncate(n);
    Ok(b)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn preview_frames_are_bounded_and_never_serialize_secret_fields() {
        let login = Item::Login {title:"Human title".into(), username:"User name".into(),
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
        assert!(page.windows(11).any(|w| w == b"Human title"));
        assert!(!page.windows(16).any(|w| w == b"SYNTHETIC_SECRET"));
        let second = previews(values.clone(),128).unwrap();
        assert_eq!(&second[..8], &[132,0,0,0,128,0,0,0]);
        assert!(!second.windows(9).any(|w| w == b"SYNTHETIC"));
        assert!(!second.windows(16).any(|w| w == b"0000000000000000"));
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
            assert!(Request::parse(&b).is_err());
        }
        b[42]=4;
        b[34..42].fill(0);
        assert!(Request::parse(&b).is_err());
        assert!(Request::parse(&vec![0;MAX_REQUEST+1]).is_err());
    }
}

#[cfg(test)]
mod migration_tests {
    use super::*;
    #[test]
    fn migration_frame_requires_exact_bounded_password_and_absolute_destination() {
        let mut frame = vec![7;59];
        frame[..2].copy_from_slice(&2u16.to_le_bytes());
        frame[34..42].copy_from_slice(&(now()+10000).to_le_bytes());
        frame[42]=12;
        frame[43..59].fill(8);
        for bad in [b"\0\0x/tmp/new".as_slice(), b"\x02\0x", b"\x01\0xrelative", b"\x01\0x/tmp/../new"] {
            frame.truncate(59);
            frame.extend_from_slice(bad);
            assert!(Request::parse(&frame).is_err());
        }
        frame.truncate(59);
        frame.extend_from_slice(b"\x01\0x/tmp/synthetic");
        assert!(matches!(Request::parse(&frame).unwrap().op,Op::Migrate(_, _)));
    }
}
