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
    Create(Secret), Unlock(Secret), List(View), Read(ItemRef),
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
