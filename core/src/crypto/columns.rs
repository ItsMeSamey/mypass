//! Schema 3.2. The index authenticates field order and lengths. Each field
//! has its own AEAD tag. Per-file random nonce prefix + unique chunk number.
use super::*;
use serde_json::value::RawValue;
use std::collections::BTreeMap;

pub(super) const MAGIC: &[u8; 8] = b"MYPASS\x03\x02";
const HEAD: usize = 44;
const MAX_PARTS: usize = 512 * 1024;
type Object<'a> = BTreeMap<&'a str, &'a RawValue>;

fn object(raw: &RawValue) -> Result<Object<'_>> {
    serde_json::from_str(raw.get()).map_err(|_| Error::Invalid)
}

// Use raw spans so fields never pass through an unprotected Value tree.
fn split_item(root: &[u8], raw: &RawValue, spans: &mut Vec<(usize, usize, bool)>) -> Result<()> {
    for (key, value) in object(raw)? {
        if matches!(key, "entry" | "login" | "supplement") && value.get().starts_with('{') {
            split_item(root, value, spans)?;
        } else {
            let start = value.get().as_ptr() as usize - root.as_ptr() as usize;
            spans.push((
                start,
                start + value.get().len(),
                matches!(key, "title" | "name"),
            ));
        }
    }
    Ok(())
}

fn ranges(buf: &[u8]) -> Result<Vec<(usize, usize, bool)>> {
    let root: Object = serde_json::from_slice(buf).map_err(|_| Error::Invalid)?;
    let history = ["history", "records", "logins"]
        .iter()
        .find_map(|k| root.get(k))
        .ok_or(Error::Invalid)?;
    let h = object(history)?;
    let raw = h.get("revisions").ok_or(Error::Invalid)?;
    let rows: Vec<&RawValue> = serde_json::from_str(raw.get()).map_err(|_| Error::Invalid)?;
    let mut fields = Vec::new();
    for row in rows {
        let rev = object(row)?;
        let record = object(rev.get("record").ok_or(Error::Invalid)?)?;
        let item = object(record.get("item").ok_or(Error::Invalid)?)?;
        for value in item.values() {
            split_item(buf, value, &mut fields)?;
        }
        if fields.len() > MAX_PARTS {
            return Err(Error::TooLarge);
        }
    }
    fields.sort_unstable();
    Ok(fields)
}

fn nonce(head: &[u8], n: usize) -> XNonce {
    let mut out = XNonce::default();
    out[..16].copy_from_slice(&head[24..40]);
    out[16..].copy_from_slice(&(n as u64).to_le_bytes());
    out
}

impl Session {
    pub(crate) fn seal_fields(&self, buf: &mut [u8]) -> Result<Vec<u8>> {
        let fields = ranges(buf)?;
        let count = fields.len() + 1;
        let size = HEAD + TAG + count * (9 + TAG) + buf.len();
        if size > MAX_FILE {
            return Err(Error::TooLarge);
        }
        let mut head = Vec::with_capacity(size);
        head.extend_from_slice(MAGIC);
        head.extend_from_slice(&self.salt);
        head.extend_from_slice(&random::<16>()?);
        head.extend_from_slice(&(count as u32).to_le_bytes());
        let cipher = XChaCha20Poly1305::new((&*self.key).into());
        let mut index = Vec::with_capacity(count * 9);
        let mut data = Vec::with_capacity(size);
        let mut meta = Zeroizing::new(Vec::with_capacity(buf.len()));
        let mut pos = 0;
        let mut append = |i: usize, start: usize, title: bool, part: &mut [u8]| -> Result<()> {
            index.extend_from_slice(&(start as u32).to_le_bytes());
            index.extend_from_slice(&(part.len() as u32).to_le_bytes());
            index.push(title as u8);
            let tag = cipher
                .encrypt_in_place_detached(&nonce(&head, i + 1), &head, part)
                .map_err(|_| Error::Authentication)?;
            data.extend_from_slice(part);
            data.extend_from_slice(&tag);
            Ok(())
        };
        for (i, (start, end, title)) in fields.into_iter().enumerate() {
            meta.extend_from_slice(&buf[pos..start]);
            append(i, start, title, &mut buf[start..end])?;
            pos = end;
        }
        meta.extend_from_slice(&buf[pos..]);
        append(count - 1, 0, false, &mut meta)?;
        let tag = cipher
            .encrypt_in_place_detached(&nonce(&head, 0), &head, &mut index)
            .map_err(|_| Error::Authentication)?;
        head.extend_from_slice(&index);
        head.extend_from_slice(&tag);
        head.extend_from_slice(&data);
        Ok(head)
    }

    pub(super) fn open_fields(&self, buf: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if framed_salt(buf, MAGIC, MAX_FILE)? != self.salt {
            return Err(Error::Authentication);
        }
        let count = u32::from_le_bytes(buf[40..44].try_into().unwrap()) as usize;
        if !(1..=MAX_PARTS + 1).contains(&count) || buf.len() <= HEAD + TAG + count * (9 + TAG) {
            return Err(Error::Authentication);
        }
        let cipher = XChaCha20Poly1305::new((&*self.key).into());
        let head = &buf[..HEAD];
        let mut parts = &buf[HEAD..];
        let mut take = |n: usize, len: usize| -> Result<Zeroizing<Vec<u8>>> {
            if len > MAX_BODY || parts.len() < len + TAG {
                return Err(Error::Authentication);
            }
            let mut data = Zeroizing::new(parts[..len].to_vec());
            cipher
                .decrypt_in_place_detached(
                    &nonce(head, n),
                    head,
                    &mut data,
                    Tag::from_slice(&parts[len..len + TAG]),
                )
                .map_err(|_| Error::Authentication)?;
            parts = &parts[len + TAG..];
            Ok(data)
        };
        let index = take(0, count * 9)?;
        let len = buf.len() - HEAD - TAG - count * (9 + TAG);
        if len > MAX_BODY {
            return Err(Error::TooLarge);
        }
        let mut plain = Zeroizing::new(vec![0; len]);
        let mut gaps = Vec::with_capacity(count);
        let mut pos = 0;
        for (i, entry) in index.chunks_exact(9).enumerate() {
            let start = u32::from_le_bytes(entry[..4].try_into().unwrap()) as usize;
            let length = u32::from_le_bytes(entry[4..8].try_into().unwrap()) as usize;
            let chunk = take(i + 1, length)?;
            if i + 1 == count {
                gaps.push(pos..len);
                let mut rest = chunk.as_slice();
                for gap in gaps.iter().cloned() {
                    if rest.len() < gap.len() {
                        return Err(Error::Authentication);
                    }
                    let (prefix, suffix) = rest.split_at(gap.len());
                    plain[gap].copy_from_slice(prefix);
                    rest = suffix;
                }
                if !rest.is_empty() {
                    return Err(Error::Authentication);
                }
            } else {
                if start < pos || start > len || length > len - start {
                    return Err(Error::Authentication);
                }
                gaps.push(pos..start);
                pos = start + length;
                plain[start..pos].copy_from_slice(&chunk);
            }
        }
        if !parts.is_empty() {
            return Err(Error::Authentication);
        }
        Ok(plain)
    }
}

#[test]
fn field_order_and_truncation_are_authenticated() {
    let key = Session {
        salt: [3; 16],
        key: Zeroizing::new([7; 32]),
    };
    let doc=br#"{"history":{"revisions":[{"record":{"item":{"login":{"title":"example","username":"alice","password":"test!"}}}}]}}"#;
    let mut bytes = key.seal_fields(&mut doc.to_vec()).unwrap();
    assert_eq!(key.decrypt(&bytes).unwrap().as_slice(), doc);
    for i in 0..bytes.len() {
        bytes[i] ^= 1;
        assert!(key.decrypt(&bytes).is_err());
        bytes[i] ^= 1;
        assert!(key.decrypt(&bytes[..i]).is_err());
    }
}
