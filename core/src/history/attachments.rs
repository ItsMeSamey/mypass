//! Attachment records are immutable. Their note's current head controls access.
use super::{Change, History, ItemRef, Receipt, View};
use crate::{Error, Id, Item, Result, Secret};
use data_encoding::{BASE64, HEXLOWER};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const MAX_BYTES: usize = 1024 * 1024;

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub(crate) struct Upload {
    pub name: String,
    pub data: String,
}

#[derive(Serialize)]
pub(crate) struct Metadata<'a> {
    id: String,
    name: &'a str,
    size: usize,
}

pub(crate) fn decode(content: &str) -> Result<Secret> {
    if content.len() > BASE64.encode_len(MAX_BYTES) {
        return Err(Error::TooLarge);
    }
    let len = BASE64
        .decode_len(content.len())
        .map_err(|_| Error::Invalid)?;
    let mut raw = Zeroizing::new(vec![0; len]);
    let n = BASE64
        .decode_mut(content.as_bytes(), &mut raw)
        .map_err(|_| Error::Invalid)?;
    if n > MAX_BYTES {
        return Err(Error::TooLarge);
    }
    raw.truncate(n);
    Ok(raw)
}

pub(crate) fn validate(parent: Id, name: &str, content: &str) -> Result<()> {
    if parent == [0; 16]
        || name.len() > 255
        || matches!(name.trim(), "" | "." | "..")
        || name.contains(['/', '\\'])
        || name.chars().any(char::is_control)
    {
        return Err(Error::Invalid);
    }
    decode(content).map(drop)
}

pub(super) fn is_note(item: &Item) -> bool {
    match item {
        Item::SecureNote { .. } => true,
        Item::Portable { entry } => {
            !entry.reprompt && crate::portable_local::category(entry) == "note"
        }
        _ => false,
    }
}

impl History {
    pub(crate) fn attachment_parents(&self) -> std::collections::HashSet<Id> {
        let ids = self
            .revisions
            .iter()
            .filter_map(|r| match &r.record.item {
                Item::Attachment { parent, .. } => Some(*parent),
                _ => None,
            })
            .collect::<std::collections::HashSet<_>>();
        if ids.is_empty() {
            return ids;
        }
        self.preview_heads(View::Live)
            .into_iter()
            .filter_map(|(s, item)| {
                (!s.conflict && is_note(item) && ids.contains(&s.item.id)).then_some(s.item.id)
            })
            .collect()
    }

    pub(crate) fn require_note(&self, parent: ItemRef) -> Result<()> {
        let item = self
            .current_head(parent, View::Live)
            .ok_or(Error::StaleItem)?;
        if is_note(item) {
            Ok(())
        } else {
            Err(Error::Unavailable)
        }
    }

    pub(crate) fn append_hidden(&mut self, request: Id, item: Item) -> Result<Receipt> {
        if !item.hidden() {
            return Err(Error::Invalid);
        }
        self.apply_inner(request, Change::Insert(item), true)
    }

    pub(crate) fn attachments(&self, parent: ItemRef) -> Result<Vec<Metadata<'_>>> {
        self.require_note(parent)?;
        let mut out = Vec::new();
        for r in &self.revisions {
            if let Item::Attachment {
                parent: owner,
                name,
                content,
            } = &r.record.item
            {
                if *owner != parent.id {
                    continue;
                }
                let item = r.reference();
                // Content passed canonical Base64 validation at write and on load.
                out.push(Metadata {
                    id: HEXLOWER.encode(&[item.id, item.revision].concat()),
                    name,
                    size: content.len() / 4 * 3
                        - content.bytes().rev().take_while(|&b| b == b'=').count(),
                });
            }
        }
        out.sort_unstable_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }

    pub(crate) fn attachment(&self, parent: ItemRef, item: ItemRef) -> Result<&str> {
        self.require_note(parent)?;
        match &self.find(item)?.record.item {
            Item::Attachment {
                parent: owner,
                content,
                ..
            } if *owner == parent.id => Ok(content),
            _ => Err(Error::Missing),
        }
    }
}

pub(crate) fn list(history: &History, parent: ItemRef) -> Result<Secret> {
    let rows = history.attachments(parent)?;
    let len = super::serialized_size(&rows)?;
    if len > crate::wire::MAX_REQUEST {
        return Err(Error::TooLarge);
    }
    let mut out = Zeroizing::new(Vec::with_capacity(len));
    serde_json::to_writer(&mut *out, &rows).map_err(|_| Error::Invalid)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        engine::Engine,
        wire::{Op, Request},
    };
    fn note() -> Item {
        Item::SecureNote {
            title: "Fixture".into(),
            body: "Synthetic".into(),
        }
    }

    #[test]
    fn attachment_input_bounds_and_wire() {
        for name in ["", "../a", "\\file", ".", "..", "a\n", "   "] {
            assert_eq!(validate([1; 16], name, ""), Err(Error::Invalid));
        }
        assert!(validate([1; 16], "empty", "").is_ok());
        assert_eq!(decode("YQ"), Err(Error::Invalid));
        assert_eq!(decode("YR=="), Err(Error::Invalid));
        assert_eq!(
            decode(&BASE64.encode(&vec![0; MAX_BYTES + 1])),
            Err(Error::TooLarge)
        );
        assert_eq!(
            decode(&BASE64.encode(&vec![0; MAX_BYTES])).unwrap().len(),
            MAX_BYTES
        );
        let mut packet = vec![0; 59];
        packet[0] = 2;
        packet[2] = 1;
        packet[18] = 2;
        packet[34..42].copy_from_slice(&(crate::wire::now() + 5000).to_le_bytes());
        packet[42] = 39;
        packet.extend_from_slice(&[3; 32]);
        assert!(matches!(
            Request::parse(&packet).unwrap().op,
            Op::Attachments(_)
        ));
        packet[42] = 40;
        packet.extend_from_slice(br#"{"name":"test","data":"YQ=="}"#);
        assert!(Request::parse(&packet).is_err());
        packet[43] = 4;
        assert!(matches!(
            Request::parse(&packet).unwrap().op,
            Op::Attach(..)
        ));
        packet[42] = 41;
        packet[43] = 0;
        packet.truncate(91);
        packet.extend_from_slice(&[4; 32]);
        assert!(matches!(
            Request::parse(&packet).unwrap().op,
            Op::ReadAttachment(..)
        ));
    }

    #[test]
    fn attachment_access_tracks_note_head_and_survives_merge() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("vault");
        let mut e = Engine::create(&file, b"fixture", [1; 16], || Ok(())).unwrap();
        let parent = e
            .change(&file, [2; 16], Change::Insert(note()), || Ok(()))
            .unwrap()
            .item;
        let other = e
            .change(&file, [3; 16], Change::Insert(note()), || Ok(()))
            .unwrap()
            .item;
        let mut peer = e.history().clone();
        let content = BASE64.encode(b"fixture private data");
        let receipt = e
            .attach(
                &file,
                [4; 16],
                parent,
                "test.bin".into(),
                content.clone(),
                || Ok(()),
            )
            .unwrap();
        let child = receipt.item;
        let bytes = std::fs::read(&file).unwrap();
        assert!(!bytes
            .windows(content.len())
            .any(|w| w == content.as_bytes()));
        let e = Engine::unlock(&file, b"fixture", Some(e.id())).unwrap();
        peer.merge(e.history()).unwrap();
        assert_eq!(peer.receipt([4; 16]), Some(receipt));
        assert_eq!(peer.summaries(View::Live).len(), 2);
        assert!(peer.reveal(child).is_err());
        assert_eq!(
            peer.apply([5; 16], Change::Delete(child)),
            Err(Error::Unavailable)
        );
        assert_eq!(peer.attachment(other, child), Err(Error::Missing));
        assert_eq!(peer.attachment(parent, child).unwrap(), content);
        assert!(peer.attachment_parents().contains(&parent.id));
        let rows: serde_json::Value =
            serde_json::from_slice(&list(&peer, parent).unwrap()).unwrap();
        assert_eq!(rows[0]["size"], 20);
        assert_eq!(rows[0]["name"], "test.bin");
        assert_eq!(rows[0]["id"].as_str().unwrap().len(), 64);
        let newer = peer
            .apply([6; 16], Change::Replace(parent, note()))
            .unwrap()
            .item;
        assert_eq!(peer.attachment(parent, child), Err(Error::StaleItem));
        let trash = peer.apply([7; 16], Change::Delete(newer)).unwrap().item;
        assert!(peer.attachment_parents().is_empty());
        assert_eq!(peer.attachment(trash, child), Err(Error::StaleItem));
        let restored = peer.apply([8; 16], Change::Restore(trash)).unwrap().item;
        assert_eq!(peer.attachment(restored, child).unwrap(), content);
        peer.apply([9; 16], Change::Replace(parent, note()))
            .unwrap();
        assert_eq!(peer.attachment(restored, child), Err(Error::StaleItem));
        assert!(peer.attachment_parents().is_empty());
    }
}
