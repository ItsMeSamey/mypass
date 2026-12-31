// Archive is independent of item edits and reversible across trash/restore.
// Concurrent markers at the same sequence use a deterministic item ID tie break.
use super::{Error, History, Id, Item, ItemRef, Result, View};
use std::collections::{HashMap, HashSet};

impl History {
    pub(crate) fn archived_ids(&self) -> HashSet<Id> {
        let mut ids = HashSet::new();
        let mut latest = HashMap::new();
        for rev in &self.revisions {
            match &rev.record.item {
                Item::Portable { entry } if rev.parent.is_none() && entry.archived.is_some() => {
                    ids.insert(rev.record.id);
                }
                Item::Archive {
                    parent,
                    archived,
                    sequence,
                } => {
                    let marker = (*sequence, rev.record.id, *archived);
                    let best = latest.entry(*parent).or_insert(marker);
                    *best = marker.max(*best);
                }
                _ => {}
            }
        }
        for (id, (_, _, archived)) in latest {
            if archived {
                ids.insert(id);
            } else {
                ids.remove(&id);
            }
        }
        ids
    }

    pub(crate) fn archive_marker(&self, parent: ItemRef, archived: bool) -> Result<Item> {
        let item = self
            .current_head(parent, View::Live)
            .ok_or(Error::StaleItem)?;
        if item.hidden() {
            return Err(Error::Unavailable);
        }
        let previous = self
            .revisions
            .iter()
            .filter_map(|rev| match &rev.record.item {
                Item::Archive {
                    parent: id,
                    sequence,
                    ..
                } if *id == parent.id => Some(*sequence),
                _ => None,
            })
            .max()
            .unwrap_or(0);
        if previous >= super::LIMIT as u64 {
            return Err(Error::TooLarge);
        }
        Ok(Item::Archive {
            parent: parent.id,
            archived,
            sequence: previous + 1,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{engine::Engine, history::Change};

    #[test]
    fn imported_archive_and_note_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("vault");
        let mut e = Engine::create(&file, b"fixture", [1; 16], || Ok(())).unwrap();
        let source=br#"[{"id":"00112233-4455-6677-8899-aabbccddeeff","type":2,"name":"note","favorite":false,"secureNote":{"type":0},"archivedDate":"2025-01-01T00:00:00Z"},
            {"id":"10112233-4455-6677-8899-aabbccddeeff","type":2,"name":"note","favorite":false,"secureNote":{"type":0},"reprompt":1}]"#;
        let plan = crate::portable_import::prepare_cli(source, [7; 32]).unwrap();
        assert_eq!(e.import_portable(&file, &plan, || Ok(())).unwrap(), 2);
        let archived = e.history().archived_ids();
        assert_eq!(archived.len(), 1);
        for row in e.history().summaries(View::Live) {
            let result = e.attach(
                &file,
                [2; 16],
                row.item,
                "a.dat".into(),
                "AA==".into(),
                || Ok(()),
            );
            if archived.contains(&row.item.id) {
                assert_eq!(
                    e.history()
                        .attachment(row.item, result.unwrap().item)
                        .unwrap(),
                    "AA=="
                );
                let r = e
                    .archive(&file, [3; 16], row.item, false, || Ok(()))
                    .unwrap();
                assert!(e.history().reveal(r.item).is_err());
                assert_eq!(
                    e.change(&file, [4; 16], Change::Delete(r.item), || Ok(())),
                    Err(Error::Unavailable)
                );
            } else {
                assert_eq!(result, Err(Error::Unavailable));
            }
        }
        let e = Engine::unlock(&file, b"fixture", None).unwrap();
        assert!(e.history().archived_ids().is_empty());
        assert_eq!(e.history().summaries(View::Live).len(), 2);
    }

    #[test]
    fn concurrent_archive_markers_converge_then_newer_sequence_wins() {
        let mut a = History::new();
        let item = a
            .apply(
                [1; 16],
                Change::Insert(Item::Login {
                    notes: None, totp: None,
                    title: "title".into(),
                    username: "".into(),
                    origin: "".into(),
                    password: "fixture".into(),
                }),
            )
            .unwrap()
            .item;
        let mut b = a.clone();
        a.append_hidden([2; 16], a.archive_marker(item, true).unwrap())
            .unwrap();
        b.append_hidden([3; 16], b.archive_marker(item, false).unwrap())
            .unwrap();
        a.merge(&b).unwrap();
        b.merge(&a).unwrap();
        assert_eq!(a.archived_ids(), b.archived_ids());
        let next = !a.archived_ids().contains(&item.id);
        b.append_hidden([4; 16], b.archive_marker(item, next).unwrap())
            .unwrap();
        a.merge(&b).unwrap();
        assert_eq!(a.archived_ids().contains(&item.id), next);
        assert_eq!(a.summaries(View::Live).len(), 1);
    }
}
