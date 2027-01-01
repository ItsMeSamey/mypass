//! A batch is one storage transaction. The first revision binds the durable
//! request to all ordered references, so even a prefix cannot replay the batch.
use super::{fresh, History, ItemRef, Receipt, Revision, LIMIT, ZERO};
use crate::{Error, Id, Result};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    time::{SystemTime, UNIX_EPOCH},
};

pub(super) fn batch_identity(
    request: Id,
    items: &[ItemRef],
    trash_count: usize,
) -> Result<(Id, HashSet<Id>)> {
    if request == ZERO || !(1..=4096).contains(&items.len()) || trash_count > items.len() {
        return Err(Error::Invalid);
    }
    let mut selected = HashSet::with_capacity(items.len());
    let mut hash = Sha256::new();
    if trash_count == items.len() {
        hash.update(b"MyPass/trash-batch/v1");
    } else {
        hash.update(b"MyPass/mixed-batch/v1");
        hash.update((trash_count as u32).to_le_bytes());
    }
    hash.update(request);
    for item in items {
        if item.id == ZERO || item.revision == ZERO || !selected.insert(item.id) {
            return Err(Error::Invalid);
        }
        hash.update(item.id);
        hash.update(item.revision);
    }
    let first: Id = hash.finalize()[..16].try_into().unwrap();
    Ok((first, selected))
}

impl History {
    pub(crate) fn trash_batch(
        &mut self,
        request: Id,
        items: &[ItemRef],
        created: Id,
        migrated: Option<Id>,
    ) -> Result<Receipt> {
        self.move_batch(request, items, items.len(), created, migrated)
    }

    // Trash the prefix and restore the suffix. All heads must still match.
    pub(crate) fn move_batch(
        &mut self,
        request: Id,
        items: &[ItemRef],
        trash_count: usize,
        created: Id,
        migrated: Option<Id>,
    ) -> Result<Receipt> {
        let (first, selected) = batch_identity(request, items, trash_count)?;
        let mut requests = HashSet::from([created, migrated.unwrap_or(ZERO)]);
        if !requests.insert(request) {
            return Err(Error::Conflict);
        }
        let mut revisions = HashSet::with_capacity(self.revisions.len() + items.len());
        let mut heads = HashMap::new();
        let mut counts = HashMap::new();
        for row in &self.revisions {
            if row.request == request {
                return if row.revision == first
                    && row.record.id == items[0].id
                    && row.parent == Some(items[0].revision)
                    && row.record.deleted.is_some() == (trash_count != 0)
                {
                    Ok(row.receipt())
                } else {
                    Err(Error::Conflict)
                };
            }
            requests.insert(row.request);
            revisions.insert(row.revision);
            if !selected.contains(&row.record.id) {
                continue;
            }
            let count = counts.entry(row.record.id).or_insert(0usize);
            for parent in row.parents() {
                if heads.remove(&parent).is_some() {
                    *count -= 1;
                }
            }
            heads.insert(row.revision, row);
            *count += 1;
        }
        if self.revisions.len() + items.len() > LIMIT {
            return Err(Error::TooLarge);
        }
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Clock)?
            .as_secs();
        let mut pending = Vec::with_capacity(items.len());
        for (n, item) in items.iter().enumerate() {
            let row = heads.get(&item.revision).ok_or(Error::StaleItem)?;
            if row.record.id != item.id
                || row.record.deleted.is_some() != (n >= trash_count)
                || counts.get(&item.id) != Some(&1)
            {
                return Err(Error::StaleItem);
            }
            if row.record.item.hidden() {
                return Err(Error::Unavailable);
            }
            let operation = if n == 0 { request } else { fresh()? };
            let revision = if n == 0 { first } else { fresh()? };
            if revision == ZERO
                || !revisions.insert(revision)
                || (n != 0 && !requests.insert(operation))
            {
                return Err(Error::Random);
            }
            let mut record = row.record.clone();
            record.deleted = (n < trash_count).then_some(time);
            pending.push(Revision {
                request: operation,
                revision,
                parent: Some(item.revision),
                also: vec![],
                conflict: false,
                record,
            });
        }
        let receipt = pending[0].receipt();
        let old = self.revisions.len();
        self.revisions.extend(pending);
        if let Err(e) = self.check_size() {
            self.revisions.truncate(old);
            return Err(e);
        }
        Ok(receipt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        engine::Engine,
        history::{Change, View},
        Item,
    };
    use std::cell::Cell;

    fn note() -> Item {
        Item::SecureNote {
            title: "synthetic".into(),
            body: String::new(),
        }
    }

    #[test]
    fn trash_batch_commits_once_or_not_at_all_and_replays_after_unlock() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("batch");
        let mut e = Engine::create(&path, b"fixture", [1; 16], || Ok(())).unwrap();
        let plan=crate::portable_import::prepare_cli(
            br#"[{"id":"00112233-4455-6677-8899-aabbccddeeff","type":2,"name":"protected","favorite":false,"reprompt":1,"secureNote":{"type":0}}]"#,
            [7;32]).unwrap();
        e.import_portable(&path, &plan, || Ok(())).unwrap();
        let mut items = vec![e.history().summaries(View::Live)[0].item];
        for n in 2..=10 {
            items.push(
                e.change(&path, [n; 16], Change::Insert(note()), || Ok(()))
                    .unwrap()
                    .item,
            );
        }
        let latest = e
            .change(
                &path,
                [11; 16],
                Change::Replace(items[9], note()),
                || Ok(()),
            )
            .unwrap()
            .item;
        let old = e.snapshot();
        let request = [12; 16];
        assert_eq!(
            e.trash_batch(&path, request, items.clone(), || panic!()),
            Err(Error::StaleItem)
        );
        assert_eq!(
            e.trash_batch(&path, request, vec![latest; 2], || panic!()),
            Err(Error::Invalid)
        );
        items[9] = latest;
        assert_eq!(
            e.trash_batch(&path, request, items.clone(), || Err(Error::Canceled)),
            Err(Error::Canceled)
        );
        assert_eq!(old.as_slice(), std::fs::read(&path).unwrap().as_slice());
        assert_eq!(e.history().summaries(View::Live).len(), 10);
        let calls = Cell::new(0);
        let receipt = e
            .trash_batch(&path, request, items.clone(), || {
                calls.set(calls.get() + 1);
                Ok(())
            })
            .unwrap();
        assert_eq!(calls.get(), 1);
        assert_eq!(receipt.request, request);
        assert_eq!(receipt.item.id, items[0].id);
        let committed = e.snapshot();
        let mut e = Engine::unlock(&path, b"fixture", None).unwrap();
        assert_eq!(e.receipt(&path, request).unwrap(), Some(receipt));
        assert_eq!(e.history().summaries(View::Trash).len(), 10);
        assert!(e.history().summaries(View::Live).is_empty());
        assert_eq!(
            e.trash_batch(&path, request, items.clone(), || Ok(())),
            Ok(receipt)
        );
        items.pop();
        assert_eq!(
            e.trash_batch(&path, request, items, || panic!()),
            Err(Error::Conflict)
        );
        assert_eq!(committed.as_slice(), e.snapshot().as_slice());
    }

    #[test]
    fn mixed_batch_checks_both_states_before_appending() {
        let mut h = History::new();
        let live = h.apply([1; 16], Change::Insert(note())).unwrap().item;
        let old = h.apply([2; 16], Change::Insert(note())).unwrap().item;
        let trashed = h.apply([3; 16], Change::Delete(old)).unwrap().item;
        let request = [4; 16];
        for invalid in [[live, old], [trashed, live]] {
            assert_eq!(
                h.move_batch(request, &invalid, 1, [9; 16], None),
                Err(Error::StaleItem)
            );
            assert_eq!(h.count(), 3);
        }
        let items = [live, trashed];
        let receipt = h.move_batch(request, &items, 1, [9; 16], None).unwrap();
        assert_eq!(h.summaries(View::Live)[0].item.id, trashed.id);
        assert_eq!(h.summaries(View::Trash)[0].item.id, live.id);
        assert_eq!(h.move_batch(request, &items, 1, [9; 16], None), Ok(receipt));
        assert_eq!(
            h.trash_batch(request, &items, [9; 16], None),
            Err(Error::Conflict)
        );
        assert_eq!(h.count(), 5);
        h.validate().unwrap();
    }

    #[test]
    fn cleanup_fences_stale_documents_and_reruns_without_writing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cleanup");
        let mut e = Engine::create(&path, b"fixture", [1; 16], || Ok(())).unwrap();
        for n in 2..=3 {
            let login = Item::Login {
                notes: None,
                totp: None,
                title: "fixture".into(),
                origin: "https://example.test".into(),
                username: "fixture".into(),
                password: "fixture".into(),
            };
            e.change(&path, [n; 16], Change::Insert(login), || Ok(()))
                .unwrap();
        }
        let mut stale = Engine::unlock(&path, b"fixture", None).unwrap();
        let old = e.snapshot();
        let request = [4; 16];
        assert_eq!(
            e.cleanup_duplicates(&path, request, || Err(Error::Canceled)),
            Err(Error::Canceled)
        );
        assert_eq!(e.snapshot(), old);
        assert_eq!(
            e.cleanup_duplicates(&path, request, || Ok(())),
            Ok((1, 0, 0, 1))
        );
        let saved = e.snapshot();
        assert_eq!(
            stale.cleanup_duplicates(&path, [5; 16], || panic!()),
            Err(Error::Conflict)
        );
        assert_eq!(stale.snapshot(), old);
        let mut reopened = Engine::unlock(&path, b"fixture", None).unwrap();
        assert_eq!(reopened.history().summaries(View::Live).len(), 1);
        assert_eq!(reopened.history().summaries(View::Trash).len(), 1);
        let counts = reopened
            .cleanup_duplicates(&path, request, || Ok(()))
            .unwrap();
        assert_eq!((counts.0, counts.1), (0, 0));
        assert_eq!(reopened.snapshot(), saved);
    }

    #[test]
    fn trash_batch_rejects_conflicts_and_hidden_records() {
        let mut h = History::new();
        let root = h.apply([1; 16], Change::Insert(note())).unwrap().item;
        let marker = h
            .append_hidden([2; 16], h.archive_marker(root, true).unwrap())
            .unwrap()
            .item;
        assert_eq!(
            h.trash_batch([5; 16], &[marker], [9; 16], None),
            Err(Error::Unavailable)
        );
        let left = h
            .apply([3; 16], Change::Replace(root, note()))
            .unwrap()
            .item;
        h.apply([4; 16], Change::Replace(root, note())).unwrap();
        assert_eq!(
            h.trash_batch([5; 16], &[left], [9; 16], None),
            Err(Error::StaleItem)
        );
        assert!(h.summaries(View::Trash).is_empty());
    }
}
