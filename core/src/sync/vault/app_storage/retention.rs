//! Held app-store retirement algorithm. No caller until exact shared MySync
//! published-successor / in-flight lease proof and incarnation-bound private
//! manifest catalog have been integrated. No provider history is touched.
use super::*;

/// Authenticated full history supersession and exact owner-private unlink.
/// Caller must bind both heads to the SAME current reviewed scope, writer and
/// incarnation; the newer revision is durably published and ALL predecessor
/// transfer leases are terminal or explicitly retired/stale. New requests
/// cannot reopen the predecessor. A captured active FD alone is insufficient:
/// unlink changes inode ctime and correctly invalidates the provider's exact
/// source lease. No outstanding migration receipt may need the predecessor.
/// The guard must confirm those facts under current
/// generation without network/polling, and return an owner/lease guard retained
/// through unlink and directory fsync; a closure alone is not wire authority.
pub(crate) fn retire_covered_export<G>(
    vault: &Path,
    account: &str,
    writer: &str,
    session: &Session,
    engine: &Engine,
    predecessor: &OpaqueBody,
    successor: &OpaqueBody,
    proved: impl FnOnce() -> Result<G>,
) -> Result<()> {
    binding(account, writer)?;
    if predecessor == successor {
        return Err(Error::Invalid);
    }
    // open_export bounds length, validates identity, hashes exact FD; enforce
    // the limit before allocating even when manifest is supplied by caller.
    if !(1..=OWNED_BODY_LIMIT as u64).contains(&predecessor.len)
        || !(1..=OWNED_BODY_LIMIT as u64).contains(&successor.len)
    {
        return Err(Error::TooLarge);
    }
    let mut prior = Vec::with_capacity(predecessor.len as usize);
    let mut next = Vec::with_capacity(successor.len as usize);
    open_export(vault, account, writer, predecessor)?
        .take(predecessor.len + 1)
        .read_to_end(&mut prior)
        .map_err(|_| Error::Io)?;
    open_export(vault, account, writer, successor)?
        .take(successor.len + 1)
        .read_to_end(&mut next)
        .map_err(|_| Error::Io)?;
    predecessor.verify(&prior)?;
    successor.verify(&next)?;
    let (old_id, old_records, old_fields) = decode(session, account, writer, &prior)?;
    let (new_id, new_records, new_fields) = decode(session, account, writer, &next)?;
    if !old_fields
        || !new_fields
        || old_id != engine.id()
        || new_id != engine.id()
        || !new_records.contains_snapshot(&old_records)
        || !engine.history().contains_snapshot(&new_records)
    {
        return Err(Error::Conflict);
    }
    let old_path = export_path(vault, account, writer, predecessor)?;
    let new_path = export_path(vault, account, writer, successor)?;
    storage::retire_snapshot_pair(
        vault,
        &engine.snapshot(),
        &old_path,
        &prior,
        &new_path,
        &next,
        proved,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{history::Change, token, Item};
    #[test]
    fn only_covered_published_successor_and_terminal_leases_permit_retirement() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault");
        let account = "a".repeat(64);
        let writer = "b".repeat(64);
        let pass = b"synthetic storage retention";
        let key = key(&account, pass).unwrap();
        let mut engine = Engine::create(&path, pass, token().unwrap(), || Ok(())).unwrap();
        let item = engine
            .change(
                &path,
                token().unwrap(),
                Change::Insert(Item::SecureNote {
                    title: "fixture".into(),
                    body: "old".into(),
                }),
                || Ok(()),
            )
            .unwrap()
            .item;
        let (_, old_bytes, _) =
            prepare(&account, &key, &engine, &writer, None, &mut &[0u8; 4][..]).unwrap();
        let old = persist_export(&path, &account, &writer, &key, &engine, &old_bytes, || {
            Ok(())
        })
        .unwrap();
        let mut active = open_export(&path, &account, &writer, &old).unwrap();
        let lease_active = std::cell::Cell::new(true);
        let lease_meta = active.metadata().unwrap();
        engine
            .change(&path, token().unwrap(), Change::Delete(item), || Ok(()))
            .unwrap();
        let (_, new_bytes, _) =
            prepare(&account, &key, &engine, &writer, None, &mut &[0u8; 4][..]).unwrap();
        let new = persist_export(&path, &account, &writer, &key, &engine, &new_bytes, || {
            Ok(())
        })
        .unwrap();
        assert_eq!(
            retire_covered_export(&path, &account, &writer, &key, &engine, &old, &new, || {
                if lease_active.get() {
                    Err(Error::Canceled)
                } else {
                    Ok(())
                }
            }),
            Err(Error::Canceled)
        );
        assert!(open_export(&path, &account, &writer, &old).is_ok());
        // A captured but active old stream must finish before pathname
        // unlink. The still-retained inode has unchanged ctime and bytes.
        let mut captured = Vec::new();
        active.read_to_end(&mut captured).unwrap();
        assert_eq!(captured, old_bytes);
        let after = active.metadata().unwrap();
        assert_eq!(
            (after.ctime(), after.ctime_nsec()),
            (lease_meta.ctime(), lease_meta.ctime_nsec())
        );
        drop(active);
        lease_active.set(false);
        assert_eq!(
            retire_covered_export(&path, &account, &writer, &key, &engine, &new, &old, || Ok(
                ()
            )),
            Err(Error::Conflict)
        );
        assert!(open_export(&path, &account, &writer, &new).is_ok());
        let old_path = export_path(&path, &account, &writer, &old).unwrap();
        let new_path = export_path(&path, &account, &writer, &new).unwrap();
        let backup = dir.path().join("new-body-rename-fixture");
        // A noncooperating synthetic same-size replacement of the successor
        // after proof must not authorize unlink of the last exact old body.
        assert_eq!(
            retire_covered_export(&path, &account, &writer, &key, &engine, &old, &new, || {
                std::fs::rename(&new_path, &backup).unwrap();
                std::fs::write(&new_path, &new_bytes).unwrap();
                Ok(())
            }),
            Err(Error::Conflict)
        );
        std::fs::rename(&backup, &new_path).unwrap();
        assert!(open_export(&path, &account, &writer, &old).is_ok());
        let mut altered = old_bytes.clone();
        altered[80] ^= 1;
        // Same-size modification of the old descriptor after proof changes
        // its captured regular-file ctime/mtime and blocks destructive action.
        assert_eq!(
            retire_covered_export(&path, &account, &writer, &key, &engine, &old, &new, || {
                std::fs::write(&old_path, &altered).unwrap();
                Ok(())
            }),
            Err(Error::Conflict)
        );
        std::fs::write(&old_path, &old_bytes).unwrap();
        assert!(open_export(&path, &account, &writer, &old).is_ok());
        // Inject failure *after* unlink. An uncertain directory sync can never
        // be reported as confirmed retirement, even if name already vanished.
        storage::fail_next_directory_sync(old_path.clone());
        assert_eq!(
            retire_covered_export(&path, &account, &writer, &key, &engine, &old, &new, || {
                if lease_active.get() {
                    Err(Error::Canceled)
                } else {
                    Ok(())
                }
            }),
            Err(Error::Uncertain)
        );
        assert!(open_export(&path, &account, &writer, &old).is_err());
        assert!(open_export(&path, &account, &writer, &new).is_ok());
        drop((engine, key));
        let reopened = Engine::unlock(&path, pass, None).unwrap();
        assert_eq!(reopened.history().count(), 2);
    }
}
