//! Compact exact native disclosure/current-generation proof. The actor keeps
//! one authenticated checkpoint base per opened generation and clones only
//! an Arc of it into delayed reply leases, never a full encrypted vault.
//! Ordinary secret copies recheck named descriptors and small exact metadata
//! under the original writer directory lock, retaining it through disclosure.
//! Local owner/actor generation and request checks remain mandatory.
use super::{
    journal::{CurrentTail, Journal, Stamp},
    *,
};
use crate::history::operation::indexed::IndexedHistory;
use std::sync::Arc;

fn dir_identity(f: &File) -> Result<(u64, u64)> {
    let m = f.metadata().map_err(|_| Error::Io)?;
    if !m.is_dir() {
        return Err(Error::Io);
    }
    Ok((m.dev(), m.ino()))
}
pub(crate) struct Base {
    vault: PathBuf,
    paths: Paths,
    directory: (u64, u64),
    raw: [u8; SIZE],
    checkpoint: File,
    stamp: Stamp,
}
impl Base {
    /// The one actual checkpoint read/decrypt per unlock (not per operation).
    /// Pointer and checkpoint names are proven under the same lock, then
    /// the caller replays the current journal and captures exact current tail.
    pub(crate) fn open(
        vault: &Path,
        session: &Session,
        raw: &[u8; SIZE],
    ) -> Result<(Arc<Self>, Identity, IndexedHistory)> {
        let (base, id, indexed, progress) = Self::open_progress(vault, session, raw)?;
        if !progress.is_empty() {
            return Err(Error::Authentication);
        }
        Ok((base, id, indexed))
    }
    pub(crate) fn open_progress(
        vault: &Path,
        session: &Session,
        raw: &[u8; SIZE],
    ) -> Result<(Arc<Self>, Identity, IndexedHistory, Frontier)> {
        let (base, id, history, progress, activation) = Self::open_state(vault, session, raw)?;
        if activation.is_some() {
            return Err(Error::Authentication);
        }
        Ok((base, id, history, progress))
    }
    pub(crate) fn open_state(
        vault: &Path,
        session: &Session,
        raw: &[u8; SIZE],
    ) -> Result<(
        Arc<Self>,
        Identity,
        IndexedHistory,
        Frontier,
        Option<checkpoint::Activation>,
    )> {
        let (base, id, history, progress, activation, binding) =
            Self::open_state_wrapped(vault, session, raw)?;
        if binding.is_some() && activation.is_none() {
            return Err(Error::Authentication);
        }
        Ok((base, id, history, progress, activation))
    }
    pub(crate) fn open_native_state(
        vault: &Path,
        session: &Session,
        raw: &[u8; SIZE],
    ) -> Result<(
        Arc<Self>,
        Identity,
        IndexedHistory,
        Frontier,
        Option<checkpoint::Activation>,
        Option<crate::history::operation::progress::Writer>,
    )> {
        let result = Self::open_state_wrapped(vault, session, raw)?;
        if !result.3.matches_binding(result.5) {
            return Err(Error::Authentication);
        }
        Ok(result)
    }
    fn open_state_wrapped(
        vault: &Path,
        session: &Session,
        raw: &[u8; SIZE],
    ) -> Result<(
        Arc<Self>,
        Identity,
        IndexedHistory,
        Frontier,
        Option<checkpoint::Activation>,
        Option<crate::history::operation::progress::Writer>,
    )> {
        let pointer = Pointer::decode(session, raw)?;
        let paths = Paths::new(vault, pointer.epoch)?;
        let dir = lock_directory(parent_dir(vault))?;
        exact(&paths.pointer, raw)?;
        let mut f = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(&paths.checkpoint)
            .map_err(|_| Error::Io)?;
        let stamp = Stamp::pair(&paths.checkpoint, &f)?;
        if f.metadata().map_err(|_| Error::Io)?.len() != pointer.checkpoint_len {
            return Err(Error::Conflict);
        }
        let mut body = Vec::new();
        (&mut f)
            .take(pointer.checkpoint_len + 1)
            .read_to_end(&mut body)
            .map_err(|_| Error::Io)?;
        if body.len() as u64 != pointer.checkpoint_len
            || <[u8; 32]>::from(Sha256::digest(&body)) != pointer.checkpoint_digest
            || Stamp::pair(&paths.checkpoint, &f)? != stamp
        {
            return Err(Error::Authentication);
        }
        let (identity, history, frontier, activation, binding) =
            checkpoint::open_native_wrapped(session, pointer.epoch, &body, Some(pointer.vault))?;
        if pointer.seq == 1 && activation.is_some_and(|m| m.active_digest != pointer.predecessor) {
            return Err(Error::Authentication);
        }
        let base = Arc::new(Self {
            vault: vault.into(),
            paths,
            directory: dir_identity(&dir)?,
            raw: *raw,
            checkpoint: f,
            stamp,
        });
        base.check_locked(&dir)?;
        Ok((base, identity, history, frontier, activation, binding))
    }
    /// Caller already holds original directory lock; this is also the
    /// checkpoint/selector half of the append/rotation native owner fence.
    pub(crate) fn check_locked(&self, dir: &File) -> Result<()> {
        if dir_identity(dir)? != self.directory {
            return Err(Error::Conflict);
        }
        exact(&self.paths.pointer, &self.raw)?;
        if Stamp::pair(&self.paths.checkpoint, &self.checkpoint)? != self.stamp {
            return Err(Error::Conflict);
        }
        Ok(())
    }
    /// Capture after successful authenticated replay/append. No body scan;
    /// if another writer advanced since commit, never make a stale receipt.
    pub(crate) fn snapshot(
        self: &Arc<Self>,
        journal: &mut Journal,
        auth: &JournalAuth,
    ) -> Result<Arc<Snapshot>> {
        let dir = lock_directory(parent_dir(&self.vault))?;
        self.check_locked(&dir)?;
        let tail = journal.current_tail_locked(auth, &self.paths.journal)?;
        tail.check_locked()?;
        Ok(Arc::new(Snapshot {
            base: self.clone(),
            tail,
        }))
    }
}
pub(crate) struct Snapshot {
    base: Arc<Base>,
    tail: CurrentTail,
}
impl Snapshot {
    /// Keeps exact original writer lock through use of the actor response.
    /// No credential material or key persists in this receipt.
    pub(crate) fn current(&self, vault: &Path) -> Result<File> {
        if self.base.vault != vault {
            return Err(Error::Conflict);
        }
        let dir = lock_directory(parent_dir(vault))?;
        self.base.check_locked(&dir)?;
        self.tail.check_locked()?;
        Ok(dir)
    }
    /// Explicit user backup only: one compact encrypted app artifact,
    /// not automatic sync or a provider snapshot. Retain source proof and
    /// nonblocking destination writer exclusion through publication.
    pub(crate) fn backup<G>(
        &self,
        dest: &Path,
        bytes: &[u8],
        owner: impl FnOnce() -> Result<G>,
    ) -> Result<()> {
        let source = self.current(&self.base.vault)?;
        let target = crate::storage::open_directory(parent_dir(dest))?;
        let locked;
        let directory = if dir_identity(&source)? == dir_identity(&target)? {
            &source
        } else {
            locked = crate::storage::try_lock(target)?;
            &locked
        };
        no_name(dest)?;
        let mut guard = None;
        publish(
            directory,
            dest,
            false,
            bytes,
            || {
                self.check_locked(&source)?;
                guard = Some(owner()?);
                Ok(())
            },
            File::sync_all,
        )?;
        exact(dest, bytes).map_err(|_| Error::Uncertain)?;
        self.check_locked(&source).map_err(|_| Error::Uncertain)?;
        drop(guard);
        Ok(())
    }
    /// Publish deterministic public-only inbox key once, or exact same
    /// bytes no-op. Original native current directory lock + actor owner
    /// retained through sidecar publish/fsync; no full vault rewrite.
    pub(crate) fn publish_deposit_key<G>(
        &self,
        bytes: &[u8],
        owner: impl FnOnce() -> Result<G>,
    ) -> Result<()> {
        const KEY_SIZE: usize = 8 + 16 + 1184;
        if bytes.len() != KEY_SIZE {
            return Err(Error::Invalid);
        }
        let dest = appended(&self.base.vault, ".deposit-key")?;
        let dir = self.current(&self.base.vault)?;
        let _owner = owner()?;
        let existing = match fs::symlink_metadata(&dest) {
            Ok(_) => {
                let mut file = OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
                    .open(&dest)
                    .map_err(|_| Error::Io)?;
                let stamp = Stamp::pair(&dest, &file)?;
                let mut old = Vec::new();
                (&mut file)
                    .take(KEY_SIZE as u64 + 1)
                    .read_to_end(&mut old)
                    .map_err(|_| Error::Io)?;
                if old.len() > KEY_SIZE || Stamp::pair(&dest, &file)? != stamp {
                    return Err(Error::Conflict);
                }
                if old == bytes {
                    return Ok(());
                }
                Some((file, stamp))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => return Err(Error::Io),
        };
        publish(
            &dir,
            &dest,
            existing.is_some(),
            bytes,
            || {
                self.check_locked(&dir)?;
                if let Some((file, stamp)) = &existing {
                    if Stamp::pair(&dest, file)? != *stamp {
                        return Err(Error::Conflict);
                    }
                } else {
                    no_name(&dest)?;
                }
                Ok(())
            },
            File::sync_all,
        )?;
        exact(&dest, bytes).map_err(|_| Error::Uncertain)?;
        self.check_locked(&dir).map_err(|_| Error::Uncertain)
    }
    /// Only caller with exact native durable receipt for this request may
    /// retire one accepted opaque encrypted inbox frame. Exact private
    /// same FD/name stamp before bounded byte compare and immediately
    /// before unlink, original native lock + actor through dir fsync.
    pub(crate) fn retire_deposit_frame<G>(
        &self,
        id: Id,
        bytes: &[u8],
        owner: impl FnOnce() -> Result<G>,
    ) -> Result<()> {
        if id == [0; 16] || bytes.is_empty() || bytes.len() > 65536 {
            return Err(Error::Invalid);
        }
        let dest = appended(
            &self.base.vault,
            &format!(".deposit-{}", data_encoding::HEXLOWER.encode(&id)),
        )?;
        let dir = self.current(&self.base.vault)?;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(&dest)
            .map_err(|_| Error::Missing)?;
        let stamp = Stamp::pair(&dest, &file)?;
        super::super::matching_reader(&file, bytes)?;
        if Stamp::pair(&dest, &file)? != stamp {
            return Err(Error::Conflict);
        }
        let _owner = owner()?;
        self.check_locked(&dir)?;
        if Stamp::pair(&dest, &file)? != stamp {
            return Err(Error::Conflict);
        }
        fs::remove_file(&dest).map_err(|_| Error::Uncertain)?;
        dir.sync_all().map_err(|_| Error::Uncertain)?;
        self.check_locked(&dir).map_err(|_| Error::Uncertain)
    }
    pub(crate) fn belongs_to(&self, path: &Path) -> bool {
        self.base.vault == path
    }
    pub(crate) fn pointer_digest(&self) -> [u8; 32] {
        Sha256::digest(self.base.raw).into()
    }
    pub(crate) fn tail(&self) -> journal::Tail {
        self.tail.tail()
    }
    pub(crate) fn check_locked(&self, dir: &File) -> Result<()> {
        self.base.check_locked(dir)?;
        self.tail.check_locked()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{history::Change, token, Item};
    #[test]
    fn exact_delayed_disclosure_rejects_append_checkpoint_mutation_and_rotation() {
        use std::os::unix::fs::FileExt;
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().join("vault");
        let session = Session::derive(b"synthetic disclosure", [1; 16]).unwrap();
        let mut h = History::new();
        h.apply(
            token().unwrap(),
            Change::Insert(Item::SecureNote {
                title: "fixture".into(),
                body: "synthetic".into(),
            }),
        )
        .unwrap();
        let identity = Identity {
            vault: token().unwrap(),
            created_by: token().unwrap(),
            migrated_by: None,
        };
        let epoch = [2; 32];
        let encrypted = checkpoint::seal_local(&session, epoch, identity, &h).unwrap();
        let (_, raw, paths) = publish_generation(
            &vault,
            &session,
            epoch,
            identity,
            &h,
            &encrypted,
            Previous::Fresh,
            || Ok(()),
            || Ok(()),
        )
        .unwrap();
        let auth = JournalAuth::new(&session, identity.vault, epoch).unwrap();
        let (base, reopened_id, indexed) = Base::open(&vault, &session, &raw).unwrap();
        assert_eq!(reopened_id, identity);
        assert!(indexed.history().identical(&h));
        let mut journal =
            Journal::open(&paths.journal, &auth, |_| panic!("empty"), || Ok(())).unwrap();
        let first = base.snapshot(&mut journal, &auth).unwrap();
        let lock = first.current(&vault).unwrap();
        assert_eq!(
            journal.append(&auth, b"fixture", || Ok(())),
            Err(Error::Busy)
        );
        drop(lock);
        journal
            .append_with_current(&auth, b"fixture", |lock| first.check_locked(lock))
            .unwrap();
        let second = base.snapshot(&mut journal, &auth).unwrap();
        assert_ne!(first.tail(), second.tail());
        assert!(matches!(first.current(&vault), Err(Error::Conflict)));
        drop(second.current(&vault).unwrap());
        let next = checkpoint::seal_local(&session, [3; 32], identity, &h).unwrap();
        let (_, next_raw, next_paths) = publish_generation_with_current(
            &vault,
            &session,
            [3; 32],
            identity,
            &h,
            &next,
            Previous::Current(&raw),
            || Ok(()),
            |lock| second.check_locked(lock),
        )
        .unwrap();
        assert!(second.current(&vault).is_err());
        // Retired pointer rejects before replay or any old-generation
        // anchor confirmation. Never repair old tail after rotation.
        let old_anchor = fs::read(&paths.anchor).unwrap();
        assert!(Journal::open_with_current(
            &paths.journal,
            &auth,
            |_| panic!("retired replay"),
            |lock| base.check_locked(lock),
            |_| -> Result<()> { panic!("retired owner") }
        )
        .is_err());
        assert_eq!(fs::read(&paths.anchor).unwrap(), old_anchor);

        let (next_base, _, _) = Base::open(&vault, &session, &next_raw).unwrap();
        let next_auth = JournalAuth::new(&session, identity.vault, [3; 32]).unwrap();
        let mut next_journal = Journal::open(
            &next_paths.journal,
            &next_auth,
            |_| panic!("empty"),
            || Ok(()),
        )
        .unwrap();
        let third = next_base.snapshot(&mut next_journal, &next_auth).unwrap();
        let f = OpenOptions::new()
            .write(true)
            .open(&next_paths.checkpoint)
            .unwrap();
        let mut altered = next[0];
        altered ^= 1;
        f.write_all_at(&[altered], 0).unwrap();
        assert!(third.current(&vault).is_err());
    }
}
