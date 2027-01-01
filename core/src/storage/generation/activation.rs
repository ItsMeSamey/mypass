//! One-time app-owned shadow cutover. Expensive candidate encryption and
//! full semantic reopen run before final short selector lock. Stage exact
//! canonical generation files + old opaque archive. No provider publication
//! before canonical activation, no deletion of historical source data.
use super::journal::Stamp;
use super::*;
use std::{cell::Cell, sync::Arc};

struct StagedFile {
    path: PathBuf,
    file: File,
    stamp: Stamp,
}
impl StagedFile {
    fn capture(path: &Path, bytes: &[u8]) -> Result<Self> {
        Self::capture_checked(path, bytes, || Ok(()))
    }
    fn capture_checked(
        path: &Path,
        bytes: &[u8],
        after_compare: impl FnOnce() -> Result<()>,
    ) -> Result<Self> {
        // Capture one exact private named FD identity BEFORE comparison.
        // Never bless a later stamp sampled after same-size mutation.
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(path)
            .map_err(|_| Error::Io)?;
        let stamp = Stamp::pair(path, &file)?;
        if file.metadata().map_err(|_| Error::Io)?.len() != bytes.len() as u64 {
            return Err(Error::Conflict);
        }
        super::super::matching_reader(&file, bytes)?;
        after_compare()?;
        if Stamp::pair(path, &file)? != stamp {
            return Err(Error::Conflict);
        }
        Ok(Self {
            path: path.into(),
            file,
            stamp,
        })
    }
    fn current(&self) -> Result<()> {
        if Stamp::pair(&self.path, &self.file)? != self.stamp {
            return Err(Error::Conflict);
        }
        Ok(())
    }
}
/// Exact immutable old archive descriptor, read only by native app for
/// authenticated migration retirement proof. Never a provider source.
pub(crate) struct RetainedArchive(StagedFile);
impl RetainedArchive {
    pub(crate) fn open(vault: &Path, digest: [u8; 32]) -> Result<(Self, Vec<u8>)> {
        let path = legacy_archive_path(vault, digest)?;
        let bytes = super::super::read(&path, crate::crypto::MAX_FILE)?;
        if <[u8; 32]>::from(Sha256::digest(&bytes)) != digest {
            return Err(Error::Authentication);
        }
        Ok((Self(StagedFile::capture(&path, &bytes)?), bytes))
    }
    pub(crate) fn current(&self) -> Result<()> {
        self.0.current()
    }
}
pub(crate) struct Stage {
    paths: Paths,
    pointer: Pointer,
    raw: [u8; SIZE],
    old: Arc<Vec<u8>>,
    shadow: Arc<current::Snapshot>,
    activation: checkpoint::Activation,
    directory: (u64, u64),
    archive: StagedFile,
    checkpoint: StagedFile,
    journal: StagedFile,
    anchor: StagedFile,
    attempted: Cell<bool>,
    locator: StagedFile,
    locator_attempted: [u8; READY_SIZE],
}
const READY_MAGIC: &[u8; 8] = b"MPSL\x01\0\0\0";
const READY_END: usize = 41 + checkpoint::ACTIVATION_SIZE;
const READY_SIZE: usize = READY_END + 32;
fn locator_path(vault: &Path) -> Result<PathBuf> {
    appended(vault, ".migration-ready")
}
fn locator_bytes(
    session: &Session,
    vault: Id,
    epoch: [u8; 32],
    activation: checkpoint::Activation,
    attempted: bool,
) -> Result<[u8; READY_SIZE]> {
    let mut raw = [0u8; READY_SIZE];
    raw[..8].copy_from_slice(READY_MAGIC);
    raw[8..40].copy_from_slice(&epoch);
    raw[40] = u8::from(attempted);
    raw[41..READY_END].copy_from_slice(&activation.encode()?);
    let auth = JournalAuth::new(session, vault, epoch)?;
    let tag = auth.sign(&raw[..READY_END]);
    raw[READY_END..].copy_from_slice(&tag);
    Ok(raw)
}
fn open_locator(
    session: &Session,
    vault: Id,
    raw: &[u8],
) -> Result<([u8; 32], checkpoint::Activation, bool)> {
    if raw.len() != READY_SIZE || !raw.starts_with(READY_MAGIC) || raw[40] > 1 {
        return Err(Error::Authentication);
    }
    let epoch = raw[8..40].try_into().unwrap();
    JournalAuth::new(session, vault, epoch)?.verify(&raw[..READY_END], &raw[READY_END..])?;
    Ok((
        epoch,
        checkpoint::Activation::decode(&raw[41..READY_END])?,
        raw[40] == 1,
    ))
}
fn exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(Error::Io),
    }
}
fn identity(directory: &File) -> Result<(u64, u64)> {
    let meta = directory.metadata().map_err(|_| Error::Io)?;
    if !meta.is_dir() {
        return Err(Error::Io);
    }
    Ok((meta.dev(), meta.ino()))
}
fn check_shadow(
    vault: &Path,
    shadow: &current::Snapshot,
    activation: checkpoint::Activation,
    directory: &File,
) -> Result<()> {
    let path = appended(vault, ".migration-shadow")?;
    let tail = shadow.tail();
    if !shadow.belongs_to(&path)
        || shadow.pointer_digest() != activation.shadow_pointer
        || tail.chain != activation.shadow_chain
        || tail.next != activation.shadow_next
        || tail.offset != activation.shadow_offset
    {
        return Err(Error::Authentication);
    }
    shadow.check_locked(directory)
}
/// Recover a stale PREPARED locator after actual app restart, never an
/// attempted or uncertain selector. Current latest legacy remains writable.
/// Reconstruct exact old candidate from authenticated archive+raw shadow
/// before discarding any previously staged checkpoint. Unknown/malformed
/// names hold; partially staged missing files are allowed and locator
/// removed last only after exact current owner and directory fsync.
pub(crate) fn recover_stale_ready<G>(
    vault: &Path,
    session: &Session,
    id: Identity,
    latest: &[u8],
    shadow: Arc<current::Snapshot>,
    frozen_scope: ([u8; 32], [u8; 32], [u8; 32], [u8; 32]),
    reconstruct: impl FnOnce(&[u8]) -> Result<History>,
    owner: impl FnOnce() -> Result<G>,
) -> Result<bool> {
    let location = locator_path(vault)?;
    if !exists(&location)? {
        return Ok(false);
    }
    let ready = super::super::read(&location, READY_SIZE)?;
    let (epoch, activation, attempted) = open_locator(session, id.vault, &ready)?;
    if attempted {
        return Err(Error::Uncertain);
    }
    if frozen_scope
        != (
            activation.account,
            activation.incarnation,
            activation.writer,
            activation.coverage,
        )
    {
        return Err(Error::Authentication);
    }
    let latest_digest = <[u8; 32]>::from(Sha256::digest(latest));
    if latest_digest == activation.active_digest {
        // Same exact active snapshot: normal candidate prepare resumes
        // the same deterministic stage without rewriting it.
        return Ok(false);
    }
    let paths = Paths::new(vault, epoch)?;
    let archive_path = legacy_archive_path(vault, activation.active_digest)?;
    let archive = if exists(&archive_path)? {
        let bytes = super::super::read(&archive_path, crate::crypto::MAX_FILE)?;
        if <[u8; 32]>::from(Sha256::digest(&bytes)) != activation.active_digest {
            return Err(Error::Authentication);
        }
        Some(bytes)
    } else {
        None
    };
    let checkpoint_body = if exists(&paths.checkpoint)? {
        Some(super::super::read(&paths.checkpoint, MAX_BODY + 120)?)
    } else {
        None
    };
    let journal_exists = exists(&paths.journal)?;
    let anchor_exists = exists(&paths.anchor)?;
    if archive.is_none() && (checkpoint_body.is_some() || journal_exists || anchor_exists) {
        return Err(Error::Conflict);
    }
    if let Some(bytes) = &archive {
        let expected = reconstruct(bytes)?;
        if let Some(body) = &checkpoint_body {
            let (found, history, frontier, marker) =
                checkpoint::open_local_state(session, epoch, body, Some(id.vault))?;
            if found != id
                || marker != Some(activation)
                || !frontier.is_empty()
                || !history.history().identical(&expected)
            {
                return Err(Error::Authentication);
            }
        }
    }
    let auth = JournalAuth::new(session, id.vault, epoch)?;
    let anchor_bytes = journal::anchor_bytes(&auth, Tail::genesis(&auth));
    let directory = lock_directory(parent_dir(vault))?;
    let active = StagedFile::capture(vault, latest)?;
    let locator = StagedFile::capture(&location, &ready)?;
    let archive = if let Some(bytes) = &archive {
        Some(StagedFile::capture(&archive_path, bytes)?)
    } else {
        no_name(&archive_path)?;
        None
    };
    let checkpoint = if let Some(bytes) = &checkpoint_body {
        Some(StagedFile::capture(&paths.checkpoint, bytes)?)
    } else {
        no_name(&paths.checkpoint)?;
        None
    };
    let journal = if journal_exists {
        Some(StagedFile::capture(&paths.journal, &[])?)
    } else {
        no_name(&paths.journal)?;
        None
    };
    let anchor = if anchor_exists {
        Some(StagedFile::capture(&paths.anchor, &anchor_bytes)?)
    } else {
        no_name(&paths.anchor)?;
        None
    };
    let check = || {
        active.current()?;
        locator.current()?;
        check_shadow(vault, &shadow, activation, &directory)?;
        if let Some(file) = &archive {
            file.current()?;
        } else {
            no_name(&archive_path)?;
        }
        Ok(())
    };
    check()?;
    let _owner = owner()?;
    for item in [&checkpoint, &journal, &anchor].into_iter().flatten() {
        check().map_err(|_| Error::Uncertain)?;
        item.current().map_err(|_| Error::Uncertain)?;
        fs::remove_file(&item.path).map_err(|_| Error::Uncertain)?;
    }
    directory.sync_all().map_err(|_| Error::Uncertain)?;
    check().map_err(|_| Error::Uncertain)?;
    // Nothing else can have appeared at canonical candidate names while
    // the same original writer lock is held.
    for path in [&paths.checkpoint, &paths.journal, &paths.anchor] {
        no_name(path).map_err(|_| Error::Uncertain)?;
    }
    fs::remove_file(&location).map_err(|_| Error::Uncertain)?;
    directory.sync_all().map_err(|_| Error::Uncertain)?;
    active.current().map_err(|_| Error::Uncertain)?;
    check_shadow(vault, &shadow, activation, &directory).map_err(|_| Error::Uncertain)?;
    if let Some(file) = &archive {
        file.current().map_err(|_| Error::Uncertain)?;
    }
    Ok(true)
}
impl Stage {
    pub(crate) fn prepare<G>(
        vault: &Path,
        session: &Session,
        epoch: [u8; 32],
        id: Identity,
        expected: &History,
        activation: checkpoint::Activation,
        old: Arc<Vec<u8>>,
        owner: impl FnOnce() -> Result<G>,
        shadow: Arc<current::Snapshot>,
    ) -> Result<Self> {
        if activation.active_digest != <[u8; 32]>::from(Sha256::digest(old.as_slice())) {
            return Err(Error::Authentication);
        }
        // No active writer fence during encrypt/reopen/semantic verification.
        let frontier = Frontier::default();
        let paths = Paths::new(vault, epoch)?;
        let locator_path = locator_path(vault)?;
        let ready = locator_bytes(session, id.vault, epoch, activation, false)?;
        let attempted = locator_bytes(session, id.vault, epoch, activation, true)?;
        let resuming = exists(&locator_path)?;
        if resuming {
            let raw = super::super::read(&locator_path, READY_SIZE)?;
            let (old_epoch, old_activation, was_attempted) = open_locator(session, id.vault, &raw)?;
            if was_attempted {
                return Err(Error::Uncertain);
            }
            if old_epoch != epoch || old_activation != activation {
                return Err(Error::Conflict);
            }
        } else {
            for path in [&paths.checkpoint, &paths.journal, &paths.anchor] {
                // Missing authenticated locator with preexisting generation
                // is not safe to adopt. Preserve exact underlying I/O error.
                if exists(path)? {
                    return Err(Error::Conflict);
                }
            }
        }
        let body = if resuming && exists(&paths.checkpoint)? {
            super::super::read(&paths.checkpoint, MAX_BODY + 120)?
        } else {
            checkpoint::seal_local_state(session, epoch, id, expected, &frontier, Some(activation))?
        };
        let (actual, reopened, progress, marker) =
            checkpoint::open_local_state(session, epoch, &body, Some(id.vault))?;
        if actual != id
            || !reopened.history().identical(expected)
            || !progress.is_empty()
            || marker != Some(activation)
        {
            return Err(Error::Authentication);
        }
        let pointer = Pointer {
            vault: id.vault,
            epoch,
            seq: 1,
            checkpoint_len: body.len() as u64,
            checkpoint_digest: Sha256::digest(&body).into(),
            predecessor: activation.active_digest,
        };
        let raw = pointer.encode(session)?;
        let auth = JournalAuth::new(session, id.vault, epoch)?;
        let anchor = journal::anchor_bytes(&auth, Tail::genesis(&auth));
        let directory = lock_directory(parent_dir(vault))?;
        let active = StagedFile::capture(vault, &old)?;
        let check = || {
            active.current()?;
            check_shadow(vault, &shadow, activation, &directory)
        };
        check()?;
        let _owner = owner()?;
        if resuming {
            StagedFile::capture(&locator_path, &ready)?;
        } else {
            no_name(&locator_path)?;
            for path in [&paths.checkpoint, &paths.journal, &paths.anchor] {
                no_name(path)?;
            }
            publish(
                &directory,
                &locator_path,
                false,
                &ready,
                || check(),
                File::sync_all,
            )?;
        }
        let locator = StagedFile::capture(&locator_path, &ready)?;
        let archive_path = stage_legacy_archive(&directory, vault, &old, &|| {
            check()?;
            locator.current()
        })?;
        for (path, bytes) in [
            (&paths.checkpoint, &body[..]),
            (&paths.journal, &[][..]),
            (&paths.anchor, &anchor[..]),
        ] {
            if exists(path)? {
                StagedFile::capture(path, bytes)?;
            } else {
                publish(
                    &directory,
                    path,
                    false,
                    bytes,
                    || {
                        check()?;
                        locator.current()
                    },
                    File::sync_all,
                )?;
            }
        }
        let archive = StagedFile::capture(&archive_path, &old)?;
        let checkpoint = StagedFile::capture(&paths.checkpoint, &body)?;
        let journal = StagedFile::capture(&paths.journal, &[])?;
        let anchor = StagedFile::capture(&paths.anchor, &anchor)?;
        check()?;
        locator.current()?;
        let directory_id = identity(&directory)?;
        Ok(Self {
            paths,
            pointer,
            raw,
            old,
            shadow,
            activation,
            directory: directory_id,
            archive,
            checkpoint,
            journal,
            anchor,
            attempted: Cell::new(false),
            locator,
            locator_attempted: attempted,
        })
    }
    /// Final bounded writer fence. Old canonical bytes and raw shadow must
    /// still be EXACT. Staged file identity and stamp verify without another
    /// whole checkpoint read; owner guard survives selector fsync. Failure
    /// before switch leaves old authoritative; after switch uncertain
    /// leaves authenticated marked pointer and exact old archive intact.
    pub(crate) fn activate<G>(
        &self,
        owner: impl FnOnce() -> Result<G>,
    ) -> Result<(Pointer, [u8; SIZE], Paths)> {
        if self.attempted.get() {
            return Err(Error::Uncertain);
        }
        let directory = lock_directory(parent_dir(&self.paths.pointer))?;
        if identity(&directory)? != self.directory {
            return Err(Error::Conflict);
        }
        let active = StagedFile::capture(&self.paths.pointer, &self.old)?;
        let check_staged = || {
            self.archive.current()?;
            self.checkpoint.current()?;
            self.journal.current()?;
            self.anchor.current()
        };
        let check = || {
            if identity(&directory)? != self.directory {
                return Err(Error::Conflict);
            }
            active.current()?;
            check_shadow(
                &self.paths.pointer,
                &self.shadow,
                self.activation,
                &directory,
            )?;
            check_staged()
        };
        check()?;
        self.locator.current()?;
        let _owner = owner()?;
        // Durable attempted locator BEFORE canonical selector rename.
        // After any uncertain marker publication retain all files and
        // reconcile actual canonical typed current authority on restart.
        self.attempted.set(true);
        publish(
            &directory,
            &self.locator.path,
            true,
            &self.locator_attempted,
            || {
                check()?;
                self.locator.current()
            },
            File::sync_all,
        )?;
        let attempted = StagedFile::capture(&self.locator.path, &self.locator_attempted)?;
        publish(
            &directory,
            &self.paths.pointer,
            true,
            &self.raw,
            || {
                check()?;
                attempted.current()
            },
            |dir| {
                #[cfg(test)]
                if super::super::take_directory_sync_fault(&self.paths.pointer) {
                    return Err(std::io::Error::other(
                        "synthetic activation selector sync failure",
                    ));
                }
                dir.sync_all()
            },
        )?;
        exact(&self.paths.pointer, &self.raw).map_err(|_| Error::Uncertain)?;
        check_staged().map_err(|_| Error::Uncertain)?;
        attempted.current().map_err(|_| Error::Uncertain)?;
        // Raw shadow remains retained. It is not provider retirement.
        check_shadow(
            &self.paths.pointer,
            &self.shadow,
            self.activation,
            &directory,
        )
        .map_err(|_| Error::Uncertain)?;
        Ok((self.pointer, self.raw, self.paths.clone()))
    }
    pub(crate) fn previous_bytes(&self) -> Result<&[u8]> {
        if self.attempted.get() {
            return Err(Error::Uncertain);
        }
        Ok(&self.old)
    }
    pub(crate) fn discard_unpublished<G>(
        self,
        latest: &[u8],
        owner: impl FnOnce() -> Result<G>,
    ) -> Result<()> {
        if self.attempted.get() {
            return Err(Error::Uncertain);
        }
        if latest == self.raw.as_slice() {
            return Err(Error::Conflict);
        }
        let directory = lock_directory(parent_dir(&self.paths.pointer))?;
        if identity(&directory)? != self.directory {
            return Err(Error::Conflict);
        }
        let active = StagedFile::capture(&self.paths.pointer, latest)?;
        check_shadow(
            &self.paths.pointer,
            &self.shadow,
            self.activation,
            &directory,
        )?;
        self.archive.current()?;
        self.checkpoint.current()?;
        self.journal.current()?;
        self.anchor.current()?;
        self.locator.current()?;
        let _owner = owner()?;
        // No provider offer/selector attempt ever occurred. Remove ONLY
        // exact private staged checkpoint/journal/anchor; not old archive,
        // canonical active vault or raw historical shadow. Check all names
        // and each exact FD immediately before unlink; partial failure is
        // uncertain cleanup, never an assertion of data retirement.
        for item in [&self.checkpoint, &self.journal, &self.anchor] {
            active.current().map_err(|_| Error::Uncertain)?;
            check_shadow(
                &self.paths.pointer,
                &self.shadow,
                self.activation,
                &directory,
            )
            .map_err(|_| Error::Uncertain)?;
            item.current().map_err(|_| Error::Uncertain)?;
            self.locator.current().map_err(|_| Error::Uncertain)?;
            fs::remove_file(&item.path).map_err(|_| Error::Uncertain)?;
        }
        directory.sync_all().map_err(|_| Error::Uncertain)?;
        self.locator.current().map_err(|_| Error::Uncertain)?;
        fs::remove_file(&self.locator.path).map_err(|_| Error::Uncertain)?;
        directory.sync_all().map_err(|_| Error::Uncertain)?;
        active.current().map_err(|_| Error::Uncertain)?;
        self.archive.current().map_err(|_| Error::Uncertain)?;
        check_shadow(
            &self.paths.pointer,
            &self.shadow,
            self.activation,
            &directory,
        )
        .map_err(|_| Error::Uncertain)?;
        Ok(())
    }
    #[cfg(test)]
    pub(crate) fn fixture_paths(&self) -> [PathBuf; 3] {
        [
            self.checkpoint.path.clone(),
            self.journal.path.clone(),
            self.anchor.path.clone(),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::FileExt;
    #[test]
    fn exact_stage_capture_never_blesses_later_stamp_after_comparison() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("stage");
        let mut w = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        use std::io::Write;
        w.write_all(b"original").unwrap();
        w.sync_all().unwrap();
        assert!(matches!(
            StagedFile::capture_checked(&path, b"original", || {
                w.write_at(b"X", 0).unwrap();
                w.sync_all().unwrap();
                Ok(())
            }),
            Err(Error::Conflict)
        ));
        w.write_at(b"o", 0).unwrap();
        w.sync_all().unwrap();
        let captured = StagedFile::capture(&path, b"original").unwrap();
        w.write_at(b"Y", 0).unwrap();
        w.sync_all().unwrap();
        assert_eq!(captured.current(), Err(Error::Conflict));
    }
}
