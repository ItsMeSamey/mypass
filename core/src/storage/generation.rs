//! App-only atomic current generation selector. Stage exact compact checkpoint,
//! empty authenticated journal and anchor durably before publishing one small
//! selector under the original private directory lock. Never delete the prior
//! vault/generation here. This is not a compatibility route or provider store.
use super::{
    journal::{self, Tail},
    lock_directory, matching_file, parent_dir, publish,
};
use crate::{
    crypto::{
        operation::{JournalAuth, PointerAuth},
        Session, MAX_BODY,
    },
    history::{
        operation::{
            checkpoint::{self, Identity},
            progress::Frontier,
        },
        History,
    },
    Error, Id, Result,
};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
const MAGIC: &[u8; 8] = b"MPCG\x01\0\0\0";
const SIZE: usize = 8 + 16 + 16 + 32 + 8 + 8 + 32 + 32 + 32;
/// Locked inbox public-only selector framing. This is not an authenticated
/// native unlock, vault authority or secret read. Locked deposit still
/// holds exact canonical selector+sidecar current proof during publication.
pub(crate) fn locked_pointer_salt(raw: &[u8]) -> Option<[u8; 16]> {
    if raw.len() != SIZE || !raw.starts_with(MAGIC) {
        return None;
    }
    let pointer = Pointer {
        vault: raw[24..40].try_into().ok()?,
        epoch: raw[40..72].try_into().ok()?,
        seq: u64::from_be_bytes(raw[72..80].try_into().ok()?),
        checkpoint_len: u64::from_be_bytes(raw[80..88].try_into().ok()?),
        checkpoint_digest: raw[88..120].try_into().ok()?,
        predecessor: raw[120..152].try_into().ok()?,
    };
    pointer.valid().then(|| raw[8..24].try_into().unwrap())
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Pointer {
    pub vault: Id,
    pub epoch: [u8; 32],
    pub seq: u64,
    pub checkpoint_len: u64,
    pub checkpoint_digest: [u8; 32],
    pub predecessor: [u8; 32],
}
impl Pointer {
    fn valid(&self) -> bool {
        self.vault != [0; 16]
            && self.epoch != [0; 32]
            && self.seq > 0
            && (1..=MAX_BODY as u64 + 120).contains(&self.checkpoint_len)
            && self.checkpoint_digest != [0; 32]
            && (self.seq == 1 || self.predecessor != [0; 32])
    }
    fn encode(&self, session: &Session) -> Result<[u8; SIZE]> {
        if !self.valid() {
            return Err(Error::Authentication);
        }
        let auth = PointerAuth::new(session, self.vault)?;
        let mut out = [0; SIZE];
        out[..8].copy_from_slice(MAGIC);
        out[8..24].copy_from_slice(&session.checkpoint_salt());
        out[24..40].copy_from_slice(&self.vault);
        out[40..72].copy_from_slice(&self.epoch);
        out[72..80].copy_from_slice(&self.seq.to_be_bytes());
        out[80..88].copy_from_slice(&self.checkpoint_len.to_be_bytes());
        out[88..120].copy_from_slice(&self.checkpoint_digest);
        out[120..152].copy_from_slice(&self.predecessor);
        let tag = auth.sign(&out[..152]);
        out[152..].copy_from_slice(&tag);
        Ok(out)
    }
    fn decode(session: &Session, raw: &[u8; SIZE]) -> Result<Self> {
        if &raw[..8] != MAGIC || raw[8..24] != session.checkpoint_salt() {
            return Err(Error::Authentication);
        }
        let vault = raw[24..40].try_into().unwrap();
        PointerAuth::new(session, vault)?.verify(&raw[..152], &raw[152..])?;
        let result = Self {
            vault,
            epoch: raw[40..72].try_into().unwrap(),
            seq: u64::from_be_bytes(raw[72..80].try_into().unwrap()),
            checkpoint_len: u64::from_be_bytes(raw[80..88].try_into().unwrap()),
            checkpoint_digest: raw[88..120].try_into().unwrap(),
            predecessor: raw[120..152].try_into().unwrap(),
        };
        if !result.valid() {
            return Err(Error::Authentication);
        }
        Ok(result)
    }
}
#[derive(Clone)]
pub(crate) struct Paths {
    pub pointer: PathBuf,
    pub checkpoint: PathBuf,
    pub journal: PathBuf,
    pub anchor: PathBuf,
}
fn appended(path: &Path, suffix: &str) -> Result<PathBuf> {
    let mut name = path.file_name().ok_or(Error::Invalid)?.to_os_string();
    name.push(suffix);
    Ok(parent_dir(path).join(name))
}
impl Paths {
    pub(crate) fn new_for_app(vault: &Path, epoch: [u8; 32]) -> Result<Self> {
        Self::new(vault, epoch)
    }
    fn new(vault: &Path, epoch: [u8; 32]) -> Result<Self> {
        let generation = data_encoding::HEXLOWER.encode(&epoch);
        let checkpoint = appended(vault, &format!(".generation-{generation}.checkpoint"))?;
        let journal = appended(vault, &format!(".generation-{generation}.journal"))?;
        let anchor = journal::anchor_path(&journal)?;
        Ok(Self {
            pointer: vault.to_path_buf(),
            checkpoint,
            journal,
            anchor,
        })
    }
}
fn private(file: &File, path: &Path) -> Result<()> {
    let a = file.metadata().map_err(|_| Error::Io)?;
    let b = fs::symlink_metadata(path).map_err(|_| Error::Io)?;
    let stamp = |m: &fs::Metadata| {
        (
            m.dev(),
            m.ino(),
            m.len(),
            m.mtime(),
            m.mtime_nsec(),
            m.ctime(),
            m.ctime_nsec(),
            m.mode(),
            m.uid(),
            m.nlink(),
        )
    };
    if !a.is_file()
        || !b.is_file()
        || a.uid() != unsafe { libc::geteuid() }
        || a.mode() & 0o077 != 0
        || a.nlink() != 1
        || stamp(&a) != stamp(&b)
    {
        return Err(Error::Authentication);
    }
    Ok(())
}
fn exact(path: &Path, bytes: &[u8]) -> Result<File> {
    let file = matching_file(path, bytes)?;
    private(&file, path)?;
    Ok(file)
}
fn no_name(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        _ => Err(Error::Conflict),
    }
}
/// Exact immutable legacy archive path for one-time coordinated data
/// cutover. The encrypted digest names only app-owned ciphertext; no
/// credential data or plaintext hash, no runtime fallback.
pub(crate) fn legacy_archive_path(vault: &Path, digest: [u8; 32]) -> Result<PathBuf> {
    appended(
        vault,
        &format!(".legacy-{}", data_encoding::HEXLOWER.encode(&digest)),
    )
}
fn stage_legacy_archive(
    directory: &File,
    vault: &Path,
    bytes: &[u8],
    prove: &impl Fn() -> Result<()>,
) -> Result<PathBuf> {
    let path = legacy_archive_path(vault, Sha256::digest(bytes).into())?;
    prove()?;
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            publish(directory, &path, false, bytes, || prove(), File::sync_all)?;
        }
        Ok(_) => {
            // A previous uncertain pre-switch staging can safely reuse only
            // the exact immutable archive; never overwrite a colliding name.
            exact(&path, bytes)?
                .sync_all()
                .map_err(|_| Error::Uncertain)?;
            directory.sync_all().map_err(|_| Error::Uncertain)?;
        }
        Err(_) => return Err(Error::Io),
    }
    exact(&path, bytes)?;
    prove()?;
    Ok(path)
}
pub(crate) enum Previous<'a> {
    Fresh,
    Legacy(&'a [u8]),
    Current(&'a [u8; SIZE]),
}
impl Previous<'_> {
    fn confirm(&self, vault: &Path, pointer: &Path) -> Result<()> {
        if vault != pointer {
            return Err(Error::Conflict);
        }
        match self {
            Self::Fresh => no_name(vault),
            Self::Legacy(bytes) => {
                exact(vault, bytes)?;
                Ok(())
            }
            Self::Current(raw) => {
                exact(pointer, *raw)?;
                Ok(())
            }
        }
    }
}
/// Initial data cutover or rare compact checkpoint rotation only. Caller
/// already holds exact authenticated current app state and supplies concrete
/// actor/ownership proof through publication; its nonblocking prove_current
/// callback validates current prior journal/anchor on rotation under the same
/// directory lock (no nested lock or network I/O). All old source bytes remain.
pub(crate) fn publish_generation<G>(
    vault: &Path,
    session: &Session,
    epoch: [u8; 32],
    identity: Identity,
    expected: &History,
    checkpoint_bytes: &[u8],
    previous: Previous<'_>,
    owner: impl FnOnce() -> Result<G>,
    prove_current: impl Fn() -> Result<()>,
) -> Result<(Pointer, [u8; SIZE], Paths)> {
    publish_generation_with_current(
        vault,
        session,
        epoch,
        identity,
        expected,
        checkpoint_bytes,
        previous,
        owner,
        |_| prove_current(),
    )
}
pub(crate) fn publish_generation_with_current<G>(
    vault: &Path,
    session: &Session,
    epoch: [u8; 32],
    identity: Identity,
    expected: &History,
    checkpoint_bytes: &[u8],
    previous: Previous<'_>,
    owner: impl FnOnce() -> Result<G>,
    prove_current: impl Fn(&File) -> Result<()>,
) -> Result<(Pointer, [u8; SIZE], Paths)> {
    publish_generation_with_frontier(
        vault,
        session,
        epoch,
        identity,
        expected,
        &Frontier::default(),
        checkpoint_bytes,
        previous,
        owner,
        prove_current,
    )
}
pub(crate) fn publish_generation_with_frontier<G>(
    vault: &Path,
    session: &Session,
    epoch: [u8; 32],
    identity: Identity,
    expected: &History,
    progress: &Frontier,
    checkpoint_bytes: &[u8],
    previous: Previous<'_>,
    owner: impl FnOnce() -> Result<G>,
    prove_current: impl Fn(&File) -> Result<()>,
) -> Result<(Pointer, [u8; SIZE], Paths)> {
    let paths = Paths::new(vault, epoch)?;
    let directory = lock_directory(parent_dir(vault))?;
    previous.confirm(vault, &paths.pointer)?;
    let owner_guard = owner()?;
    prove_current(&directory)?;
    let (prior_seq, predecessor) = match &previous {
        Previous::Fresh => (0, [0; 32]),
        Previous::Legacy(bytes) => (0, Sha256::digest(bytes).into()),
        Previous::Current(raw) => {
            let prior = Pointer::decode(session, raw)?;
            if prior.vault != identity.vault || prior.epoch == epoch {
                return Err(Error::Conflict);
            }
            (prior.seq, Sha256::digest(raw).into())
        }
    };
    let (checkpoint_identity, reopened, reopened_progress) =
        checkpoint::open_local_progress(session, epoch, checkpoint_bytes, Some(identity.vault))?;
    if checkpoint_identity != identity
        || !reopened.history().identical(expected)
        || reopened_progress.encode()? != progress.encode()?
    {
        return Err(Error::Authentication);
    }
    let pointer = Pointer {
        vault: identity.vault,
        epoch,
        seq: prior_seq.checked_add(1).ok_or(Error::TooLarge)?,
        checkpoint_len: checkpoint_bytes.len() as u64,
        checkpoint_digest: Sha256::digest(checkpoint_bytes).into(),
        predecessor,
    };
    let raw = pointer.encode(session)?;
    let archive = if let Previous::Legacy(bytes) = &previous {
        Some(stage_legacy_archive(&directory, vault, bytes, &|| {
            prove_current(&directory)?;
            previous.confirm(vault, &paths.pointer)
        })?)
    } else {
        None
    };
    let auth = JournalAuth::new(session, identity.vault, epoch)?;
    let anchor = journal::anchor_bytes(&auth, Tail::genesis(&auth));
    for p in [&paths.checkpoint, &paths.journal, &paths.anchor] {
        no_name(p)?;
    }
    // Every new path is immutable/unique generation, never replaces current.
    for (path, body) in [
        (&paths.checkpoint, checkpoint_bytes),
        (&paths.journal, &[][..]),
        (&paths.anchor, &anchor[..]),
    ] {
        publish(&directory, path, false, body, || Ok(()), File::sync_all)?;
        exact(path, body)?;
    }
    let recheck = || {
        prove_current(&directory)?;
        previous.confirm(vault, &paths.pointer)?;
        if let (Previous::Legacy(bytes), Some(path)) = (&previous, &archive) {
            exact(path, bytes)?;
        }
        exact(&paths.checkpoint, checkpoint_bytes)?;
        exact(&paths.journal, &[])?;
        exact(&paths.anchor, &anchor)?;
        Ok(())
    };
    recheck()?;
    publish(
        &directory,
        &paths.pointer,
        !matches!(&previous, Previous::Fresh),
        &raw,
        recheck,
        |dir| {
            #[cfg(test)]
            if super::take_directory_sync_fault(&paths.pointer) {
                return Err(std::io::Error::other("synthetic pointer sync failure"));
            }
            dir.sync_all()
        },
    )?;
    exact(&paths.pointer, &raw).map_err(|_| Error::Uncertain)?;
    // Old current proof was needed through the atomic selector switch.
    // After publication old selector is intentionally retired; verify the
    // new exact durable files instead while concrete owner guard is held.
    exact(&paths.checkpoint, checkpoint_bytes).map_err(|_| Error::Uncertain)?;
    exact(&paths.journal, &[]).map_err(|_| Error::Uncertain)?;
    exact(&paths.anchor, &anchor).map_err(|_| Error::Uncertain)?;
    if let (Previous::Legacy(bytes), Some(path)) = (&previous, &archive) {
        exact(path, bytes).map_err(|_| Error::Uncertain)?;
    }
    drop(owner_guard);
    Ok((pointer, raw, paths))
}
/// Read the small pointer and derive the local key only once. It is not a
/// proof of open/publish authority by itself; caller must authenticate the
/// exact named checkpoint, journal anchor and current pointer together.
pub(crate) fn read_pointer(
    vault: &Path,
    password: &[u8],
) -> Result<(Session, Pointer, [u8; SIZE], Paths)> {
    let path = vault.to_path_buf();
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(&path)
        .map_err(|_| Error::Missing)?;
    private(&f, &path)?;
    if f.metadata().map_err(|_| Error::Io)?.len() != SIZE as u64 {
        return Err(Error::Authentication);
    }
    let mut raw = [0; SIZE];
    f.read_exact(&mut raw).map_err(|_| Error::Io)?;
    private(&f, &path)?;
    if &raw[..8] != MAGIC {
        return Err(Error::Authentication);
    }
    let session = Session::derive(password, raw[8..24].try_into().unwrap())?;
    let pointer = Pointer::decode(&session, &raw)?;
    let paths = Paths::new(vault, pointer.epoch)?;
    Ok((session, pointer, raw, paths))
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        history::{operation::checkpoint, Change},
        token, Item,
    };
    #[test]
    fn staged_generation_preserves_legacy_and_exact_pointer_uncertainty() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().join("vault");
        let session = Session::derive(b"synthetic generation", [1; 16]).unwrap();
        super::super::write(&vault, None, b"synthetic prior encrypted bytes").unwrap();
        let mut history = History::new();
        history
            .apply(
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
        let checkpoint = checkpoint::seal_local(&session, [2; 32], identity, &history).unwrap();
        let path = vault.clone();
        let archive = legacy_archive_path(
            &vault,
            Sha256::digest(b"synthetic prior encrypted bytes").into(),
        )
        .unwrap();
        assert!(matches!(
            publish_generation(
                &vault,
                &session,
                [2; 32],
                identity,
                &history,
                &checkpoint,
                Previous::Legacy(b"synthetic prior encrypted bytes"),
                || Err::<(), _>(Error::Canceled),
                || Ok(())
            ),
            Err(Error::Canceled)
        ));
        assert_eq!(
            fs::read(&vault).unwrap(),
            b"synthetic prior encrypted bytes"
        );
        assert!(!archive.exists());
        // Simulate exact archive already durable from an interrupted
        // pre-switch attempt; same-byte reuse is safe, no second copy.
        super::super::write(&archive, None, b"synthetic prior encrypted bytes").unwrap();
        super::super::fail_next_directory_sync(path.clone());
        assert!(matches!(
            publish_generation(
                &vault,
                &session,
                [2; 32],
                identity,
                &history,
                &checkpoint,
                Previous::Legacy(b"synthetic prior encrypted bytes"),
                || Ok(()),
                || Ok(())
            ),
            Err(Error::Uncertain)
        ));
        let archive = legacy_archive_path(
            &vault,
            Sha256::digest(b"synthetic prior encrypted bytes").into(),
        )
        .unwrap();
        assert_eq!(
            fs::read(&archive).unwrap(),
            b"synthetic prior encrypted bytes"
        );
        assert_eq!(fs::metadata(&vault).unwrap().len(), SIZE as u64);
        let (s, p, raw, paths) = read_pointer(&vault, b"synthetic generation").unwrap();
        assert_eq!(p.seq, 1);
        assert_eq!(p.checkpoint_digest, Sha256::digest(&checkpoint)[..]);
        let (_, reopened) = checkpoint::open_local_session(
            &s,
            p.epoch,
            &fs::read(&paths.checkpoint).unwrap(),
            Some(identity.vault),
        )
        .unwrap();
        assert!(reopened.history().identical(&history));
        let auth = JournalAuth::new(&s, identity.vault, p.epoch).unwrap();
        journal::Journal::open(&paths.journal, &auth, |_| panic!("empty"), || Ok(())).unwrap();
        let next = checkpoint::seal_local(&s, [3; 32], identity, &history).unwrap();
        let (successor, _, _) = publish_generation(
            &vault,
            &s,
            [3; 32],
            identity,
            &history,
            &next,
            Previous::Current(&raw),
            || Ok(()),
            || Ok(()),
        )
        .unwrap();
        assert_eq!(successor.seq, 2);
        assert_eq!(successor.predecessor, Sha256::digest(raw)[..]);
        assert!(
            paths.checkpoint.exists()
                && paths.journal.exists()
                && paths.anchor.exists()
                && vault.exists()
                && archive.exists()
        );
        // Wrong immutable colliding archive cannot cause source switch.
        let bad = dir.path().join("bad-vault");
        super::super::write(&bad, None, b"synthetic prior encrypted bytes").unwrap();
        let bad_archive = legacy_archive_path(
            &bad,
            Sha256::digest(b"synthetic prior encrypted bytes").into(),
        )
        .unwrap();
        super::super::write(&bad_archive, None, b"wrong archive").unwrap();
        let bad_body = checkpoint::seal_local(&session, [4; 32], identity, &history).unwrap();
        assert!(publish_generation(
            &bad,
            &session,
            [4; 32],
            identity,
            &history,
            &bad_body,
            Previous::Legacy(b"synthetic prior encrypted bytes"),
            || Ok(()),
            || Ok(())
        )
        .is_err());
        assert_eq!(fs::read(&bad).unwrap(), b"synthetic prior encrypted bytes");
    }
}

pub(crate) mod current;

pub(crate) mod activation;
