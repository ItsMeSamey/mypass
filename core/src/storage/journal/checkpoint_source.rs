//! Immutable app-owned encrypted account checkpoint child. No provider
//! spool, app secret or plaintext hash. Optional descriptor lives ONCE in
//! the authenticated local append-index generation header. Ordinary new
//! catalog publication only checks exact retained source FD/stamp.
use super::locked_catalog::{with_suffix, Scope};
use super::prefix_index::same_directory;
use super::*;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Member {
    pub child_key: [u8; 32],
    pub digest: [u8; 32],
    pub len: u64,
}
impl Member {
    pub(crate) fn new(scope: Scope, digest: [u8; 32], len: u64) -> Result<Self> {
        if !scope.valid() || digest == [0; 32] || len == 0 || len > MAX_BODY as u64 + 64 {
            return Err(Error::Authentication);
        }
        let child_key = Sha256::new()
            .chain_update(b"MyPass app-owned checkpoint child v1\0")
            .chain_update(scope.account)
            .chain_update(scope.incarnation)
            .chain_update(scope.writer)
            .chain_update(digest)
            .chain_update(len.to_be_bytes())
            .finalize()
            .into();
        Ok(Self {
            child_key,
            digest,
            len,
        })
    }
    pub(super) fn valid(self, scope: Scope) -> bool {
        Self::new(scope, self.digest, self.len) == Ok(self)
    }
}
fn path(base: &Path, member: Member) -> Result<PathBuf> {
    with_suffix(
        base,
        &format!(
            ".checkpoint-body-{}",
            data_encoding::HEXLOWER.encode(&member.digest)
        ),
    )
}
pub(crate) struct CheckpointSource {
    path: PathBuf,
    scope: Scope,
    member: Member,
    file: File,
    stamp: Stamp,
}
impl CheckpointSource {
    /// Only after current native checkpoint semantic verification and exact
    /// typed app owner proof. Persist opaque body once; same exact immutable
    /// digest reuses existing file without rewrite. No provider publication.
    pub(crate) fn persist<G>(
        base: &Path,
        scope: Scope,
        bytes: &[u8],
        owner: impl FnOnce(&File) -> Result<G>,
    ) -> Result<Self> {
        let member = Member::new(scope, Sha256::digest(bytes).into(), bytes.len() as u64)?;
        let dir = lock_directory(parent_dir(base))?;
        let _owner = owner(&dir)?;
        let path = path(base, member)?;
        match fs::symlink_metadata(&path) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                publish(&dir, &path, false, bytes, || Ok(()), File::sync_all)?
            }
            Err(_) => return Err(Error::Io),
        }
        let source = Self::open_locked(base, scope, member, &dir)?;
        source.file.sync_all().map_err(|_| Error::Uncertain)?;
        dir.sync_all().map_err(|_| Error::Uncertain)?;
        source.confirm_locked(base, scope, member, &dir)?;
        Ok(source)
    }
    /// One streaming ciphertext hash only for reopened source; no full
    /// buffer/AEAD or repeated hash per subsequent capture. Immutable same
    /// private FD+name stamp before and after exact bounded hash.
    pub(super) fn open_locked(
        base: &Path,
        scope: Scope,
        member: Member,
        dir: &File,
    ) -> Result<Self> {
        Ok(Self::open_checked(base, scope, member, dir, false)?.0)
    }
    // Unlocked native app restart needs actual ciphertext to authenticate
    // the checkpoint's semantic history/cursor. Stream/hash and collect
    // in the SAME single pass instead of hashing then rereading it.
    pub(crate) fn reopen_with_body<G>(
        base: &Path,
        scope: Scope,
        member: Member,
        owner: impl FnOnce(&File) -> Result<G>,
    ) -> Result<(Self, Vec<u8>)> {
        let dir = lock_directory(parent_dir(base))?;
        let _owner = owner(&dir)?;
        let (source, body) = Self::open_checked(base, scope, member, &dir, true)?;
        Ok((source, body.ok_or(Error::Conflict)?))
    }
    fn open_checked(
        base: &Path,
        scope: Scope,
        member: Member,
        dir: &File,
        collect: bool,
    ) -> Result<(Self, Option<Vec<u8>>)> {
        if !member.valid(scope) {
            return Err(Error::Authentication);
        }
        let path = path(base, member)?;
        same_directory(&path, dir)?;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(&path)
            .map_err(|_| Error::Missing)?;
        let stamp = Stamp::pair(&path, &file)?;
        if stamp.len != member.len {
            return Err(Error::Authentication);
        }
        let mut body = if collect {
            let mut bytes = Vec::new();
            bytes
                .try_reserve_exact(member.len as usize)
                .map_err(|_| Error::Resource)?;
            Some(bytes)
        } else {
            None
        };
        let mut reader = (&file).take(member.len + 1);
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 32 * 1024];
        let mut total = 0u64;
        loop {
            let n = match reader.read(&mut buf) {
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return Err(Error::Io),
            };
            if n == 0 {
                break;
            }
            total = total.checked_add(n as u64).ok_or(Error::TooLarge)?;
            if total > member.len {
                return Err(Error::Conflict);
            }
            hasher.update(&buf[..n]);
            if let Some(bytes) = &mut body {
                bytes.extend_from_slice(&buf[..n]);
            }
        }
        if total != member.len
            || <[u8; 32]>::from(hasher.finalize()) != member.digest
            || Stamp::pair(&path, &file)? != stamp
        {
            return Err(Error::Authentication);
        }
        drop(reader);
        Ok((
            Self {
                path,
                scope,
                member,
                file,
                stamp,
            },
            body,
        ))
    }
    pub(crate) fn member(&self) -> Member {
        self.member
    }
    pub(crate) fn confirm_locked(
        &self,
        base: &Path,
        scope: Scope,
        member: Member,
        dir: &File,
    ) -> Result<()> {
        if self.path != path(base, member)? || self.scope != scope || self.member != member {
            return Err(Error::Conflict);
        }
        same_directory(&self.path, dir)?;
        if Stamp::pair(&self.path, &self.file)? != self.stamp {
            return Err(Error::Conflict);
        }
        Ok(())
    }
    /// App-local retirement/compaction verification only. Exact immutable
    /// source was already streamed/hash-verified; read once under same
    /// original directory/current owner and check original named FD stamp
    /// before/after. Never ordinary catalog/operation hot path.
    pub(crate) fn read_locked(
        &self,
        base: &Path,
        scope: Scope,
        member: Member,
        dir: &File,
    ) -> Result<Vec<u8>> {
        let mut file = self.capture_locked(base, scope, member, dir)?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(member.len as usize)
            .map_err(|_| Error::Resource)?;
        (&mut file)
            .take(member.len + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::Io)?;
        if bytes.len() as u64 != member.len || Stamp::pair(&self.path, &file)? != self.stamp {
            return Err(Error::Conflict);
        }
        self.confirm_locked(base, scope, member, dir)?;
        Ok(bytes)
    }
    pub(super) fn capture_locked(
        &self,
        base: &Path,
        scope: Scope,
        member: Member,
        dir: &File,
    ) -> Result<File> {
        self.confirm_locked(base, scope, member, dir)?;
        // Fresh read-only CLOEXEC FD, offset zero; never give writable
        // or mutable append-journal FD to provider.
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(&self.path)
            .map_err(|_| Error::Missing)?;
        if Stamp::pair(&self.path, &file)? != self.stamp {
            return Err(Error::Conflict);
        }
        Ok(file)
    }
}
