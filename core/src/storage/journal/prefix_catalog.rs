//! Constant-size app-owned operation catalog with append-only local opaque
//! index prefix commitment. No per-edit whole local index rewrite and no
//! provider per-item history. Typed OpenChildByKey resolves exact membership
//! and captures one sealed read-only descriptor in a single owner lock.
use super::checkpoint_source::{CheckpointSource, Member as CheckpointMember};
use super::locked_catalog::{capture_entry_locked, read_private, with_suffix, Entry, Head, Scope};
use super::prefix_index::{AppendIndex, Prefix, ReadPrefix};
use super::*;
use crate::crypto::{operation::OperationCipher, Session};
use std::sync::OnceLock;
use zeroize::{Zeroize, Zeroizing};
const MAGIC: &[u8; 8] = b"MPCP\x02\0\0\0";
const FEED: &[u8; 8] = b"MPCF\x02\0\0\0";
const PREFIX: usize = 32 + 8 + 8 + 32;
const OUTER: usize = 8 + PREFIX;
fn canonical(prefix: Prefix) -> Result<[u8; PREFIX]> {
    if prefix.generation == [0; 32]
        || prefix.base == 0
        || prefix.chain == [0; 32]
        || prefix.count > crate::history::LIMIT as u64
        || prefix.base.checked_add(prefix.count).is_none()
    {
        return Err(Error::Authentication);
    }
    let mut out = [0; PREFIX];
    out[..32].copy_from_slice(&prefix.generation);
    out[32..40].copy_from_slice(&prefix.base.to_be_bytes());
    out[40..48].copy_from_slice(&prefix.count.to_be_bytes());
    out[48..].copy_from_slice(&prefix.chain);
    Ok(out)
}
fn decode(raw: &[u8]) -> Result<Prefix> {
    if raw.len() != PREFIX {
        return Err(Error::Authentication);
    }
    let p = Prefix {
        generation: raw[..32].try_into().unwrap(),
        base: u64::from_be_bytes(raw[32..40].try_into().unwrap()),
        count: u64::from_be_bytes(raw[40..48].try_into().unwrap()),
        chain: raw[48..].try_into().unwrap(),
    };
    canonical(p)?;
    Ok(p)
}
pub(crate) fn index_path(base: &Path, generation: [u8; 32]) -> Result<PathBuf> {
    with_suffix(
        base,
        &format!(
            ".opaque-index-{}.log",
            data_encoding::HEXLOWER.encode(&generation)
        ),
    )
}
fn catalog_path(base: &Path, head: Head) -> Result<PathBuf> {
    with_suffix(
        base,
        &format!(
            ".catalog-{}.body",
            data_encoding::HEXLOWER.encode(&head.digest)
        ),
    )
}
pub(crate) struct Staged {
    pub head: Head,
    pub prefix: Prefix,
    pub bytes: Vec<u8>,
}
pub(crate) fn stage(
    session: &Session,
    scope: Scope,
    revision: u64,
    prefix: Prefix,
    app_feed: &[u8],
) -> Result<Staged> {
    if !scope.valid()
        || revision == 0
        || app_feed.is_empty()
        || app_feed.len() > MAX_BODY - OUTER - 8
    {
        return Err(Error::Authentication);
    }
    let raw = canonical(prefix)?;
    let mut clear = Zeroizing::new(Vec::with_capacity(OUTER + 8 + app_feed.len()));
    clear.extend_from_slice(FEED);
    clear.extend_from_slice(&raw);
    clear.extend_from_slice(&revision.to_be_bytes());
    clear.extend_from_slice(app_feed);
    let inner =
        OperationCipher::account_catalog(session, scope.account, scope.incarnation, scope.writer)?
            .seal(&mut clear)?;
    let mut bytes = Vec::with_capacity(OUTER + inner.len());
    bytes.extend_from_slice(MAGIC);
    bytes.extend_from_slice(&raw);
    bytes.extend_from_slice(&inner);
    let head = Head {
        scope,
        revision,
        digest: Sha256::digest(&bytes).into(),
        len: bytes.len() as u64,
    };
    Ok(Staged {
        head,
        prefix,
        bytes,
    })
}
fn check(head: Head, bytes: &[u8]) -> Result<Prefix> {
    if !head.scope.valid()
        || head.revision == 0
        || bytes.len() <= OUTER
        || bytes.len() > MAX_BODY + OUTER + 64
        || head.len != bytes.len() as u64
        || head.digest != <[u8; 32]>::from(Sha256::digest(bytes))
        || !bytes.starts_with(MAGIC)
    {
        return Err(Error::Authentication);
    }
    decode(&bytes[8..OUTER])
}
pub(crate) fn open_feed(
    session: &Session,
    head: Head,
    bytes: &[u8],
) -> Result<(Prefix, Zeroizing<Vec<u8>>)> {
    let prefix = check(head, bytes)?;
    let raw = canonical(prefix)?;
    let mut clear = OperationCipher::account_catalog(
        session,
        head.scope.account,
        head.scope.incarnation,
        head.scope.writer,
    )?
    .open(&bytes[OUTER..])?;
    if clear.len() <= OUTER + 8
        || !clear.starts_with(FEED)
        || clear[8..OUTER] != raw
        || clear[OUTER..OUTER + 8] != head.revision.to_be_bytes()
    {
        return Err(Error::Authentication);
    }
    clear.copy_within(OUTER + 8.., 0);
    let len = clear.len() - OUTER - 8;
    clear[len..].zeroize();
    clear.truncate(len);
    Ok((prefix, clear))
}
/// Ordinary publication verifies the already appended durable index handle
/// stamp+prefix only, no whole index read/hash or rewrite. One small immutable
/// current catalog body. Prior catalog names retired under exact terminal lease
/// proof after successor publication, never here.
pub(crate) fn persist<G>(
    base: &Path,
    staged: &Staged,
    index: &AppendIndex,
    owner: impl FnOnce() -> Result<G>,
) -> Result<()> {
    persist_with_current(base, staged, index, |_| owner())
}
pub(crate) fn persist_with_current<G>(
    base: &Path,
    staged: &Staged,
    index: &AppendIndex,
    owner: impl FnOnce(&File) -> Result<G>,
) -> Result<()> {
    persist_with_checkpoint_current(base, staged, index, None, owner)
}
pub(crate) fn persist_with_checkpoint_current<G>(
    base: &Path,
    staged: &Staged,
    index: &AppendIndex,
    checkpoint: Option<&CheckpointSource>,
    owner: impl FnOnce(&File) -> Result<G>,
) -> Result<()> {
    if check(staged.head, &staged.bytes)? != staged.prefix {
        return Err(Error::Authentication);
    }
    let directory = lock_directory(parent_dir(base))?;
    let _owner = owner(&directory)?;
    let index_path = index_path(base, staged.prefix.generation)?;
    index.confirm_locked(&index_path, staged.head.scope, staged.prefix, &directory)?;
    let expected = index.checkpoint()?;
    if expected != checkpoint.map(|source| source.member()) {
        return Err(Error::Authentication);
    }
    let confirm_checkpoint = || -> Result<()> {
        if let Some(source) = checkpoint {
            source.confirm_locked(
                base,
                staged.head.scope,
                expected.ok_or(Error::Authentication)?,
                &directory,
            )?;
        }
        Ok(())
    };
    confirm_checkpoint()?;
    let path = catalog_path(base, staged.head)?;
    match fs::symlink_metadata(&path) {
        Ok(_) => {
            let f = matching_file(&path, &staged.bytes)?;
            Stamp::pair(&path, &f)?;
            f.sync_all().map_err(|_| Error::Uncertain)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => publish(
            &directory,
            &path,
            false,
            &staged.bytes,
            || Ok(()),
            File::sync_all,
        )?,
        Err(_) => return Err(Error::Io),
    }
    directory.sync_all().map_err(|_| Error::Uncertain)?;
    let f = matching_file(&path, &staged.bytes)?;
    Stamp::pair(&path, &f)?;
    index.confirm_locked(&index_path, staged.head.scope, staged.prefix, &directory)?;
    confirm_checkpoint()?;
    index.remember_published(staged.prefix)?;
    Ok(())
}
/// Verify an authenticated prior catalog against the same exact retained
/// append index. The ordinary publication path need not rebuild the
/// historic membership map on every edit.
pub(crate) fn confirm_prior_current<G>(
    base: &Path,
    head: Head,
    expected: Prefix,
    index: &AppendIndex,
    owner: impl FnOnce(&File) -> Result<G>,
) -> Result<()> {
    if index.scope() != head.scope {
        return Err(Error::Authentication);
    }
    let directory = lock_directory(parent_dir(base))?;
    let _owner = owner(&directory)?;
    let path = catalog_path(base, head)?;
    let (file, stamp, bytes) = read_private(&path, MAX_BODY + OUTER + 64)?;
    if check(head, &bytes)? != expected {
        return Err(Error::Authentication);
    }
    index.confirm_prior_locked(expected, &directory)?;
    if Stamp::pair(&path, &file)? != stamp {
        return Err(Error::Conflict);
    }
    Ok(())
}
pub(crate) struct LockedPrefixCatalog {
    base: PathBuf,
    head: Head,
    path: PathBuf,
    file: File,
    stamp: Stamp,
    index: ReadPrefix,
    checkpoint_cache: OnceLock<CheckpointSource>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ChildSource {
    Operation(Entry),
    Checkpoint(CheckpointMember),
}
impl ChildSource {
    pub(crate) fn descriptor(self) -> ([u8; 32], [u8; 32], u64) {
        match self {
            Self::Operation(e) => (e.child_key, e.digest, e.len),
            Self::Checkpoint(e) => (e.child_key, e.digest, e.len),
        }
    }
}
impl LockedPrefixCatalog {
    // Provider current reviewed Head and app owner/peer/roster/incarnation
    // proof mandatory on every source-open operation, even while vault locked.
    pub(crate) fn open<G>(
        base: &Path,
        head: Head,
        owner: impl FnOnce() -> Result<G>,
    ) -> Result<Self> {
        let directory = lock_directory(parent_dir(base))?;
        let _owner = owner()?;
        let path = catalog_path(base, head)?;
        let (file, stamp, bytes) = read_private(&path, MAX_BODY + OUTER + 64)?;
        let prefix = check(head, &bytes)?;
        let index = ReadPrefix::open_locked(
            &index_path(base, prefix.generation)?,
            head.scope,
            prefix,
            &directory,
        )?;
        if Stamp::pair(&path, &file)? != stamp {
            return Err(Error::Conflict);
        }
        drop(directory);
        Ok(Self {
            base: base.into(),
            head,
            path,
            file,
            stamp,
            index,
            checkpoint_cache: OnceLock::new(),
        })
    }
    fn current(&self) -> Result<()> {
        if Stamp::pair(&self.path, &self.file)? != self.stamp {
            return Err(Error::Conflict);
        }
        Ok(())
    }
    pub(crate) fn capture_head<G>(
        &self,
        head: Head,
        owner: impl FnOnce() -> Result<G>,
    ) -> Result<File> {
        if head != self.head {
            return Err(Error::Authentication);
        }
        let directory = lock_directory(parent_dir(&self.base))?;
        let _owner = owner()?;
        self.current()?;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(&self.path)
            .map_err(|_| Error::Missing)?;
        if Stamp::pair(&self.path, &file)? != self.stamp {
            return Err(Error::Conflict);
        }
        drop(directory);
        Ok(file)
    }
    /// Exact generic source selection: checkpoint child membership is
    /// authenticated by same immutable index header/prefix chain; operation
    /// rows remain the existing bounded exact journal source. No checkpoint
    /// body hash or file open for ordinary operation-only requests.
    pub(crate) fn open_any_child_by_key<G>(
        &self,
        head: Head,
        key: [u8; 32],
        owner: impl FnOnce() -> Result<G>,
    ) -> Result<(ChildSource, File)> {
        if head != self.head {
            return Err(Error::Authentication);
        }
        let directory = lock_directory(parent_dir(&self.base))?;
        let _owner = owner()?;
        self.current()?;
        if self.index.checkpoint().is_some_and(|c| c.child_key == key) {
            let member = self
                .index
                .checkpoint_locked(&directory)?
                .ok_or(Error::Authentication)?;
            if self.checkpoint_cache.get().is_none() {
                let source =
                    CheckpointSource::open_locked(&self.base, head.scope, member, &directory)?;
                self.checkpoint_cache
                    .set(source)
                    .map_err(|_| Error::Conflict)?;
            }
            let source = self.checkpoint_cache.get().ok_or(Error::Conflict)?;
            let file = source.capture_locked(&self.base, head.scope, member, &directory)?;
            self.current()?;
            self.index.checkpoint_locked(&directory)?;
            return Ok((ChildSource::Checkpoint(member), file));
        }
        let member = self.index.member_locked(key, &directory)?;
        let fd = capture_entry_locked(&self.base, head.scope, member, &directory)?;
        self.current()?;
        Ok((ChildSource::Operation(member), fd))
    }
    pub(crate) fn open_child_by_key<G>(
        &self,
        head: Head,
        key: [u8; 32],
        owner: impl FnOnce() -> Result<G>,
    ) -> Result<(Entry, File)> {
        if head != self.head {
            return Err(Error::Authentication);
        }
        if self.index.checkpoint().is_some_and(|c| c.child_key == key) {
            return Err(Error::Missing);
        }
        let (member, fd) = self.open_any_child_by_key(head, key, owner)?;
        match member {
            ChildSource::Operation(entry) => Ok((entry, fd)),
            ChildSource::Checkpoint(_) => Err(Error::Authentication),
        }
    }
}
#[cfg(test)]
mod tests {
    use super::super::owned_record::Record;
    use super::super::prefix_index::{child_key, ROW};
    use super::*;
    #[test]
    fn retained_prior_witness_restart_and_exact_inode_stamps() {
        use std::os::unix::fs::FileExt;
        for damage in ["append", "corrupt", "truncate", "replace"] {
            let dir=tempfile::tempdir().unwrap();
            let base=dir.path().join("vault");
            let scope=Scope{account:[31;32],incarnation:[32;32],writer:[33;32]};
            let session=Session::derive(b"synthetic prior witness",[34;16]).unwrap();
            let generation=[35;32];
            let path=index_path(&base,generation).unwrap();
            let entry=|sequence:u64|Entry{
                child_key:child_key(scope,sequence),
                digest:Sha256::digest(sequence.to_be_bytes()).into(),
                len:100,epoch:[36;32],
                prior:Tail{next:sequence,chain:[37;32],offset:sequence*100},
            };
            let mut index=AppendIndex::create(&path,scope,generation,1,||Ok(())).unwrap();
            let prior=index.append(entry(1),||Ok(())).unwrap();
            let old=stage(&session,scope,1,prior,b"old synthetic prefix").unwrap();
            persist(&base,&old,&index,||Ok(())).unwrap();
            let current=index.append(entry(2),||Ok(())).unwrap();
            let next=stage(&session,scope,2,current,b"new synthetic prefix").unwrap();
            persist(&base,&next,&index,||Ok(())).unwrap();
            confirm_prior_current(&base,old.head,prior,&index,|_|Ok(())).unwrap();
            assert_eq!(index.ancestor_scans(),0);
            let wrong=Prefix{chain:[88;32],..prior};
            assert!(confirm_prior_current(&base,old.head,wrong,&index,|_|Ok(())).is_err());
            drop(index);
            // One genuine old-prefix validation after resume, not one per
            // subsequent publication on the same exact append handle.
            let index=AppendIndex::resume(&path,scope,current,||Ok(())).unwrap();
            confirm_prior_current(&base,old.head,prior,&index,|_|Ok(())).unwrap();
            assert_eq!(index.ancestor_scans(),1);
            confirm_prior_current(&base,old.head,prior,&index,|_|Ok(())).unwrap();
            assert_eq!(index.ancestor_scans(),1);
            match damage {
                "append"=>{
                    let mut other=AppendIndex::resume(&path,scope,current,||Ok(())).unwrap();
                    other.append(entry(3),||Ok(())).unwrap();
                },
                "corrupt"=>{
                    let file=OpenOptions::new().write(true).open(&path).unwrap();
                    let length=file.metadata().unwrap().len();
                    file.write_all_at(&[0xff],length-1).unwrap();file.sync_all().unwrap();
                },
                "truncate"=>{
                    let file=OpenOptions::new().write(true).open(&path).unwrap();
                    file.set_len(file.metadata().unwrap().len()-1).unwrap();file.sync_all().unwrap();
                },
                "replace"=>{
                    let other=dir.path().join("replacement");
                    std::fs::copy(&path,&other).unwrap();
                    std::fs::rename(other,&path).unwrap();
                },
                _=>unreachable!(),
            }
            assert!(confirm_prior_current(&base,old.head,prior,&index,|_|Ok(())).is_err(),"{damage}");
            assert_eq!(index.ancestor_scans(),1);
        }
    }
    #[test]
    fn pending_derived_rows_not_publishable_until_single_exact_flush() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("vault");
        let scope = Scope {
            account: [21; 32],
            incarnation: [22; 32],
            writer: [23; 32],
        };
        let session = Session::derive(b"synthetic pending index", [24; 16]).unwrap();
        let path = index_path(&base, [25; 32]).unwrap();
        let mut index = AppendIndex::create(&path, scope, [25; 32], 1, || Ok(())).unwrap();
        let old = index.prefix().unwrap();
        let old_catalog = stage(&session, scope, 1, old, b"old").unwrap();
        persist(&base, &old_catalog, &index, || Ok(())).unwrap();
        for seq in 1..=100 {
            index
                .append_pending_with_current(
                    Entry {
                        child_key: child_key(scope, seq),
                        digest: Sha256::digest(seq.to_be_bytes()).into(),
                        len: 100,
                        epoch: [26; 32],
                        prior: Tail {
                            next: seq,
                            chain: [27; 32],
                            offset: seq * 100,
                        },
                    },
                    |_| Ok(()),
                )
                .unwrap();
        }
        let pending = index.prefix().unwrap();
        assert_eq!(pending.count, 100);
        assert_eq!(index.durable_prefix().unwrap(), old);
        let staged = stage(&session, scope, 2, pending, b"coalesced").unwrap();
        assert_eq!(
            persist(&base, &staged, &index, || Ok(())),
            Err(Error::Uncertain)
        );
        assert!(!catalog_path(&base, staged.head).unwrap().exists());
        let old_source = LockedPrefixCatalog::open(&base, old_catalog.head, || Ok(())).unwrap();
        assert!(matches!(
            old_source.open_any_child_by_key(old_catalog.head, child_key(scope, 1), || Ok(())),
            Err(Error::Missing)
        ));
        assert_eq!(index.flush_with_current(|_| Ok(())).unwrap(), pending);
        assert_eq!(index.durable_prefix().unwrap(), pending);
        persist(&base, &staged, &index, || Ok(())).unwrap();
        let file = fs::metadata(catalog_path(&base, staged.head).unwrap()).unwrap();
        assert_eq!(index.flush_with_current(|_| Ok(())).unwrap(), pending);
        persist(&base, &staged, &index, || Ok(())).unwrap();
        assert_eq!(
            fs::metadata(catalog_path(&base, staged.head).unwrap())
                .unwrap()
                .ino(),
            file.ino()
        );
    }

    #[test]
    fn checkpoint_member_in_index_header_locked_source_lazy_exact_fd_and_ordinary_catalog() {
        use std::os::fd::AsRawFd;
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("vault");
        let scope = Scope {
            account: [1; 32],
            incarnation: [2; 32],
            writer: [3; 32],
        };
        let session = Session::derive(b"synthetic opaque checkpoint", [4; 16]).unwrap();
        let mut clear = Zeroizing::new(vec![0x5a; 1_200_000]);
        let ciphertext = OperationCipher::account_checkpoint(
            &session,
            scope.account,
            scope.incarnation,
            scope.writer,
        )
        .unwrap()
        .seal(&mut clear)
        .unwrap();
        drop(clear);
        let checkpoint = CheckpointSource::persist(&base, scope, &ciphertext, |_| Ok(())).unwrap();
        let member = checkpoint.member();
        let path = index_path(&base, [5; 32]).unwrap();
        let mut index =
            AppendIndex::create_with_checkpoint(&path, scope, [5; 32], 1, Some(member), |_| Ok(()))
                .unwrap();
        let initial = stage(&session, scope, 1, index.prefix().unwrap(), b"opaque feed").unwrap();
        assert!(persist(&base, &initial, &index, || Ok(())).is_err());
        persist_with_checkpoint_current(&base, &initial, &index, Some(&checkpoint), |_| Ok(()))
            .unwrap();
        // Ordinary catalog after a new op still same immutable checkpoint
        // source, exact stamp check only. Header descriptor not repeated.
        index
            .append(
                Entry {
                    child_key: child_key(scope, 1),
                    digest: [6; 32],
                    len: 100,
                    epoch: [7; 32],
                    prior: Tail {
                        next: 1,
                        chain: [8; 32],
                        offset: 0,
                    },
                },
                || Ok(()),
            )
            .unwrap();
        let next = stage(
            &session,
            scope,
            2,
            index.prefix().unwrap(),
            b"opaque feed v2",
        )
        .unwrap();
        persist_with_checkpoint_current(&base, &next, &index, Some(&checkpoint), |_| Ok(()))
            .unwrap();
        let checkpoint_path = with_suffix(
            &base,
            &format!(
                ".checkpoint-body-{}",
                data_encoding::HEXLOWER.encode(&member.digest)
            ),
        )
        .unwrap();
        let inode = fs::metadata(&checkpoint_path).unwrap().ino();
        drop(session);
        drop(checkpoint);
        drop(index);
        let locked = LockedPrefixCatalog::open(&base, next.head, || Ok(())).unwrap();
        assert!(locked.checkpoint_cache.get().is_none());
        assert!(matches!(
            locked.open_any_child_by_key(next.head, [9; 32], || Ok(())),
            Err(Error::Missing)
        ));
        assert!(locked.checkpoint_cache.get().is_none());
        let (source, mut fd) = locked
            .open_any_child_by_key(next.head, member.child_key, || Ok(()))
            .unwrap();
        assert_eq!(source, ChildSource::Checkpoint(member));
        assert_eq!(
            source.descriptor(),
            (member.child_key, member.digest, member.len)
        );
        assert_eq!(
            unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) } & libc::O_ACCMODE,
            libc::O_RDONLY
        );
        let mut actual = Vec::new();
        fd.read_to_end(&mut actual).unwrap();
        assert_eq!(actual, ciphertext);
        assert!(locked.checkpoint_cache.get().is_some());
        assert_eq!(fs::metadata(&checkpoint_path).unwrap().ino(), inode);
        assert!(matches!(
            locked.open_any_child_by_key(initial.head, member.child_key, || Ok(())),
            Err(Error::Authentication)
        ));
        let writer = OpenOptions::new()
            .write(true)
            .open(&checkpoint_path)
            .unwrap();
        assert_eq!(writer.write_at(&[0x7f], 0).unwrap(), 1);
        writer.sync_all().unwrap();
        assert!(locked
            .open_any_child_by_key(next.head, member.child_key, || Ok(()))
            .is_err());
    }

    #[test]
    fn constant_catalog_and_exact_locked_opens_after_append() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("vault");
        let epoch = [7; 32];
        let jp = with_suffix(
            &base,
            &format!(
                ".generation-{}.journal",
                data_encoding::HEXLOWER.encode(&epoch)
            ),
        )
        .unwrap();
        OpenOptions::new()
            .create_new(true)
            .mode(0o600)
            .write(true)
            .open(&jp)
            .unwrap()
            .sync_all()
            .unwrap();
        let scope = Scope {
            account: [3; 32],
            incarnation: [4; 32],
            writer: [5; 32],
        };
        let session = Session::derive(b"synthetic prefix catalog", [1; 16]).unwrap();
        let auth = JournalAuth::new(&session, [2; 16], epoch).unwrap();
        let cipher =
            OperationCipher::account(&session, scope.account, scope.incarnation, scope.writer)
                .unwrap();
        Journal::initialize_anchor(&jp, &auth, || Ok(())).unwrap();
        let mut journal = Journal::open(&jp, &auth, |_| panic!("empty"), || Ok(())).unwrap();
        let index_file = index_path(&base, [8; 32]).unwrap();
        let mut index = AppendIndex::create(&index_file, scope, [8; 32], 1, || Ok(())).unwrap();
        let mut bodies = Vec::new();
        let mut heads = Vec::new();
        let mut sizes = Vec::new();
        for seq in 1u64..=2 {
            let body = cipher
                .seal(&mut format!("synthetic op {seq}").into_bytes())
                .unwrap();
            let (r, record) =
                Record::account(scope.account, scope.incarnation, scope.writer, body.clone())
                    .unwrap();
            let prior = journal.tail().unwrap();
            journal.append(&auth, &record, || Ok(())).unwrap();
            let prefix = index
                .append(
                    Entry {
                        child_key: child_key(scope, seq),
                        digest: r.digest,
                        len: r.len,
                        epoch,
                        prior,
                    },
                    || Ok(()),
                )
                .unwrap();
            let staged = stage(
                &session,
                scope,
                seq,
                prefix,
                b"constant-size synthetic app feed",
            )
            .unwrap();
            assert_eq!(
                &*open_feed(&session, staged.head, &staged.bytes).unwrap().1,
                b"constant-size synthetic app feed"
            );
            persist(&base, &staged, &index, || Ok(())).unwrap();
            heads.push(staged.head);
            bodies.push(body);
            sizes.push(fs::metadata(&index_file).unwrap().len());
        }
        assert_eq!(heads[0].len, heads[1].len);
        assert_eq!(sizes[1] - sizes[0], ROW as u64);
        drop(index);
        drop(journal);
        drop(auth);
        drop(cipher);
        drop(session);
        let old = LockedPrefixCatalog::open(&base, heads[0], || Ok(())).unwrap();
        assert!(matches!(
            old.open_child_by_key(heads[0], child_key(scope, 2), || Ok(())),
            Err(Error::Missing)
        ));
        assert!(matches!(
            old.open_child_by_key::<()>(heads[0], child_key(scope, 1), || Err(Error::Canceled)),
            Err(Error::Canceled)
        ));
        let current = LockedPrefixCatalog::open(&base, heads[1], || Ok(())).unwrap();
        for seq in 1u64..=2 {
            let (e, mut fd) = current
                .open_child_by_key(heads[1], child_key(scope, seq), || Ok(()))
                .unwrap();
            let mut bytes = Vec::new();
            fd.read_to_end(&mut bytes).unwrap();
            assert_eq!(bytes, bodies[seq as usize - 1]);
            assert_eq!(e.len, bytes.len() as u64);
        }
    }
}
