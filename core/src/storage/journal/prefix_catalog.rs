//! Constant-size app-owned operation catalog with append-only local opaque
//! index prefix commitment. No per-edit whole local index rewrite and no
//! provider per-item history. Typed OpenChildByKey resolves exact membership
//! and captures one sealed read-only descriptor in a single owner lock.
use super::locked_catalog::{capture_entry_locked, read_private, with_suffix, Entry, Head, Scope};
use super::prefix_index::{AppendIndex, Prefix, ReadPrefix};
use super::*;
use crate::crypto::{operation::OperationCipher, Session};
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
    if check(staged.head, &staged.bytes)? != staged.prefix {
        return Err(Error::Authentication);
    }
    let directory = lock_directory(parent_dir(base))?;
    let _owner = owner(&directory)?;
    let index_path = index_path(base, staged.prefix.generation)?;
    index.confirm_locked(&index_path, staged.head.scope, staged.prefix, &directory)?;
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
    Ok(())
}
pub(crate) struct LockedPrefixCatalog {
    base: PathBuf,
    head: Head,
    path: PathBuf,
    file: File,
    stamp: Stamp,
    index: ReadPrefix,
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
    pub(crate) fn open_child_by_key<G>(
        &self,
        head: Head,
        key: [u8; 32],
        owner: impl FnOnce() -> Result<G>,
    ) -> Result<(Entry, File)> {
        if head != self.head {
            return Err(Error::Authentication);
        }
        let directory = lock_directory(parent_dir(&self.base))?;
        let _owner = owner()?;
        self.current()?;
        let member = self.index.member_locked(key, &directory)?;
        let fd = capture_entry_locked(&self.base, head.scope, member, &directory)?;
        self.current()?;
        drop(directory);
        Ok((member, fd))
    }
}
#[cfg(test)]
mod tests {
    use super::super::owned_record::Record;
    use super::super::prefix_index::{child_key, ROW};
    use super::*;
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
