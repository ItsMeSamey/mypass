//! App-owned immutable locked-serving catalog. Current authenticated provider
//! Head digest covers opaque encrypted feed plus only a random-ciphertext
//! index digest. The private local index is never passed to provider; its
//! exact bytes are authenticated by that head even after app process restarts
//! locked. No vault/account key needed to serve already-published ciphertext.
use super::owned_record::{sealed_body, AccountRef, Record, ACCOUNT_HEADER};
use super::*;
use crate::crypto::{operation::OperationCipher, Session};
use std::{
    io::{Seek, SeekFrom},
    path::Path,
};
const INDEX_MAGIC: &[u8; 8] = b"MPCI\x01\0\0\0";
const CATALOG_MAGIC: &[u8; 8] = b"MPCO\x01\0\0\0";
const FEED_MAGIC: &[u8; 8] = b"MPCF\x01\0\0\0";
const INDEX_HEADER: usize = 8 + 32 * 3 + 8 + 4;
const ENTRY: usize = 32 + 32 + 8 + 32 + 8 + 32 + 8;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Scope {
    pub account: [u8; 32],
    pub incarnation: [u8; 32],
    pub writer: [u8; 32],
}
impl Scope {
    pub(super) fn valid(self) -> bool {
        ![self.account, self.incarnation, self.writer].contains(&[0; 32])
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Head {
    pub scope: Scope,
    pub revision: u64,
    pub digest: [u8; 32],
    pub len: u64,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Entry {
    pub child_key: [u8; 32],
    pub digest: [u8; 32],
    pub len: u64,
    pub epoch: [u8; 32],
    pub prior: Tail,
}
impl Entry {
    pub(super) fn valid(self) -> bool {
        ![self.child_key, self.digest, self.epoch, self.prior.chain].contains(&[0; 32])
            && self.len > 0
            && self.len <= MAX_CIPHER as u64 - ACCOUNT_HEADER as u64
            && self.prior.next > 0
    }
}
pub(crate) struct Index {
    pub scope: Scope,
    pub revision: u64,
    pub entries: Vec<Entry>,
}
impl Index {
    fn check(&self) -> Result<()> {
        if !self.scope.valid()
            || self.revision == 0
            || self.entries.len() > crate::history::LIMIT
            || self
                .entries
                .windows(2)
                .any(|w| w[0].child_key >= w[1].child_key)
            || self.entries.iter().any(|e| !e.valid())
        {
            return Err(Error::Authentication);
        }
        Ok(())
    }
    fn encode(&self) -> Result<Vec<u8>> {
        self.check()?;
        let mut out = Vec::with_capacity(INDEX_HEADER + self.entries.len() * ENTRY);
        out.extend_from_slice(INDEX_MAGIC);
        out.extend_from_slice(&self.scope.account);
        out.extend_from_slice(&self.scope.incarnation);
        out.extend_from_slice(&self.scope.writer);
        out.extend_from_slice(&self.revision.to_be_bytes());
        out.extend_from_slice(&(self.entries.len() as u32).to_be_bytes());
        for e in &self.entries {
            out.extend_from_slice(&e.child_key);
            out.extend_from_slice(&e.digest);
            out.extend_from_slice(&e.len.to_be_bytes());
            out.extend_from_slice(&e.epoch);
            out.extend_from_slice(&e.prior.next.to_be_bytes());
            out.extend_from_slice(&e.prior.chain);
            out.extend_from_slice(&e.prior.offset.to_be_bytes());
        }
        Ok(out)
    }
    fn decode(raw: &[u8]) -> Result<Self> {
        if raw.len() < INDEX_HEADER || !raw.starts_with(INDEX_MAGIC) {
            return Err(Error::Authentication);
        }
        let count = u32::from_be_bytes(raw[112..116].try_into().unwrap()) as usize;
        if count > crate::history::LIMIT || raw.len() != INDEX_HEADER + count * ENTRY {
            return Err(Error::Authentication);
        }
        let scope = Scope {
            account: raw[8..40].try_into().unwrap(),
            incarnation: raw[40..72].try_into().unwrap(),
            writer: raw[72..104].try_into().unwrap(),
        };
        let revision = u64::from_be_bytes(raw[104..112].try_into().unwrap());
        let mut entries = Vec::with_capacity(count);
        for e in raw[INDEX_HEADER..].chunks_exact(ENTRY) {
            entries.push(Entry {
                child_key: e[..32].try_into().unwrap(),
                digest: e[32..64].try_into().unwrap(),
                len: u64::from_be_bytes(e[64..72].try_into().unwrap()),
                epoch: e[72..104].try_into().unwrap(),
                prior: Tail {
                    next: u64::from_be_bytes(e[104..112].try_into().unwrap()),
                    chain: e[112..144].try_into().unwrap(),
                    offset: u64::from_be_bytes(e[144..152].try_into().unwrap()),
                },
            });
        }
        let index = Self {
            scope,
            revision,
            entries,
        };
        index.check()?;
        Ok(index)
    }
    fn member(&self, key: [u8; 32], digest: [u8; 32], len: u64) -> Result<Entry> {
        let e = self
            .entries
            .binary_search_by_key(&key, |e| e.child_key)
            .map(|i| self.entries[i])
            .map_err(|_| Error::Missing)?;
        if e.digest != digest || e.len != len {
            return Err(Error::Authentication);
        }
        Ok(e)
    }
}
pub(crate) struct Staged {
    pub head: Head,
    pub catalog: Vec<u8>,
    pub index: Vec<u8>,
}
pub(crate) fn stage(session: &Session, index: &Index, app_feed: &[u8]) -> Result<Staged> {
    let index_raw = index.encode()?;
    let digest: [u8; 32] = Sha256::digest(&index_raw).into();
    if app_feed.is_empty() || app_feed.len() > MAX_BODY - 48 {
        return Err(Error::TooLarge);
    }
    let mut clear = zeroize::Zeroizing::new(Vec::with_capacity(48 + app_feed.len()));
    clear.extend_from_slice(FEED_MAGIC);
    clear.extend_from_slice(&digest);
    clear.extend_from_slice(&index.revision.to_be_bytes());
    clear.extend_from_slice(app_feed);
    let inner = OperationCipher::account_catalog(
        session,
        index.scope.account,
        index.scope.incarnation,
        index.scope.writer,
    )?
    .seal(&mut clear)?;
    let mut catalog = Vec::with_capacity(40 + inner.len());
    catalog.extend_from_slice(CATALOG_MAGIC);
    catalog.extend_from_slice(&digest);
    catalog.extend_from_slice(&inner);
    let head = Head {
        scope: index.scope,
        revision: index.revision,
        digest: Sha256::digest(&catalog).into(),
        len: catalog.len() as u64,
    };
    Ok(Staged {
        head,
        catalog,
        index: index_raw,
    })
}
fn check_catalog(head: Head, body: &[u8]) -> Result<[u8; 32]> {
    let digest: [u8; 32] = Sha256::digest(body).into();
    if !head.scope.valid()
        || head.revision == 0
        || head.digest != digest
        || head.len != body.len() as u64
        || body.len() <= 40
        || body.len() > MAX_BODY + 128
        || !body.starts_with(CATALOG_MAGIC)
    {
        return Err(Error::Authentication);
    }
    Ok(body[8..40].try_into().unwrap())
}
/// App recipient validates outer exact provider Head and AEAD before consuming
/// the existing shared app-side OperationFeed codec. The clear digest is only
/// a hash of source-local opaque ciphertext index, never a password hash.
pub(crate) fn open_feed(
    session: &Session,
    head: Head,
    body: &[u8],
) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    let digest = check_catalog(head, body)?;
    let mut plain = OperationCipher::account_catalog(
        session,
        head.scope.account,
        head.scope.incarnation,
        head.scope.writer,
    )?
    .open(&body[40..])?;
    if plain.len() <= 48
        || !plain.starts_with(FEED_MAGIC)
        || plain[8..40] != digest
        || plain[40..48] != head.revision.to_be_bytes()
    {
        return Err(Error::Authentication);
    }
    plain.copy_within(48.., 0);
    let len = plain.len() - 48;
    plain[len..].zeroize();
    plain.truncate(len);
    Ok(plain)
}
use zeroize::Zeroize;
pub(super) fn with_suffix(base: &Path, suffix: &str) -> Result<PathBuf> {
    let mut name = base.file_name().ok_or(Error::Invalid)?.to_os_string();
    name.push(suffix);
    Ok(parent_dir(base).join(name))
}
fn catalog_paths(base: &Path, head: Head) -> Result<(PathBuf, PathBuf)> {
    let hex = data_encoding::HEXLOWER.encode(&head.digest);
    Ok((
        with_suffix(base, &format!(".catalog-{hex}.body"))?,
        with_suffix(base, &format!(".catalog-{hex}.index"))?,
    ))
}
fn journal_path(base: &Path, epoch: [u8; 32]) -> Result<PathBuf> {
    with_suffix(
        base,
        &format!(
            ".generation-{}.journal",
            data_encoding::HEXLOWER.encode(&epoch)
        ),
    )
}
pub(super) fn read_private(path: &Path, max: usize) -> Result<(File, Stamp, Vec<u8>)> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
        .map_err(|_| Error::Missing)?;
    let stamp = Stamp::pair(path, &file)?;
    if stamp.len > max as u64 {
        return Err(Error::TooLarge);
    }
    let mut bytes = Vec::with_capacity(stamp.len as usize);
    std::io::Read::take(&mut file, (max as u64) + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Io)?;
    if bytes.len() as u64 != stamp.len || Stamp::pair(path, &file)? != stamp {
        return Err(Error::Conflict);
    }
    Ok((file, stamp, bytes))
}
/// Exact app-only immutable catalog publication. Caller must prove each child
/// already durably journal-anchored and exact current typed owner; provider
/// publish occurs only after this method returns and separately checks head.
pub(crate) fn persist<G>(
    base: &Path,
    staged: &Staged,
    fence: impl FnOnce() -> Result<G>,
) -> Result<()> {
    let digest = check_catalog(staged.head, &staged.catalog)?;
    let index_digest: [u8; 32] = Sha256::digest(&staged.index).into();
    if index_digest != digest {
        return Err(Error::Authentication);
    }
    let index = Index::decode(&staged.index)?;
    if index.scope != staged.head.scope || index.revision != staged.head.revision {
        return Err(Error::Authentication);
    }
    let (body_path, index_path) = catalog_paths(base, staged.head)?;
    let directory = lock_directory(parent_dir(base))?;
    let _owner = fence()?;
    for (path, bytes) in [(&body_path, &staged.catalog), (&index_path, &staged.index)] {
        match fs::symlink_metadata(path) {
            Ok(_) => {
                let f = matching_file(path, bytes)?;
                Stamp::pair(path, &f)?;
                f.sync_all().map_err(|_| Error::Uncertain)?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                publish(&directory, path, false, bytes, || Ok(()), File::sync_all)?
            }
            Err(_) => return Err(Error::Io),
        }
    }
    directory.sync_all().map_err(|_| Error::Uncertain)?;
    for (path, bytes) in [(&body_path, &staged.catalog), (&index_path, &staged.index)] {
        let f = matching_file(path, bytes)?;
        Stamp::pair(path, &f)?;
    }
    Ok(())
}
pub(crate) struct LockedCatalog {
    base: PathBuf,
    head: Head,
    index: Index,
    body_path: PathBuf,
    index_path: PathBuf,
    body_fd: File,
    index_fd: File,
    body_stamp: Stamp,
    index_stamp: Stamp,
}
impl LockedCatalog {
    /// Called only under independently authenticated provider exact current
    /// Head and app/peer/roster/incarnation owner proof, not supplied path or
    /// unauthenticated remote token. No local vault/account session required.
    pub(crate) fn open<G>(
        base: &Path,
        head: Head,
        owner: impl FnOnce() -> Result<G>,
    ) -> Result<Self> {
        let (body_path, index_path) = catalog_paths(base, head)?;
        let directory = lock_directory(parent_dir(base))?;
        let _owner = owner()?;
        let (body_fd, body_stamp, body) = read_private(&body_path, MAX_BODY + 128)?;
        let digest = check_catalog(head, &body)?;
        let (index_fd, index_stamp, index_raw) =
            read_private(&index_path, INDEX_HEADER + crate::history::LIMIT * ENTRY)?;
        let actual: [u8; 32] = Sha256::digest(&index_raw).into();
        if actual != digest {
            return Err(Error::Authentication);
        }
        let index = Index::decode(&index_raw)?;
        if index.scope != head.scope || index.revision != head.revision {
            return Err(Error::Authentication);
        }
        drop(directory);
        Ok(Self {
            base: base.into(),
            head,
            index,
            body_path,
            index_path,
            body_fd,
            index_fd,
            body_stamp,
            index_stamp,
        })
    }
    fn current(&self) -> Result<()> {
        if Stamp::pair(&self.body_path, &self.body_fd)? != self.body_stamp
            || Stamp::pair(&self.index_path, &self.index_fd)? != self.index_stamp
        {
            return Err(Error::Conflict);
        }
        Ok(())
    }
    /// Exact immutable catalog body source. Provider lease retains this
    /// descriptor; app only retires old catalog names after all leases terminal.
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
        let body = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(&self.body_path)
            .map_err(|_| Error::Missing)?;
        if Stamp::pair(&self.body_path, &body)? != self.body_stamp {
            return Err(Error::Conflict);
        }
        self.current()?;
        drop(directory);
        Ok(body)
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
        let i = self
            .index
            .entries
            .binary_search_by_key(&key, |e| e.child_key)
            .map_err(|_| Error::Missing)?;
        let entry = self.index.entries[i];
        let fd = self.capture(head, key, entry.digest, entry.len, owner)?;
        Ok((entry, fd))
    }
    pub(crate) fn capture<G>(
        &self,
        head: Head,
        key: [u8; 32],
        digest: [u8; 32],
        len: u64,
        owner: impl FnOnce() -> Result<G>,
    ) -> Result<File> {
        if head != self.head {
            return Err(Error::Authentication);
        }
        let member = self.index.member(key, digest, len)?;
        let directory = lock_directory(parent_dir(&self.base))?;
        let _owner = owner()?;
        self.current()?;
        let fd = capture_entry_locked(&self.base, head.scope, member, &directory)?;
        self.current()?;
        drop(directory);
        Ok(fd)
    }
}

/// Caller owns exact reviewed catalog/child and same live owner-directory
/// lock; no provider path, local journal MAC key unavailable while locked.
pub(super) fn capture_entry_locked(
    base: &Path,
    scope: Scope,
    member: Entry,
    directory: &File,
) -> Result<File> {
    super::prefix_index::same_directory(base, directory)?;
    let path = journal_path(base, member.epoch)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(&path)
        .map_err(|_| Error::Missing)?;
    let stamp = Stamp::pair(&path, &file)?;
    let n = ACCOUNT_HEADER
        .checked_add(usize::try_from(member.len).map_err(|_| Error::TooLarge)?)
        .ok_or(Error::TooLarge)?;
    let end = member
        .prior
        .offset
        .checked_add((FIXED + n) as u64)
        .ok_or(Error::TooLarge)?;
    if end > stamp.len {
        return Err(Error::Missing);
    }
    let mut header = [0; FIXED];
    file.read_exact_at(&mut header, member.prior.offset)
        .map_err(|_| Error::Io)?;
    // Local journal MAC unavailable while locked; exact provider-authenticated
    // index binds prior position and inner digest. The unencrypted header
    // fields are checked only as structure, never used as authority alone.
    if &header[..8] != MAGIC
        || header[8..16] != member.prior.next.to_be_bytes()
        || header[16..48] != member.prior.chain
        || header[48..52] != (n as u32).to_be_bytes()
    {
        return Err(Error::Authentication);
    }
    let mut record = vec![0; n];
    file.read_exact_at(&mut record, member.prior.offset + FIXED as u64)
        .map_err(|_| Error::Io)?;
    if header[52..84] != Sha256::digest(&record)[..] {
        return Err(Error::Authentication);
    }
    let Record::Account(account, ciphertext) = Record::decode(&record)? else {
        return Err(Error::Authentication);
    };
    if account
        != (AccountRef {
            account: scope.account,
            incarnation: scope.incarnation,
            writer: scope.writer,
            digest: member.digest,
            len: member.len,
        })
    {
        return Err(Error::Authentication);
    }
    let mut fd = sealed_body(ciphertext)?;
    fd.seek(SeekFrom::Start(0)).map_err(|_| Error::Io)?;
    if Stamp::pair(&path, &file)? != stamp {
        return Err(Error::Conflict);
    }
    Ok(fd)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn locked_restart_exact_current_catalog_and_child_reject_retired_or_tampered() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("vault");
        let epoch = [7; 32];
        let jp = journal_path(&base, epoch).unwrap();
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
        let session = Session::derive(b"synthetic locked fixture", [1; 16]).unwrap();
        let auth = JournalAuth::new(&session, [2; 16], [7; 32]).unwrap();
        let cipher =
            OperationCipher::account(&session, scope.account, scope.incarnation, scope.writer)
                .unwrap();
        Journal::initialize_anchor(&jp, &auth, || Ok(())).unwrap();
        let mut journal = Journal::open(&jp, &auth, |_| panic!("empty"), || Ok(())).unwrap();
        let opaque = cipher
            .seal(&mut b"synthetic exact operation".to_vec())
            .unwrap();
        let (descriptor, record) = Record::account(
            scope.account,
            scope.incarnation,
            scope.writer,
            opaque.clone(),
        )
        .unwrap();
        let prior = journal.tail().unwrap();
        journal.append(&auth, &record, || Ok(())).unwrap();
        let key = [8; 32];
        let index = Index {
            scope,
            revision: 1,
            entries: vec![Entry {
                child_key: key,
                digest: descriptor.digest,
                len: descriptor.len,
                epoch,
                prior,
            }],
        };
        let staged = stage(&session, &index, b"synthetic app-private feed fixture").unwrap();
        assert_eq!(
            &*open_feed(&session, staged.head, &staged.catalog).unwrap(),
            b"synthetic app-private feed fixture"
        );
        let mut wrong = staged.head;
        wrong.scope.account = [9; 32];
        assert!(open_feed(&session, wrong, &staged.catalog).is_err());
        persist(&base, &staged, || Ok(())).unwrap();
        persist(&base, &staged, || Ok(())).unwrap();
        let head = staged.head;
        drop(journal);
        drop(auth);
        drop(cipher);
        drop(session);
        // Fresh locked process has no vault/account/master/session key.
        let locked = LockedCatalog::open(&base, head, || Ok(())).unwrap();
        let mut catalog = Vec::new();
        locked
            .capture_head(head, || Ok(()))
            .unwrap()
            .read_to_end(&mut catalog)
            .unwrap();
        assert_eq!(catalog, staged.catalog);
        let mut captured = Vec::new();
        locked
            .capture(head, key, descriptor.digest, descriptor.len, || Ok(()))
            .unwrap()
            .read_to_end(&mut captured)
            .unwrap();
        assert_eq!(captured, opaque);
        assert!(matches!(
            LockedCatalog::open::<()>(&base, head, || Err(Error::Canceled)),
            Err(Error::Canceled)
        ));
        assert!(matches!(
            locked.capture::<()>(head, key, descriptor.digest, descriptor.len, || Err(
                Error::Canceled
            )),
            Err(Error::Canceled)
        ));
        assert!(matches!(
            locked.capture(head, key, [9; 32], descriptor.len, || Ok(())),
            Err(Error::Authentication)
        ));
        assert!(matches!(
            locked.capture(wrong, key, descriptor.digest, descriptor.len, || Ok(())),
            Err(Error::Authentication)
        ));
        let (_, ip) = catalog_paths(&base, head).unwrap();
        let file = OpenOptions::new().write(true).open(&ip).unwrap();
        file.write_all_at(&[0], 0).unwrap();
        file.sync_data().unwrap();
        assert!(matches!(
            LockedCatalog::open(&base, head, || Ok(())),
            Err(Error::Authentication)
        ));
        assert!(matches!(
            locked.capture(head, key, descriptor.digest, descriptor.len, || Ok(())),
            Err(Error::Conflict)
        ));
    }
}
