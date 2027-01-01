//! Derived app-only append index. Current catalog commits exact prefix
//! generation/base/count/chain, not a new whole index file for every edit.
//! One 120-byte opaque row per durable source operation, no provider store.
//! Future rotation creates a new generation only after checkpoint/receipt
//! coverage; older active leases retain exact referenced source data.
use super::locked_catalog::{Entry, Scope};
use super::*;
use std::collections::HashMap;
const MAGIC: &[u8; 8] = b"MPPI\x01\0\0\0";
const HEADER: usize = 8 + 32 * 4 + 8;
pub(crate) const ROW: usize = 32 + 8 + 32 + 8 + 32 + 8;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Prefix {
    pub generation: [u8; 32],
    pub base: u64,
    pub count: u64,
    pub chain: [u8; 32],
}
impl Prefix {
    fn offset(self) -> Result<u64> {
        (HEADER as u64)
            .checked_add(self.count.checked_mul(ROW as u64).ok_or(Error::TooLarge)?)
            .ok_or(Error::TooLarge)
    }
    fn next(self) -> Result<u64> {
        self.base.checked_add(self.count).ok_or(Error::TooLarge)
    }
}
pub(crate) fn child_key(scope: Scope, sequence: u64) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"MyPass app-owned operation child v1\0")
        .chain_update(scope.account)
        .chain_update(scope.incarnation)
        .chain_update(scope.writer)
        .chain_update(sequence.to_be_bytes())
        .finalize()
        .into()
}
pub(super) fn same_directory(path: &Path, directory: &File) -> Result<()> {
    let actual = super::super::open_directory(parent_dir(path))?;
    let a = actual.metadata().map_err(|_| Error::Io)?;
    let b = directory.metadata().map_err(|_| Error::Io)?;
    if (a.dev(), a.ino()) != (b.dev(), b.ino()) {
        return Err(Error::Conflict);
    }
    Ok(())
}
fn header(scope: Scope, generation: [u8; 32], base: u64) -> Result<[u8; HEADER]> {
    if !scope.valid() || generation == [0; 32] || base == 0 {
        return Err(Error::Authentication);
    }
    let mut h = [0; HEADER];
    h[..8].copy_from_slice(MAGIC);
    h[8..40].copy_from_slice(&scope.account);
    h[40..72].copy_from_slice(&scope.incarnation);
    h[72..104].copy_from_slice(&scope.writer);
    h[104..136].copy_from_slice(&generation);
    h[136..144].copy_from_slice(&base.to_be_bytes());
    Ok(h)
}
fn genesis(scope: Scope, generation: [u8; 32], base: u64) -> Result<Prefix> {
    let h = header(scope, generation, base)?;
    Ok(Prefix {
        generation,
        base,
        count: 0,
        chain: Sha256::new()
            .chain_update(b"MyPass app opaque index genesis v1\0")
            .chain_update(h)
            .finalize()
            .into(),
    })
}
fn encode(scope: Scope, sequence: u64, e: Entry) -> Result<[u8; ROW]> {
    if !e.valid() || e.child_key != child_key(scope, sequence) {
        return Err(Error::Authentication);
    }
    let mut out = [0; ROW];
    out[..32].copy_from_slice(&e.digest);
    out[32..40].copy_from_slice(&e.len.to_be_bytes());
    out[40..72].copy_from_slice(&e.epoch);
    out[72..80].copy_from_slice(&e.prior.next.to_be_bytes());
    out[80..112].copy_from_slice(&e.prior.chain);
    out[112..120].copy_from_slice(&e.prior.offset.to_be_bytes());
    Ok(out)
}
fn decode(scope: Scope, sequence: u64, raw: &[u8; ROW]) -> Result<Entry> {
    let e = Entry {
        child_key: child_key(scope, sequence),
        digest: raw[..32].try_into().unwrap(),
        len: u64::from_be_bytes(raw[32..40].try_into().unwrap()),
        epoch: raw[40..72].try_into().unwrap(),
        prior: Tail {
            next: u64::from_be_bytes(raw[72..80].try_into().unwrap()),
            chain: raw[80..112].try_into().unwrap(),
            offset: u64::from_be_bytes(raw[112..120].try_into().unwrap()),
        },
    };
    if !e.valid() {
        return Err(Error::Authentication);
    }
    Ok(e)
}
fn advance(p: Prefix, raw: &[u8; ROW]) -> Result<Prefix> {
    let sequence = p.next()?;
    Ok(Prefix {
        count: p.count.checked_add(1).ok_or(Error::TooLarge)?,
        chain: Sha256::new()
            .chain_update(b"MyPass app opaque index row v1\0")
            .chain_update(p.chain)
            .chain_update(sequence.to_be_bytes())
            .chain_update(raw)
            .finalize()
            .into(),
        ..p
    })
}
pub(crate) struct AppendIndex {
    path: PathBuf,
    file: File,
    stamp: Stamp,
    scope: Scope,
    prefix: Prefix,
    usable: bool,
}
impl AppendIndex {
    // Index is derived and never a substitute for durable application journal;
    // caller must supply exact current app/index generation and journal commit.
    pub(crate) fn create<G>(
        path: &Path,
        scope: Scope,
        generation: [u8; 32],
        base: u64,
        owner: impl FnOnce() -> Result<G>,
    ) -> Result<Self> {
        Self::create_with_current(path, scope, generation, base, |_| owner())
    }
    pub(crate) fn create_with_current<G>(
        path: &Path,
        scope: Scope,
        generation: [u8; 32],
        base: u64,
        owner: impl FnOnce(&File) -> Result<G>,
    ) -> Result<Self> {
        let directory = lock_directory(parent_dir(path))?;
        let _owner = owner(&directory)?;
        let h = header(scope, generation, base)?;
        publish(&directory, path, false, &h, || Ok(()), File::sync_all)?;
        let file = OpenOptions::new()
            .read(true)
            .append(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(path)
            .map_err(|_| Error::Io)?;
        let stamp = Stamp::pair(path, &file)?;
        let mut actual = [0; HEADER];
        file.read_exact_at(&mut actual, 0).map_err(|_| Error::Io)?;
        if actual != h || stamp.len != HEADER as u64 {
            return Err(Error::Uncertain);
        }
        drop(directory);
        Ok(Self {
            path: path.into(),
            file,
            stamp,
            scope,
            prefix: genesis(scope, generation, base)?,
            usable: true,
        })
    }
    /// Explicit missing/stale derived index reconstruction, not ordinary
    /// append. Build one bounded metadata body, publish/fsync once to a new
    /// app-only immutable generation name, exact prefix validation before
    /// usable handle. Never silently truncate or replace a previous index.
    pub(crate) fn rebuild<G>(
        path: &Path,
        scope: Scope,
        generation: [u8; 32],
        base: u64,
        entries: &[Entry],
        owner: impl FnOnce(&File) -> Result<G>,
    ) -> Result<Self> {
        if entries.len() > crate::history::LIMIT {
            return Err(Error::TooLarge);
        }
        let directory = lock_directory(parent_dir(path))?;
        let _owner = owner(&directory)?;
        let mut prefix = genesis(scope, generation, base)?;
        let size = HEADER
            .checked_add(entries.len().checked_mul(ROW).ok_or(Error::TooLarge)?)
            .ok_or(Error::TooLarge)?;
        let mut body = Vec::new();
        body.try_reserve_exact(size).map_err(|_| Error::Resource)?;
        body.extend_from_slice(&header(scope, generation, base)?);
        for entry in entries {
            let row = encode(scope, prefix.next()?, *entry)?;
            prefix = advance(prefix, &row)?;
            body.extend_from_slice(&row);
        }
        publish(&directory, path, false, &body, || Ok(()), File::sync_all)?;
        let mut file = OpenOptions::new()
            .read(true)
            .append(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(path)
            .map_err(|_| Error::Uncertain)?;
        let stamp = Stamp::pair(path, &file).map_err(|_| Error::Uncertain)?;
        if stamp.len != prefix.offset()? {
            return Err(Error::Uncertain);
        }
        read_prefix(path, &mut file, stamp, scope, prefix).map_err(|_| Error::Uncertain)?;
        Ok(Self {
            path: path.into(),
            file,
            stamp,
            scope,
            prefix,
            usable: true,
        })
    }
    /// Unlocked app recovers a derived index only against exact authenticated
    /// current catalog/journal state. Extra bytes require explicit replay or
    /// regeneration from the durable journal, never silent truncation.
    pub(crate) fn resume<G>(
        path: &Path,
        scope: Scope,
        prefix: Prefix,
        owner: impl FnOnce() -> Result<G>,
    ) -> Result<Self> {
        let directory = lock_directory(parent_dir(path))?;
        let _owner = owner()?;
        let mut file = OpenOptions::new()
            .read(true)
            .append(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(path)
            .map_err(|_| Error::Missing)?;
        let stamp = Stamp::pair(path, &file)?;
        if stamp.len != prefix.offset()? {
            return Err(Error::Uncertain);
        }
        read_prefix(path, &mut file, stamp, scope, prefix)?;
        drop(directory);
        Ok(Self {
            path: path.into(),
            file,
            stamp,
            scope,
            prefix,
            usable: true,
        })
    }
    pub(super) fn confirm_locked(
        &self,
        path: &Path,
        scope: Scope,
        prefix: Prefix,
        directory: &File,
    ) -> Result<()> {
        same_directory(path, directory)?;
        if !self.usable
            || self.path != path
            || self.scope != scope
            || self.prefix != prefix
            || Stamp::pair(&self.path, &self.file)? != self.stamp
        {
            return Err(Error::Conflict);
        }
        Ok(())
    }
    pub(crate) fn prefix(&self) -> Result<Prefix> {
        if self.usable {
            Ok(self.prefix)
        } else {
            Err(Error::Uncertain)
        }
    }
    pub(crate) fn append<G>(
        &mut self,
        e: Entry,
        owner: impl FnOnce() -> Result<G>,
    ) -> Result<Prefix> {
        self.append_with_current(e, |_| owner())
    }
    pub(crate) fn append_with_current<G>(
        &mut self,
        e: Entry,
        owner: impl FnOnce(&File) -> Result<G>,
    ) -> Result<Prefix> {
        if !self.usable {
            return Err(Error::Uncertain);
        }
        if self.prefix.count >= crate::history::LIMIT as u64 {
            return Err(Error::TooLarge);
        }
        let directory = lock_directory(parent_dir(&self.path))?;
        let _owner = owner(&directory)?;
        match Stamp::pair(&self.path, &self.file) {
            Ok(stamp) if stamp == self.stamp => {}
            Ok(_) => {
                self.usable = false;
                return Err(Error::Conflict);
            }
            Err(e) => {
                self.usable = false;
                return Err(e);
            }
        }
        let raw = encode(self.scope, self.prefix.next()?, e)?;
        let next = advance(self.prefix, &raw)?;
        self.usable = false;
        self.file.write_all(&raw).map_err(|_| Error::Uncertain)?;
        self.file.sync_data().map_err(|_| Error::Uncertain)?;
        let mut read = [0; ROW];
        self.file
            .read_exact_at(&mut read, self.prefix.offset()?)
            .map_err(|_| Error::Uncertain)?;
        let stamp = Stamp::pair(&self.path, &self.file).map_err(|_| Error::Uncertain)?;
        if read != raw
            || stamp.dev != self.stamp.dev
            || stamp.ino != self.stamp.ino
            || stamp.len != next.offset()?
        {
            return Err(Error::Uncertain);
        }
        self.stamp = stamp;
        self.prefix = next;
        self.usable = true;
        drop(directory);
        Ok(next)
    }
}
fn read_prefix(
    path: &Path,
    file: &mut File,
    stamp: Stamp,
    scope: Scope,
    prefix: Prefix,
) -> Result<HashMap<[u8; 32], (u64, Entry)>> {
    if prefix.count > crate::history::LIMIT as u64 || prefix.offset()? > stamp.len {
        return Err(Error::Authentication);
    }
    let mut h = [0; HEADER];
    file.read_exact(&mut h).map_err(|_| Error::Io)?;
    if h != header(scope, prefix.generation, prefix.base)? {
        return Err(Error::Authentication);
    }
    let mut current = genesis(scope, prefix.generation, prefix.base)?;
    let mut entries = HashMap::new();
    entries
        .try_reserve(prefix.count as usize)
        .map_err(|_| Error::Resource)?;
    for _ in 0..prefix.count {
        let mut raw = [0; ROW];
        file.read_exact(&mut raw).map_err(|_| Error::Io)?;
        let seq = current.next()?;
        let e = decode(scope, seq, &raw)?;
        if entries
            .insert(e.child_key, (current.offset()?, e))
            .is_some()
        {
            return Err(Error::Conflict);
        }
        current = advance(current, &raw)?;
    }
    if current != prefix || Stamp::pair(path, file)? != stamp {
        return Err(Error::Authentication);
    }
    Ok(entries)
}
pub(crate) struct ReadPrefix {
    path: PathBuf,
    file: File,
    stamp: Stamp,
    scope: Scope,
    prefix: Prefix,
    entries: HashMap<[u8; 32], (u64, Entry)>,
}
impl ReadPrefix {
    /// Current provider-authenticated catalog binds expected exact prefix.
    /// Extra later bytes (including uncommitted crash tail) are deliberately
    /// not admitted. Missing/truncated/changed committed prefix rejects.
    pub(crate) fn open<G>(
        path: &Path,
        scope: Scope,
        prefix: Prefix,
        owner: impl FnOnce() -> Result<G>,
    ) -> Result<Self> {
        let directory = lock_directory(parent_dir(path))?;
        let _owner = owner()?;
        let result = Self::open_locked(path, scope, prefix, &directory)?;
        drop(directory);
        Ok(result)
    }
    pub(super) fn open_locked(
        path: &Path,
        scope: Scope,
        prefix: Prefix,
        directory: &File,
    ) -> Result<Self> {
        same_directory(path, directory)?;
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(path)
            .map_err(|_| Error::Missing)?;
        let stamp = Stamp::pair(path, &file)?;
        let entries = read_prefix(path, &mut file, stamp, scope, prefix)?;
        Ok(Self {
            path: path.into(),
            file,
            stamp,
            scope,
            prefix,
            entries,
        })
    }
    /// Exact cached authenticated membership plus exact row read under current
    /// app owner lock. Later *append* may change ctime/length; original inode
    /// must remain, and requested previously authenticated row must still match.
    /// Not a provider FD; caller captures opaque journal range into sealed FD.
    pub(crate) fn member<G>(
        &self,
        key: [u8; 32],
        owner: impl FnOnce() -> Result<G>,
    ) -> Result<Entry> {
        let directory = lock_directory(parent_dir(&self.path))?;
        let _owner = owner()?;
        let result = self.member_locked(key, &directory)?;
        drop(directory);
        Ok(result)
    }
    pub(super) fn member_locked(&self, key: [u8; 32], directory: &File) -> Result<Entry> {
        same_directory(&self.path, directory)?;
        let (offset, e) = self.entries.get(&key).copied().ok_or(Error::Missing)?;
        let current = Stamp::pair(&self.path, &self.file)?;
        if current.dev != self.stamp.dev
            || current.ino != self.stamp.ino
            || current.len < self.prefix.offset()?
        {
            return Err(Error::Conflict);
        }
        let seq = self
            .prefix
            .base
            .checked_add((offset - HEADER as u64) / ROW as u64)
            .ok_or(Error::TooLarge)?;
        let mut raw = [0; ROW];
        self.file
            .read_exact_at(&mut raw, offset)
            .map_err(|_| Error::Io)?;
        if raw != encode(self.scope, seq, e)? || Stamp::pair(&self.path, &self.file)? != current {
            return Err(Error::Authentication);
        }
        Ok(e)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_prefix_survives_append_and_rejects_committed_tampering() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("opaque-index");
        let scope = Scope {
            account: [1; 32],
            incarnation: [2; 32],
            writer: [3; 32],
        };
        let mut index = AppendIndex::create(&path, scope, [4; 32], 101, || Ok(())).unwrap();
        let old = index.prefix().unwrap();
        let mut entries = Vec::new();
        for i in 0..32 {
            let seq = 101 + i;
            let e = Entry {
                child_key: child_key(scope, seq),
                digest: Sha256::digest(seq.to_be_bytes()).into(),
                len: 300,
                epoch: [5; 32],
                prior: Tail {
                    next: i + 1,
                    chain: [6; 32],
                    offset: i * 600,
                },
            };
            index.append(e, || Ok(())).unwrap();
            entries.push(e);
        }
        let tip = index.prefix().unwrap();
        assert_eq!(tip.count, 32);
        assert_eq!(
            fs::metadata(&path).unwrap().len(),
            HEADER as u64 + 32 * ROW as u64
        );
        let empty = ReadPrefix::open(&path, scope, old, || Ok(())).unwrap();
        assert_eq!(
            empty.member(entries[0].child_key, || Ok(())),
            Err(Error::Missing)
        );
        let current = ReadPrefix::open(&path, scope, tip, || Ok(())).unwrap();
        for i in [0, 15, 31] {
            assert_eq!(
                current.member(entries[i].child_key, || Ok(())).unwrap(),
                entries[i]
            );
        }
        let seq = 133;
        let e = Entry {
            child_key: child_key(scope, seq),
            digest: [7; 32],
            len: 310,
            epoch: [5; 32],
            prior: Tail {
                next: 33,
                chain: [6; 32],
                offset: 32 * 600,
            },
        };
        drop(index);
        let mut index = AppendIndex::resume(&path, scope, tip, || Ok(())).unwrap();
        let newer = index.append(e, || Ok(())).unwrap();
        assert!(matches!(
            AppendIndex::resume(&path, scope, tip, || Ok(())),
            Err(Error::Uncertain)
        ));
        assert_eq!(
            current.member(entries[31].child_key, || Ok(())).unwrap(),
            entries[31]
        );
        assert_eq!(current.member(e.child_key, || Ok(())), Err(Error::Missing));
        assert_eq!(
            ReadPrefix::open(&path, scope, newer, || Ok(()))
                .unwrap()
                .member(e.child_key, || Ok(()))
                .unwrap(),
            e
        );
        let file = OpenOptions::new().write(true).open(&path).unwrap();
        file.write_all_at(&[entries[0].digest[0] ^ 1], HEADER as u64)
            .unwrap();
        file.sync_data().unwrap();
        assert!(matches!(
            ReadPrefix::open(&path, scope, tip, || Ok(())),
            Err(Error::Authentication)
        ));
        assert!(matches!(
            current.member(entries[0].child_key, || Ok(())),
            Err(Error::Authentication)
        ));
    }
}
