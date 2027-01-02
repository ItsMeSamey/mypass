//! Derived app-only append index. Current catalog commits exact prefix
//! generation/base/count/chain, not a new whole index file for every edit.
//! One 120-byte opaque row per durable source operation, no provider store.
//! Future rotation creates a new generation only after checkpoint/receipt
//! coverage; older active leases retain exact referenced source data.
use super::checkpoint_source::Member as CheckpointMember;
use super::locked_catalog::{Entry, Scope};
use super::*;
use std::collections::HashMap;
const MAGIC: &[u8; 8] = b"MPPI\x02\0\0\0";
const HEADER: usize = 8 + 32 * 4 + 8 + 1 + 32 + 32 + 8;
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
fn header(
    scope: Scope,
    generation: [u8; 32],
    base: u64,
    checkpoint: Option<CheckpointMember>,
) -> Result<[u8; HEADER]> {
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
    if let Some(member) = checkpoint {
        if !member.valid(scope) {
            return Err(Error::Authentication);
        }
        h[144] = 1;
        h[145..177].copy_from_slice(&member.child_key);
        h[177..209].copy_from_slice(&member.digest);
        h[209..217].copy_from_slice(&member.len.to_be_bytes());
    }
    Ok(h)
}
fn checkpoint_from_header(scope: Scope, raw: &[u8; HEADER]) -> Result<Option<CheckpointMember>> {
    match raw[144] {
        0 if raw[145..].iter().all(|&b| b == 0) => Ok(None),
        1 => {
            let member = CheckpointMember {
                child_key: raw[145..177].try_into().unwrap(),
                digest: raw[177..209].try_into().unwrap(),
                len: u64::from_be_bytes(raw[209..217].try_into().unwrap()),
            };
            if !member.valid(scope) {
                return Err(Error::Authentication);
            }
            Ok(Some(member))
        }
        _ => Err(Error::Authentication),
    }
}
fn genesis(
    scope: Scope,
    generation: [u8; 32],
    base: u64,
    checkpoint: Option<CheckpointMember>,
) -> Result<Prefix> {
    let h = header(scope, generation, base, checkpoint)?;
    Ok(Prefix {
        generation,
        base,
        count: 0,
        chain: Sha256::new()
            .chain_update(b"MyPass app opaque index genesis v2\0")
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
    durable: Prefix,
    checkpoint: Option<CheckpointMember>,
    usable: bool,
    // Only locally verified/persisted prefixes of this retained exact
    // append handle. Two witnesses cover a prior/pending publication.
    // Never durable authority, never survive resume/rebuild.
    witnesses: std::cell::Cell<[Option<Prefix>; 2]>,
    #[cfg(test)]
    ancestor_scans: std::cell::Cell<usize>,
    #[cfg(test)]
    sync_count: usize,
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
        Self::create_with_checkpoint(path, scope, generation, base, None, owner)
    }
    pub(crate) fn create_with_checkpoint<G>(
        path: &Path,
        scope: Scope,
        generation: [u8; 32],
        base: u64,
        checkpoint: Option<CheckpointMember>,
        owner: impl FnOnce(&File) -> Result<G>,
    ) -> Result<Self> {
        let directory = lock_directory(parent_dir(path))?;
        let _owner = owner(&directory)?;
        let h = header(scope, generation, base, checkpoint)?;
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
        let prefix = genesis(scope, generation, base, checkpoint)?;
        Ok(Self {
            path: path.into(),
            file,
            stamp,
            scope,
            prefix,
            durable: prefix,
            checkpoint,
            usable: true,
            witnesses: std::cell::Cell::new([Some(prefix), None]),
            #[cfg(test)]
            ancestor_scans: std::cell::Cell::new(0),
            #[cfg(test)]
            sync_count: 0,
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
        Self::rebuild_with_checkpoint(path, scope, generation, base, None, entries, owner)
    }
    pub(crate) fn rebuild_with_checkpoint<G>(
        path: &Path,
        scope: Scope,
        generation: [u8; 32],
        base: u64,
        checkpoint: Option<CheckpointMember>,
        entries: &[Entry],
        owner: impl FnOnce(&File) -> Result<G>,
    ) -> Result<Self> {
        if entries.len() > crate::history::LIMIT {
            return Err(Error::TooLarge);
        }
        let directory = lock_directory(parent_dir(path))?;
        let _owner = owner(&directory)?;
        let mut prefix = genesis(scope, generation, base, checkpoint)?;
        let size = HEADER
            .checked_add(entries.len().checked_mul(ROW).ok_or(Error::TooLarge)?)
            .ok_or(Error::TooLarge)?;
        let mut body = Vec::new();
        body.try_reserve_exact(size).map_err(|_| Error::Resource)?;
        body.extend_from_slice(&header(scope, generation, base, checkpoint)?);
        for entry in entries {
            if checkpoint.is_some_and(|c| c.child_key == entry.child_key) {
                return Err(Error::Conflict);
            }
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
        let (actual, _) =
            read_prefix(path, &mut file, stamp, scope, prefix).map_err(|_| Error::Uncertain)?;
        if actual != checkpoint {
            return Err(Error::Uncertain);
        }
        Ok(Self {
            path: path.into(),
            file,
            stamp,
            scope,
            prefix,
            durable: prefix,
            checkpoint,
            usable: true,
            witnesses: std::cell::Cell::new([Some(prefix), None]),
            #[cfg(test)]
            ancestor_scans: std::cell::Cell::new(0),
            #[cfg(test)]
            sync_count: 0,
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
        let (checkpoint, _) = read_prefix(path, &mut file, stamp, scope, prefix)?;
        // Complete bytes visible after process death may only be pending
        // page-cache data, not the previously acknowledged provider
        // durable prefix. One real same-lock barrier before marking any
        // resumed exact authenticated prefix durable.
        file.sync_data().map_err(|_| Error::Uncertain)?;
        if Stamp::pair(path, &file).map_err(|_| Error::Uncertain)? != stamp {
            return Err(Error::Uncertain);
        }
        drop(directory);
        Ok(Self {
            path: path.into(),
            file,
            stamp,
            scope,
            prefix,
            durable: prefix,
            checkpoint,
            usable: true,
            witnesses: std::cell::Cell::new([Some(prefix), None]),
            #[cfg(test)]
            ancestor_scans: std::cell::Cell::new(0),
            #[cfg(test)]
            sync_count: 1,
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
        if self.durable != prefix {
            return Err(Error::Uncertain);
        }
        Ok(())
    }
    fn remember_prefix(&self, prefix: Prefix) {
        let [latest, _] = self.witnesses.get();
        if latest != Some(prefix) {
            self.witnesses.set([Some(prefix), latest]);
        }
    }
    // Called only after the exact current catalog and index have durably
    // persisted under the same app directory lock.
    pub(super) fn remember_published(&self, prefix: Prefix) -> Result<()> {
        if !self.usable || self.durable != prefix || self.prefix != prefix {
            return Err(Error::Uncertain);
        }
        self.remember_prefix(prefix);
        Ok(())
    }
    // An authenticated old catalog must commit an exact prefix of this
    // SAME retained index inode. On a cache miss (e.g. process restart)
    // verify the full old prefix once. Each later append revalidates the
    // actual file stamp and cannot invalidate previously verified rows.
    pub(super) fn confirm_prior_locked(
        &self,
        expected: Prefix,
        directory: &File,
    ) -> Result<()> {
        self.confirm_locked(&self.path, self.scope, self.durable, directory)?;
        if expected.generation != self.durable.generation || expected.base != self.durable.base
            || expected.count > self.durable.count {
            return Err(Error::Conflict);
        }
        if !self.witnesses.get().contains(&Some(expected)) {
            let mut file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
                .open(&self.path).map_err(|_| Error::Missing)?;
            if Stamp::pair(&self.path, &file)? != self.stamp {
                return Err(Error::Conflict);
            }
            let (checkpoint, _) = read_prefix(&self.path, &mut file, self.stamp, self.scope, expected)?;
            if checkpoint != self.checkpoint || Stamp::pair(&self.path, &self.file)? != self.stamp {
                return Err(Error::Conflict);
            }
            #[cfg(test)]
            self.ancestor_scans.set(self.ancestor_scans.get() + 1);
        }
        self.remember_prefix(expected);
        Ok(())
    }
    #[cfg(test)]
    pub(crate) fn ancestor_scans(&self) -> usize {
        self.ancestor_scans.get()
    }
    pub(crate) fn scope(&self) -> Scope {
        self.scope
    }
    pub(crate) fn durable_prefix(&self) -> Result<Prefix> {
        if !self.usable {
            return Err(Error::Uncertain);
        }
        Ok(self.durable)
    }
    pub(crate) fn checkpoint(&self) -> Result<Option<CheckpointMember>> {
        if !self.usable {
            return Err(Error::Uncertain);
        }
        Ok(self.checkpoint)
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
        self.append_checked(e, owner, true)
    }
    /// Authoritative journal already durably committed before this
    /// DERIVED index row. Buffer exact row before UI reply, do not fsync
    /// until actual coalesced catalog publication. No head may reference
    /// pending prefix; crash rebuild from native journal.
    pub(crate) fn append_pending_with_current<G>(
        &mut self,
        e: Entry,
        owner: impl FnOnce(&File) -> Result<G>,
    ) -> Result<Prefix> {
        self.append_checked(e, owner, false)
    }
    fn append_checked<G>(
        &mut self,
        e: Entry,
        owner: impl FnOnce(&File) -> Result<G>,
        sync: bool,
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
        if self.checkpoint.is_some_and(|c| c.child_key == e.child_key) {
            return Err(Error::Conflict);
        }
        let raw = encode(self.scope, self.prefix.next()?, e)?;
        let next = advance(self.prefix, &raw)?;
        self.usable = false;
        self.file.write_all(&raw).map_err(|_| Error::Uncertain)?;
        if sync {
            self.file.sync_data().map_err(|_| Error::Uncertain)?;
            #[cfg(test)]
            {
                self.sync_count += 1;
            }
        }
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
        if sync {
            self.durable = next;
        }
        self.usable = true;
        drop(directory);
        Ok(next)
    }
    /// Actual catalog owner first flushes all batched derived rows once.
    /// Exact prefix identity before/after sync; if any uncertainty, this
    /// handle is unusable until rebuilt from immutable app journal.
    pub(crate) fn flush_with_current<G>(
        &mut self,
        owner: impl FnOnce(&File) -> Result<G>,
    ) -> Result<Prefix> {
        if !self.usable {
            return Err(Error::Uncertain);
        }
        let dir = lock_directory(parent_dir(&self.path))?;
        let _owner = owner(&dir)?;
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
        if self.durable == self.prefix {
            return Ok(self.prefix);
        }
        self.usable = false;
        self.file.sync_data().map_err(|_| Error::Uncertain)?;
        #[cfg(test)]
        {
            self.sync_count += 1;
        }
        if Stamp::pair(&self.path, &self.file).map_err(|_| Error::Uncertain)? != self.stamp {
            return Err(Error::Uncertain);
        }
        self.durable = self.prefix;
        self.usable = true;
        Ok(self.prefix)
    }
}
fn read_prefix(
    path: &Path,
    file: &mut File,
    stamp: Stamp,
    scope: Scope,
    prefix: Prefix,
) -> Result<(Option<CheckpointMember>, HashMap<[u8; 32], (u64, Entry)>)> {
    if prefix.count > crate::history::LIMIT as u64 || prefix.offset()? > stamp.len {
        return Err(Error::Authentication);
    }
    let mut h = [0; HEADER];
    file.read_exact(&mut h).map_err(|_| Error::Io)?;
    let checkpoint = checkpoint_from_header(scope, &h)?;
    if h != header(scope, prefix.generation, prefix.base, checkpoint)? {
        return Err(Error::Authentication);
    }
    let mut current = genesis(scope, prefix.generation, prefix.base, checkpoint)?;
    let mut entries = HashMap::new();
    entries
        .try_reserve(prefix.count as usize)
        .map_err(|_| Error::Resource)?;
    for _ in 0..prefix.count {
        let mut raw = [0; ROW];
        file.read_exact(&mut raw).map_err(|_| Error::Io)?;
        let seq = current.next()?;
        let e = decode(scope, seq, &raw)?;
        if checkpoint.is_some_and(|c| c.child_key == e.child_key) {
            return Err(Error::Conflict);
        }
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
    Ok((checkpoint, entries))
}
pub(crate) struct ReadPrefix {
    path: PathBuf,
    file: File,
    stamp: Stamp,
    scope: Scope,
    prefix: Prefix,
    checkpoint: Option<CheckpointMember>,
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
        let (checkpoint, entries) = read_prefix(path, &mut file, stamp, scope, prefix)?;
        Ok(Self {
            path: path.into(),
            file,
            stamp,
            scope,
            prefix,
            checkpoint,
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
    pub(super) fn checkpoint(&self) -> Option<CheckpointMember> {
        self.checkpoint
    }
    pub(super) fn checkpoint_locked(&self, directory: &File) -> Result<Option<CheckpointMember>> {
        self.header_stamp_locked(directory)?;
        Ok(self.checkpoint)
    }
    fn header_stamp_locked(&self, directory: &File) -> Result<Stamp> {
        same_directory(&self.path, directory)?;
        let current = Stamp::pair(&self.path, &self.file)?;
        if current.dev != self.stamp.dev
            || current.ino != self.stamp.ino
            || current.len < self.prefix.offset()?
        {
            return Err(Error::Conflict);
        }
        let mut raw = [0; HEADER];
        self.file
            .read_exact_at(&mut raw, 0)
            .map_err(|_| Error::Io)?;
        if raw
            != header(
                self.scope,
                self.prefix.generation,
                self.prefix.base,
                self.checkpoint,
            )?
            || Stamp::pair(&self.path, &self.file)? != current
        {
            return Err(Error::Authentication);
        }
        Ok(current)
    }
    pub(super) fn member_locked(&self, key: [u8; 32], directory: &File) -> Result<Entry> {
        let current = self.header_stamp_locked(directory)?;
        let (offset, e) = self.entries.get(&key).copied().ok_or(Error::Missing)?;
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
    fn exact_derived_pending_rows_do_not_fsync_until_coalesced_flush() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("index");
        let scope = Scope {
            account: [31; 32],
            incarnation: [32; 32],
            writer: [33; 32],
        };
        let mut index = AppendIndex::create(&path, scope, [34; 32], 1, || Ok(())).unwrap();
        for seq in 1..=100 {
            index
                .append_pending_with_current(
                    Entry {
                        child_key: child_key(scope, seq),
                        digest: Sha256::digest(seq.to_be_bytes()).into(),
                        len: 100,
                        epoch: [35; 32],
                        prior: Tail {
                            next: seq,
                            chain: [36; 32],
                            offset: seq * 100,
                        },
                    },
                    |_| Ok(()),
                )
                .unwrap();
        }
        assert_eq!(index.sync_count, 0);
        assert_eq!(index.durable_prefix().unwrap().count, 0);
        assert_eq!(index.flush_with_current(|_| Ok(())).unwrap().count, 100);
        assert_eq!(index.sync_count, 1);
        index.flush_with_current(|_| Ok(())).unwrap();
        assert_eq!(index.sync_count, 1);
        index
            .append(
                Entry {
                    child_key: child_key(scope, 101),
                    digest: [37; 32],
                    len: 100,
                    epoch: [35; 32],
                    prior: Tail {
                        next: 101,
                        chain: [36; 32],
                        offset: 10100,
                    },
                },
                || Ok(()),
            )
            .unwrap();
        assert_eq!(index.sync_count, 2);
        assert_eq!(index.durable_prefix().unwrap().count, 101);
    }
    #[test]
    fn complete_pending_visible_after_drop_resume_requires_real_durability_barrier() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("index");
        let scope = Scope {
            account: [61; 32],
            incarnation: [62; 32],
            writer: [63; 32],
        };
        let mut index = AppendIndex::create(&path, scope, [64; 32], 1, || Ok(())).unwrap();
        let pending = index
            .append_pending_with_current(
                Entry {
                    child_key: child_key(scope, 1),
                    digest: [65; 32],
                    len: 100,
                    epoch: [66; 32],
                    prior: Tail {
                        next: 1,
                        chain: [67; 32],
                        offset: 0,
                    },
                },
                |_| Ok(()),
            )
            .unwrap();
        assert_eq!(index.sync_count, 0);
        assert_eq!(index.durable_prefix().unwrap().count, 0);
        {
            let lock = lock_directory(parent_dir(&path)).unwrap();
            assert_eq!(
                index.confirm_locked(&path, scope, pending, &lock),
                Err(Error::Uncertain)
            );
        }
        // Process-like dropped owner leaves complete bytes visible, not a
        // previous durability receipt. Actual native journal supplies exact
        // reviewed prefix on restart.
        drop(index);
        let resumed = AppendIndex::resume(&path, scope, pending, || Ok(())).unwrap();
        assert_eq!(resumed.sync_count, 1);
        assert_eq!(resumed.durable_prefix().unwrap(), pending);
        let lock = lock_directory(parent_dir(&path)).unwrap();
        resumed
            .confirm_locked(&path, scope, pending, &lock)
            .unwrap();
    }
    #[test]
    #[ignore = "explicit actual native derived-index storage benchmark"]
    fn benchmark_pending_vs_per_row_durable_1000() {
        use std::time::Instant;
        let dir = tempfile::tempdir().unwrap();
        let scope = Scope {
            account: [51; 32],
            incarnation: [52; 32],
            writer: [53; 32],
        };
        let a = dir.path().join("immediate");
        let b = dir.path().join("pending");
        let mut immediate = AppendIndex::create(&a, scope, [54; 32], 1, || Ok(())).unwrap();
        let mut pending = AppendIndex::create(&b, scope, [55; 32], 1, || Ok(())).unwrap();
        let entries = (1u64..=1000)
            .map(|seq| Entry {
                child_key: child_key(scope, seq),
                digest: Sha256::digest(seq.to_be_bytes()).into(),
                len: 300,
                epoch: [56; 32],
                prior: Tail {
                    next: seq,
                    chain: [57; 32],
                    offset: seq * 500,
                },
            })
            .collect::<Vec<_>>();
        let start = Instant::now();
        for e in &entries {
            immediate.append(*e, || Ok(())).unwrap();
        }
        let direct_us = start.elapsed().as_micros();
        let start = Instant::now();
        for e in &entries {
            pending.append_pending_with_current(*e, |_| Ok(())).unwrap();
        }
        let buffered_us = start.elapsed().as_micros();
        let start = Instant::now();
        pending.flush_with_current(|_| Ok(())).unwrap();
        let flush_us = start.elapsed().as_micros();
        assert_eq!((immediate.sync_count, pending.sync_count), (1000, 1));
        let a_bytes = fs::metadata(&a).unwrap().len();
        let b_bytes = fs::metadata(&b).unwrap().len();
        assert_eq!(a_bytes, b_bytes);
        let left =
            ReadPrefix::open(&a, scope, immediate.durable_prefix().unwrap(), || Ok(())).unwrap();
        let right =
            ReadPrefix::open(&b, scope, pending.durable_prefix().unwrap(), || Ok(())).unwrap();
        for &i in &[0, 1, 511, 999] {
            assert_eq!(
                left.member(entries[i].child_key, || Ok(())).unwrap(),
                right.member(entries[i].child_key, || Ok(())).unwrap()
            );
        }
        println!("MYPASS_DERIVED_INDEX_BUFFERED rows=1000 direct_syncs={} pending_syncs={} direct_us={} buffered_us={} flush_us={} each_bytes={}",
            immediate.sync_count,pending.sync_count,direct_us,buffered_us,flush_us,a_bytes);
    }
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
