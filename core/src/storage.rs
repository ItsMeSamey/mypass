// Source-held journal integration primitive; no existing storage behavior changed.
//! Encrypted bytes only. Callers supply a stable path in a trusted private
//! local directory. Every writer must use the same directory lock. Readers
//! get a consistent inode from open even if a writer replaces the name.
pub(crate) mod journal;
pub(crate) mod generation;
use crate::{Error, Result};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::{fd::AsRawFd, unix::fs::{MetadataExt, OpenOptionsExt}},
    path::{Path, PathBuf},
};

pub(crate) fn read(path: &Path, max: usize) -> Result<Vec<u8>> {
    read_open(path, max).map(|(_, bytes)| bytes)
}

fn read_open(path: &Path, max: usize) -> Result<(File, Vec<u8>)> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
        .map_err(|_| Error::Io)?;
    let meta = file.metadata().map_err(|_| Error::Io)?;
    if !meta.is_file() {
        return Err(Error::Io);
    }
    if meta.len() > max as u64 {
        return Err(Error::TooLarge);
    }
    // Bound even a file that grew after metadata().
    let mut bytes = Vec::new();
    (&file).take((max as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Io)?;
    if bytes.len() > max {
        return Err(Error::TooLarge);
    }
    Ok((file, bytes))
}

// Only the exact same opened regular descriptor is returned. Bound the
// extra working memory independently of vault size; never acknowledge a
// prefix comparison, even if the file changes size after metadata().
const COMPARE_CHUNK: usize = 32 * 1024;
fn matching_reader(reader: impl Read, expected: &[u8]) -> Result<()> {
    let mut reader = reader.take((expected.len() as u64).saturating_add(1));
    let mut scratch = [0u8; COMPARE_CHUNK];
    let mut offset = 0usize;
    let mut equal = true;
    loop {
        let n = match reader.read(&mut scratch) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(Error::Io),
        };
        // Continue reading a mismatching file through the original
        // expected+1 bound so a later I/O error retains its old priority.
        if n > expected.len().saturating_sub(offset) {
            return Err(Error::Conflict);
        }
        equal &= scratch[..n] == expected[offset..offset + n];
        offset += n;
    }
    if equal && offset == expected.len() { Ok(()) } else { Err(Error::Conflict) }
}

fn matching_file(path: &Path, expected: &[u8]) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
        .map_err(|_| Error::Io)?;
    let meta = file.metadata().map_err(|_| Error::Io)?;
    if !meta.is_file() { return Err(Error::Io); }
    if meta.len() > expected.len() as u64 { return Err(Error::Conflict); }
    matching_reader(&file, expected)?;
    Ok(file)
}

fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

fn open_directory(parent: &Path) -> Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(parent)
        .map_err(|_| Error::Io)
}

fn try_lock(dir: File) -> Result<File> {
    // SAFETY: dir owns a valid descriptor throughout this call. Closing
    // it on drop releases the lock, including on early returns.
    if unsafe { libc::flock(dir.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return Ok(dir);
    }
    Err(match io::Error::last_os_error().kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => Error::Busy,
        _ => Error::Io,
    })
}

fn lock_directory(parent: &Path) -> Result<File> {
    try_lock(open_directory(parent)?)
}

struct Staged {
    path: PathBuf,
    pending: bool,
}

impl Drop for Staged {
    fn drop(&mut self) {
        if self.pending {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[cfg(test)]
pub(crate) fn write(path: &Path, expected: Option<&[u8]>, new: &[u8]) -> Result<()> {
    write_guarded(path, expected, new, || Ok(()))
}

// Test-only, scoped to one synthetic path. No production fault controls.
#[cfg(test)]
static FAIL_NEXT_DIRECTORY_SYNC: std::sync::Mutex<Vec<PathBuf>> =
    std::sync::Mutex::new(Vec::new());

#[cfg(test)]
pub(crate) fn fail_next_directory_sync(path: PathBuf) {
    FAIL_NEXT_DIRECTORY_SYNC.lock().unwrap().push(path);
}

#[cfg(test)]
fn take_directory_sync_fault(path:&Path)->bool {
    let mut fault=FAIL_NEXT_DIRECTORY_SYNC.lock().unwrap();
    if let Some(i)=fault.iter().position(|p|p==path){fault.swap_remove(i);true}else{false}
}

/// The guard runs under the writer lock after staging and immediately before
/// publication. Cancellation after this point cannot retract a published file.
pub(crate) fn write_guarded(
    path: &Path,
    expected: Option<&[u8]>,
    new: &[u8],
    before_publish: impl FnOnce() -> Result<()>,
) -> Result<()> {
    #[cfg(test)]
    {
        if take_directory_sync_fault(path) {
            return commit(path, expected, new, before_publish,
                |_| Err(io::Error::other("synthetic directory sync failure")));
        }
    }
    commit(path, expected, new, before_publish, File::sync_all)
}

/// Keep the returned directory handle alive through the protected copy.
pub(crate) fn current(path: &Path, expected: &[u8]) -> Result<File> {
    path.file_name().ok_or(Error::Io)?;
    let directory = lock_directory(parent_dir(path))?;
    matching_file(path, expected)?;
    Ok(directory)
}

/// Retain source exclusion through destination publication. Directory identity
/// avoids taking a second lock on the same inode through a different path.
pub(crate) fn backup(
    path: &Path,
    expected: &[u8],
    dest: &Path,
    guard: impl FnOnce() -> Result<()>,
) -> Result<()> {
    publish_snapshot(path, expected, dest, expected, guard)
}

/// Recheck the authenticated input and hold its lock through publication,
/// destination sync and readback. Both locks are nonblocking. Two callers
/// copying in opposite directions can return Busy, but never wait on each other.
pub(crate) fn publish_snapshot(
    path: &Path,
    expected: &[u8],
    dest: &Path,
    bytes: &[u8],
    guard: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let source = current(path, expected)?;
    let target = open_directory(parent_dir(dest))?;
    let a = source.metadata().map_err(|_| Error::Io)?;
    let b = target.metadata().map_err(|_| Error::Io)?;
    let locked_target;
    let directory = if (a.dev(), a.ino()) == (b.dev(), b.ino()) {
        &source
    } else {
        locked_target = try_lock(target)?;
        &locked_target
    };
    publish(directory, dest, false, bytes, guard, File::sync_all)?;
    matching_file(dest, bytes).map_err(|_| Error::Uncertain)?;
    Ok(())
}

/// Confirm an already-published immutable snapshot and its exact source
/// under one directory writer lock. No cooperating writer can advance the
/// vault between checking its committed bytes and reading the export.
#[cfg(feature = "centeral")]
pub(crate) fn confirm_snapshot(
    source: &Path, expected: &[u8], dest: &Path, bytes: &[u8],
    fence: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let directory = lock_directory(parent_dir(source))?;
    let target_dir = open_directory(parent_dir(dest))?;
    let a = directory.metadata().map_err(|_| Error::Io)?;
    let b = target_dir.metadata().map_err(|_| Error::Io)?;
    if (a.dev(), a.ino()) != (b.dev(), b.ino()) { return Err(Error::Invalid); }
    let original = matching_file(source, expected)?;
    let export = matching_file(dest, bytes)?;
    original.sync_all().map_err(|_| Error::Uncertain)?;
    export.sync_all().map_err(|_| Error::Uncertain)?;
    directory.sync_all().map_err(|_| Error::Uncertain)?;
    fence()
}

#[cfg(feature = "centeral")]
fn same_regular_state(a:&fs::Metadata,b:&fs::Metadata)->bool {
    a.is_file() && b.is_file() &&
    (a.dev(),a.ino(),a.len(),a.mtime(),a.mtime_nsec(),a.ctime(),a.ctime_nsec(),a.mode(),a.uid(),a.nlink()) ==
    (b.dev(),b.ino(),b.len(),b.mtime(),b.mtime_nsec(),b.ctime(),b.ctime_nsec(),b.mode(),b.uid(),b.nlink())
}

#[cfg(feature = "centeral")]
fn stable_matching_file(path:&Path,expected:&[u8])->Result<(File,fs::Metadata)> {
    let file=OpenOptions::new().read(true)
        .custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_NOCTTY).open(path).map_err(|_|Error::Io)?;
    let before=file.metadata().map_err(|_|Error::Io)?;
    if !before.is_file()||before.len()!=expected.len() as u64{return Err(Error::Conflict);}
    matching_reader(&file,expected)?;
    let after=file.metadata().map_err(|_|Error::Io)?;
    if !same_regular_state(&before,&after){return Err(Error::Conflict);}
    Ok((file,after))
}

#[cfg(feature = "centeral")]
fn stable_name(file:&File,path:&Path,prior:&fs::Metadata)->Result<()> {
    let current=file.metadata().map_err(|_|Error::Io)?;
    let named=fs::symlink_metadata(path).map_err(|_|Error::Io)?;
    if !same_regular_state(prior,&current)||!same_regular_state(prior,&named){return Err(Error::Conflict);}
    Ok(())
}

/// Remove exactly one obsolete immutable export while holding the same
/// app-private directory lock for source vault and both export descriptors.
/// The caller supplies the current typed published successor/lease proof;
/// this helper cannot turn a pathname or stored bytes into authority. The
/// returned guard must retain that live owner/generation through unlink/fsync.
#[cfg(feature = "centeral")]
pub(crate) fn retire_snapshot_pair<G>(
    source: &Path, expected: &[u8], predecessor: &Path, prior: &[u8],
    successor: &Path, next: &[u8], fence: impl FnOnce() -> Result<G>,
) -> Result<()> {
    if source == predecessor || source == successor || predecessor == successor { return Err(Error::Invalid); }
    let directory = lock_directory(parent_dir(source))?;
    let old_dir = open_directory(parent_dir(predecessor))?;
    let new_dir = open_directory(parent_dir(successor))?;
    let meta = directory.metadata().map_err(|_| Error::Io)?;
    for dir in [&old_dir, &new_dir] {
        let other = dir.metadata().map_err(|_| Error::Io)?;
        if (meta.dev(),meta.ino()) != (other.dev(),other.ino()) { return Err(Error::Invalid); }
    }
    let (original,source_meta) = stable_matching_file(source,expected)?;
    let (old,old_meta) = stable_matching_file(predecessor,prior)?;
    let (replacement,next_meta) = stable_matching_file(successor,next)?;
    if (old_meta.dev(),old_meta.ino()) == (next_meta.dev(),next_meta.ino()) ||
        old_meta.nlink()!=1 || next_meta.nlink()!=1 ||
        old_meta.mode()&0o077!=0 || next_meta.mode()&0o077!=0 ||
        old_meta.uid()!=unsafe{libc::geteuid()} || next_meta.uid()!=unsafe{libc::geteuid()} {
        return Err(Error::Conflict);
    }
    // Durability of unchanged source and replacement is established before
    // dropping anything. Exact typed proof is a local nonblocking fence, not
    // a remote request while the app directory lock is held.
    original.sync_all().map_err(|_| Error::Uncertain)?;
    replacement.sync_all().map_err(|_| Error::Uncertain)?;
    directory.sync_all().map_err(|_| Error::Uncertain)?;
    let owner_guard=fence()?;
    stable_name(&original,source,&source_meta)?;
    stable_name(&replacement,successor,&next_meta)?;
    stable_name(&old,predecessor,&old_meta)?;
    fs::remove_file(predecessor).map_err(|_| Error::Io)?;
    // If this fails, the unlink may have happened but its crash durability
    // is unknown. Caller must reconcile and never claim confirmed retirement.
    #[cfg(test)]
    if take_directory_sync_fault(predecessor){return Err(Error::Uncertain);}
    let result=directory.sync_all().map_err(|_| Error::Uncertain);
    drop(owner_guard);
    result
}

/// Confirm only the exact candidate ciphertext. Sync the same inode we
/// compared and its directory while excluding all cooperating writers.
pub(crate) fn confirm(path: &Path, expected: &[u8]) -> Result<()> {
    path.file_name().ok_or(Error::Io)?;
    let directory = lock_directory(parent_dir(path))?;
    let file = matching_file(path, expected)?;
    file.sync_all().map_err(|_| Error::Uncertain)?;
    directory.sync_all().map_err(|_| Error::Uncertain)
}

fn commit(
    path: &Path,
    expected: Option<&[u8]>,
    new: &[u8],
    before_publish: impl FnOnce() -> Result<()>,
    sync_dir: impl FnOnce(&File) -> io::Result<()>,
) -> Result<()> {
    let directory = lock_directory(parent_dir(path))?;
    if let Some(prior) = expected {
        matching_file(path, prior)?;
    }
    publish(&directory, path, expected.is_some(), new, before_publish, sync_dir)
}

// Android may deny hard links even in a writable private directory.
// Use the syscall directly because bionic exposes renameat2 only from API 30.
#[cfg(any(target_os = "android", all(test, target_os = "linux")))]
fn rename_new(directory: &File, tmp: &Path, path: &Path) -> io::Result<()> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let basename = |p: &Path| {
        let name = p.file_name().ok_or(io::ErrorKind::InvalidInput)?;
        CString::new(name.as_bytes()).map_err(io::Error::from)
    };
    let from = basename(tmp)?;
    let to = basename(path)?;
    let fd = directory.as_raw_fd();
    // SAFETY: both NUL-terminated names and the locked directory outlive this call.
    let rc = unsafe {
        libc::syscall(libc::SYS_renameat2, fd, from.as_ptr(), fd, to.as_ptr(),
                      libc::RENAME_NOREPLACE)
    };
    if rc == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

fn publish(
    directory: &File,
    path: &Path,
    replace: bool,
    new: &[u8],
    before_publish: impl FnOnce() -> Result<()>,
    sync_dir: impl FnOnce(&File) -> io::Result<()>,
) -> Result<()> {
    let name = path.file_name().ok_or(Error::Io)?;
    let parent = parent_dir(path);
    let mut random = [0u8; 16];
    getrandom::getrandom(&mut random).map_err(|_| Error::Random)?;
    let tmp = parent.join(format!(".mypass-{:032x}.tmp", u128::from_le_bytes(random)));
    if tmp.file_name() == Some(name) {
        return Err(Error::Conflict);
    }
    let mut out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|_| Error::Io)?;
    let mut staged = Staged {
        path: tmp,
        pending: true,
    };
    out.write_all(new).map_err(|_| Error::Io)?;
    out.sync_all().map_err(|_| Error::Io)?;
    drop(out);
    before_publish()?;

    if replace {
        fs::rename(&staged.path, path).map_err(|_| Error::Io)?;
    } else {
        // Never replace an existing name, including a dangling symlink.
        #[cfg(target_os = "android")]
        let result = rename_new(directory, &staged.path, path);
        #[cfg(not(target_os = "android"))]
        let result = fs::hard_link(&staged.path, path);
        result.map_err(|err| match err.kind() {
            io::ErrorKind::AlreadyExists => Error::Conflict,
            _ => Error::Io,
        })?;
        #[cfg(not(target_os = "android"))]
        fs::remove_file(&staged.path).map_err(|_| Error::Uncertain)?;
    }
    // The staged name no longer exists. Disable cleanup before unlocking.
    staged.pending = false;
    // Once published, failure means durability is unknown. Reopen the
    // destination before deciding whether to retry.
    sync_dir(directory).map_err(|_| Error::Uncertain)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::fs::{symlink, PermissionsExt},
        sync::Barrier,
        thread,
    };

    #[test]
    fn exact_stream_matches_large_and_chunk_boundary_ciphertext() {
        let expected: Vec<u8> = (0..32 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
        assert_eq!(matching_reader(expected.as_slice(), &expected), Ok(()));
        let mut actual = expected.clone();
        for index in [0, COMPARE_CHUNK - 1, COMPARE_CHUNK, COMPARE_CHUNK + 1, expected.len() - 1] {
            actual[index] ^= 1;
            assert_eq!(matching_reader(actual.as_slice(), &expected), Err(Error::Conflict));
            actual[index] ^= 1;
        }
        assert_eq!(matching_reader(&actual[..actual.len() - 1], &expected), Err(Error::Conflict));
        actual.push(0);
        assert_eq!(matching_reader(actual.as_slice(), &expected), Err(Error::Conflict));
        assert_eq!(matching_reader(&[][..], &[]), Ok(()));
        assert_eq!(matching_reader(&[1][..], &[]), Err(Error::Conflict));
    }
    #[test]
    fn matching_file_retains_exact_descriptor_and_rejects_nonregular() {
        use std::os::unix::ffi::OsStrExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("synthetic");
        let old = dir.path().join("old");
        let link = dir.path().join("link");
        let fifo = dir.path().join("fifo");
        fs::write(&path, b"old bytes").unwrap();
        let file = matching_file(&path, b"old bytes").unwrap();
        let original = file.metadata().unwrap();
        fs::rename(&path, &old).unwrap();
        fs::write(&path, b"new bytes").unwrap();
        assert_eq!(file.metadata().unwrap().ino(), original.ino());
        assert_eq!(fs::metadata(&old).unwrap().ino(), original.ino());
        assert_ne!(fs::metadata(&path).unwrap().ino(), original.ino());
        assert_eq!(matching_file(&path, b"old bytes").unwrap_err(), Error::Conflict);
        symlink(&old, &link).unwrap();
        assert_eq!(matching_file(&link, b"old bytes").unwrap_err(), Error::Io);
        assert_eq!(matching_file(dir.path(), b"").unwrap_err(), Error::Io);
        let name = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        assert_eq!(matching_file(&fifo, b"").unwrap_err(), Error::Io);
    }
    #[test]
    fn exact_stream_partial_reads_and_late_error_preserve_old_priority() {
        struct Fault { sent: bool, interrupted: bool }
        impl Read for Fault {
            fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
                if !self.interrupted {
                    self.interrupted = true;
                    return Err(io::ErrorKind::Interrupted.into());
                }
                if self.sent { return Err(io::ErrorKind::Other.into()); }
                self.sent = true;
                into[0] = 99;
                Ok(1)
            }
        }
        assert_eq!(matching_reader(Fault { sent: false, interrupted: false }, &[1, 2]), Err(Error::Io));
        struct One<'a>(&'a [u8]);
        impl Read for One<'_> {
            fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
                if self.0.is_empty() || into.is_empty() { return Ok(0); }
                into[0] = self.0[0]; self.0 = &self.0[1..];
                Ok(1)
            }
        }
        assert_eq!(matching_reader(One(b"123"), b"123"), Ok(()));
        assert_eq!(matching_reader(One(b"1234"), b"123"), Err(Error::Conflict));
    }
    #[cfg(any(target_os = "android", target_os = "linux"))]
    #[test]
    fn rename_new_preserves_existing_files_and_dangling_links() {
        let dir = tempfile::tempdir().unwrap();
        let lock = lock_directory(dir.path()).unwrap();
        let tmp = dir.path().join("stage");
        let dest = dir.path().join("vault");
        let link = dir.path().join("link");
        fs::write(&tmp, b"original").unwrap();
        rename_new(&lock, &tmp, &dest).unwrap();
        assert!(!tmp.exists());
        fs::write(&tmp, b"replacement").unwrap();
        symlink("missing", &link).unwrap();
        for entry in [&dest, &link] {
            assert_eq!(rename_new(&lock, &tmp, entry).unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        }
        assert!(link.is_symlink());
        assert_eq!(fs::read(dest).unwrap(), b"original");
        assert_eq!(fs::read(tmp).unwrap(), b"replacement");
    }

    #[test]
    fn publication_without_directory_sync_is_uncertain() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault");
        write(&path, None, b"original").unwrap();
        let outcome = commit(&path, Some(b"original"), b"changed", || Ok(()),
            |_| Err(io::Error::other("simulated directory sync failure")));
        assert_eq!(outcome, Err(Error::Uncertain));
        assert_eq!(read(&path, 8).unwrap(), b"changed");
        assert_eq!(confirm(&path, b"original"), Err(Error::Conflict));
        assert_eq!(confirm(&path, b"changed"), Ok(()));
    }

    #[test]
    fn canceled_create_and_update_never_publish() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault");
        let cancel = || Err(Error::Canceled);
        assert_eq!(write_guarded(&path, None, b"first", cancel), Err(Error::Canceled));
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
        write_guarded(&path, None, b"first", || Ok(())).unwrap();
        let result = write_guarded(&path, Some(b"first"), b"second", cancel);
        assert_eq!(result, Err(Error::Canceled));
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
        confirm(&path, b"first").unwrap();
    }

    #[test]
    fn confirmation_requires_exact_regular_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault");
        let link = dir.path().join("link");
        assert_eq!(confirm(&path, b"abc"), Err(Error::Io));
        write(&path, None, b"abc").unwrap();
        symlink(&path, &link).unwrap();
        assert_eq!(confirm(&link, b"abc"), Err(Error::Io));
        for wrong in [b"ab".as_slice(), b"abd", b"abcd"] {
            assert_eq!(confirm(&path, wrong), Err(Error::Conflict));
        }
        write(&path, Some(b"abc"), b"xyz").unwrap();
        assert_eq!(confirm(&path, b"abc"), Err(Error::Conflict));
        confirm(&path, b"xyz").unwrap();
    }

    #[test]
    fn precommit_failure_preserves_original_and_removes_staging() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault");
        write(&path, None, b"original").unwrap();
        let failure = commit(&path, Some(b"original"), b"changed", || {
            assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
            assert_eq!(read(&path, 8).unwrap(), b"original");
            Err(Error::Io)
        }, File::sync_all);
        assert!(matches!(failure, Err(Error::Io)));
        assert_eq!(read(&path, 8).unwrap(), b"original");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
        let mode = fs::metadata(path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn concurrent_updates_have_one_winner() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault");
        write(&path, None, b"initial").unwrap();
        let barrier = Barrier::new(2);
        let update = |bytes: &[u8]| {
            barrier.wait();
            write(&path, Some(b"initial"), bytes)
        };
        thread::scope(|scope| {
            let first = scope.spawn(|| update(b"a"));
            let second = scope.spawn(|| update(b"longer value"));
            let winner: &[u8] = match (first.join().unwrap(), second.join().unwrap()) {
                (Ok(()), Err(Error::Conflict | Error::Busy)) => b"a",
                (Err(Error::Conflict | Error::Busy), Ok(())) => b"longer value",
                _ => panic!("expected exactly one successful update"),
            };
            assert_eq!(read(&path, 12).unwrap(), winner);
        });
    }

    #[test]
    fn held_lock_returns_busy_without_changing_the_vault() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault");
        let dest = dir.path().join("copy");
        write(&path, None, b"old").unwrap();
        let held = current(&path, b"old").unwrap();
        assert!(matches!(current(&path, b"old"), Err(Error::Busy)));
        assert_eq!(confirm(&path, b"old"), Err(Error::Busy));
        assert_eq!(write(&path, Some(b"old"), b"new"), Err(Error::Busy));
        assert_eq!(backup(&path, b"old", &dest, || Ok(())), Err(Error::Busy));
        assert_eq!(read(&path, 3).unwrap(), b"old");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
        drop(held);
        write(&path, Some(b"old"), b"new").unwrap();
        assert!(matches!(current(&path, b"old"), Err(Error::Conflict)));
        assert_eq!(read(&path, 3).unwrap(), b"new");
    }

    #[test]
    fn backup_handles_directory_alias_and_rejects_stale_or_existing_copy() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault");
        let child = dir.path().join("child");
        fs::create_dir(&child).unwrap();
        let dest = child.join("../copy");
        write(&path, None, b"new").unwrap();
        assert_eq!(backup(&path, b"old", &dest, || Ok(())), Err(Error::Conflict));
        assert!(!dest.exists());
        backup(&path, b"new", &dest, || Ok(())).unwrap();
        write(&path, Some(b"new"), b"next").unwrap();
        assert_eq!(backup(&path, b"next", &dest, || Ok(())), Err(Error::Conflict));
        assert_eq!(read(&dest, 4).unwrap(), b"new");
    }

    #[test]
    fn backup_holds_both_directories_and_releases_on_cancel() {
        let src_dir = tempfile::tempdir().unwrap();
        let dst_dir = tempfile::tempdir().unwrap();
        let path = src_dir.path().join("vault");
        let dest = dst_dir.path().join("copy");
        write(&path, None, b"old").unwrap();
        let held = lock_directory(dst_dir.path()).unwrap();
        assert_eq!(backup(&path, b"old", &dest, || Ok(())), Err(Error::Busy));
        drop(held);
        let canceled = backup(&path, b"old", &dest, || {
            assert_eq!(write(&path, Some(b"old"), b"new"), Err(Error::Busy));
            assert_eq!(write(&dest, None, b"other"), Err(Error::Busy));
            Err(Error::Canceled)
        });
        assert_eq!(canceled, Err(Error::Canceled));
        assert_eq!(fs::read_dir(dst_dir.path()).unwrap().count(), 0);
        backup(&path, b"old", &dest, || Ok(())).unwrap();
        assert_eq!(read(&dest, 3).unwrap(), b"old");
    }

    #[test]
    fn bounded_reads_and_no_follow_or_clobber() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        let link = dir.path().join("link");
        symlink(&target, &link).unwrap();
        assert!(matches!(write(&link, None, b"a"), Err(Error::Conflict)));
        assert!(!target.exists());
        write(&target, None, b"abc").unwrap();
        assert!(matches!(write(&target, None, b"x"), Err(Error::Conflict)));
        assert!(matches!(read(&target, 2), Err(Error::TooLarge)));
        assert!(matches!(read(&link, 3), Err(Error::Io)));
        assert!(matches!(write(&link, Some(b"abc"), b"x"), Err(Error::Io)));
        assert_eq!(read(&target, 3).unwrap(), b"abc");
    }
}

#[cfg(test)]
mod snapshot_tests {
    use super::*;
    #[test]
    fn changed_source_aborts_before_migration_publication() {
        let src = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let path = src.path().join("source");
        write(&path,None,b"old").unwrap();
        write(&path,Some(b"old"),b"changed").unwrap();
        for dir in [src.path(),other.path()] {
            let dest = dir.join("destination");
            assert_eq!(publish_snapshot(&path,b"old",&dest,b"new",|| panic!("late fence")),
                       Err(Error::Conflict));
            assert!(!dest.exists());
            assert_eq!(read(&path,7).unwrap(),b"changed");
        }
    }
}
