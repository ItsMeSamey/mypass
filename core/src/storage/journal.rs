//! App-local append-only authenticated record framing, private directory and
//! same cooperating directory lock as checkpoint publication. Incomplete or
//! corrupt tail is explicit uncertainty; never truncate without external exact
//! repair proof. Outer body is already app-encrypted and may be transferred
//! directly from its exact immutable committed range.
use super::{lock_directory, matching_file, parent_dir, publish};
pub(crate) mod locked_catalog;
pub(crate) mod checkpoint_source;
pub(crate) mod owned_record;
pub(crate) mod prefix_catalog;
pub(crate) mod prefix_index;
use crate::{
    crypto::{operation::JournalAuth, MAX_BODY},
    Error, Result,
};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
const MAGIC: &[u8; 8] = b"MPJR\x01\0\0\0";
const FIXED: usize = 8 + 8 + 32 + 4 + 32 + 32;
const SIGNED: usize = FIXED - 32;
// Include AEAD framing and app envelope, while reserving the original native
// valid plaintext limit. No provider per-item or payload files.
const MAX_CIPHER: usize = MAX_BODY + 4096;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Tail {
    pub next: u64,
    pub chain: [u8; 32],
    pub offset: u64,
}
impl Tail {
    pub(crate) fn genesis(auth: &JournalAuth) -> Self {
        Self {
            next: 1,
            chain: auth.sign(b"MyPass journal genesis v1\0"),
            offset: 0,
        }
    }
    fn header(&self, auth: &JournalAuth, body: &[u8]) -> Result<[u8; FIXED]> {
        if !(1..=MAX_CIPHER).contains(&body.len()) || self.next == u64::MAX {
            return Err(Error::TooLarge);
        }
        let mut out = [0; FIXED];
        out[..8].copy_from_slice(MAGIC);
        out[8..16].copy_from_slice(&self.next.to_be_bytes());
        out[16..48].copy_from_slice(&self.chain);
        out[48..52].copy_from_slice(&(body.len() as u32).to_be_bytes());
        out[52..84].copy_from_slice(&Sha256::digest(body));
        let tag = auth.sign(&out[..SIGNED]);
        out[SIGNED..].copy_from_slice(&tag);
        Ok(out)
    }
    fn verify_header(&self, auth: &JournalAuth, header: &[u8; FIXED]) -> Result<usize> {
        auth.verify(&header[..SIGNED], &header[SIGNED..])?;
        if &header[..8] != MAGIC
            || header[8..16] != self.next.to_be_bytes()
            || header[16..48] != self.chain
            || self.next == u64::MAX
        {
            return Err(Error::Authentication);
        }
        let n = u32::from_be_bytes(header[48..52].try_into().unwrap()) as usize;
        if !(1..=MAX_CIPHER).contains(&n) {
            return Err(Error::Authentication);
        }
        Ok(n)
    }
    fn advance(&self, header: &[u8; FIXED], body: &[u8]) -> Result<Self> {
        if header[52..84] != Sha256::digest(body)[..] {
            return Err(Error::Authentication);
        }
        Ok(Self {
            next: self.next.checked_add(1).ok_or(Error::TooLarge)?,
            chain: Sha256::digest(header).into(),
            offset: self
                .offset
                .checked_add((FIXED + body.len()) as u64)
                .ok_or(Error::TooLarge)?,
        })
    }
}
// One small app-owned authenticated durable high-water mark. A complete-record
// truncation of the journal cannot masquerade as a valid older append point.
// Atomic replacement+directory fsync is deliberate; no full body rewrite.
const ANCHOR_MAGIC: &[u8; 8] = b"MPJA\x01\0\0\0";
pub(super) const ANCHOR_SIZE: usize = 8 + 8 + 32 + 8 + 32;
pub(super) fn anchor_bytes(auth: &JournalAuth, tail: Tail) -> [u8; ANCHOR_SIZE] {
    let mut bytes = [0; ANCHOR_SIZE];
    bytes[..8].copy_from_slice(ANCHOR_MAGIC);
    bytes[8..16].copy_from_slice(&tail.next.to_be_bytes());
    bytes[16..48].copy_from_slice(&tail.chain);
    bytes[48..56].copy_from_slice(&tail.offset.to_be_bytes());
    let tag = auth.sign(&bytes[..56]);
    bytes[56..].copy_from_slice(&tag);
    bytes
}
fn anchor_decode(auth: &JournalAuth, bytes: &[u8; ANCHOR_SIZE]) -> Result<Tail> {
    auth.verify(&bytes[..56], &bytes[56..])?;
    if &bytes[..8] != ANCHOR_MAGIC {
        return Err(Error::Authentication);
    }
    let tail = Tail {
        next: u64::from_be_bytes(bytes[8..16].try_into().unwrap()),
        chain: bytes[16..48].try_into().unwrap(),
        offset: u64::from_be_bytes(bytes[48..56].try_into().unwrap()),
    };
    if tail.next == 0
        || tail.chain == [0; 32]
        || (tail.next == 1 && tail != Tail::genesis(auth))
        || (tail.next > 1
            && tail.offset
                < (tail.next - 1)
                    .checked_mul((FIXED + 1) as u64)
                    .ok_or(Error::Authentication)?)
    {
        return Err(Error::Authentication);
    }
    Ok(tail)
}
pub(super) fn anchor_path(path: &Path) -> Result<PathBuf> {
    let name = path.file_name().ok_or(Error::Invalid)?;
    let mut anchor = name.to_os_string();
    anchor.push(".anchor");
    Ok(parent_dir(path).join(anchor))
}
fn read_anchor(path: &Path, auth: &JournalAuth) -> Result<([u8; ANCHOR_SIZE], Tail)> {
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
        .map_err(|_| Error::Uncertain)?;
    let before = Stamp::pair(path, &f)?;
    if before.len != ANCHOR_SIZE as u64 {
        return Err(Error::Authentication);
    }
    let mut bytes = [0; ANCHOR_SIZE];
    f.read_exact(&mut bytes).map_err(|_| Error::Uncertain)?;
    if Stamp::pair(path, &f)? != before {
        return Err(Error::Conflict);
    }
    let tail = anchor_decode(auth, &bytes)?;
    Ok((bytes, tail))
}
fn publish_anchor(
    directory: &File,
    path: &Path,
    previous: Option<&[u8; ANCHOR_SIZE]>,
    next: &[u8; ANCHOR_SIZE],
) -> Result<()> {
    publish(
        directory,
        path,
        previous.is_some(),
        next,
        || {
            if let Some(old) = previous {
                let fd = matching_file(path, old)?;
                Stamp::pair(path, &fd)?;
            }
            Ok(())
        },
        |dir| {
            #[cfg(test)]
            if super::take_directory_sync_fault(path) {
                return Err(std::io::Error::other(
                    "synthetic anchor directory sync failure",
                ));
            }
            dir.sync_all()
        },
    )?;
    let fd = matching_file(path, next).map_err(|_| Error::Uncertain)?;
    Stamp::pair(path, &fd).map_err(|_| Error::Uncertain)?;
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Stamp {
    dev: u64,
    ino: u64,
    len: u64,
    mtime: i64,
    mtime_ns: i64,
    ctime: i64,
    ctime_ns: i64,
    uid: u32,
    mode: u32,
    nlink: u64,
}
impl Stamp {
    fn checked(m: fs::Metadata) -> Result<Self> {
        if !m.is_file()
            || m.uid() != unsafe { libc::geteuid() }
            || m.mode() & 0o077 != 0
            || m.nlink() != 1
        {
            return Err(Error::Authentication);
        }
        Ok(Self {
            dev: m.dev(),
            ino: m.ino(),
            len: m.len(),
            mtime: m.mtime(),
            mtime_ns: m.mtime_nsec(),
            ctime: m.ctime(),
            ctime_ns: m.ctime_nsec(),
            uid: m.uid(),
            mode: m.mode(),
            nlink: m.nlink(),
        })
    }
    pub(super) fn pair(path: &Path, file: &File) -> Result<Self> {
        let fd = Self::checked(file.metadata().map_err(|_| Error::Io)?)?;
        let named = Self::checked(fs::symlink_metadata(path).map_err(|_| Error::Io)?)?;
        if fd != named {
            return Err(Error::Conflict);
        }
        Ok(fd)
    }
}
pub(crate) struct Journal {
    path: PathBuf,
    file: File,
    stamp: Stamp,
    tail: Tail,
    valid: bool,
    auth_identity: [u8; 32],
    anchor_path: PathBuf,
    anchor: [u8; ANCHOR_SIZE],
}
/// An exact previously authenticated, durably committed tail. No keys or
/// cleartext. Cloned descriptors retain inode identity while a delayed
/// actor reply remains outstanding. The caller must hold the same
/// generation directory lock through check and actual disclosure.
pub(super) struct CurrentTail {
    path: PathBuf,
    file: File,
    stamp: Stamp,
    anchor_path: PathBuf,
    anchor: [u8; ANCHOR_SIZE],
    tail: Tail,
}
impl CurrentTail {
    pub(super) fn check_locked(&self) -> Result<()> {
        if Stamp::pair(&self.path, &self.file)? != self.stamp {
            return Err(Error::Conflict);
        }
        let anchor = matching_file(&self.anchor_path, &self.anchor)?;
        Stamp::pair(&self.anchor_path, &anchor)?;
        Ok(())
    }
    pub(super) fn tail(&self) -> Tail {
        self.tail
    }
}
impl Journal {
    /// Caller retains exact authenticated checkpoint/owner guard through
    /// replay and return; an uncertain tail produces no usable handle.
    pub(crate) fn open<G>(
        path: &Path,
        auth: &JournalAuth,
        mut apply: impl FnMut(&[u8]) -> Result<()>,
        fence: impl FnOnce() -> Result<G>,
    ) -> Result<Self> {
        Self::open_positioned(path, auth, |_, _, bytes| apply(bytes), fence)
    }
    pub(crate) fn open_positioned<G>(
        path: &Path,
        auth: &JournalAuth,
        mut apply: impl FnMut(Tail, Tail, &[u8]) -> Result<()>,
        fence: impl FnOnce() -> Result<G>,
    ) -> Result<Self> {
        Self::open_positioned_with_current(path, auth, apply, |_| Ok(()), |_| fence())
    }
    pub(crate) fn open_with_current<G>(
        path: &Path,
        auth: &JournalAuth,
        mut apply: impl FnMut(&[u8]) -> Result<()>,
        prove_current: impl Fn(&File) -> Result<()>,
        fence: impl FnOnce(&File) -> Result<G>,
    ) -> Result<Self> {
        Self::open_positioned_with_current(
            path,
            auth,
            |_, _, bytes| apply(bytes),
            prove_current,
            fence,
        )
    }
    pub(crate) fn open_positioned_with_current<G>(
        path: &Path,
        auth: &JournalAuth,
        mut apply: impl FnMut(Tail, Tail, &[u8]) -> Result<()>,
        prove_current: impl Fn(&File) -> Result<()>,
        fence: impl FnOnce(&File) -> Result<G>,
    ) -> Result<Self> {
        let directory = lock_directory(parent_dir(path))?;
        prove_current(&directory)?;
        let mut file = OpenOptions::new()
            .read(true)
            .append(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(path)
            .map_err(|_| Error::Io)?;
        let stamp = Stamp::pair(path, &file)?;
        let anchor_path = anchor_path(path)?;
        let (mut anchor, required) = read_anchor(&anchor_path, auth)?;
        let mut tail = Tail::genesis(auth);
        let mut covered = required == tail;
        if required.offset > stamp.len {
            return Err(Error::Authentication);
        }
        while tail.offset < stamp.len {
            if stamp.len - tail.offset < FIXED as u64 {
                return Err(Error::Uncertain);
            }
            let mut header = [0; FIXED];
            file.read_exact(&mut header).map_err(|_| Error::Uncertain)?;
            let n = tail.verify_header(auth, &header)?;
            if stamp.len - tail.offset - (FIXED as u64) < n as u64 {
                return Err(Error::Uncertain);
            }
            let mut body = vec![0; n];
            file.read_exact(&mut body).map_err(|_| Error::Uncertain)?;
            let next = tail.advance(&header, &body)?;
            // Actual authenticated semantic decrypt/apply happens app-side.
            // Caller stages fresh checkpoint History, never publishes partial.
            apply(tail, next, &body)?;
            tail = next;
            if !covered && tail.offset >= required.offset {
                if tail != required {
                    return Err(Error::Authentication);
                }
                covered = true;
            }
        }
        if !covered {
            return Err(Error::Authentication);
        }
        if Stamp::pair(path, &file)? != stamp {
            return Err(Error::Conflict);
        }
        let _owner = fence(&directory)?;
        prove_current(&directory)?;
        if read_anchor(&anchor_path, auth)?.0 != anchor || Stamp::pair(path, &file)? != stamp {
            return Err(Error::Conflict);
        }
        // A fully authenticated unacknowledged suffix may be reconciled only
        // after actual application replay, live owner fence and durable file
        // + anchor confirmation. Partial tail always rejected above.
        // Confirm visible complete bytes even after an earlier lost sync ACK.
        file.sync_data().map_err(|_| Error::Uncertain)?;
        if tail != required {
            let next = anchor_bytes(auth, tail);
            publish_anchor(&directory, &anchor_path, Some(&anchor), &next)
                .map_err(|_| Error::Uncertain)?;
            anchor = next;
        }
        prove_current(&directory)?;
        let anchor_fd = matching_file(&anchor_path, &anchor).map_err(|_| Error::Uncertain)?;
        anchor_fd.sync_all().map_err(|_| Error::Uncertain)?;
        directory.sync_all().map_err(|_| Error::Uncertain)?;
        if read_anchor(&anchor_path, auth)?.0 != anchor || Stamp::pair(path, &file)? != stamp {
            return Err(Error::Uncertain);
        }
        drop(directory);
        Ok(Self {
            path: path.into(),
            file,
            stamp,
            tail,
            valid: true,
            auth_identity: auth.sign(b"MyPass journal handle authorization v1\0"),
            anchor_path,
            anchor,
        })
    }
    pub(crate) fn initialize_anchor<G>(
        path: &Path,
        auth: &JournalAuth,
        fence: impl FnOnce() -> Result<G>,
    ) -> Result<()> {
        let directory = lock_directory(parent_dir(path))?;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(path)
            .map_err(|_| Error::Io)?;
        let stamp = Stamp::pair(path, &file)?;
        if stamp.len != 0 {
            return Err(Error::Conflict);
        }
        let _owner = fence()?;
        if Stamp::pair(path, &file)? != stamp {
            return Err(Error::Conflict);
        }
        file.sync_all().map_err(|_| Error::Uncertain)?;
        publish_anchor(
            &directory,
            &anchor_path(path)?,
            None,
            &anchor_bytes(auth, Tail::genesis(auth)),
        )
    }
    pub(crate) fn tail(&self) -> Result<Tail> {
        if self.valid {
            Ok(self.tail)
        } else {
            Err(Error::Uncertain)
        }
    }
    /// Owner fence must retain concrete live generation/actor guard through
    /// fsync. Existing file only; authenticated checkpoint+empty journal
    /// creation/rotation is a separate same-directory atomic transaction.
    /// No full checkpoint or previous journal body read during append.
    fn check_current(&mut self, auth: &JournalAuth) -> Result<()> {
        let result = (|| {
            if Stamp::pair(&self.path, &self.file)? != self.stamp
                || read_anchor(&self.anchor_path, auth)?.0 != self.anchor
            {
                return Err(Error::Conflict);
            }
            Ok(())
        })();
        if result.is_err() {
            self.valid = false;
        }
        result
    }
    pub(super) fn current_tail_locked(
        &mut self,
        auth: &JournalAuth,
        expected_path: &Path,
    ) -> Result<CurrentTail> {
        if !self.valid || self.path != expected_path {
            return Err(Error::Conflict);
        }
        if auth.sign(b"MyPass journal handle authorization v1\0") != self.auth_identity {
            return Err(Error::Authentication);
        }
        self.check_current(auth)?;
        Ok(CurrentTail {
            path: self.path.clone(),
            file: self.file.try_clone().map_err(|_| Error::Io)?,
            stamp: self.stamp,
            anchor_path: self.anchor_path.clone(),
            anchor: self.anchor,
            tail: self.tail,
        })
    }
    pub(crate) fn append<G>(
        &mut self,
        auth: &JournalAuth,
        body: &[u8],
        fence: impl FnOnce() -> Result<G>,
    ) -> Result<Tail> {
        self.append_with_current(auth, body, |_| fence())
    }
    pub(crate) fn append_with_current<G>(
        &mut self,
        auth: &JournalAuth,
        body: &[u8],
        fence: impl FnOnce(&File) -> Result<G>,
    ) -> Result<Tail> {
        if !self.valid {
            return Err(Error::Uncertain);
        }
        if auth.sign(b"MyPass journal handle authorization v1\0") != self.auth_identity {
            return Err(Error::Authentication);
        }
        let directory = lock_directory(parent_dir(&self.path))?;
        self.check_current(auth)?;
        let header = self.tail.header(auth, body)?;
        let next = self.tail.advance(&header, body)?;
        let _owner = fence(&directory)?;
        self.check_current(auth)?;
        // No further operation on this handle until durable exact reconciliation
        // if either write or sync fails. No optimistic tail/receipt.
        self.valid = false;
        self.file.write_all(&header).map_err(|_| Error::Uncertain)?;
        self.file.write_all(body).map_err(|_| Error::Uncertain)?;
        self.file.sync_data().map_err(|_| Error::Uncertain)?;
        // Exact appended-range readback; no earlier body/checkpoint scan.
        let mut check = [0; FIXED];
        self.file
            .read_exact_at(&mut check, self.tail.offset)
            .map_err(|_| Error::Uncertain)?;
        if check != header {
            return Err(Error::Uncertain);
        }
        let mut scratch = [0u8; 32 * 1024];
        let mut offset = self.tail.offset + FIXED as u64;
        for part in body.chunks(scratch.len()) {
            self.file
                .read_exact_at(&mut scratch[..part.len()], offset)
                .map_err(|_| Error::Uncertain)?;
            if scratch[..part.len()] != *part {
                return Err(Error::Uncertain);
            }
            offset += part.len() as u64;
        }
        let stamp = Stamp::pair(&self.path, &self.file).map_err(|_| Error::Uncertain)?;
        if stamp.dev != self.stamp.dev || stamp.ino != self.stamp.ino || stamp.len != next.offset {
            return Err(Error::Uncertain);
        }
        let anchored = anchor_bytes(auth, next);
        publish_anchor(&directory, &self.anchor_path, Some(&self.anchor), &anchored)
            .map_err(|_| Error::Uncertain)?;
        if Stamp::pair(&self.path, &self.file).map_err(|_| Error::Uncertain)? != stamp {
            return Err(Error::Uncertain);
        }
        self.anchor = anchored;
        self.stamp = stamp;
        self.tail = next;
        self.valid = true;
        drop(directory);
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{operation::OperationCipher, Session};
    fn fixture(path: &Path) {
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)
            .unwrap()
            .sync_all()
            .unwrap();
        File::open(parent_dir(path)).unwrap().sync_all().unwrap();
    }
    #[test]
    fn exact_append_reopen_cancel_stale_and_uncertain_tail() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("journal");
        fixture(&path);
        let session = Session::derive(b"synthetic journal fixture", [1; 16]).unwrap();
        let auth = JournalAuth::new(&session, [2; 16], [3; 32]).unwrap();
        Journal::initialize_anchor(&path, &auth, || Ok(())).unwrap();
        let wrong = JournalAuth::new(&session, [2; 16], [4; 32]).unwrap();
        let cipher = OperationCipher::account(&session, [5; 32], [6; 32], [7; 32]).unwrap();
        let one = cipher
            .seal(&mut b"first synthetic operation".to_vec())
            .unwrap();
        let two = cipher
            .seal(&mut b"second synthetic operation".to_vec())
            .unwrap();
        let mut journal = Journal::open(&path, &auth, |_| panic!("empty"), || Ok(())).unwrap();
        let mut stale = Journal::open(&path, &auth, |_| panic!("empty"), || Ok(())).unwrap();
        assert_eq!(
            journal.append(&wrong, &one, || Ok(())),
            Err(Error::Authentication)
        );
        assert_eq!(
            journal.append::<()>(&auth, &one, || Err(Error::Canceled)),
            Err(Error::Canceled)
        );
        assert_eq!(journal.tail().unwrap(), Tail::genesis(&auth));
        let first = journal.append(&auth, &one, || Ok(())).unwrap();
        assert_eq!(first.offset, (FIXED + one.len()) as u64);
        assert_eq!(stale.append(&auth, &two, || Ok(())), Err(Error::Conflict));
        assert_eq!(stale.tail(), Err(Error::Uncertain));
        let second = journal.append(&auth, &two, || Ok(())).unwrap();
        drop(journal);
        let mut values = Vec::new();
        let reopened = Journal::open(
            &path,
            &auth,
            |body| {
                values.push(cipher.open(body)?.to_vec());
                Ok(())
            },
            || Ok(()),
        )
        .unwrap();
        assert_eq!(
            values,
            [
                b"first synthetic operation".to_vec(),
                b"second synthetic operation".to_vec()
            ]
        );
        assert_eq!(reopened.tail().unwrap(), second);
        drop(reopened);
        let complete = fs::metadata(&path).unwrap().len();
        let exact = fs::read(&path).unwrap();
        let file = OpenOptions::new().write(true).open(&path).unwrap();
        file.set_len(first.offset).unwrap();
        file.sync_data().unwrap();
        assert!(matches!(
            Journal::open(&path, &auth, |_| Ok(()), || Ok(())),
            Err(Error::Authentication)
        ));
        file.write_all_at(&exact[first.offset as usize..], first.offset)
            .unwrap();
        file.sync_data().unwrap();
        assert!(Journal::open(&path, &auth, |_| Ok(()), || Ok(())).is_ok());
        file.set_len(complete - 1).unwrap();
        file.sync_data().unwrap();
        assert!(matches!(
            Journal::open(&path, &auth, |_| Ok(()), || Ok(())),
            Err(Error::Authentication) | Err(Error::Uncertain)
        ));
        assert_eq!(fs::metadata(&path).unwrap().len(), complete - 1);
        // Exact complete bytes restored by synthetic known original, not
        // automatic truncation. Complete corrupt header must reject.
        file.write_all_at(&two[two.len() - 1..], complete - 1)
            .unwrap();
        file.sync_data().unwrap();
        assert!(Journal::open(&path, &auth, |_| Ok(()), || Ok(())).is_ok());
        let mut reopened = Journal::open(&path, &auth, |_| Ok(()), || Ok(())).unwrap();
        let three = cipher
            .seal(&mut b"third synthetic operation".to_vec())
            .unwrap();
        let anchor_file = anchor_path(&path).unwrap();
        super::super::fail_next_directory_sync(anchor_file.clone());
        assert_eq!(
            reopened.append(&auth, &three, || Ok(())),
            Err(Error::Uncertain)
        );
        assert_eq!(reopened.tail(), Err(Error::Uncertain));
        drop(reopened);
        let mut recovered = Vec::new();
        let reopened = Journal::open(
            &path,
            &auth,
            |body| {
                recovered.push(cipher.open(body)?.to_vec());
                Ok(())
            },
            || Ok(()),
        )
        .unwrap();
        assert_eq!(reopened.tail().unwrap().next, 4);
        assert_eq!(recovered.len(), 3);
        assert_eq!(recovered.last().unwrap(), b"third synthetic operation");
        drop(reopened);
        // Valid complete suffix with old anchor (crash immediately after body
        // fsync before anchor publication) is replayed and anchored on reopen.
        let (_, prev) = read_anchor(&anchor_file, &auth).unwrap();
        let four = cipher
            .seal(&mut b"fourth synthetic operation".to_vec())
            .unwrap();
        let hdr = prev.header(&auth, &four).unwrap();
        file.write_all_at(&hdr, prev.offset).unwrap();
        file.write_all_at(&four, prev.offset + FIXED as u64)
            .unwrap();
        file.sync_data().unwrap();
        let expected = prev.advance(&hdr, &four).unwrap();
        assert_eq!(read_anchor(&anchor_file, &auth).unwrap().1, prev);
        let reopened = Journal::open(
            &path,
            &auth,
            |body| {
                cipher.open(body)?;
                Ok(())
            },
            || Ok(()),
        )
        .unwrap();
        assert_eq!(reopened.tail().unwrap(), expected);
        assert_eq!(read_anchor(&anchor_file, &auth).unwrap().1, expected);
        drop(reopened);
        file.write_all_at(&[MAGIC[0] ^ 1], 0).unwrap();
        file.sync_data().unwrap();
        assert!(matches!(
            Journal::open(&path, &auth, |_| Ok(()), || Ok(())),
            Err(Error::Authentication)
        ));
    }
}
