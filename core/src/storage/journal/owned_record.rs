//! Authenticated journal-local context descriptor and app-owned exact
//! ciphertext range serving. Provider receives only the sealed inner
//! ciphertext FD, never account key state, private semantic hashes or local
//! journal metadata. The local Journal MAC authenticates context before
//! account key selection. A mutable append journal is never passed to provider.
use super::*;
use std::{
    io::{Seek, SeekFrom},
    os::fd::{AsRawFd, FromRawFd},
};
const LOCAL_MAGIC: &[u8; 8] = b"MPJL\x01\0\0\0";
const ACCOUNT_MAGIC: &[u8; 8] = b"MPJA\x02\0\0\0";
pub(super) const ACCOUNT_HEADER: usize = 8 + 32 * 3 + 32 + 8;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct AccountRef {
    pub account: [u8; 32],
    pub incarnation: [u8; 32],
    pub writer: [u8; 32],
    pub digest: [u8; 32],
    pub len: u64,
}
impl AccountRef {
    fn valid(&self) -> bool {
        ![self.account, self.incarnation, self.writer, self.digest].contains(&[0; 32])
            && self.len > 0
            && self.len <= MAX_CIPHER as u64
    }
}
pub(crate) enum Record<'a> {
    Local(&'a [u8]),
    Account(AccountRef, &'a [u8]),
}
impl<'a> Record<'a> {
    /// Only after journal header MAC + digest and local owner verification.
    /// Scope is structural metadata inside the private authenticated journal.
    pub(crate) fn decode(bytes: &'a [u8]) -> Result<Self> {
        if bytes.len() > MAX_CIPHER {
            return Err(Error::TooLarge);
        }
        if bytes.starts_with(LOCAL_MAGIC) {
            if bytes.len() <= 8 {
                return Err(Error::Authentication);
            }
            return Ok(Self::Local(&bytes[8..]));
        }
        if !bytes.starts_with(ACCOUNT_MAGIC) || bytes.len() <= ACCOUNT_HEADER {
            return Err(Error::Authentication);
        }
        let head = AccountRef {
            account: bytes[8..40].try_into().unwrap(),
            incarnation: bytes[40..72].try_into().unwrap(),
            writer: bytes[72..104].try_into().unwrap(),
            digest: bytes[104..136].try_into().unwrap(),
            len: u64::from_be_bytes(bytes[136..144].try_into().unwrap()),
        };
        let body = &bytes[ACCOUNT_HEADER..];
        let digest: [u8; 32] = Sha256::digest(body).into();
        if !head.valid() || head.len != body.len() as u64 || head.digest != digest {
            return Err(Error::Authentication);
        }
        Ok(Self::Account(head, body))
    }
    fn prepend(mut body: Vec<u8>, header: &[u8]) -> Result<Vec<u8>> {
        let size = header
            .len()
            .checked_add(body.len())
            .ok_or(Error::TooLarge)?;
        if size > MAX_CIPHER || body.is_empty() {
            return Err(Error::TooLarge);
        }
        body.try_reserve_exact(header.len())
            .map_err(|_| Error::Resource)?;
        let len = body.len();
        body.resize(size, 0);
        body.copy_within(0..len, header.len());
        body[..header.len()].copy_from_slice(header);
        Ok(body)
    }
    pub(crate) fn local(body: Vec<u8>) -> Result<Vec<u8>> {
        Self::prepend(body, LOCAL_MAGIC)
    }
    pub(crate) fn account(
        account: [u8; 32],
        incarnation: [u8; 32],
        writer: [u8; 32],
        body: Vec<u8>,
    ) -> Result<(AccountRef, Vec<u8>)> {
        let head = AccountRef {
            account,
            incarnation,
            writer,
            digest: Sha256::digest(&body).into(),
            len: body.len() as u64,
        };
        if !head.valid() {
            return Err(Error::Authentication);
        }
        let mut header = [0; ACCOUNT_HEADER];
        header[..8].copy_from_slice(ACCOUNT_MAGIC);
        header[8..40].copy_from_slice(&account);
        header[40..72].copy_from_slice(&incarnation);
        header[72..104].copy_from_slice(&writer);
        header[104..136].copy_from_slice(&head.digest);
        header[136..].copy_from_slice(&head.len.to_be_bytes());
        Ok((head, Self::prepend(body, &header)?))
    }
}
impl Journal {
    /// Captures only a current durable app catalog-authorized exact account
    /// body. Prior is local app index metadata rebuilt from verified replay,
    /// not provider authority. Never serves raw path or range from a peer.
    /// All required policy/roster/lease authorization remains in typed caller.
    pub(crate) fn capture_account<G>(
        &mut self,
        auth: &JournalAuth,
        prior: Tail,
        expected: AccountRef,
        fence: impl FnOnce() -> Result<G>,
    ) -> Result<File> {
        if !self.valid {
            return Err(Error::Uncertain);
        }
        if !expected.valid()
            || auth.sign(b"MyPass journal handle authorization v1\0") != self.auth_identity
        {
            return Err(Error::Authentication);
        }
        let directory = lock_directory(parent_dir(&self.path))?;
        self.check_current(auth)?;
        if prior.next >= self.tail.next
            || prior
                .offset
                .checked_add(FIXED as u64)
                .is_none_or(|v| v > self.tail.offset)
        {
            return Err(Error::Missing);
        }
        let _owner = fence()?;
        self.check_current(auth)?;
        let mut header = [0; FIXED];
        self.file
            .read_exact_at(&mut header, prior.offset)
            .map_err(|_| Error::Io)?;
        let n = prior.verify_header(auth, &header)?;
        let end = prior
            .offset
            .checked_add((FIXED + n) as u64)
            .ok_or(Error::TooLarge)?;
        if end > self.tail.offset {
            return Err(Error::Uncertain);
        }
        let mut body = vec![0; n];
        self.file
            .read_exact_at(&mut body, prior.offset + FIXED as u64)
            .map_err(|_| Error::Io)?;
        prior.advance(&header, &body)?;
        let Record::Account(actual, ciphertext) = Record::decode(&body)? else {
            return Err(Error::Authentication);
        };
        if actual != expected {
            return Err(Error::Authentication);
        }
        let mut fd = sealed_body(ciphertext)?;
        fd.seek(SeekFrom::Start(0)).map_err(|_| Error::Io)?;
        self.check_current(auth)?;
        drop(directory);
        Ok(fd)
    }
}
pub(super) fn sealed_body(bytes: &[u8]) -> Result<File> {
    // Linux/Android native ephemeral FD; no provider or app spool pathname.
    let fd = unsafe {
        libc::memfd_create(
            c"mypass-operation".as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        )
    };
    if fd < 0 {
        return Err(Error::Unavailable);
    }
    let mut file = unsafe { File::from_raw_fd(fd) };
    if unsafe { libc::fchmod(file.as_raw_fd(), 0o600) } != 0 {
        return Err(Error::Io);
    }
    file.write_all(bytes).map_err(|_| Error::Io)?;
    const REQUIRED: libc::c_int =
        libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, REQUIRED) } != 0 {
        return Err(Error::Unavailable);
    }
    let seals = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) };
    if seals < 0 || seals & REQUIRED != REQUIRED {
        return Err(Error::Unavailable);
    }
    // Reopen only our own known FD read-only for provider. No caller path,
    // no provider procfs path, and same inode/metadata/seals must agree.
    let ro = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC)
        .open(format!("/proc/self/fd/{}", file.as_raw_fd()))
        .map_err(|_| Error::Unavailable)?;
    let a = file.metadata().map_err(|_| Error::Io)?;
    let b = ro.metadata().map_err(|_| Error::Io)?;
    let access = unsafe { libc::fcntl(ro.as_raw_fd(), libc::F_GETFL) };
    let flags = unsafe { libc::fcntl(ro.as_raw_fd(), libc::F_GETFD) };
    let seals = unsafe { libc::fcntl(ro.as_raw_fd(), libc::F_GET_SEALS) };
    if !a.is_file()
        || !b.is_file()
        || a.uid() != b.uid()
        || a.mode() != b.mode()
        || a.mode() & 0o077 != 0
        || a.dev() != b.dev()
        || a.ino() != b.ino()
        || a.len() != b.len()
        || a.len() != bytes.len() as u64
        || a.nlink() != 0
        || b.nlink() != 0
        || a.ctime() != b.ctime()
        || a.ctime_nsec() != b.ctime_nsec()
        || a.mtime() != b.mtime()
        || a.mtime_nsec() != b.mtime_nsec()
        || access < 0
        || access & libc::O_ACCMODE != libc::O_RDONLY
        || flags < 0
        || flags & libc::FD_CLOEXEC == 0
        || seals < 0
        || seals & REQUIRED != REQUIRED
    {
        return Err(Error::Authentication);
    }
    Ok(ro)
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{operation::OperationCipher, Session};
    #[test]
    fn exact_account_body_sealed_fd_survives_later_app_append() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("journal");
        OpenOptions::new()
            .create_new(true)
            .mode(0o600)
            .write(true)
            .open(&path)
            .unwrap()
            .sync_all()
            .unwrap();
        let session = Session::derive(b"synthetic journal record", [1; 16]).unwrap();
        let auth = JournalAuth::new(&session, [2; 16], [3; 32]).unwrap();
        let cipher = OperationCipher::account(&session, [4; 32], [5; 32], [6; 32]).unwrap();
        Journal::initialize_anchor(&path, &auth, || Ok(())).unwrap();
        let mut j = Journal::open(&path, &auth, |_| panic!("empty"), || Ok(())).unwrap();
        let one = cipher.seal(&mut b"synthetic first".to_vec()).unwrap();
        let (head, record) = Record::account([4; 32], [5; 32], [6; 32], one.clone()).unwrap();
        let prior = j.tail().unwrap();
        j.append(&auth, &record, || Ok(())).unwrap();
        let mut fd = j.capture_account(&auth, prior, head, || Ok(())).unwrap();
        let mut wrong = head;
        wrong.writer = [9; 32];
        assert!(matches!(
            j.capture_account(&auth, prior, wrong, || Ok(())),
            Err(Error::Authentication)
        ));
        let later = cipher.seal(&mut b"synthetic second".to_vec()).unwrap();
        let (_, later) = Record::account([4; 32], [5; 32], [6; 32], later).unwrap();
        j.append(&auth, &later, || Ok(())).unwrap();
        let mut captured = Vec::new();
        fd.read_to_end(&mut captured).unwrap();
        assert_eq!(captured, one);
        assert!(fd.write_all(&[0]).is_err());
        drop(j);
        let mut positions = Vec::new();
        Journal::open_positioned(
            &path,
            &auth,
            |prior, next, bytes| {
                let Record::Account(h, _) = Record::decode(bytes)? else {
                    return Err(Error::Authentication);
                };
                positions.push((prior, next, h));
                Ok(())
            },
            || Ok(()),
        )
        .unwrap();
        assert_eq!(positions.len(), 2);
        assert_eq!(positions[0].0, prior);
        assert_eq!(positions[0].2, head);
    }
}
