//! Exact one-shot transfer of the original app-authorized provider socket.
//! Kept in the private test module until the owned-operation actor exists.
use std::io::{self, Write};
use std::mem::{size_of, size_of_val, zeroed};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
#[cfg(target_os = "android")]
use std::os::android::net::SocketAddrExt;
#[cfg(target_os = "linux")]
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixStream};
use std::ptr;
use std::time::{Duration, Instant};

const NAME_PREFIX: &str = "mypass-fd-v1-";
const FD_MARKER: u8 = 0x46;
const READY_MARKER: &str = "MYPASS_FD_READY_V1";
const MAX_WAIT: Duration = Duration::from_secs(10);

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "Invalid local descriptor handoff")
}
fn lower_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn peer(stream: &UnixStream) -> io::Result<libc::ucred> {
    // SAFETY: getsockopt initializes the correctly sized, aligned value.
    unsafe {
        let mut cred: libc::ucred = zeroed();
        let mut n = size_of::<libc::ucred>() as libc::socklen_t;
        if libc::getsockopt(stream.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED,
            ptr::addr_of_mut!(cred).cast(), &mut n) != 0 {
            return Err(io::Error::last_os_error());
        }
        if n as usize != size_of::<libc::ucred>() { return Err(invalid()); }
        Ok(cred)
    }
}

fn verify_socket(fd: &OwnedFd) -> io::Result<()> {
    // SAFETY: all descriptors are owned and the output buffers are properly sized.
    unsafe {
        let flags = libc::fcntl(fd.as_raw_fd(), libc::F_GETFD);
        if flags < 0 || flags & libc::FD_CLOEXEC == 0 { return Err(invalid()); }
        let mut kind: libc::c_int = 0;
        let mut n = size_of::<libc::c_int>() as libc::socklen_t;
        if libc::getsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_TYPE,
            ptr::addr_of_mut!(kind).cast(), &mut n) != 0
            || n as usize != size_of::<libc::c_int>() || kind != libc::SOCK_STREAM {
            return Err(invalid());
        }
        let mut addr: libc::sockaddr_storage = zeroed();
        let mut n = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        if libc::getpeername(fd.as_raw_fd(), ptr::addr_of_mut!(addr).cast(), &mut n) != 0
            || (n as usize) < size_of::<libc::sa_family_t>()
            || addr.ss_family != libc::AF_UNIX as libc::sa_family_t {
            return Err(invalid());
        }
        Ok(())
    }
}

/// The kernel supplies ancillary headers; take ownership of all delivered
/// SCM_RIGHTS descriptors before inspecting the count, marker or truncation.
/// On any rejection even extra rights are closed automatically.
fn remaining(deadline: Instant) -> io::Result<Duration> {
    let duration = deadline.saturating_duration_since(Instant::now());
    if duration.is_zero() { return Err(io::ErrorKind::TimedOut.into()); }
    Ok(duration)
}

fn receive_one(stream: &UnixStream, deadline: Instant) -> io::Result<OwnedFd> {
    let mut marker = [0u8; 1];
    let mut control = [0usize; 16];
    let mut iov = libc::iovec { iov_base: marker.as_mut_ptr().cast(), iov_len: 1 };
    // SAFETY: valid live iovec/control buffers remain in scope through recvmsg;
    // each returned descriptor is a fresh kernel-delivered ownership reference.
    unsafe {
        let mut message: libc::msghdr = zeroed();
        message.msg_iov = &mut iov;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = size_of_val(&control) as _;
        let count = loop {
            stream.set_read_timeout(Some(remaining(deadline)?))?;
            let count = libc::recvmsg(stream.as_raw_fd(), &mut message, libc::MSG_CMSG_CLOEXEC);
            if count >= 0 { break count; }
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted { return Err(e); }
            // No successful recvmsg: the input capacity must be restored.
            message.msg_controllen = size_of_val(&control) as _;
        };
        let mut owned = Vec::<OwnedFd>::new();
        let mut bad = false;
        let mut headers = 0;
        let mut hdr = libc::CMSG_FIRSTHDR(&message);
        while !hdr.is_null() {
            headers += 1;
            let base = libc::CMSG_LEN(0) as usize;
            let len = (*hdr).cmsg_len as usize;
            if len < base { bad = true; break; }
            let bytes = len - base;
            if (*hdr).cmsg_level != libc::SOL_SOCKET || (*hdr).cmsg_type != libc::SCM_RIGHTS
                || bytes % size_of::<RawFd>() != 0 {
                bad = true;
            } else {
                let fds = libc::CMSG_DATA(hdr).cast::<RawFd>();
                for i in 0..bytes / size_of::<RawFd>() {
                    let raw = ptr::read_unaligned(fds.add(i));
                    if raw < 0 { bad = true; }
                    else { owned.push(OwnedFd::from_raw_fd(raw)); }
                }
            }
            hdr = libc::CMSG_NXTHDR(&message, hdr);
        }
        if count != 1 || marker[0] != FD_MARKER || bad || headers != 1
            || message.msg_flags & (libc::MSG_CTRUNC | libc::MSG_TRUNC) != 0
            || owned.len() != 1 {
            return Err(invalid());
        }
        let fd = owned.pop().ok_or_else(invalid)?;
        verify_socket(&fd)?;
        Ok(fd)
    }
}

fn receive_from(mut stream: UnixStream, nonce: &str, expected_pid: libc::pid_t,
                expected_uid: libc::uid_t) -> io::Result<OwnedFd> {
    let cred = peer(&stream)?;
    if cred.pid != expected_pid || cred.uid != expected_uid { return Err(invalid()); }
    let deadline = Instant::now() + MAX_WAIT;
    let fd = receive_one(&stream, deadline)?;
    stream.set_write_timeout(Some(remaining(deadline)?))?;
    // No data/body travels on the rendezvous; ACK the independent challenge
    // and drop this control connection before using the actual provider FD.
    stream.write_all(nonce.as_bytes())?;
    Ok(fd)
}

/// Only invoked after the original trusted private command pipe admits an
/// exact current helper generation and independently authenticates its ready
/// line. Parent cancellation owns the helper process and original FD shutdown.
pub(super) fn receive(name: &str, nonce: &str, app_pid: libc::pid_t, app_uid: libc::uid_t,
                      mut ready: impl Write) -> io::Result<OwnedFd> {
    if !name.strip_prefix(NAME_PREFIX).is_some_and(|id| lower_hex(id, 32))
        || !lower_hex(nonce, 64) || app_pid <= 0 || app_uid == 0 {
        return Err(invalid());
    }
    // SAFETY: these scalar calls return exact current process identities.
    let (pid, uid) = unsafe { (libc::getpid(), libc::getuid()) };
    if pid == app_pid || uid != app_uid { return Err(invalid()); }
    writeln!(ready, "{READY_MARKER} {nonce} {pid} {uid}")?;
    ready.flush()?;
    let address = SocketAddr::from_abstract_name(name.as_bytes())?;
    let stream = UnixStream::connect_addr(&address)?;
    receive_from(stream, nonce, app_pid, app_uid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    fn send_rights(stream: &UnixStream, marker: u8, fds: &[RawFd]) {
        let mut marker = [marker];
        let mut control = [0usize; 64];
        let mut iov = libc::iovec { iov_base: marker.as_mut_ptr().cast(), iov_len: 1 };
        // SAFETY: the bounded rights list and aligned control buffer live for sendmsg.
        unsafe {
            let mut m: libc::msghdr = zeroed();
            m.msg_iov = &mut iov;
            m.msg_iovlen = 1;
            m.msg_control = control.as_mut_ptr().cast();
            m.msg_controllen = libc::CMSG_SPACE((fds.len() * size_of::<RawFd>()) as _) as _;
            assert!((m.msg_controllen as usize) <= size_of_val(&control));
            let h = libc::CMSG_FIRSTHDR(&m);
            assert!(!h.is_null());
            (*h).cmsg_level = libc::SOL_SOCKET;
            (*h).cmsg_type = libc::SCM_RIGHTS;
            (*h).cmsg_len = libc::CMSG_LEN((fds.len() * size_of::<RawFd>()) as _) as _;
            ptr::copy_nonoverlapping(fds.as_ptr(), libc::CMSG_DATA(h).cast::<RawFd>(), fds.len());
            assert_eq!(libc::sendmsg(stream.as_raw_fd(), &m, 0), 1);
        }
    }

    #[test]
    fn local_descriptor_is_original_connected_cloexec_and_terminal() {
        let (sender, receiver) = UnixStream::pair().unwrap();
        let (original, mut provider) = UnixStream::pair().unwrap();
        send_rights(&sender, FD_MARKER, &[original.as_raw_fd()]);
        let nonce = "ab".repeat(32);
        let cred = peer(&receiver).unwrap();
        let fd = receive_from(receiver, &nonce, cred.pid, cred.uid).unwrap();
        let mut reply = Vec::new();
        (&sender).read_to_end(&mut reply).unwrap();
        assert_eq!(reply, nonce.as_bytes());
        let mut direct = UnixStream::from(fd);
        provider.write_all(b"native-only").unwrap();
        let mut body = [0; 11];
        direct.read_exact(&mut body).unwrap();
        assert_eq!(&body, b"native-only");
        // Parent owns shutdown of the original shared socket description.
        original.shutdown(std::net::Shutdown::Both).unwrap();
        assert_eq!(direct.read(&mut [0; 1]).unwrap(), 0);
    }

    #[test]
    fn retained_handoff_dup_survives_original_number_close_but_not_shared_shutdown() {
        let (sender, receiver) = UnixStream::pair().unwrap();
        let (original, mut provider) = UnixStream::pair().unwrap();
        let retained = original.try_clone().unwrap();
        original.shutdown(std::net::Shutdown::Both).unwrap();
        drop(original);
        // New, unrelated socket is live concurrently; its integer must not
        // be sent when the former original owner has already closed.
        let (mut unrelated, mut unrelated_peer) = UnixStream::pair().unwrap();
        unrelated_peer.write_all(b"other").unwrap();
        send_rights(&sender, FD_MARKER, &[retained.as_raw_fd()]);
        drop(retained);
        let fd = receive_one(&receiver, Instant::now() + MAX_WAIT).unwrap();
        let mut direct = UnixStream::from(fd);
        assert_eq!(direct.read(&mut [0; 1]).unwrap(), 0);
        assert!(direct.write_all(b"x").is_err());
        let mut bytes = [0; 5];
        unrelated.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"other");
        assert_eq!(provider.read(&mut [0; 1]).unwrap(), 0);
    }

    #[test]
    fn extra_wrong_regular_and_foreign_peer_are_rejected() {
        let (original, other) = UnixStream::pair().unwrap();
        let regular = tempfile::tempfile().unwrap();
        for (marker, fds) in [
            (FD_MARKER, vec![original.as_raw_fd(), other.as_raw_fd()]),
            (0x00, vec![original.as_raw_fd()]),
            (FD_MARKER, vec![regular.as_raw_fd()]),
        ] {
            let (s, r) = UnixStream::pair().unwrap();
            send_rights(&s, marker, &fds);
            assert!(receive_one(&r, Instant::now() + MAX_WAIT).is_err());
        }
        let (s, r) = UnixStream::pair().unwrap();
        let cred = peer(&r).unwrap();
        assert!(receive_from(r, &"ab".repeat(32), cred.pid + 1, cred.uid).is_err());
        drop(s);
    }

    #[test]
    fn truncated_rights_close_every_received_reference() {
        let (sender, receiver) = UnixStream::pair().unwrap();
        let (original, mut provider) = UnixStream::pair().unwrap();
        provider.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        // More SCM_RIGHTS than the receiver's fixed control capacity. The
        // kernel closes discarded rights; our RAII drops every delivered one.
        send_rights(&sender, FD_MARKER, &[original.as_raw_fd(); 48]);
        assert!(receive_one(&receiver, Instant::now() + MAX_WAIT).is_err());
        drop(original);
        assert_eq!(provider.read(&mut [0; 1]).unwrap(), 0);
    }

    // The parent uses the ordinary compiled test executable as a separate
    // process, never launches a second production binary or supplies a raw fd.
    #[test]
    #[ignore = "private child entry; invoked only by exact parent fixture"]
    fn local_descriptor_child_entry() {
        use std::io::BufRead;
        let mut line = String::new();
        io::stdin().lock().read_line(&mut line).unwrap();
        let fields: Vec<_> = line.trim_end().split(' ').collect();
        assert_eq!(fields.len(), 4);
        let fd = receive(fields[0], fields[1], fields[2].parse().unwrap(),
            fields[3].parse().unwrap(), io::stdout().lock()).unwrap();
        let mut direct = UnixStream::from(fd);
        direct.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        direct.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
        direct.write_all(b"native-child").unwrap();
        let mut ack = [0; 1];
        direct.read_exact(&mut ack).unwrap();
        assert_eq!(ack, [7]);
    }

    #[test]
    fn cross_process_original_socket_not_integer_or_body_relay() {
        use std::io::{BufRead, BufReader};
        use std::os::unix::net::UnixListener;
        use std::process::{Command, Stdio};

        let mut random = [0u8; 48];
        getrandom::getrandom(&mut random).unwrap();
        let name = format!("{NAME_PREFIX}{}", data_encoding::HEXLOWER.encode(&random[..16]));
        let nonce = data_encoding::HEXLOWER.encode(&random[16..]);
        let listener = UnixListener::bind_addr(&SocketAddr::from_abstract_name(name.as_bytes()).unwrap()).unwrap();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "sync::mobile::owned_fd_handoff::tests::local_descriptor_child_entry", "--ignored", "--nocapture"])
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
        // SAFETY: scalar process identity calls.
        let (pid, uid) = unsafe { (libc::getpid(), libc::getuid()) };
        assert_ne!(uid, 0, "fixture must run as ordinary app owner");
        writeln!(child.stdin.take().unwrap(), "{name} {nonce} {pid} {uid}").unwrap();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut output = BufReader::new(child.stdout.take().unwrap());
            let expected = format!("{READY_MARKER} {nonce} {} {uid}", child.id());
            // Ordinary test harness adds status prose before the one exact
            // child-ready record. No alternate process is accepted.
            let mut found = false;
            for _ in 0..12 {
                let mut line = String::new();
                if output.read_line(&mut line).unwrap() == 0 { break; }
                let status = "test sync::mobile::owned_fd_handoff::tests::local_descriptor_child_entry ... ";
                let actual = line.trim_end();
                if actual == expected || actual.strip_prefix(status) == Some(expected.as_str()) {
                    found = true;
                    break;
                }
            }
            assert!(found);
            let mut watch = libc::pollfd { fd: listener.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            // SAFETY: valid pollfd and exact live listener.
            assert_eq!(unsafe { libc::poll(&mut watch, 1, 3000) }, 1);
            assert_ne!(watch.revents & libc::POLLIN, 0);
            let (handoff, _) = listener.accept().unwrap();
            let cred = peer(&handoff).unwrap();
            assert_eq!(cred.pid as u32, child.id());
            assert_eq!(cred.uid, uid);
            handoff.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            handoff.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
            let (original, mut peer_provider) = UnixStream::pair().unwrap();
            peer_provider.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            peer_provider.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
            send_rights(&handoff, FD_MARKER, &[original.as_raw_fd()]);
            let mut ack = Vec::new();
            (&handoff).read_to_end(&mut ack).unwrap();
            assert_eq!(ack, nonce.as_bytes());
            let mut body = [0; 12];
            peer_provider.read_exact(&mut body).unwrap();
            assert_eq!(&body, b"native-child");
            peer_provider.write_all(&[7]).unwrap();
            assert!(child.wait().unwrap().success());
        }));
        let _ = child.kill();
        let _ = child.wait();
        if let Err(error) = result { std::panic::resume_unwind(error); }
    }
}
