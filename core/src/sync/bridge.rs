//! Only encrypted snapshots cross this boundary. Both build profiles use the
//! same bounded vault framing. The native profile never starts a subprocess.
use super::{Error, Result, MAX};
use std::{
    io::{Read, Write},
    thread,
    time::Duration,
};

#[cfg(not(feature = "mysync-api"))]
use std::process::{ChildStdin, ChildStdout, Command, Stdio};
#[cfg(feature = "mysync-api")]
use std::{net::Shutdown, os::unix::net::UnixStream};

#[cfg(feature = "mysync-api")]
type Source = UnixStream;
#[cfg(feature = "mysync-api")]
type Sink = UnixStream;
#[cfg(not(feature = "mysync-api"))]
type Source = ChildStdout;
#[cfg(not(feature = "mysync-api"))]
type Sink = ChildStdin;

pub(super) struct Channel {
    pub(super) source: Source,
    sink: Option<Sink>,
    owner: Option<String>,
}
impl Channel {
    pub(super) fn check_owner(&self, owner: &str) -> Result<()> {
        if self
            .owner
            .as_deref()
            .is_some_and(|expected| expected != owner)
        {
            return Err(Error::Unavailable);
        }
        Ok(())
    }

    pub(super) fn send(&mut self, bytes: &[u8]) -> Result<()> {
        if !(1..=MAX).contains(&bytes.len()) {
            return Err(Error::TooLarge);
        }
        let mut sink = self.sink.take().ok_or(Error::Unavailable)?;
        sink.write_all(&(bytes.len() as u32).to_be_bytes())
            .and_then(|_| sink.write_all(bytes))
            .map_err(|_| Error::Unavailable)?;
        #[cfg(feature = "mysync-api")]
        sink.shutdown(Shutdown::Write)
            .map_err(|_| Error::Unavailable)?;
        drop(sink);
        Ok(())
    }

    pub(super) fn finish(&mut self) -> Result<()> {
        match self.source.read(&mut [0]) {
            Ok(0) => Ok(()),
            _ => Err(Error::Unavailable),
        }
    }
}

#[cfg(not(feature = "mysync-api"))]
pub(super) fn run<T: Send>(
    account: &str,
    fields: bool,
    live: impl Fn() -> bool + Sync,
    work: impl FnOnce(Channel) -> Result<T> + Send,
) -> Result<T> {
    if !live() {
        return Err(Error::Canceled);
    }
    let bridge = std::env::current_exe()
        .map_err(|_| Error::Unavailable)?
        .with_file_name("mysync");
    let mut cmd = Command::new(bridge);
    cmd.arg("kv");
    if fields {
        cmd.arg("--fields");
    }
    let mut child = cmd
        .arg(account)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| Error::Unavailable)?;
    let channel = Channel {
        source: child.stdout.take().ok_or(Error::Unavailable)?,
        sink: child.stdin.take(),
        owner: None,
    };
    thread::scope(|scope| {
        let worker = scope.spawn(move || work(channel));
        let success = loop {
            if !live() {
                let _ = child.kill();
                let _ = child.wait();
                break false;
            }
            match child.try_wait() {
                Ok(Some(exit)) => break exit.success(),
                Ok(None) => thread::sleep(Duration::from_millis(25)),
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break false;
                }
            }
        };
        let out = worker.join().map_err(|_| Error::Closed)??;
        if success && live() {
            Ok(out)
        } else {
            Err(Error::Unavailable)
        }
    })
}

#[cfg(feature = "mysync-api")]
pub(super) use native::{discover, identity, run};

#[cfg(feature = "mysync-api")]
mod native {
    use super::*;
    use std::{os::fd::IntoRawFd, time::Instant};
    const OK: i32 = 0;
    const CANCELLED: i32 = 6;
    const TIMEOUT: Duration = Duration::from_secs(65);

    #[repr(C)]
    struct Slice {
        data: *const u8,
        len: usize,
    }
    #[repr(C)]
    struct Identity {
        account: [u8; 64],
        device: [u8; 64],
    }
    #[link(name = "mysync", kind = "dylib")]
    unsafe extern "C" {
        fn mysync_v1_abi_version() -> u32;
        fn mysync_v1_vault_identity(out: *mut Identity) -> i32;
        fn mysync_v1_vault_exchange(account: Slice, fd: libc::c_int, fields: u32) -> i32;
    }

    pub(in crate::sync) fn identity() -> Result<(String, String)> {
        let mut out = Identity {
            account: [0; 64],
            device: [0; 64],
        };
        // SAFETY: C ABI 1 takes a writable, correctly aligned 128-byte output.
        if unsafe { mysync_v1_abi_version() != 1 || mysync_v1_vault_identity(&mut out) != OK } {
            return Err(Error::Unavailable);
        }
        let parse = |id: &[u8]| crate::sync::device(&mut &id[..]).map_err(|_| Error::Unavailable);
        Ok((parse(&out.account)?, parse(&out.device)?))
    }

    fn start(account: &str, fields: bool) -> Result<(UnixStream, thread::JoinHandle<i32>)> {
        let (app, provider) = UnixStream::pair().map_err(|_| Error::Unavailable)?;
        let account = account.to_owned();
        let worker = thread::Builder::new()
            .name("mysync-vault".into())
            .spawn(move || {
                let input = Slice {
                    data: account.as_ptr(),
                    len: account.len(),
                };
                // SAFETY: the library consumes this endpoint on every return path.
                // The immutable account outlives the synchronous ABI invocation.
                unsafe {
                    mysync_v1_vault_exchange(input, provider.into_raw_fd(), u32::from(fields))
                }
            })
            .map_err(|_| Error::Unavailable)?;
        Ok((app, worker))
    }

    // Keep control of the app endpoint even when either side is blocked in I/O.
    // On retirement only a bounded native call with owned ciphertext may outlive us.
    fn drive<T: Send>(
        channel: Channel,
        provider: thread::JoinHandle<i32>,
        expected: i32,
        live: impl Fn() -> bool + Sync,
        work: impl FnOnce(Channel) -> Result<T> + Send,
    ) -> Result<T> {
        let stop = channel.source.try_clone().map_err(|_| Error::Unavailable)?;
        let start = Instant::now();
        thread::scope(|scope| {
            let worker = scope.spawn(move || work(channel));
            while !worker.is_finished() || !provider.is_finished() {
                if !live() || start.elapsed() >= TIMEOUT {
                    let _ = stop.shutdown(Shutdown::Both);
                    // Preserve any concurrent guarded-storage failure, even if
                    // cancellation or the transport deadline arrived first.
                    match worker.join().map_err(|_| Error::Closed)? {
                        Err(e @ (Error::Uncertain | Error::Conflict | Error::Io)) => return Err(e),
                        _ => {
                            return Err(if live() {
                                Error::Unavailable
                            } else {
                                Error::Canceled
                            })
                        }
                    }
                }
                if worker.is_finished() {
                    // Also unblock a peer waiting for input after local validation failed.
                    let _ = stop.shutdown(Shutdown::Both);
                }
                thread::sleep(Duration::from_millis(20));
            }
            let out = worker.join().map_err(|_| Error::Closed)??;
            if provider.join().map_err(|_| Error::Unavailable)? != expected || !live() {
                return Err(Error::Unavailable);
            }
            Ok(out)
        })
    }

    pub(in crate::sync) fn run<T: Send>(
        account: &str,
        fields: bool,
        live: impl Fn() -> bool + Sync,
        work: impl FnOnce(Channel) -> Result<T> + Send,
    ) -> Result<T> {
        if !live() {
            return Err(Error::Canceled);
        }
        let (actual, owner) = identity()?;
        if account != actual || !live() {
            return Err(Error::Unavailable);
        }
        let (source, provider) = start(account, fields)?;
        let sink = source.try_clone().map_err(|_| Error::Unavailable)?;
        drive(
            Channel {
                source,
                sink: Some(sink),
                owner: Some(owner),
            },
            provider,
            OK,
            live,
            work,
        )
    }

    pub(in crate::sync) fn discover(account: &str, owner: &str) -> Result<Vec<u8>> {
        let (source, provider) = start(account, false)?;
        // A read-only dialogue closes the write side without a candidate.
        // Only the provider's explicit no-commit status is acceptable.
        source
            .shutdown(Shutdown::Write)
            .map_err(|_| Error::Unavailable)?;
        drive(
            Channel {
                source,
                sink: None,
                owner: Some(owner.to_owned()),
            },
            provider,
            CANCELLED,
            || true,
            |channel| {
                const LIMIT: usize = 32 * 1024 * 1024 + 128 * 68 + 68;
                let mut out = Vec::new();
                (&channel.source)
                    .take((LIMIT + 1) as u64)
                    .read_to_end(&mut out)
                    .map_err(|_| Error::Unavailable)?;
                if out.len() > LIMIT {
                    return Err(Error::TooLarge);
                }
                channel.check_owner(&crate::sync::device(&mut out.as_slice())?)?;
                Ok(out)
            },
        )
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        fn pair() -> (Channel, UnixStream) {
            let (source, other) = UnixStream::pair().unwrap();
            other
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let sink = Some(source.try_clone().unwrap());
            (
                Channel {
                    source,
                    sink,
                    owner: Some("a".repeat(64)),
                },
                other,
            )
        }

        #[test]
        fn native_framing_requires_eof_and_terminal_confirmation() {
            for status in [OK, 3, CANCELLED] {
                let (channel, mut peer) = pair();
                let provider = thread::spawn(move || {
                    let mut frame = Vec::new();
                    peer.read_to_end(&mut frame).unwrap();
                    assert_eq!(frame, b"\0\0\0\x04test");
                    peer.write_all(&[1]).unwrap();
                    status
                });
                let result = drive(
                    channel,
                    provider,
                    OK,
                    || true,
                    |mut channel| {
                        channel.check_owner(&"a".repeat(64))?;
                        channel.send(b"test")?;
                        assert_eq!(crate::sync::read::<1>(&mut channel.source)?, [1]);
                        channel.finish()
                    },
                );
                assert_eq!(result.is_ok(), status == OK);
            }
        }

        #[test]
        fn native_rejects_another_owner_without_writing() {
            let (channel, mut peer) = pair();
            let provider = thread::spawn(move || {
                assert_eq!(peer.read(&mut [0]).unwrap(), 0);
                CANCELLED
            });
            let result = drive(
                channel,
                provider,
                OK,
                || true,
                |channel| channel.check_owner(&"b".repeat(64)),
            );
            assert_eq!(result, Err(Error::Unavailable));
        }
    }
}
