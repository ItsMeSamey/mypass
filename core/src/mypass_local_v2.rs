//! Trusted local application ABI. Never attach these symbols to a browser
//! extension or an OS credential-provider endpoint.
//!
//! # Safety
//! All input/output pointers must follow bindings/mypass_local_v2.h. The
//! caller owns, keeps alive, excludes concurrent access to and wipes its spans.
use crate::{actor::{Client,Lease},wire,token,Error,Result,Id};
use std::{collections::{HashMap,HashSet,VecDeque}, sync::{Arc,LazyLock,Mutex,MutexGuard}, panic::UnwindSafe};

#[derive(Default)]
struct Registry {
    clients: HashMap<Id,Arc<Client>>,
    closing: HashSet<Id>,
    replies: HashMap<Id,(Id,Lease)>,
    retired: VecDeque<Id>,
}
impl Registry {
    fn full(&self) -> bool { self.clients.len() + self.closing.len() >= 2 }
    fn retire(&mut self, owner: Id) {
        if let Some(key) = self.replies.iter().find_map(|(key,(id,_))| (*id==owner).then_some(*key)) {
            self.replies.remove(&key);
            if self.retired.len() == 32 { self.retired.pop_front(); }
            self.retired.push_back(key);
        }
    }
    fn begin_close(&mut self, owner: Id) -> Result<Arc<Client>> {
        let c = self.clients.remove(&owner).ok_or(Error::Closed)?;
        self.closing.insert(owner);
        self.retire(owner);
        Ok(c)
    }
}
static REGISTRY: LazyLock<Mutex<Registry>> = LazyLock::new(|| Mutex::new(Registry::default()));
fn registry() -> Result<MutexGuard<'static,Registry>> {
    REGISTRY.lock().map_err(|_| Error::Closed)
}
fn client(id: Id) -> Result<Arc<Client>> {
    registry()?.clients.get(&id).cloned().ok_or(Error::Closed)
}
fn status(f: impl FnOnce() -> Result<i32> + UnwindSafe) -> i32 {
    match std::panic::catch_unwind(f) {
        Ok(Ok(n)) => n,
        Ok(Err(e)) => e as i32,
        Err(_) => Error::Uncertain as i32,
    }
}
unsafe fn id(p: *const u8) -> Result<Id> {
    if p.is_null() { return Err(Error::Invalid); }
    Ok(unsafe { p.cast::<Id>().read() })
}
unsafe fn send(p: *mut u8, value: Id) {
    unsafe { p.cast::<Id>().write(value); }
}

#[no_mangle]
pub extern "C" fn mypass_local_v2_now_ms() -> u64 { wire::now() }

#[no_mangle]
pub unsafe extern "C" fn mypass_local_v2_open(
    path: *const u8, len: usize, out_client: *mut u8, out_session: *mut u8,
) -> i32 {
    status(|| {
        if path.is_null() || out_client.is_null() || out_session.is_null() ||
            !(1..=4096).contains(&len) { return Err(Error::Invalid); }
        let path = wire::path(unsafe { std::slice::from_raw_parts(path,len) })?;
        let handle = token()?;
        let mut reg = registry()?;
        if reg.full() { return Err(Error::Busy); }
        if reg.clients.contains_key(&handle) || reg.closing.contains(&handle) { return Err(Error::Random); }
        let (worker,session) = Client::open(path)?;
        reg.clients.insert(handle,Arc::new(worker));
        unsafe { send(out_client,handle); send(out_session,session); }
        Ok(0)
    })
}

#[no_mangle]
pub unsafe extern "C" fn mypass_local_v2_submit(
    handle: *const u8, bytes: *const u8, len: usize,
) -> i32 {
    status(|| {
        if bytes.is_null() || !(59..=wire::FILE_FRAME).contains(&len) {
            return Err(Error::Invalid);
        }
        let c = client(unsafe { id(handle)? })?;
        let request = wire::Request::parse(unsafe { std::slice::from_raw_parts(bytes,len) })?;
        c.submit(request)?;
        Ok(0)
    })
}

// Local GUI action on an already authenticated session. No external CLI.
#[cfg(target_os="linux")]
#[no_mangle]
pub unsafe extern "C" fn mypass_local_v2_import_replay(
    handle:*const u8,expected:*const u8,out:*mut u8,
)->i32{
    status(||{
        if out.is_null(){return Err(Error::Invalid);}
        let job=client(unsafe{id(handle)?})?.begin_replay(unsafe{id(expected)?})?;
        unsafe{send(out,job);} Ok(0)
    })
}

// Native desktop foreground import API, not generic wire/remote/browser.
// The terminal descriptors are a real user-owned foreground TTY; duplicate
// them so caller lifetime/close never invalidates the owned child.
#[cfg(target_os="linux")]
#[no_mangle]
pub unsafe extern "C" fn mypass_local_v2_import_begin(
    handle:*const u8,expected:*const u8,cli:*const u8,cli_len:usize,digest32:*const u8,
    runtime:*const u8,runtime_len:usize,stdin_fd:i32,stderr_fd:i32,out:*mut u8,
)->i32{
    status(||{
        use std::os::fd::FromRawFd;
        if cli.is_null()||runtime.is_null()||digest32.is_null()||out.is_null()||
           !(1..=4096).contains(&cli_len)||!(1..=4096).contains(&runtime_len)||
           stdin_fd<0||stderr_fd<0 {return Err(Error::Invalid);}
        let cli=wire::path(unsafe{std::slice::from_raw_parts(cli,cli_len)})?;
        let runtime=wire::path(unsafe{std::slice::from_raw_parts(runtime,runtime_len)})?;
        let digest=unsafe{digest32.cast::<[u8;32]>().read()};
        // Zero digest requests offline replay only. No executable is launched.
        let cli=if digest==[0;32]{None}else{Some(crate::bitwarden_cli::TrustedCli::verify(&cli,&digest).map_err(|_|Error::Authentication)?)};
        let dup=|fd|->Result<std::fs::File>{
            let next=unsafe{libc::fcntl(fd,libc::F_DUPFD_CLOEXEC,3)};
            if next<0{return Err(Error::Io);}
            Ok(unsafe{std::fs::File::from_raw_fd(next)})
        };
        let c=client(unsafe{id(handle)?})?;
        let job=c.begin_terminal_import(unsafe{id(expected)?},cli,runtime,dup(stdin_fd)?,dup(stderr_fd)?)?;
        unsafe{send(out,job);}Ok(0)
    })
}
#[cfg(target_os="linux")]
#[no_mangle]
pub unsafe extern "C" fn mypass_local_v2_import_review(
    handle:*const u8,expected:*const u8,job:*const u8,out15:*mut u64
)->i32{
    status(||{
        if out15.is_null(){return Err(Error::Invalid);}
        let c=client(unsafe{id(handle)?})?;
        let Some(review)=c.import_review(unsafe{id(expected)?},unsafe{id(job)?})? else{return Ok(1);};
        let mut values=[0u64;15];
        values[..5].copy_from_slice(&[review.records as u64,review.accepted as u64,
            review.passkeys as u64,review.rejected as u64,review.default_uri_count as u64]);
        for (i,n) in review.issues.into_iter().enumerate(){values[i+5]=n as u64;}
        unsafe{std::ptr::copy_nonoverlapping(values.as_ptr(),out15,15);}
        Ok(0)
    })
}
#[cfg(target_os="linux")]
#[no_mangle]
pub unsafe extern "C" fn mypass_local_v2_import_default(
    handle:*const u8,expected:*const u8,job:*const u8,mode:u8
)->i32{
    status(||{client(unsafe{id(handle)?})?.set_import_default(unsafe{id(expected)?},unsafe{id(job)?},mode)?;Ok(0)})
}
#[cfg(target_os="linux")]
#[no_mangle]
pub unsafe extern "C" fn mypass_local_v2_import_cancel(
    handle:*const u8,expected:*const u8,job:*const u8
)->i32{
    status(||{client(unsafe{id(handle)?})?.cancel_import(unsafe{id(expected)?},unsafe{id(job)?})?;Ok(0)})
}
#[cfg(target_os="linux")]
#[no_mangle]
pub unsafe extern "C" fn mypass_local_v2_import_commit(
    handle:*const u8,expected:*const u8,job:*const u8,admission:*const u8,deadline:u64
)->i32{
    status(||{client(unsafe{id(handle)?})?.commit_import(unsafe{id(expected)?},unsafe{id(job)?},unsafe{id(admission)?},deadline)?;Ok(0)})
}

#[no_mangle]
pub unsafe extern "C" fn mypass_local_v2_cancel(handle: *const u8, expected: *const u8, request: *const u8) -> i32 {
    status(|| {
        client(unsafe { id(handle)? })?.cancel(unsafe { id(expected)? },unsafe { id(request)? })?;
        Ok(0)
    })
}

#[no_mangle]
pub unsafe extern "C" fn mypass_local_v2_poll(
    handle: *const u8, expected: *const u8, request: *const u8, out: *mut u8, len: *mut usize,
) -> i32 {
    status(|| {
        if out.is_null() || len.is_null() { return Err(Error::Invalid); }
        let owner = unsafe { id(handle)? };
        let mut reg = registry()?;
        let c = reg.clients.get(&owner).ok_or(Error::Closed)?;
        let key = token()?;
        if reg.replies.contains_key(&key) || reg.retired.contains(&key) { return Err(Error::Random); }
        let Some((lease,n)) = c.poll(unsafe { id(expected)? },unsafe { id(request)? },key)?
            else { return Ok(1); };
        reg.replies.insert(key,(owner,lease));
        unsafe { send(out,key); len.write_unaligned(n); }
        Ok(0)
    })
}

#[no_mangle]
pub unsafe extern "C" fn mypass_local_v2_reply_copy(
    reply: *const u8, out: *mut u8, len: usize,
) -> i32 {
    status(|| {
        if out.is_null() || !(36..=wire::FILE_FRAME).contains(&len) { return Err(Error::Invalid); }
        let key = unsafe { id(reply)? };
        let (c,lease) = {
            let reg = registry()?;
            if reg.retired.contains(&key) { return Err(Error::Locked); }
            let (owner,lease) = reg.replies.get(&key).ok_or(Error::Missing)?;
            (reg.clients.get(owner).cloned().ok_or(Error::Closed)?,*lease)
        };
        // C output memory may be uninitialized. Keep the session guard
        // across this copy so lock_exact cannot return before it finishes.
        c.copy(lease, len, |bytes| unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), out, len);
        })?;
        Ok(0)
    })
}

#[no_mangle]
pub unsafe extern "C" fn mypass_local_v2_reply_free(reply: *const u8) -> i32 {
    status(|| {
        let lease = unsafe { id(reply)? };
        let mut reg = registry()?;
        if let Some(index) = reg.retired.iter().position(|key| *key == lease) {
            reg.retired.remove(index);
            return Ok(0);
        }
        let (owner,lease) = reg.replies.remove(&lease).ok_or(Error::Missing)?;
        reg.clients.get(&owner).ok_or(Error::Closed)?.release(lease)?;
        Ok(0)
    })
}

#[no_mangle]
pub unsafe extern "C" fn mypass_local_v2_lock_exact(
    handle: *const u8, expected: *const u8, out: *mut u8,
) -> i32 {
    status(|| {
        if out.is_null() { return Err(Error::Invalid); }
        let owner = unsafe { id(handle)? };
        let mut reg = registry()?;
        let c = reg.clients.get(&owner).ok_or(Error::Closed)?;
        let new = c.lock(unsafe { id(expected)? })?;
        reg.retire(owner);
        unsafe { send(out,new); }
        Ok(0)
    })
}

#[no_mangle]
pub unsafe extern "C" fn mypass_local_v2_close_join(handle: *const u8) -> i32 {
    status(|| {
        let owner = unsafe { id(handle)? };
        // Keep the slot charged, without holding the registry across join.
        let c = registry()?.begin_close(owner)?;
        c.close()?;
        registry()?.closing.remove(&owner);
        Ok(0)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn closing_workers_count_until_join() {
        let mut registry = Registry::default();
        for n in 1..=2 {
            let (client,_) = Client::open("/synthetic".into()).unwrap();
            registry.clients.insert([n;16],Arc::new(client));
        }
        let first = registry.begin_close([1;16]).unwrap();
        assert!(registry.full());
        assert!(matches!(registry.begin_close([1;16]), Err(Error::Closed)));
        let second = registry.begin_close([2;16]).unwrap();
        assert!(registry.full());
        first.close().unwrap();
        registry.closing.remove(&[1;16]);
        assert!(!registry.full());
        second.close().unwrap();
        registry.closing.remove(&[2;16]);
    }
}
