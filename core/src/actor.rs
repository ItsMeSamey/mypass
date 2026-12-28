//! One single-flight worker per private client. No user callbacks.
use crate::{engine::Engine, wire::{self, Op, Request}, Error, Id, Result, Secret, token};
use std::{path::{PathBuf,Path},sync::{Arc, Mutex, Condvar, MutexGuard},thread::{self,JoinHandle}};
use zeroize::Zeroizing;
use std::collections::HashSet;

const ADMISSIONS: usize = 4096;
#[derive(Copy,Clone,PartialEq,Eq)]
pub(crate) struct Lease {
    key: Id,
    generation: u64,
    session: Id,
    admission: Id,
}

struct Reply {
    bytes: Secret,
    lease: Option<Lease>,
    snapshot: Option<Arc<Vec<u8>>>,
    promote: Option<Id>,
    copied: bool,
    deadline: u64,
    code_window: Option<crate::totp::Window>,
}
enum Phase {
    Idle, Queued(Request), Working, Publishing, Ready(Reply),
}
struct State {
    session: Id,
    generation: u64,
    active: bool,
    closed: bool,
    canceled: bool,
    used: HashSet<Id>,
    request: Id,
    phase: Phase,
}
impl State {
    // Retain only the locked challenge and the admission ledger. The
    // caller can consume the failure, then reauthenticate with a fresh
    // admission. Only successful authentication grants a new active token.
    fn storage_failed(&mut self) -> Result<()> {
        self.active = false;
        let Some(next) = self.generation.checked_add(1) else {
            self.closed = true;
            return Err(Error::Closed);
        };
        self.generation = next;
        Ok(())
    }

    fn check(&self, session:Id, request:Id) -> Result<()> {
        if self.closed { return Err(Error::Closed); }
        if self.session != session { return Err(Error::Locked); }
        if self.request != request || request == [0;16] || matches!(self.phase,Phase::Idle) {
            return Err(Error::Missing);
        }
        Ok(())
    }
    fn checked_reply(&self, lease: Lease) -> Result<&Reply> {
        self.checked_reply_at(lease,wire::now())
    }
    fn checked_reply_at(&self, lease: Lease, now: u64) -> Result<&Reply> {
        if self.closed { return Err(Error::Closed); }
        let Phase::Ready(r) = &self.phase else { return Err(Error::Locked); };
        if r.lease != Some(lease) || r.copied { return Err(Error::Missing); }
        self.check(lease.session,lease.admission)?;
        if self.generation != lease.generation { return Err(Error::Locked); }
        if r.deadline != 0 && now >= r.deadline { return Err(Error::TooLate); }
        if let Some(window) = r.code_window { window.valid_now()?; }
        Ok(r)
    }
}
struct Shared { state: Mutex<State>, wake: Condvar }
impl Shared {
    fn get(&self) -> Result<MutexGuard<'_,State>> {
        self.state.lock().map_err(|_| Error::Closed)
    }
    fn fence(&self, g: u64, deadline: u64) -> Result<()> {
        let mut s = self.get()?;
        if s.closed || s.canceled || s.generation != g || wire::now() >= deadline {
            return Err(Error::Canceled);
        }
        s.phase = Phase::Publishing;
        Ok(())
    }
}

pub struct Client {
    path: PathBuf,
    shared: Arc<Shared>,
    worker: Mutex<Option<JoinHandle<()>>>,
}
impl Client {
    pub fn open(path: PathBuf) -> Result<(Self, Id)> {
        let session = token()?;
        let shared = Arc::new(Shared {
            state: Mutex::new(State { used:HashSet::new(), session, generation: 1, active: false, closed: false,
                canceled: false, request: [0;16], phase: Phase::Idle }),
            wake: Condvar::new(),
        });
        let saved_path = path.clone();
        let control = shared.clone();
        let worker = thread::Builder::new().spawn(move || {
            let _ = std::panic::catch_unwind(|| run(&control, &path));
            if let Ok(mut s) = control.get() {
                s.closed = true;
                s.phase = Phase::Idle;
            }
        }).map_err(|_| Error::Resource)?;
        Ok((Client { path:saved_path, shared, worker: Mutex::new(Some(worker)) },session))
    }
    pub fn submit(&self, r: Request) -> Result<()> {
        let mut s = self.shared.get()?;
        if s.closed { return Err(Error::Closed); }
        if s.session != r.expected { return Err(Error::Locked); }
        if !matches!(s.phase, Phase::Idle) { return Err(Error::Busy); }
        if s.active == matches!(&r.op, Op::Unlock(..) | Op::Create(_) | Op::Migrate(_,_)) {
            return Err(Error::Locked);
        }
        if wire::now() >= r.deadline { return Err(Error::Canceled); }
        if s.used.len() >= ADMISSIONS { return Err(Error::Resource); }
        if !s.used.insert(r.id) { return Err(Error::Conflict); }
        s.request = r.id;
        s.canceled = false;
        s.phase = Phase::Queued(r);
        self.shared.wake.notify_one();
        Ok(())
    }
    pub fn cancel(&self, expected: Id, id: Id) -> Result<()> {
        let mut s = self.shared.get()?;
        s.check(expected,id)?;
        if !matches!(s.phase, Phase::Queued(_) | Phase::Working) {
            return Err(Error::TooLate);
        }
        s.canceled = true;
        Ok(())
    }
    pub fn lock(&self, expected: Id) -> Result<Id> {
        let mut s = self.shared.get()?;
        if s.closed { return Err(Error::Closed); }
        if s.session != expected { return Err(Error::Locked); }
        s.active = false;
        s.canceled = true;
        s.session = [0;16];
        s.request = [0;16];
        s.used.clear();
        self.shared.wake.notify_one();
        if matches!(s.phase, Phase::Ready(_) | Phase::Queued(_)) { s.phase = Phase::Idle; }
        let Some(g) = s.generation.checked_add(1) else {
            s.closed = true;
            return Err(Error::Closed);
        };
        s.generation = g;
        match token() {
            Ok(t) => { s.session = t; Ok(t) }
            Err(e) => { s.closed = true; Err(e) }
        }
    }
    pub fn poll(&self, expected:Id, admission:Id, key:Id) -> Result<Option<(Lease,usize)>> {
        let mut s = self.shared.get()?;
        s.check(expected,admission)?;
        let lease = Lease { key, generation:s.generation, session:expected, admission };
        let Phase::Ready(r) = &mut s.phase else { return Ok(None); };
        if r.lease.is_some() { return Err(Error::Busy); }
        r.lease = Some(lease);
        Ok(Some((lease,r.bytes.len())))
    }
    pub fn copy(&self, lease: Lease, len: usize, copy: impl FnOnce(&[u8])) -> Result<()> {
        let snapshot = {
            let s = self.shared.get()?;
            let r = s.checked_reply(lease)?;
            if len != r.bytes.len() { return Err(Error::Invalid); }
            r.snapshot.clone()
        };
        // No actor or registry lock during I/O. Recheck authorization
        // under the directory guard, then keep both guards through copy.
        let current = snapshot.as_ref()
            .map(|bytes| crate::storage::current(&self.path,bytes.as_slice())).transpose();
        let mut s = self.shared.get()?;
        // A delayed copy must never revoke a newer session or reply.
        let _guard = match current {
            Err(err @ (Error::Io | Error::Conflict | Error::Uncertain)) => {
                s.check(lease.session,lease.admission)?;
                if s.generation != lease.generation { return Err(Error::Locked); }
                let Phase::Ready(r) = &mut s.phase else { return Err(Error::Missing); };
                if r.lease != Some(lease) || r.copied { return Err(Error::Missing); }
                r.bytes = Zeroizing::new(Vec::new());
                r.snapshot = None;
                r.promote = None;
                r.copied = true;
                let revoked = s.storage_failed();
                self.shared.wake.notify_one();
                revoked?;
                return Err(err);
            }
            other => other?,
        };
        let r = s.checked_reply(lease)?;
        if len != r.bytes.len() { return Err(Error::Invalid); }
        copy(&r.bytes);
        let Phase::Ready(r) = &mut s.phase else { return Err(Error::Locked); };
        r.copied = true;
        // A code is single-disclosure. Do not retain it in the ready buffer
        // while a copied lease waits to be freed.
        if r.code_window.is_some() { r.bytes = Zeroizing::new(Vec::new()); }
        if let Some(new) = r.promote.take() {
            s.session = new;
            s.request = [0;16];
            s.used.clear();
            s.active = true;
        }
        Ok(())
    }
    pub fn release(&self, lease: Lease) -> Result<()> {
        let mut s = self.shared.get()?;
        if let Phase::Ready(r) = &s.phase {
            if r.lease == Some(lease) {
                if r.promote.is_some() {
                    s.generation = s.generation.checked_add(1).ok_or(Error::Closed)?;
                    self.shared.wake.notify_one();
                }
                s.phase = Phase::Idle;
            }
        }
        Ok(())
    }
    pub fn close(&self) -> Result<()> {
        {
            let mut s = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
            s.closed = true;
            s.active = false;
            s.phase = Phase::Idle;
            self.shared.wake.notify_one();
        }
        if let Some(worker) = self.worker.lock().map_err(|_| Error::Closed)?.take() {
            worker.join().map_err(|_| Error::Closed)?;
        }
        Ok(())
    }
}
impl Drop for Client {
    fn drop(&mut self) { let _ = self.close(); }
}

struct Worker<'a> {
    path: &'a Path,
    bound: Option<Id>,
    engine: Option<Engine>,
    #[cfg(all(feature = "centeral",target_os = "linux"))]
    sync: Option<(String,crate::crypto::Session)>,
}

// This is the normal local UI boundary, not a change to append-only
// history/merge or the semantics of authenticated offline siblings.
fn stale_item<T>(engine:&Engine,path:&Path) -> Result<T> {
    // A different writer's advancement is a storage/authority failure,
    // not a recoverable selection. No payload or publish for a stale row.
    crate::storage::confirm(path,&engine.snapshot())?;
    Err(Error::StaleItem)
}
fn current_change(engine:&Engine,change:&crate::history::Change,totp:bool) -> Result<bool> {
    use crate::{history::{Change,View},Item};
    Ok(match change {
        Change::Insert(_) => true,
        Change::Replace(item,next) => {
            let Some(prior)=engine.history().current_head(*item,View::Live) else { return Ok(false); };
            // Preserve the existing generic-versus-typed TOTP access denial.
            if matches!(prior,Item::Totp{..})!=totp { return Err(Error::Unavailable); }
            std::mem::discriminant(prior)==std::mem::discriminant(next)
        }
        Change::Delete(item) => engine.history().current_head(*item,View::Live).is_some(),
        Change::Restore(item) => engine.history().current_head(*item,View::Trash).is_some(),
    })
}

impl Worker<'_> {
    fn execute(&mut self, r: Request, fence: impl FnOnce() -> Result<()> + Send, _live: impl Fn() -> bool + Sync)
        -> Result<(Secret, Option<Id>, Option<crate::totp::Window>)> {
        let payload = match r.op {
            Op::Create(pass) => {
                if self.bound.is_some() { return Err(Error::Conflict); }
                let session = token()?;
                let engine = Engine::create(self.path, &pass, r.durable, fence)?;
                self.bound = Some(engine.id());
                self.engine = Some(engine);
                return Ok((Zeroizing::new(Vec::new()),Some(session),None));
            }
            Op::Migrate(pass, destination) => {
                if self.bound.is_some() { return Err(Error::Conflict); }
                Engine::migrate(self.path, &destination, &pass, r.durable, fence)?;
                Zeroizing::new(Vec::new())
            }
            Op::Unlock(pass, _link) => {
                let session = token()?;
                let engine = Engine::unlock(self.path, &pass, self.bound)?;
                #[cfg(all(feature = "centeral",target_os = "linux"))]
                {
                    self.sync = if let Some((account,origin)) = _link {
                        if engine.creation() != origin { return Err(Error::Authentication); }
                        let key = crate::sync::key(&account, &pass)?;
                        Some((account,key))
                    } else { None };
                }
                self.bound = Some(engine.id());
                self.engine = Some(engine);
                return Ok((Zeroizing::new(Vec::new()),Some(session),None));
            }
            other => {
                let engine = self.engine.as_mut().ok_or(Error::Locked)?;
                match other {
                    #[cfg(all(feature = "centeral",target_os = "linux"))]
                    Op::Exchange(expected) => {
                        let (account,key) = self.sync.as_ref().ok_or(Error::Locked)?;
                        if account != &expected { return Err(Error::Authentication); }
                        crate::sync::desktop(self.path,account,key,engine,fence,_live)?;
                        Zeroizing::new(Vec::new())
                    }
                    Op::List(view) => wire::summaries(engine.history().summaries(view)),
                    Op::Preview(view, offset) => wire::previews(engine.history().preview_heads(view), offset)?,
                    Op::PreviewTotp(view, offset) => wire::previews_with_totp(engine.history().preview_heads(view), offset,true)?,
                    Op::Read(item) => {
                        if engine.history().current_head(item,crate::history::View::Live).is_none() {
                            return stale_item(engine,self.path);
                        }
                        wire::local_copy(engine.history().reveal(item)?)?
                    }
                    Op::TotpCode(item) => {
                        if engine.history().current_head(item,crate::history::View::Live).is_none() {
                            return stale_item(engine,self.path);
                        }
                        let (code, window) = crate::totp::current(engine.history().totp_item(item)?)?;
                        return Ok((code,None,Some(window)));
                    }
                    Op::Edit(change) => {
                        if !engine.known_request(r.durable) && !current_change(engine,&change,false)? {
                            return stale_item(engine,self.path);
                        }
                        wire::receipt(Some(engine.change(self.path,r.durable,change,fence)?))
                    }
                    Op::EditTotp(change) => {
                        if !engine.known_request(r.durable) && !current_change(engine,&change,true)? {
                            return stale_item(engine,self.path);
                        }
                        wire::receipt(Some(engine.change_totp(self.path,r.durable,change,fence)?))
                    }
                    Op::Receipt(id) => wire::receipt(engine.receipt(self.path,id)?),
                    Op::Backup(dest) => {
                        engine.backup(self.path,&dest,fence)?;
                        Zeroizing::new(Vec::new())
                    }
                    _ => return Err(Error::Invalid),
                }
            }
        };
        Ok((payload,None,None))
    }
}

fn run(shared: &Shared, path: &Path) -> Result<()> {
    let mut w = Worker { path, bound: None, engine: None,
        #[cfg(all(feature = "centeral",target_os = "linux"))]
        sync: None,
    };
    let mut generation = 1;
    loop {
        let mut s = shared.get()?;
        while !s.closed && s.generation == generation && !matches!(s.phase, Phase::Queued(_)) {
            s = shared.wake.wait(s).map_err(|_| Error::Closed)?;
        }
        if s.closed { return Ok(()); }
        if s.generation != generation {
            generation = s.generation;
            drop(s);
            w.engine = None;
            #[cfg(all(feature = "centeral",target_os = "linux"))]
            { w.sync = None; }
            continue;
        }
        let Phase::Queued(r) = std::mem::replace(&mut s.phase, Phase::Working)
            else { return Err(Error::Closed); };
        let id = r.id;
        let deadline = r.deadline;
        let skip = s.canceled || r.expected != s.session || deadline <= wire::now();
        let needs_snapshot = matches!(&r.op,Op::Unlock(..) | Op::Create(_) | Op::Read(_) | Op::List(_) | Op::Preview(_, _) | Op::PreviewTotp(_, _) | Op::Receipt(_) | Op::TotpCode(_));
        let disclosure = matches!(&r.op, Op::Unlock(..) | Op::Read(_) | Op::List(_) | Op::Preview(_, _) | Op::PreviewTotp(_, _) | Op::Receipt(_) | Op::TotpCode(_));
        drop(s);
        let result = if skip { Err(Error::Canceled) } else {
            w.execute(r, || shared.fence(generation,deadline), || {
                shared.get().is_ok_and(|s| !s.closed && !s.canceled &&
                    s.generation == generation && wire::now() < deadline)
            })
        };
        let mut s = shared.get()?;
        if s.closed { return Ok(()); }
        let published = matches!(s.phase, Phase::Publishing);
        if generation != s.generation {
            // Old authority cannot issue a new token or disclose data.
            // Reconcile any publication by request ID after unlocking.
            s.phase = Phase::Idle;
            continue;
        }
        // Cancellation never restores a stale engine or hides uncertainty.
        let storage_failure = matches!(&result, Err(Error::Uncertain | Error::Io | Error::Conflict));
        if storage_failure {
            s.storage_failed()?;
            w.engine = None;
        }
        let canceled = !storage_failure && !published && (s.canceled || wire::now() >= deadline);
        let (code, payload, promote, code_window) = match result {
            _ if canceled => {
                if !s.active {
                    w.engine = None;
                    #[cfg(all(feature = "centeral",target_os = "linux"))]
                    { w.sync = None; }
                }
                (Error::Canceled as i32, Zeroizing::new(Vec::new()), None, None)
            }
            Ok((data, new, window)) => (if published { 2i32 } else { 0 },data,new,window),
            Err(err) => {
                (err as i32,Zeroizing::new(Vec::new()),None,None)
            }
        };
        let mut bytes = Zeroizing::new(Vec::with_capacity(36 + payload.len()));
        bytes.extend_from_slice(&id);
        bytes.extend_from_slice(&code.to_le_bytes());
        bytes.extend_from_slice(&promote.unwrap_or([0;16]));
        bytes.extend_from_slice(&payload);
        s.phase = Phase::Ready(Reply {
            snapshot: if needs_snapshot && code >= 0 {
                Some(w.engine.as_ref().ok_or(Error::Locked)?.snapshot())
            } else { None },
            bytes, lease:None, promote, copied:false, code_window,
            deadline: if promote.is_some() || (disclosure && code == 0) { deadline } else { 0 },
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lease_requires_original_session_generation_and_unexpired_promotion() {
        let lease = Lease { key:[1;16], generation:3, session:[2;16], admission:[3;16] };
        let mut s = State {
            session:lease.session, generation:3, active:false, closed:false, canceled:false,
            request:lease.admission, used:HashSet::from([lease.admission]),
            phase:Phase::Ready(Reply {
                bytes:Zeroizing::new(vec![0;36]), lease:Some(lease), snapshot:None,
                promote:Some([4;16]), copied:false, deadline:10, code_window:None,
            }),
        };
        assert!(s.checked_reply_at(lease,9).is_ok());
        assert!(matches!(s.checked_reply_at(lease,10),Err(Error::TooLate)));
        s.generation += 1;
        assert!(matches!(s.checked_reply_at(lease,9),Err(Error::Locked)));
        s.generation = 3;
        s.session = [9;16];
        assert!(matches!(s.checked_reply_at(lease,9),Err(Error::Locked)));
    }

    #[test]
    fn publication_fence_orders_cancel_lock_and_expiry() {
        let shared = Shared {
            state: Mutex::new(State { used:HashSet::new(), session:[1;16], generation:7, active:true,
                closed:false, canceled:false, request:[2;16], phase:Phase::Working }),
            wake:Condvar::new(),
        };
        assert_eq!(shared.fence(6,u64::MAX),Err(Error::Canceled));
        assert_eq!(shared.fence(7,0),Err(Error::Canceled));
        shared.get().unwrap().canceled=true;
        assert_eq!(shared.fence(7,u64::MAX),Err(Error::Canceled));
        shared.get().unwrap().canceled=false;
        assert_eq!(shared.fence(7,u64::MAX),Ok(()));
        assert!(matches!(shared.get().unwrap().phase,Phase::Publishing));
    }
}

#[cfg(test)]
mod lifecycle_tests {
    use super::*;

    #[test]
    fn revoked_generations_cannot_admit_or_copy() {
        let c = Client {
            path:PathBuf::from("/synthetic"),
            shared: Arc::new(Shared {
                state: Mutex::new(State {
                    used:HashSet::new(),session:[1;16],generation:3,active:true,closed:false,
                    canceled:false,request:[3;16],phase:Phase::Working,
                }),
                wake:Condvar::new(),
            }),
            worker:Mutex::new(None),
        };
        assert_eq!(c.cancel([1;16],[9;16]),Err(Error::Missing));
        assert_eq!(c.cancel([1;16],[3;16]),Ok(()));
        assert_eq!(c.shared.fence(3,u64::MAX),Err(Error::Canceled));
        c.shared.get().unwrap().canceled = false;
        assert_eq!(c.shared.fence(3,u64::MAX),Ok(()));
        assert_eq!(c.cancel([1;16],[3;16]),Err(Error::TooLate));
        let fresh = c.lock([1;16]).unwrap();
        assert!(fresh != [1;16]);
        assert_eq!(c.lock([1;16]),Err(Error::Locked));
        assert_eq!(c.shared.fence(3,u64::MAX),Err(Error::Canceled));
        assert_eq!(c.copy(Lease { key:[2;16],generation:3,session:[1;16],admission:[3;16] },36,|_| panic!("stale copy")),Err(Error::Locked));
        c.shared.get().unwrap().generation = u64::MAX;
        assert_eq!(c.lock(fresh),Err(Error::Closed));
        assert!(c.shared.get().unwrap().closed);
    }
}

#[cfg(test)]
mod recovery_tests {
    use super::*;
    use crate::{history::{Change,View},Item,storage};
    use std::time::{Duration,Instant};

    fn request(token:Id,n:u8,op:Op) -> Request {
        Request {
            id:[n;16],expected:token,deadline:wire::now()+120000,
            durable:if matches!(&op, Op::Create(_) | Op::Edit(_)) { [n+100;16] } else { [0;16] },
            op,
        }
    }

    fn call(c:&Client,r:Request,status:i32) -> Secret {
        let (token,id) = (r.expected,r.id);
        c.submit(r).unwrap();
        let start = Instant::now();
        let (lease,len) = loop {
            if let Some(reply) = c.poll(token,id,[id[0]+50;16]).unwrap() { break reply; }
            assert!(start.elapsed() < Duration::from_secs(125));
            thread::sleep(Duration::from_millis(1));
        };
        let mut reply = Zeroizing::new(vec![0u8;len]);
        c.copy(lease,len,|bytes| reply.copy_from_slice(bytes)).unwrap();
        c.release(lease).unwrap();
        assert_eq!(i32::from_le_bytes(reply[16..20].try_into().unwrap()),status);
        reply
    }

    #[test]
    fn uncertain_after_publication_reauthenticates_and_reconciles_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fixture");
        let pass = || Zeroizing::new(b"synthetic recovery only".to_vec());
        let (client,locked) = Client::open(path.clone()).unwrap();
        let auth = call(&client,request(locked,1,Op::Create(pass())),2);
        let first:Id = auth[20..36].try_into().unwrap();
        *storage::FAIL_NEXT_DIRECTORY_SYNC.lock().unwrap() = Some(path.clone());
        let note = Item::SecureNote { title:"fixture".into(),body:"synthetic".into() };
        let error = call(&client,request(first,2,Op::Edit(Change::Insert(note))),Error::Uncertain as i32);
        assert_eq!(error.len(),36);
        assert!(error[20..].iter().all(|&b| b==0));
        assert_eq!(client.submit(request(first,3,Op::List(View::Live))),Err(Error::Locked));
        let auth = call(&client,request(first,3,Op::Unlock(pass(),None)),0);
        let second:Id = auth[20..36].try_into().unwrap();
        assert!(first != second);
        assert_eq!(client.submit(request(first,4,Op::Receipt([102;16]))),Err(Error::Locked));
        let receipt = call(&client,request(second,4,Op::Receipt([102;16])),0);
        assert!(receipt[36..52] == [102;16]);
        let rows = call(&client,request(second,5,Op::List(View::Live)),0);
        assert_eq!(rows.len(),36+41);
        assert!(rows[36..68] == receipt[52..84]);
        client.close().unwrap();
    }
}

#[cfg(all(test,feature="centeral"))]
mod normal_item_selection_tests {
    use super::*;
    use crate::{history::{Change,ItemRef,View}, Item};
    use std::{os::unix::fs::MetadataExt,time::{Instant,Duration}};
    const STALE: i32 = -17; // additive normal-item terminal status; baseline must fail closed before publication
    const PASS: &[u8] = b"synthetic desktop selection fixture";
    fn login(password:&str) -> Item {
        Item::Login{title:"Fixture".into(),origin:"https://example.test".into(),username:"fixture".into(),password:password.into()}
    }
    fn reference(item:ItemRef) -> Vec<u8> {
        [item.id,item.revision].concat()
    }
    fn request(session:Id,n:u8,opcode:u8,durable:Id,payload:&[u8])->Request {
        let mut bytes=Zeroizing::new(Vec::new());
        bytes.extend([2,0]); bytes.extend([n;16]); bytes.extend(session);
        bytes.extend((wire::now()+120_000).to_le_bytes()); bytes.push(opcode);
        bytes.extend(durable);bytes.extend_from_slice(payload);
        Request::parse(&bytes).unwrap()
    }
    fn exec(w:&mut Worker<'_>, n:u8,op:u8,durable:Id,body:&[u8]) -> Result<Secret> {
        w.execute(request([1;16],n,op,durable,body),||Ok(()),||true).map(|(bytes,_,_)|bytes)
    }
    fn call(c:&Client,r:Request,status:i32)->Secret {
        let (token,id)=(r.expected,r.id);
        c.submit(r).unwrap();
        let start=Instant::now();
        let (lease,len)=loop {
            if let Some(reply)=c.poll(token,id,[id[0]+50;16]).unwrap(){break reply;}
            assert!(start.elapsed()<Duration::from_secs(125));
            thread::sleep(Duration::from_millis(1));
        };
        let mut reply=Zeroizing::new(vec![0u8;len]);
        c.copy(lease,len,|bytes|reply.copy_from_slice(bytes)).unwrap();
        c.release(lease).unwrap();
        assert_eq!(i32::from_le_bytes(reply[16..20].try_into().unwrap()),status);
        reply
    }
    fn unchanged(path:&Path, before:&[u8], inode:(u64,i64,i64)) {
        assert_eq!(std::fs::read(path).unwrap().as_slice(),before);
        let stat=std::fs::metadata(path).unwrap();
        assert_eq!((stat.ino(),stat.mtime(),stat.mtime_nsec()),inode);
    }
    fn stat(path:&Path)->(u64,i64,i64) {
        let s=std::fs::metadata(path).unwrap(); (s.ino(),s.mtime(),s.mtime_nsec())
    }
    fn worker(path:&Path,e:Engine)->Worker<'_> {
        Worker{path,bound:Some(e.id()),engine:Some(e),#[cfg(target_os="linux")] sync:None}
    }
    #[test]
    fn desktop_normal_read_of_conflicted_live_sibling_is_stale() {
        let dir=tempfile::tempdir().unwrap(); let path=dir.path().join("owned");
        let mut e=Engine::create(&path,PASS,[2;16],||Ok(())).unwrap();
        let root=e.change(&path,[3;16],Change::Insert(login("synthetic-root")),||Ok(())).unwrap().item;
        let mut remote=e.history().clone();
        let local=e.change(&path,[4;16],Change::Replace(root,login("synthetic-local")),||Ok(())).unwrap().item;
        let tomb=remote.apply([5;16],Change::Delete(root)).unwrap().item;
        e.accept_logins(&path,&remote,||Ok(())).unwrap();
        let before=e.snapshot();let inode=stat(&path);
        // The generic history still retains both branches. This is not a
        // normal view/read of an unconflicted row.
        assert!(e.history().reveal(local).is_ok());
        assert!(e.history().summaries(View::Trash).iter().any(|s|s.item==tomb&&s.conflict));
        let mut w=worker(&path,e);
        let denied=exec(&mut w,10,5,[0;16],&reference(local));
        assert_eq!(denied.err().map(|e|e as i32),Some(STALE));
        assert!(Arc::ptr_eq(&before,&w.engine.as_ref().unwrap().snapshot()));
        unchanged(&path,&before,inode);
    }
    #[test]
    fn desktop_normal_stale_delete_after_remote_edit_never_appends_conflicting_branch() {
        let dir=tempfile::tempdir().unwrap();let path=dir.path().join("owned");
        let mut e=Engine::create(&path,PASS,[2;16],||Ok(())).unwrap();
        let root=e.change(&path,[3;16],Change::Insert(login("synthetic-root")),||Ok(())).unwrap().item;
        let mut remote=e.history().clone();
        let edit=remote.apply([4;16],Change::Replace(root,login("synthetic-remote"))).unwrap().item;
        e.accept_logins(&path,&remote,||Ok(())).unwrap();
        let before=e.snapshot();let inode=stat(&path);
        let mut w=worker(&path,e);
        let denied=exec(&mut w,10,8,[9;16],&reference(root));
        assert_eq!(denied.err().map(|e|e as i32),Some(STALE));
        assert!(Arc::ptr_eq(&before,&w.engine.as_ref().unwrap().snapshot()));
        unchanged(&path,&before,inode);
        assert_eq!(w.engine.as_ref().unwrap().history().summaries(View::Live)[0].item,edit);
        assert!(w.engine.as_ref().unwrap().history().summaries(View::Trash).is_empty());
    }
    #[test]
    fn desktop_stale_selection_does_not_mask_external_storage_advancement() {
        let dir=tempfile::tempdir().unwrap();let path=dir.path().join("owned");
        let mut e=Engine::create(&path,PASS,[2;16],||Ok(())).unwrap();
        let root=e.change(&path,[3;16],Change::Insert(login("synthetic-root")),||Ok(())).unwrap().item;
        let latest=e.change(&path,[4;16],Change::Replace(root,login("synthetic-current")),||Ok(())).unwrap().item;
        let mut external=Engine::unlock(&path,PASS,Some(e.id())).unwrap();
        external.change(&path,[5;16],Change::Replace(latest,login("synthetic-external")),||Ok(())).unwrap();
        let before=external.snapshot(); let inode=stat(&path);
        let mut w=worker(&path,e);
        let denied=exec(&mut w,10,5,[0;16],&reference(root));
        assert_eq!(denied.err(),Some(Error::Conflict));
        unchanged(&path,&before,inode);
    }
    #[test]
    fn desktop_actor_terminal_stale_keeps_session_and_exact_valid_duplicate_receipt() {
        let dir=tempfile::tempdir().unwrap();let path=dir.path().join("owned");
        let mut e=Engine::create(&path,PASS,[2;16],||Ok(())).unwrap();
        let root=e.change(&path,[3;16],Change::Insert(login("synthetic-root")),||Ok(())).unwrap().item;
        let mut peer=e.history().clone();
        let latest=peer.apply([4;16],Change::Replace(root,login("synthetic-peer"))).unwrap().item;
        e.accept_logins(&path,&peer,||Ok(())).unwrap();
        drop(e);
        let (client,locked)=Client::open(path.clone()).unwrap();
        let auth=call(&client,request(locked,10,2,[0;16],PASS),0);
        let session:Id=auth[20..36].try_into().unwrap();
        let before=std::fs::read(&path).unwrap();let inode=stat(&path);
        // Real parse/submit/poll/copy/release actor terminal result. A stale
        // mutation and stale disclosure have no payload or promoted token.
        for (n,op,durable,body) in [(11,8,[9;16],reference(root)),(12,5,[0;16],reference(root)),(13,9,[10;16],reference(latest))] {
            let denied=call(&client,request(session,n,op,durable,&body),STALE);
            assert_eq!(denied.len(),36); assert!(denied[20..].iter().all(|&b|b==0));
            unchanged(&path,&before,inode);
        }
        let mut wrong=reference(latest);
        wrong.extend(br#"{"secure_note":{"title":"fixture","body":"synthetic wrong kind"}}"#);
        let denied=call(&client,request(session,14,7,[11;16],&wrong),STALE);
        assert_eq!(denied.len(),36);unchanged(&path,&before,inode);
        let ok=call(&client,request(session,15,5,[0;16],&reference(latest)),0);
        assert!(ok.len()>36);
        let delete=call(&client,request(session,16,8,[12;16],&reference(latest)),2);
        let tomb=ItemRef{id:delete[52..68].try_into().unwrap(),revision:delete[68..84].try_into().unwrap()};
        let after=std::fs::read(&path).unwrap();let inode=stat(&path);
        let duplicate=call(&client,request(session,17,8,[12;16],&reference(latest)),2);
        assert_eq!(&delete[36..],&duplicate[36..]);unchanged(&path,&after,inode);
        let denied=call(&client,request(session,18,5,[0;16],&reference(tomb)),STALE);
        assert_eq!(denied.len(),36);unchanged(&path,&after,inode);
        let restored=call(&client,request(session,19,9,[13;16],&reference(tomb)),2);
        let revived=ItemRef{id:restored[52..68].try_into().unwrap(),revision:restored[68..84].try_into().unwrap()};
        assert_eq!(tomb.id,revived.id); assert_ne!(tomb.revision,revived.revision);
        let read=call(&client,request(session,20,5,[0;16],&reference(revived)),0);
        assert!(read.len()>36);
        let after=std::fs::read(&path).unwrap(); let inode=stat(&path);
        // A known durable operation ID cannot be repurposed for a different
        // reference. Preserve the old Conflict/locked/reconciliation contract.
        let collision=call(&client,request(session,21,8,[12;16],&reference(revived)),Error::Conflict as i32);
        assert_eq!(collision.len(),36); unchanged(&path,&after,inode);
        assert_eq!(client.submit(request(session,22,3,[0;16],&[])),Err(Error::Locked));
        client.close().unwrap();
    }
}
