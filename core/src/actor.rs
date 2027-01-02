//! One single-flight worker per private client. No user callbacks.
use crate::{engine::Engine, wire::{self, Op, Request}, Error, Id, Result, Secret, token};
use std::{path::{PathBuf,Path},sync::{Arc, Mutex, Condvar, MutexGuard},thread::{self,JoinHandle}};
use zeroize::Zeroizing;
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool,Ordering};
use crate::portable_import::Plan;
mod native_commands;
#[cfg(target_os="linux")]
mod browser_list;
#[cfg(feature = "centeral")]
mod native_account;
#[cfg(feature = "centeral")]
pub(crate) mod owned_delivery;

struct ImportJob {
    id:Id, session:Id, generation:u64,
    canceled:Arc<AtomicBool>,
    reviewed:bool, result:Option<Result<Plan>>,
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) struct ImportReview {
    pub records:usize, pub accepted:usize, pub passkeys:usize, pub rejected:usize,pub default_uri_count:usize,
    // Stable sanitized issue counts only. No account/item names or secrets.
    pub issues:[usize;10],
}
impl ImportReview {
    fn of(plan:&Plan)->Self {
        use crate::portable_import::Issue::*;
        let mut issues=[0;10];
        for (_,issue) in &plan.report.rejected {
            let at=match issue {
                MalformedOrUnknown=>0, UnsupportedRecord=>1, Organization=>2,
                Attachment=>3, Reprompt=>4, UnsupportedPasskey=>5,
                DuplicateItem=>6, DuplicatePasskey=>7, MissingFolder=>8, Bounds=>9,
            };
            issues[at]+=1;
        }
        Self{records:plan.report.records,accepted:plan.report.accepted,passkeys:plan.report.passkeys,
            rejected:plan.report.rejected.len(),default_uri_count:plan.report.default_uri_count,issues}
    }
}

const ADMISSIONS: usize = 4096;
#[derive(Copy,Clone,PartialEq,Eq)]
pub(crate) struct Lease {
    key: Id,
    generation: u64,
    session: Id,
    admission: Id,
}

type ReplySnapshot=crate::engine::CurrentProof;
struct Reply {
    bytes: Secret,
    lease: Option<Lease>,
    snapshot: Option<ReplySnapshot>,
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
    import: Option<ImportJob>,
    import_key: Option<Zeroizing<[u8;32]>>,
}
impl State {
    fn retire_import(&mut self) {
        if let Some(job)=self.import.take() {job.canceled.store(true,Ordering::Release);}
    }
    // Retain only the locked challenge and the admission ledger. The
    // caller can consume the failure, then reauthenticate with a fresh
    // admission. Only successful authentication grants a new active token.
    fn storage_failed(&mut self) -> Result<()> {
        self.active = false; self.import_key=None;
        self.retire_import();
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
    import_worker: Mutex<Option<JoinHandle<()>>>,
}
impl Client {
    pub fn open(path:PathBuf)->Result<(Self,Id)>{Self::open_with(path,run)}
    fn open_with(path:PathBuf,run_backend:fn(&Shared,&Path)->Result<()>)->Result<(Self,Id)>{
        let session = token()?;
        let shared = Arc::new(Shared {
            state: Mutex::new(State { used:HashSet::new(), session, generation: 1, active: false, closed: false,
                canceled: false, request: [0;16], phase: Phase::Idle, import_key:None,import:None }),
            wake: Condvar::new(),
        });
        let saved_path = path.clone();
        let control = shared.clone();
        let worker = thread::Builder::new().spawn(move || {
            let _ = std::panic::catch_unwind(|| run_backend(&control,&path));
            if let Ok(mut s) = control.get() {
                s.closed = true;
                s.retire_import();
                s.phase = Phase::Idle;
            }
        }).map_err(|_| Error::Resource)?;
        Ok((Client { path:saved_path, shared, worker: Mutex::new(Some(worker)),import_worker:Mutex::new(None) },session))
    }
    fn begin_import_job(&self,session:Id,run_import:impl FnOnce(Arc<AtomicBool>)->Result<Plan>+Send+'static)->Result<Id>{
        let mut thread_slot=self.import_worker.lock().map_err(|_|Error::Closed)?;
        if let Some(old)=thread_slot.as_ref() {
            if !old.is_finished() { return Err(Error::Busy); }
        }
        if let Some(old)=thread_slot.take() {old.join().map_err(|_|Error::Closed)?;}
        let (id,generation,canceled)={
            let mut s=self.shared.get()?;
            if s.closed {return Err(Error::Closed);}
            if !s.active || s.session!=session {return Err(Error::Locked);}
            if s.import.is_some() {return Err(Error::Busy);}
            let id=token()?;let generation=s.generation;
            let canceled=Arc::new(AtomicBool::new(false));
            s.import=Some(ImportJob{id,session,generation,canceled:canceled.clone(),reviewed:false,result:None});
            (id,generation,canceled)
        };
        let shared=self.shared.clone();
        let worker=thread::Builder::new().spawn(move||{
            let result=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||run_import(canceled.clone())))
                .unwrap_or(Err(Error::Uncertain));
            if let Ok(mut s)=shared.get() {
                if !s.closed && s.active && s.generation==generation && s.session==session &&
                    !canceled.load(Ordering::Acquire) {
                    if let Some(job)=s.import.as_mut().filter(|j|j.id==id) {job.result=Some(result);}
                }
            }
        });
        match worker {
            Ok(worker)=>{*thread_slot=Some(worker);Ok(id)}
            Err(_)=>{let mut s=self.shared.get()?;s.retire_import();Err(Error::Resource)}
        }
    }
    #[cfg(target_os="linux")]
    pub(crate) fn begin_replay(&self,session:Id)->Result<Id>{
        let path=self.path.clone();
        let key=self.replay_key(session)?;
        self.begin_import_job(session,move|cancel|{
            let plan=crate::bitwarden_cli::offline(&path,&key,&cancel,|_|{}).map_err(|_|Error::Unavailable)?;
            if std::env::var("MYPASS_IMPORT_REPORT").as_deref()==Ok("1") {
                let secure=plan.entries.iter().filter(|e|e.login.is_none() && e.supplement.is_none()).count();
                let notes=plan.entries.iter().filter(|e|e.notes.as_ref().is_some_and(|s|!s.is_empty())).count();
                let logins=plan.entries.iter().filter(|e|e.login.is_some()).count();
                let trash=plan.entries.iter().filter(|e|e.deleted.is_some()).count();
                let archive=plan.entries.iter().filter(|e|e.archived.is_some()).count();
                let restricted=plan.entries.iter().filter_map(|e|e.login.as_ref())
                    .flat_map(|login|&login.passkeys).filter(|key|key.requires_credential_id).count();
                eprintln!("MYPASS_COUNTS {secure} {notes} {logins} {trash} {archive} {restricted}");
            }
            Ok(plan)
        })
    }
    #[cfg(target_os="linux")]
    fn replay_key(&self,session:Id)->Result<Zeroizing<[u8;32]>>{
        let s=self.shared.get()?;
        if !s.active || s.session!=session {return Err(Error::Locked);}
        s.import_key.clone().ok_or(Error::Locked)
    }
    #[cfg(target_os="linux")]
    pub(crate) fn begin_terminal_import(&self,session:Id,cli:Option<crate::bitwarden_cli::TrustedCli>,
        runtime:PathBuf,stdin:std::fs::File,stderr:std::fs::File)->Result<Id>{
        let path=self.path.clone();
        let key=self.replay_key(session)?;
        self.begin_import_job(session,move|cancel|{
            crate::bitwarden_cli::terminal_plan(cli,&runtime,stdin,stderr,cancel,&path,&key).map_err(|e|{
                use crate::bitwarden_cli::CliError::*;
                match e {Trust|Authentication=>Error::Authentication, Bounds=>Error::TooLarge,
                    Changed=>Error::Conflict, Canceled=>Error::Canceled, _=>Error::Unavailable}
            })
        })
    }
    pub(crate) fn import_review(&self,session:Id,id:Id)->Result<Option<ImportReview>>{
        let mut s=self.shared.get()?;
        if s.closed{return Err(Error::Closed);}
        if !s.active || s.session!=session{return Err(Error::Locked);}
        let generation=s.generation;
        let job=s.import.as_mut().filter(|j|j.id==id&&j.session==session&&j.generation==generation)
            .ok_or(Error::Missing)?;
        match job.result.as_ref(){
            None=>Ok(None),
            Some(Ok(plan))=>{job.reviewed=true;Ok(Some(ImportReview::of(plan)))},
            Some(Err(e))=>{let e=*e;s.retire_import();Err(e)}
        }
    }
    pub(crate) fn set_import_default(&self,session:Id,id:Id,mode:u8)->Result<()>{
        let mut s=self.shared.get()?;
        if s.closed{return Err(Error::Closed);}
        if !s.active||s.session!=session{return Err(Error::Locked);}
        let generation=s.generation;
        let job=s.import.as_mut().filter(|j|j.id==id&&j.session==session&&j.generation==generation)
            .ok_or(Error::Missing)?;
        let plan=job.result.as_mut().ok_or(Error::Busy)?.as_mut().map_err(|e|*e)?;
        plan.set_source_default(mode).map_err(|_|Error::Invalid)
    }
    pub(crate) fn cancel_import(&self,session:Id,id:Id)->Result<()>{
        let mut s=self.shared.get()?;
        if s.closed{return Err(Error::Closed);}
        if !s.active||s.session!=session{return Err(Error::Locked);}
        if !s.import.as_ref().is_some_and(|j|j.id==id){return Err(Error::Missing);}
        s.retire_import();Ok(())
    }
    /// Consumes the exact prepared plan; normal actor admission/publication
    /// fence orders against lock, cancellation, stale generation and writes.
    pub(crate) fn commit_import(&self,session:Id,id:Id,admission:Id,deadline:u64)->Result<()>{
        let mut s=self.shared.get()?;
        if s.closed{return Err(Error::Closed);}
        if !s.active||s.session!=session{return Err(Error::Locked);}
        if !matches!(s.phase,Phase::Idle){return Err(Error::Busy);}
        if admission==[0;16]||!(1..=120000).contains(&deadline.saturating_sub(wire::now())){return Err(Error::Invalid);}
        if s.used.len()>=ADMISSIONS{return Err(Error::Resource);}
        if s.used.contains(&admission){return Err(Error::Conflict);}
        let generation=s.generation;
        let job=s.import.as_mut().filter(|j|j.id==id&&j.session==session&&j.generation==generation)
            .ok_or(Error::Missing)?;
        let plan=job.result.as_mut().ok_or(Error::Busy)?.as_mut().map_err(|e|*e)?;
        // Commit after review authorizes only the accepted subset.
        if !job.reviewed || plan.entries.is_empty(){return Err(Error::Unavailable);}
        let rejected=std::mem::take(&mut plan.report.rejected);
        if !plan.ready_to_commit(){plan.report.rejected=rejected;return Err(Error::Unavailable);}
        plan.report.records=plan.entries.len();
        let mut job=s.import.take().ok_or(Error::Missing)?;
        let plan=job.result.take().ok_or(Error::Missing)??;
        s.used.insert(admission);s.request=admission;s.canceled=false;
        s.phase=Phase::Queued(Request{id:admission,durable:[0;16],expected:session,deadline,op:Op::ImportPlan(plan)});
        self.shared.wake.notify_one();Ok(())
    }

    pub fn submit(&self, r: Request) -> Result<()> {
        let mut s = self.shared.get()?;
        if s.closed { return Err(Error::Closed); }
        if s.session != r.expected { return Err(Error::Locked); }
        if !matches!(s.phase, Phase::Idle) { return Err(Error::Busy); }
        if s.active == r.op.auth_gate() {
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
        s.active = false; s.import_key=None;
        s.retire_import();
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
            .map(|snapshot| snapshot.current(&self.path)).transpose();
        let mut s = self.shared.get()?;
        // A delayed copy must never revoke a newer session or reply.
        let _guard = match current {
            Err(err @ (Error::Io | Error::Conflict | Error::Uncertain | Error::Authentication)) => {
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
            s.active = false; s.import_key=None;
            s.retire_import();
            s.phase = Phase::Idle;
            self.shared.wake.notify_one();
        }
        if let Some(worker)=self.import_worker.lock().map_err(|_|Error::Closed)?.take() {
            worker.join().map_err(|_|Error::Closed)?;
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
    edit_grant:Option<crate::portable_edit::Grant>,
    #[cfg(target_os="linux")]
    browser_list:Option<browser_list::Owner>,
    #[cfg(all(feature = "centeral",target_os = "linux"))]
    sync: Option<(String,crate::crypto::Session)>,
    #[cfg(all(feature = "centeral",target_os = "linux"))]
    portable_ready:Option<(crate::sync::portable::Ready,u64)>,
}

// This is the normal local UI boundary, not a change to append-only
// history/merge or the semantics of authenticated offline siblings.
fn stale_item<T>(engine:&Engine,path:&Path) -> Result<T> {
    // A different writer's advancement is a storage/authority failure,
    // not a recoverable selection. No payload or publish for a stale row.
    crate::storage::confirm(path,&engine.snapshot())?;
    Err(Error::StaleItem)
}
fn current_change(engine:&impl crate::engine::VaultRead,change:&crate::history::Change,totp:bool) -> Result<bool> {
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
        if !matches!(&r.op,Op::PortableEditCommit(..)|Op::PortableEditBatch(..)){self.edit_grant=None;}
        #[cfg(target_os="linux")]
        if !matches!(&r.op,Op::BrowserList(..)){self.browser_list=None;}
        let payload = match r.op {
            Op::Create(pass) => {
                if self.bound.is_some() { return Err(Error::Conflict); }
                let session = token()?;
                let mut engine = Engine::create(self.path, &pass, r.durable, fence)?;
                engine.collect_deposits(self.path, || true)?;
                self.bound = Some(engine.id());
                self.engine = Some(engine);
                return Ok((Zeroizing::new(Vec::new()),Some(session),None));
            }
            #[cfg(target_os="linux")]
            Op::UnlockBoot(creation,material) => {
                if !matches!(material.len(),48|160){return Err(Error::Invalid);}
                let session=token()?;
                let mut engine=Engine::unlock_boot(self.path,&material[..48],creation,self.bound)?;
                #[cfg(feature="centeral")]
                {
                    self.portable_ready=None;
                    self.sync=if material.len()==160 {
                        let account=std::str::from_utf8(&material[48..112]).map_err(|_|Error::Invalid)?;
                        Some((account.to_owned(),crate::sync::boot_key(account,&material[112..])?))
                    }else{None};
                }
                #[cfg(not(feature="centeral"))]
                if material.len()!=48{return Err(Error::Unavailable);}
                engine.collect_deposits(self.path,_live)?;
                self.bound=Some(engine.id());self.engine=Some(engine);
                return Ok((Zeroizing::new(Vec::new()),Some(session),None));
            }
            Op::Unlock(pass, _link) => {
                let session = token()?;
                let mut engine = Engine::unlock(self.path, &pass, self.bound)?;
                #[cfg(all(feature = "centeral",target_os = "linux"))]
                {
                    self.portable_ready=None;
                    self.sync = if let Some((account,origin)) = _link {
                        if engine.creation() != origin { return Err(Error::Authentication); }
                        let key = crate::sync::key(&account, &pass)?;
                        Some((account,key))
                    } else { None };
                }
                engine.collect_deposits(self.path, _live)?;
                self.bound = Some(engine.id());
                self.engine = Some(engine);
                return Ok((Zeroizing::new(Vec::new()),Some(session),None));
            }
            other => {
                let engine = self.engine.as_mut().ok_or(Error::Locked)?;
                #[cfg(all(feature="centeral",target_os="linux"))]
                let linked=self.sync.as_ref().map(|(account,_)|account.as_str());
                #[cfg(not(all(feature="centeral",target_os="linux")))]
                let linked:Option<&str>=None;
                match other {
                    #[cfg(target_os="linux")]
                    Op::BrowserList(id,offset)=>browser_list::Owner::page(&mut self.browser_list,engine,id,offset)?,
                    #[cfg(target_os="linux")]
                    Op::BootMaterial=>{
                        let material=engine.boot_material();
                        let mut bytes=Zeroizing::new(Vec::with_capacity(160));
                        bytes.extend_from_slice(&*material);
                        #[cfg(feature="centeral")]
                        if let Some((account,session))=&self.sync{
                            bytes.extend_from_slice(account.as_bytes());
                            let material=session.boot_material();
                            bytes.extend_from_slice(&*material);
                        }
                        bytes
                    }
                    #[cfg(all(feature = "centeral",target_os = "linux"))]
                    Op::Exchange(expected) => {
                        self.portable_ready=None;
                        let (account,key) = self.sync.as_ref().ok_or(Error::Locked)?;
                        if account != &expected { return Err(Error::Authentication); }
                        crate::sync::desktop(self.path,account,key,engine,fence,_live)?;
                        Zeroizing::new(Vec::new())
                    }
                    #[cfg(all(feature="centeral",target_os="linux"))]
                    Op::ExchangePortable(expected)=>{
                        self.portable_ready=None;
                        let (account,_)=self.sync.as_ref().ok_or(Error::Locked)?;
                        if account!=&expected{return Err(Error::Authentication);}
                        let key=&self.sync.as_ref().ok_or(Error::Locked)?.1;
                        let ready=crate::sync::portable::desktop(self.path,account,key,engine,fence,_live)?;
                        let verified=ready.is_some();
                        self.portable_ready=ready.map(|r|(r,wire::now()));
                        Zeroizing::new(vec![verified as u8])
                    }
                    Op::ImportPlan(plan) => {
                        #[cfg(all(feature="centeral",target_os="linux"))]
                        if let Some((account,_))=self.sync.as_ref(){
                            let (ready,at)=self.portable_ready.take().ok_or(Error::Unavailable)?;
                            if wire::now().saturating_sub(at)>30_000{return Err(Error::Unavailable);}
                            let admission=ready.admit(account,engine)?;
                            let count=engine.import_portable_checked(self.path,&plan,
                                |history|admission.check_size(&history.portable_records()?),fence)?;
                            return Ok((Zeroizing::new((count as u64).to_le_bytes().to_vec()),None,None));
                        }
                        let count=engine.import_portable(self.path,&plan,fence)?;
                        Zeroizing::new((count as u64).to_le_bytes().to_vec())
                    }
                    #[cfg(target_os="linux")]
                    Op::SshIdentities => crate::ssh::identities(engine)?,
                    #[cfg(target_os="linux")]
                    Op::SshSign(item,flags,data,password) =>
                        crate::ssh::sign(engine,self.path,item,flags,&data,&password)?,
                    Op::List(view) => wire::summaries(engine.history().summaries(view)),
                    Op::Preview(view, offset) => wire::previews(engine.history().preview_heads(view), offset)?,
                    Op::PreviewTotp(view, offset) => wire::previews_with_totp(engine.history().preview_heads(view), offset,true)?,
                    Op::PreviewPortable(view,offset)=>wire::previews_portable(engine.history(),view,offset)?,
                    Op::PortablePreview(item,view)=>{
                        let Some(crate::Item::Portable{entry})=engine.history().current_head(item,view) else{return stale_item(engine,self.path);};
                        crate::portable_local::preview(entry,view==crate::history::View::Live)?
                    }
                    Op::PortableEditForm(item,proof)=>{
                        let (grant,form)=crate::portable_edit::Grant::prepare_form(engine,self.path,item,proof.as_deref().map(Vec::as_slice))?;
                        self.edit_grant=Some(grant);form
                    }
                    Op::PortableEditBatch(item,id,edits)=>{
                        let grant=self.edit_grant.take().ok_or(Error::StaleItem)?;
                        grant.admit_form(engine,item,id)?;
                        wire::receipt(engine.edit_form(self.path,r.durable,item,&edits,linked,fence)?)
                    }
                    Op::PortableEditPrepare(item,selector,proof)=>{
                        let (grant,view)=crate::portable_edit::Grant::prepare(engine,self.path,item,selector,proof.as_deref().map(Vec::as_slice))?;
                        self.edit_grant=Some(grant);view
                    }
                    Op::PortableEditCommit(item,id,edit)=>{
                        let grant=self.edit_grant.take().ok_or(Error::StaleItem)?;
                        grant.admit(engine,item,id,&edit.selector())?;
                        wire::receipt(engine.edit_portable(self.path,r.durable,item,&edit,linked,fence)?)
                    }
                    Op::PortableUndo(item,proof)=>{
                        let Some(crate::Item::Portable{entry})=engine.history().current_head(item,crate::history::View::Live) else{return stale_item(engine,self.path);};
                        if entry.reprompt {engine.verify_local_password(self.path,proof.as_deref().ok_or(Error::Authentication)?)?;}
                        else if proof.is_some(){return Err(Error::Invalid);}
                        wire::receipt(engine.undo_portable(self.path,r.durable,item,linked,fence)?)
                    }
                    Op::PortableField(item,field,proof)=>{
                        let Some(crate::Item::Portable{entry})=engine.history().current_head(item,crate::history::View::Live) else{return stale_item(engine,self.path);};
                        let verified=if entry.reprompt {
                            engine.verify_local_password(self.path,proof.as_deref().ok_or(Error::Authentication)?)?;
                            true
                        }else{if proof.is_some(){return Err(Error::Invalid);}false};
                        crate::portable_local::field(entry,field,verified)?
                    }
                    Op::PortableTotp(item,proof)=>{
                        let Some(crate::Item::Portable{entry})=engine.history().current_head(item,crate::history::View::Live) else{return stale_item(engine,self.path);};
                        let verified=if entry.reprompt{
                            engine.verify_local_password(self.path,proof.as_deref().ok_or(Error::Authentication)?)?;true
                        }else{if proof.is_some(){return Err(Error::Invalid);}false};
                        let (code,window)=crate::portable_local::totp(entry,verified)?;
                        return Ok((code,None,Some(window)));
                    }
                    Op::DesktopFillDiscover(query)=>crate::portable_web_login::desktop_discover(engine,&query)?,
                    Op::DesktopFillSelected(query,item,proof)=>crate::portable_web_login::desktop_reveal(engine,self.path,&query,item,proof.as_deref().map(Vec::as_slice))?,
                    Op::DesktopPasskeyCreate(request,password)=>{
                        #[cfg(all(feature="centeral",target_os="linux"))]
                        { self.portable_ready=None; }
                        request.register(engine,self.path,&password,fence)?
                    }
                    Op::DesktopPasskeyDiscover(request)=>crate::portable_ceremony::desktop_discover(engine,&request)?,
                    Op::DesktopPasskeyAssert(request,item,credential,password)=>
                        crate::portable_ceremony::desktop_assert(engine,self.path,&request,item,&credential,&password)?,
                    Op::Duplicates=>{
                        let groups=engine.history().duplicate_groups();
                        let bytes=serde_json::to_vec(&groups).map_err(|_|Error::Invalid)?;
                        if bytes.len()>wire::MAX_REQUEST{return Err(Error::TooLarge);}
                        zeroize::Zeroizing::new(bytes)
                    }
                    Op::CleanDuplicates=>{
                        let (moved,restored,ambiguous,groups)=engine.cleanup_duplicates(self.path,crate::token()?,fence)?;
                        let mut counts=Zeroizing::new(Vec::with_capacity(16));
                        for n in [moved,restored,ambiguous,groups] { counts.extend_from_slice(&(n as u32).to_le_bytes()); }
                        counts
                    }
                    Op::TrashBatch(items)=>wire::receipt(Some(engine.trash_batch(self.path,r.durable,items,fence)?)),
                    Op::Archive(parent,flag)=>wire::receipt(Some(engine.archive(self.path,r.durable,parent,flag,fence)?)),
                    Op::Attachments(parent)=>crate::attachments::list(engine.history(),parent)?,
                    Op::ReadAttachment(parent,item)=>crate::attachments::decode(engine.history().attachment(parent,item)?)?,
                    Op::Attach(parent,mut upload)=>{
                        let receipt=engine.attach(self.path,r.durable,parent,std::mem::take(&mut upload.name),
                            std::mem::take(&mut upload.data),fence)?;
                        wire::receipt(Some(receipt))
                    }
                    Op::LoginNotes(item) => {
                        let Some(crate::Item::Login{notes,..})=engine.history().current_head(item,crate::history::View::Live)
                            else{return stale_item(engine,self.path);};
                        Zeroizing::new(notes.as_deref().unwrap_or_default().as_bytes().to_vec())
                    }
                    Op::Read(item) => {
                        if engine.history().current_head(item,crate::history::View::Live).is_none() {
                            return stale_item(engine,self.path);
                        }
                        wire::local_copy(engine.history().reveal(item)?)?
                    }
                    Op::SupplementalField(item,kind,field) => {
                        let Some(selected)=engine.history().current_head(item,crate::history::View::Live)
                            .filter(|selected|kind.matches(selected)) else { return stale_item(engine,self.path); };
                        crate::supplemental::with_field(selected,field,|value|wire::supplemental_copy(&[value]))?
                    }
                    Op::SupplementalPreview(item,kind) => {
                        let Some(selected)=engine.history().current_head(item,crate::history::View::Live)
                            .filter(|selected|kind.matches(selected)) else { return stale_item(engine,self.path); };
                        wire::supplemental_copy(&[crate::supplemental::EditFields::from_item(selected)?])?
                    }
                    Op::SupplementalEdit(base,mut edit) => {
                        use crate::history::Change;
                        // Like separately typed TOTP, never resubmit a
                        // secret-bearing durable request or compare its raw
                        // fields with a previous revision. Reconcile by the
                        // existing authenticated nonsecret receipt instead.
                        if engine.known_request(r.durable) {
                            crate::storage::confirm(self.path,&engine.snapshot())?;
                            return Err(Error::Conflict);
                        }
                        let change=if let Some(base)=base {
                            let Some(prior)=engine.history().current_head(base,crate::history::View::Live)
                                .filter(|prior|edit.kind().matches(prior)) else {return stale_item(engine,self.path);};
                            Change::Replace(base,edit.materialize(Some(prior))?)
                        } else {Change::Insert(edit.materialize(None)?)};
                        wire::receipt(Some(engine.change(self.path,r.durable,change,fence)?))
                    }
                    Op::TotpOptions(item) => {
                        let Some(crate::Item::Totp{algorithm,digits,period,..})=
                            engine.history().current_head(item,crate::history::View::Live)
                            else{return stale_item(engine,self.path);};
                        let alg=match algorithm.as_str(){"SHA1"=>1,"SHA256"=>2,"SHA512"=>3,_=>return Err(Error::Invalid)};
                        let mut bytes=Zeroizing::new(vec![alg,*digits]);
                        bytes.extend_from_slice(&period.to_le_bytes());
                        bytes
                    }
                    Op::TotpMetadata(item,metadata) => {
                        if engine.known_request(r.durable) {
                            crate::storage::confirm(self.path,&engine.snapshot())?;
                            return Err(Error::Conflict);
                        }
                        let Some(crate::Item::Totp{secret_base32,..})=
                            engine.history().current_head(item,crate::history::View::Live)
                            else{return stale_item(engine,self.path);};
                        let change=crate::history::Change::Replace(item,metadata.with_seed(secret_base32)?);
                        wire::receipt(Some(engine.change_totp(self.path,r.durable,change,fence)?))
                    }
                    Op::TotpCode(item) => {
                        let Some(current)=engine.history().current_head(item,crate::history::View::Live)
                            else{return stale_item(engine,self.path);};
                        let (code, window) = crate::totp::current(current)?;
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

/// One original queue/session/cancel/response lease loop shared by whole
/// legacy and future native backends. Current public Client::open still
/// selects Whole. Private native fixture exercises actual worker/copy;
/// product linked worker needs actual typed transport and local binding.
trait WorkerState{
    fn execute_request(&mut self,r:Request,fence:impl FnOnce()->Result<()>+Send,live:impl Fn()->bool+Sync)
        ->Result<(Secret,Option<Id>,Option<crate::totp::Window>)>;
    fn clear(&mut self,full:bool);
    fn proof(&self)->Option<ReplySnapshot>;
    #[cfg(target_os="linux")] fn import_key(&self)->Option<Zeroizing<[u8;32]>>;
}
impl WorkerState for Worker<'_>{
    fn execute_request(&mut self,r:Request,fence:impl FnOnce()->Result<()>+Send,live:impl Fn()->bool+Sync)
        ->Result<(Secret,Option<Id>,Option<crate::totp::Window>)>{self.execute(r,fence,live)}
    fn clear(&mut self,full:bool){
        self.engine=None;self.edit_grant=None;
        #[cfg(target_os="linux")]
        {self.browser_list=None;}
        #[cfg(all(feature="centeral",target_os="linux"))]
        if full{self.sync=None;self.portable_ready=None;}
        #[cfg(not(all(feature="centeral",target_os="linux")))]
        let _=full;
    }
    fn proof(&self)->Option<ReplySnapshot>{self.engine.as_ref().map(|e|ReplySnapshot::Whole(e.snapshot()))}
    #[cfg(target_os="linux")] fn import_key(&self)->Option<Zeroizing<[u8;32]>>{self.engine.as_ref().map(Engine::import_key)}
}
fn run(shared: &Shared, path: &Path) -> Result<()> {
    let w=Worker { path, bound: None, engine: None, edit_grant:None,
        #[cfg(target_os="linux")]
        browser_list:None,
        #[cfg(all(feature = "centeral",target_os = "linux"))]
        sync: None,
        #[cfg(all(feature = "centeral",target_os = "linux"))]
        portable_ready:None,
    };
    run_loop(shared,w)
}
fn run_loop(shared:&Shared,mut w:impl WorkerState)->Result<()>{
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
            w.clear(true);
            continue;
        }
        let Phase::Queued(r) = std::mem::replace(&mut s.phase, Phase::Working)
            else { return Err(Error::Closed); };
        let id = r.id;
        let deadline = r.deadline;
        let skip = s.canceled || r.expected != s.session || deadline <= wire::now();
        let registration=matches!(&r.op,Op::DesktopPasskeyCreate(..));
        #[cfg(target_os="linux")]
        let ssh = matches!(&r.op,Op::SshIdentities | Op::SshSign(..));
        #[cfg(not(target_os="linux"))]
        let ssh = false;
        let needs_snapshot = ssh || registration || r.op.boot_disclosure() || matches!(&r.op,Op::Unlock(..) | Op::Create(_) | Op::Read(_) | Op::LoginNotes(_) | Op::Duplicates | Op::Attachments(_) | Op::ReadAttachment(..) | Op::List(_) | Op::Preview(_, _) | Op::PreviewTotp(_, _) | Op::Receipt(_) | Op::TotpCode(_) | Op::TotpOptions(_) | Op::SupplementalField(..) | Op::SupplementalPreview(..) | Op::ImportPlan(_) | Op::PreviewPortable(..) | Op::PortablePreview(..) | Op::PortableEditPrepare(..) | Op::PortableEditForm(..) | Op::PortableField(..) | Op::PortableTotp(..) | Op::DesktopPasskeyDiscover(_) | Op::DesktopPasskeyAssert(..) | Op::DesktopFillDiscover(_) | Op::DesktopFillSelected(..));
        let disclosure = ssh || r.op.boot_disclosure() || matches!(&r.op, Op::Unlock(..) | Op::Read(_) | Op::LoginNotes(_) | Op::Duplicates | Op::Attachments(_) | Op::ReadAttachment(..) | Op::List(_) | Op::Preview(_, _) | Op::PreviewTotp(_, _) | Op::Receipt(_) | Op::TotpCode(_) | Op::TotpOptions(_) | Op::SupplementalField(..) | Op::SupplementalPreview(..) | Op::PreviewPortable(..) | Op::PortablePreview(..) | Op::PortableEditPrepare(..) | Op::PortableEditForm(..) | Op::PortableField(..) | Op::PortableTotp(..) | Op::DesktopPasskeyDiscover(_) | Op::DesktopPasskeyAssert(..) | Op::DesktopFillDiscover(_) | Op::DesktopFillSelected(..));
        drop(s);
        let result = if skip { Err(Error::Canceled) } else {
            w.execute_request(r, || shared.fence(generation,deadline), || {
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
            w.clear(false);
        }
        let canceled = !storage_failure && !published && (s.canceled || wire::now() >= deadline);
        let (code, payload, promote, code_window) = match result {
            _ if canceled => {
                if !s.active {
                    w.clear(true);
                }
                (Error::Canceled as i32, Zeroizing::new(Vec::new()), None, None)
            }
            Ok((data, new, window)) => (if published { 2i32 } else { 0 },data,new,window),
            Err(err) => {
                (err as i32,Zeroizing::new(Vec::new()),None,None)
            }
        };
        #[cfg(target_os="linux")]
        if promote.is_some() { s.import_key=w.import_key(); }
        let mut bytes = Zeroizing::new(Vec::with_capacity(36 + payload.len()));
        bytes.extend_from_slice(&id);
        bytes.extend_from_slice(&code.to_le_bytes());
        bytes.extend_from_slice(&promote.unwrap_or([0;16]));
        bytes.extend_from_slice(&payload);
        s.phase = Phase::Ready(Reply {
            snapshot: if needs_snapshot && code >= 0 {
                Some(w.proof().ok_or(Error::Locked)?)
            } else { None },
            bytes, lease:None, promote, copied:false, code_window,
            deadline: if promote.is_some() || (registration && code >= 0) || (disclosure && code == 0) { deadline } else { 0 },
        });
    }
}

#[cfg(test)]
mod native_worker_fixture;
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn operation_reply_snapshot_keeps_original_owner_lock_and_rejects_stale_tail(){
        use crate::engine::operation::NativeVault;
        let dir=tempfile::tempdir().unwrap();let path=dir.path().join("vault");
        let mut vault=NativeVault::create(&path,b"synthetic actor receipt",token().unwrap(),||Ok(())).unwrap();
        let old=ReplySnapshot::Operations(vault.snapshot());
        let locked=old.current(&path).unwrap();
        let item=crate::Item::SecureNote{title:"fixture".into(),body:"synthetic".into()};
        assert!(matches!(vault.change_local(token().unwrap(),crate::history::Change::Insert(item.clone()),false,||panic!(),||Ok(())),Err(Error::Busy)));
        drop(locked);
        vault.change_local(token().unwrap(),crate::history::Change::Insert(item),false,||panic!(),||Ok(())).unwrap();
        assert!(matches!(old.current(&path),Err(Error::Conflict)));
        let lease=Lease{key:[1;16],generation:3,session:[2;16],admission:[3;16]};
        let reply=|proof,lease|Phase::Ready(Reply{bytes:Zeroizing::new(b"synthetic lease".to_vec()),
            lease:Some(lease),snapshot:Some(proof),promote:None,copied:false,deadline:0,code_window:None});
        let client=Client{path:path.clone(),shared:Arc::new(Shared{state:Mutex::new(State{
            used:HashSet::new(),session:lease.session,generation:lease.generation,active:true,closed:false,canceled:false,
            request:lease.admission,import_key:None,import:None,phase:reply(old,lease)}),
            wake:Condvar::new()}),worker:Mutex::new(None),import_worker:Mutex::new(None)};
        assert_eq!(client.copy(lease,15,|_|panic!("stale native disclosure")),Err(Error::Conflict));
        {let s=client.shared.get().unwrap();assert!(!s.active);assert_eq!(s.generation,4);}
        let fresh=Lease{generation:4,key:[5;16],admission:[6;16],..lease};
        let new=ReplySnapshot::Operations(vault.snapshot());
        {let mut s=client.shared.get().unwrap();s.active=true;s.request=fresh.admission;s.phase=reply(new,fresh);}
        client.copy(fresh,15,|payload|{
            assert_eq!(payload,b"synthetic lease");
            let item=crate::Item::SecureNote{title:"blocked".into(),body:"synthetic".into()};
            assert!(matches!(vault.change_local(token().unwrap(),crate::history::Change::Insert(item),false,||panic!(),||Ok(())),Err(Error::Busy)));
        }).unwrap();
        assert_eq!(client.copy(fresh,15,|_|panic!("duplicate disclosure")),Err(Error::Missing));

    }
    #[test]
    fn lease_requires_original_session_generation_and_unexpired_promotion() {
        let lease = Lease { key:[1;16], generation:3, session:[2;16], admission:[3;16] };
        let mut s = State {
            session:lease.session, generation:3, active:false, closed:false, canceled:false,
            request:lease.admission, used:HashSet::from([lease.admission]),
            import_key:None,import:None,phase:Phase::Ready(Reply {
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
                closed:false, canceled:false, request:[2;16], import_key:None,import:None,phase:Phase::Working }),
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
                    canceled:false,request:[3;16],import_key:None,import:None,phase:Phase::Working,
                }),
                wake:Condvar::new(),
            }),
            worker:Mutex::new(None),import_worker:Mutex::new(None),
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

    #[cfg(target_os="linux")]
    #[test]
    fn boot_actor_derived_material_only_after_authentication_and_exact_creation(){
        let dir=tempfile::tempdir().unwrap();let path=dir.path().join("boot");
        let (client,locked)=Client::open(path.clone()).unwrap();
        assert!(matches!(client.submit(request(locked,1,Op::BootMaterial)),Err(Error::Locked)));
        let created=call(&client,request(locked,2,Op::Create(Zeroizing::new(b"synthetic boot secret".to_vec()))),2);
        let active:Id=created[20..36].try_into().unwrap();
        let material=call(&client,request(active,3,Op::BootMaterial),0);
        assert_eq!(material.len(),36+48);
        assert!(!material.windows(21).any(|x|x==b"synthetic boot secret"));
        client.close().unwrap();
        let (again,locked)=Client::open(path.clone()).unwrap();
        let input=Zeroizing::new(material[36..].to_vec());
        let denied=call(&again,request(locked,4,Op::UnlockBoot([9;16],input.clone())),Error::Authentication as i32);
        assert_eq!(denied.len(),36);
        let restored=call(&again,request(locked,5,Op::UnlockBoot([102;16],input.clone())),0);
        let current:Id=restored[20..36].try_into().unwrap();
        let same=call(&again,request(current,6,Op::BootMaterial),0);
        assert_eq!(&same[36..],&*input);
        assert!(matches!(again.submit(request(current,7,Op::UnlockBoot([102;16],input))),Err(Error::Locked)));
        again.close().unwrap();
    }

    fn request(token:Id,n:u8,op:Op) -> Request {
        Request {
            id:[n;16],expected:token,deadline:wire::now()+120000,
            durable:if matches!(&op, Op::Create(_) | Op::Edit(_) | Op::PortableEditCommit(..) | Op::PortableEditBatch(..) | Op::PortableUndo(..)) { [n+100;16] } else { [0;16] },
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
    fn actual_native_worker_local_create_noop_lock_reopen_and_stale_reply(){
        use crate::engine::operation::NativeVault;
        let dir=tempfile::tempdir().unwrap();let path=dir.path().join("native");
        let (client,locked)=Client::open_with(path.clone(),super::native_worker_fixture::run).unwrap();
        let pass=b"synthetic native real actor";
        let created=call(&client,request(locked,1,Op::Create(Zeroizing::new(pass.to_vec()))),2);
        let session:Id=created[20..36].try_into().unwrap();
        let note=Item::SecureNote{title:"synthetic".into(),body:"first".into()};
        let inserted=call(&client,request(session,2,Op::Edit(Change::Insert(note.clone()))),2);
        let item=crate::history::ItemRef{id:inserted[52..68].try_into().unwrap(),revision:inserted[68..84].try_into().unwrap()};
        let (_,_,_,paths)=crate::storage::generation::read_pointer(&path,pass).unwrap();
        let before=std::fs::metadata(&paths.journal).unwrap().len();
        let unchanged=call(&client,request(session,3,Op::Edit(Change::Replace(item,note.clone()))),0);
        assert_eq!(unchanged.len(),36);
        assert_eq!(std::fs::metadata(&paths.journal).unwrap().len(),before);
        let read=call(&client,request(session,4,Op::Read(item)),0);
        assert_eq!(&read[36..],&*wire::local_copy(&note).unwrap());
        #[cfg(target_os="linux")] let import=client.shared.get().unwrap().import_key.clone().unwrap();
        let locked=client.lock(session).unwrap();
        let auth=call(&client,request(locked,5,Op::Unlock(Zeroizing::new(pass.to_vec()),None)),0);
        let session:Id=auth[20..36].try_into().unwrap();
        #[cfg(target_os="linux")] assert_eq!(&**client.shared.get().unwrap().import_key.as_ref().unwrap(),&*import);
        let pending=request(session,6,Op::Read(item));let id=pending.id;
        client.submit(pending).unwrap();let start=Instant::now();
        let (lease,len)=loop{
            if let Some(reply)=client.poll(session,id,[99;16]).unwrap(){break reply;}
            assert!(start.elapsed()<Duration::from_secs(120));thread::sleep(Duration::from_millis(1));
        };
        // Actual independently opened same native vault advances exact tail.
        let mut external=NativeVault::unlock(&path,pass,None,|_,_|->Result<crate::engine::operation::Incoming>{panic!()},||Ok(())).unwrap();
        external.change_local(token().unwrap(),Change::Insert(Item::SecureNote{title:"external".into(),body:"new".into()}),
            false,||->Result<()>{panic!()},||Ok(())).unwrap();
        assert_eq!(client.copy(lease,len,|_|panic!("stale actual native worker disclosure")),Err(Error::Conflict));
        assert!(!client.shared.get().unwrap().active);
        client.close().unwrap();
    }
    #[cfg(feature="centeral")]
    #[test]
    fn actual_linked_native_worker_offline_edit_noop_lock_restart_without_provider(){
        use crate::engine::operation::{NativeVault,account_codec::{unlock_bound,OpenedNative}};
        use crate::history::operation::progress::Writer;
        let dir=tempfile::tempdir().unwrap();
        let path=dir.path().join("fixture");
        let pass=b"synthetic linked native real actor";
        let writer=Writer{account:[61;32],incarnation:[62;32],writer:[63;32]};
        let mut initial=NativeVault::create(&path,pass,token().unwrap(),||Ok(())).unwrap();
        initial.bind_account(writer,||->Result<()>{panic!()},||Ok(())).unwrap();
        let vault_id=initial.id();
        drop(initial);
        let (client,locked)=Client::open_with(path.clone(),super::native_worker_fixture::run_linked).unwrap();
        let auth=call(&client,request(locked,1,Op::Unlock(Zeroizing::new(pass.to_vec()),None)),0);
        let session:Id=auth[20..36].try_into().unwrap();
        let note=Item::SecureNote{title:"synthetic linked".into(),body:"offline".into()};
        let inserted=call(&client,request(session,2,Op::Edit(Change::Insert(note.clone()))),2);
        let item=crate::history::ItemRef{id:inserted[52..68].try_into().unwrap(),revision:inserted[68..84].try_into().unwrap()};
        let (_,_,_,paths)=crate::storage::generation::read_pointer(&path,pass).unwrap();
        let before=std::fs::metadata(&paths.journal).unwrap().len();
        let unchanged=call(&client,request(session,3,Op::Edit(Change::Replace(item,note.clone()))),0);
        assert_eq!(unchanged.len(),36);
        assert_eq!(std::fs::metadata(&paths.journal).unwrap().len(),before);
        let read=call(&client,request(session,4,Op::Read(item)),0);
        assert_eq!(&read[36..],&*wire::local_copy(&note).unwrap());
        client.lock(session).unwrap();
        client.close().unwrap();
        let (client,locked)=Client::open_with(path.clone(),super::native_worker_fixture::run_linked).unwrap();
        let auth=call(&client,request(locked,5,Op::Unlock(Zeroizing::new(pass.to_vec()),None)),0);
        let session:Id=auth[20..36].try_into().unwrap();
        let read=call(&client,request(session,6,Op::Read(item)),0);
        assert_eq!(&read[36..],&*wire::local_copy(&note).unwrap());
        assert_eq!(std::fs::metadata(&paths.journal).unwrap().len(),before);
        client.close().unwrap();
        let OpenedNative{vault,account}=unlock_bound(&path,pass,Some(vault_id),Some(writer.account),||Ok(())).unwrap();
        assert_eq!(vault.binding(),Some(writer));
        assert_eq!(account.unwrap().writer(),writer);
        assert_eq!(vault.cursor(writer).unwrap().sequence,1);
    }
    #[cfg(target_os="linux")]
    #[test]
    fn portable_ceremony_desktop_creation_through_actor_and_reopen() {
        use data_encoding::BASE64URL_NOPAD as b64;
        use p256::{pkcs8::DecodePublicKey,ecdsa::{VerifyingKey, Signature, signature::Verifier}};
        use serde_json::{json, Value};
        use sha2::{Digest,Sha256};
        fn decode(v:&Value)->Vec<u8>{ b64.decode(v.as_str().unwrap().as_bytes()).unwrap() }
        let dir=tempfile::tempdir().unwrap();
        let path=dir.path().join("fixture");
        let (c,locked)=Client::open(path.clone()).unwrap();
        let pass=b"synthetic desktop vault";
        let auth=call(&c,request(locked,1,Op::Create(Zeroizing::new(pass.to_vec()))),2);
        let session:Id=auth[20..36].try_into().unwrap();
        let frame=|n:u8, req:&Value, password:&[u8]| {
            let mut raw=vec![2,0];
            raw.extend_from_slice(&[n;16]);
            raw.extend_from_slice(&session);
            raw.extend_from_slice(&(wire::now()+120000).to_le_bytes());
            raw.push(47);
            raw.extend_from_slice(&[0;16]);
            let data=serde_json::to_vec(req).unwrap();
            raw.extend_from_slice(&(data.len() as u32).to_le_bytes());
            raw.extend_from_slice(&data);
            raw.extend_from_slice(password);
            Request::parse(&raw)
        };
        let mut req=json!({"origin":"https://login.example.org","rpId":"example.org",
            "username":"fixture","userHandle":"AQID","excludeCredentialIds":[],"challenge":b64.encode(&[44;32])});
        for (k,v) in [("origin",json!("https://other.example.com")),("origin",json!("https://login.example.org/")),
             ("rpId",json!("org")),("challenge",json!("AB")),("userHandle",json!("")),
             ("userHandle",json!(b64.encode(&[1;65]))),("uv",json!(true)),("excludeCredentialIds",json!(["AQ","AQ"]))]{
            let mut bad=req.clone();bad[k]=v;
            assert!(frame(2,&bad,pass).is_err());
        }
        for bad in [&[][..],&[255],&[97;1025]] {assert!(frame(2,&req,bad).is_err());}
        let before=std::fs::read(&path).unwrap();
        call(&c,frame(2,&req,b"wrong").unwrap(),Error::Authentication as i32);
        assert_eq!(std::fs::read(&path).unwrap(),before);
        let created=call(&c,frame(3,&req,pass).unwrap(),2);
        let result:Value=serde_json::from_slice(&created[36..]).unwrap();
        assert_eq!(result.as_object().unwrap().len(),5);
        let client:Value=serde_json::from_slice(&decode(&result["clientDataJSON"])).unwrap();
        assert_eq!(client,json!({"type":"webauthn.create","origin":req["origin"],"challenge":req["challenge"],"crossOrigin":false}));
        let id=decode(&result["credentialId"]);
        let auth=decode(&result["authenticatorData"]);
        assert_eq!(auth.len(),164);
        assert_eq!(&auth[..32],&Sha256::digest(b"example.org")[..]);
        assert_eq!(auth[32],0x4d);
        assert_eq!(&auth[33..53],&[0;20]);
        assert_eq!(&auth[53..55],&[0,32]);
        assert_eq!(&auth[55..87],id.as_slice());
        let spki=decode(&result["publicKey"]);
        assert_eq!(spki.len(),91);
        let key=VerifyingKey::from_public_key_der(&spki).unwrap();
        assert_eq!(&auth[87..97],&[0xa5,1,2,3,0x26,0x20,1,0x21,0x58,32]);
        assert_eq!(&auth[97..129],&spki[27..59]);
        assert_eq!(&auth[129..132],&[0x22,0x58,32]);
        assert_eq!(&auth[132..],&spki[59..]);
        let att=decode(&result["attestationObject"]);
        let prefix=data_encoding::HEXLOWER.decode(b"a363666d74646e6f6e656761747453746d74a068617574684461746158a4").unwrap();
        assert_eq!(&att[..prefix.len()],prefix.as_slice());
        assert_eq!(&att[prefix.len()..],auth.as_slice());
        req["excludeCredentialIds"]=json!([result["credentialId"]]);
        call(&c,frame(4,&req,pass).unwrap(),Error::ImportConflict as i32);
        call(&c,request(session,5,Op::List(View::Live)),0);
        c.close().unwrap();
        let engine=Engine::unlock(&path,pass,None).unwrap();
        assert_eq!(engine.history().count(),1);
        let target=engine.history().summaries(View::Live)[0].item;
        let query=json!({"origin":req["origin"],"rpId":"example.org","challenge":b64.encode(&[45;32]),"allowCredentialIds":[result["credentialId"]]});
        let q=crate::portable_ceremony::DesktopRequest::parse(query.to_string().as_bytes()).unwrap();
        let signed=crate::portable_ceremony::desktop_assert(&engine,&path,&q,target,&id,pass).unwrap();
        let signed:Value=serde_json::from_slice(&signed).unwrap();
        let mut input=decode(&signed["authenticatorData"]);
        assert_eq!(input[32],0x0d);
        input.extend_from_slice(&Sha256::digest(decode(&signed["clientDataJSON"])));
        key.verify(&input,&Signature::from_der(&decode(&signed["signature"])).unwrap()).unwrap();
    }

    fn synthetic_import(note:&str)->Plan {
        let bytes=serde_json::to_vec(&serde_json::json!([{"object":"item",
            "id":"00112233-4455-6677-8899-aabbccddeeff","type":2,
            "name":"fixture","favorite":false,"notes":note,"secureNote":{"type":0}}])).unwrap();
        crate::portable_import::prepare_cli(&bytes,[7;32]).unwrap()
    }
    fn await_review(c:&Client,session:Id,id:Id)->ImportReview{
        let start=Instant::now();
        loop {
            if let Some(review)=c.import_review(session,id).unwrap(){return review;}
            assert!(start.elapsed()<Duration::from_secs(5));thread::sleep(Duration::from_millis(1));
        }
    }
    fn await_commit(c:&Client,session:Id,admission:Id,status:i32)->Secret{
        let start=Instant::now();let (lease,len)=loop{
            if let Some(reply)=c.poll(session,admission,[99;16]).unwrap(){break reply;}
            assert!(start.elapsed()<Duration::from_secs(5));thread::sleep(Duration::from_millis(1));
        };
        let mut reply=Zeroizing::new(vec![0;len]);c.copy(lease,len,|bytes|reply.copy_from_slice(bytes)).unwrap();
        c.release(lease).unwrap();assert_eq!(i32::from_le_bytes(reply[16..20].try_into().unwrap()),status);reply
    }
    #[test]
    fn reviewed_subset_commits_once_with_rejected_rows() {
        let dir=tempfile::tempdir().unwrap();
        let (c,locked)=Client::open(dir.path().join("fixture")).unwrap();
        let auth=call(&c,request(locked,1,Op::Create(Zeroizing::new(b"fixture pass".to_vec()))),2);
        let session:Id=auth[20..36].try_into().unwrap();
        for admission in [2u8,3] {
            let job=c.begin_import_job(session,|_|{
                let rows:Vec<_>=(1..=553).map(|i|serde_json::json!({
                    "object":"item","id":format!("00112233-4455-6677-8899-{i:012x}"),
                    "type":2,"name":"fixture","favorite":false,"notes":"private note",
                    "secureNote":{"type":if i<=549{0}else{99}}
                })).collect();
                Ok(crate::portable_import::prepare_cli(&serde_json::to_vec(&rows).unwrap(),[7;32]).unwrap())
            }).unwrap();
            let review=await_review(&c,session,job);
            assert_eq!((review.records,review.accepted,review.rejected),(553,549,4));
            c.commit_import(session,job,[admission;16],wire::now()+10000).unwrap();
            let result=await_commit(&c,session,[admission;16],2);
            assert_eq!(u64::from_le_bytes(result[36..44].try_into().unwrap()),if admission==2{549}else{0});
        }
    }

    #[test]
    fn importer_review_exact_generation_commit_and_cancel(){
        let dir=tempfile::tempdir().unwrap();let path=dir.path().join("actor-fixture");
        let (c,locked)=Client::open(path.clone()).unwrap();
        let auth=call(&c,request(locked,1,Op::Create(Zeroizing::new(b"fixture pass".to_vec()))),2);
        let session:Id=auth[20..36].try_into().unwrap();
        let job=c.begin_import_job(session,|_|Ok(synthetic_import("synthetic note"))).unwrap();
        let review=await_review(&c,session,job);
        assert_eq!(review.records,1);assert_eq!(review.accepted,1);assert_eq!(review.rejected,0);
        assert_eq!(c.commit_import(session,[8;16],[2;16],wire::now()+10000),Err(Error::Missing));
        c.commit_import(session,job,[2;16],wire::now()+10000).unwrap();
        let result=await_commit(&c,session,[2;16],2);
        assert_eq!(u64::from_le_bytes(result[36..44].try_into().unwrap()),1);
        assert_eq!(c.commit_import(session,job,[3;16],wire::now()+10000),Err(Error::Missing));
        let next=c.begin_import_job(session,|_|Ok(synthetic_import("changed fixture"))).unwrap();
        await_review(&c,session,next);c.commit_import(session,next,[3;16],wire::now()+10000).unwrap();
        await_commit(&c,session,[3;16],Error::ImportConflict as i32);
        // An import-content conflict does not revoke the existing login.
        assert_eq!(call(&c,request(session,4,Op::List(View::Live)),0).len(),77);
        let waiting=c.begin_import_job(session,|cancel|{
            while !cancel.load(Ordering::Acquire){thread::sleep(Duration::from_millis(1));}
            Err(Error::Canceled)
        }).unwrap();
        c.cancel_import(session,waiting).unwrap();
        assert_eq!(c.import_review(session,waiting),Err(Error::Missing));
        let until=Instant::now()+Duration::from_secs(5);
        let ready=loop{
            match c.begin_import_job(session,|_|Ok(synthetic_import("synthetic note"))){
                Ok(job)=>break job,Err(Error::Busy) if Instant::now()<until=>thread::sleep(Duration::from_millis(1)),other=>panic!("unexpected import admission: {:?}",other)
            }
        };
        await_review(&c,session,ready);
        let new=c.lock(session).unwrap();
        assert_eq!(c.commit_import(session,ready,[5;16],wire::now()+10000),Err(Error::Locked));
        assert_eq!(c.import_review(new,ready),Err(Error::Locked));
        c.close().unwrap();
    }

    #[test]
    fn standalone_totp_metadata_keeps_seed_and_rejects_stale_or_replacement_payload() {
        let dir=tempfile::tempdir().unwrap();
        let path=dir.path().join("fixture");
        let pass=b"synthetic standalone fixture";
        let mut engine=Engine::create(&path,pass,[1;16],||Ok(())).unwrap();
        let key="JBSWY3DPEHPK3PXP";
        engine.change_totp(&path,[2;16],Change::Insert(Item::Totp{
            title:"before".into(),issuer:"issuer".into(),account:"account".into(),
            secret_base32:key.into(),algorithm:"SHA512".into(),digits:8,period:123,
        }),||Ok(())).unwrap();
        let item=engine.history().summaries(View::Live)[0].item;
        drop(engine);
        let (client,locked)=Client::open(path.clone()).unwrap();
        let auth=call(&client,request(locked,1,Op::Unlock(Zeroizing::new(pass.to_vec()),None)),0);
        let session:Id=auth[20..36].try_into().unwrap();
        let preview=call(&client,request(session,2,Op::TotpOptions(item)),0);
        assert_eq!(&preview[36..],&[3,8,123,0,0,0]);
        let edit=|op,n:u8,seed:&str|{
            let mut frame=vec![2,0];
            frame.extend_from_slice(&[n;16]);
            frame.extend_from_slice(&session);
            frame.extend_from_slice(&(wire::now()+120000).to_le_bytes());
            frame.push(op);
            frame.extend_from_slice(&[n+100;16]);
            frame.extend_from_slice(&item.id);
            frame.extend_from_slice(&item.revision);
            frame.extend_from_slice(&[2,6,45,0,0,0]);
            for field in ["after","new issuer","second",seed]{
                frame.extend_from_slice(&(field.len() as u16).to_le_bytes());
                frame.extend_from_slice(field.as_bytes());
            }
            Request::parse(&frame)
        };
        assert!(edit(51,3,key).is_err());
        assert!(edit(17,3,"").is_err());
        let receipt=call(&client,edit(51,3,"").unwrap(),2);
        assert_eq!(&receipt[52..68],&item.id);
        assert_ne!(&receipt[68..84],&item.revision);
        call(&client,edit(51,4,"").unwrap(),Error::StaleItem as i32);
        call(&client,request(session,5,Op::TotpOptions(item)),Error::StaleItem as i32);
        client.close().unwrap();
        let reopened=Engine::unlock(&path,pass,None).unwrap();
        assert_eq!(reopened.history().count(),2);
        let Item::Totp{title,issuer,account,secret_base32,algorithm,digits,period}=
            reopened.history().preview_heads(View::Live)[0].1 else{panic!()};
        assert!(title=="after" && issuer=="new issuer" && account=="second" && secret_base32==key);
        assert!(algorithm=="SHA256" && *digits==6 && *period==45);
    }

    #[test]
    fn desktop_portable_form_preserves_unedited_fields_and_consumes_scoped_grants() {
        use crate::portable_edit::{Edit,Selector};
        use serde_json::{json,Value};
        let dir=tempfile::tempdir().unwrap();
        let path=dir.path().join("fixture");
        let pass=b"synthetic local vault";
        let mut engine=Engine::create(&path,pass,[1;16],||Ok(())).unwrap();
        let input=json!([{"object":"item","id":"00112233-4455-6677-8899-aabbccddeeff","type":1,
            "name":"fixture","favorite":false,"reprompt":1,"notes":"synthetic note",
            "fields":[{"name":"hidden","type":1,"value":"hidden-marker"}],
            "login":{"username":"first","password":"password-marker","totp":"JBSWY3DPEHPK3PXP",
                "uris":[{"uri":"https://example.org","match":1}]}}]);
        let plan=crate::portable_import::prepare_cli(input.to_string().as_bytes(),[7;32]).unwrap();
        engine.import_portable(&path,&plan,||Ok(())).unwrap();
        let item=engine.history().summaries(View::Live)[0].item;
        let before=engine.snapshot();
        drop(engine);
        let (client,locked)=Client::open(path.clone()).unwrap();
        let proof=||Zeroizing::new(pass.to_vec());
        let auth=call(&client,request(locked,1,Op::Unlock(proof(),None)),0);
        let session:Id=auth[20..36].try_into().unwrap();
        let frame=|n:u8,op:u8,grant:Option<Id>,body:&[u8]|{
            let mut raw=vec![2,0];
            raw.extend_from_slice(&[n;16]);
            raw.extend_from_slice(&session);
            raw.extend_from_slice(&(wire::now()+120000).to_le_bytes());
            raw.push(op);
            raw.extend_from_slice(&[if op==49{n+100}else{0};16]);
            raw.extend_from_slice(&item.id);
            raw.extend_from_slice(&item.revision);
            if let Some(id)=grant{raw.extend_from_slice(&id);}
            raw.extend_from_slice(body);
            Request::parse(&raw)
        };
        let grant=|response:&Value|->Id{data_encoding::BASE64URL_NOPAD.decode(
            response["grant"].as_str().unwrap().as_bytes()).unwrap().try_into().unwrap()};
        let form=|n|{
            let raw=call(&client,frame(n,48,None,pass).unwrap(),0);
            let view:Value=serde_json::from_slice(&raw[36..]).unwrap();
            let text=view.to_string();
            assert!(text.contains("synthetic note"));
            for hidden in ["password-marker","hidden-marker","JBSWY3DPEHPK3PXP"]{assert!(!text.contains(hidden));}
            assert!(view["editors"].as_array().unwrap().iter().any(|v|
                v["selector"]==json!({"type":"field","kind":3,"index":0}) &&
                v["view"]["concealed"]==true && v["view"]["value"].is_null()));
            grant(&view)
        };
        let batch=|n,token,edits:Value,code|{
            call(&client,frame(n,49,Some(token),edits.to_string().as_bytes()).unwrap(),code)
        };
        let stale=Error::StaleItem as i32;
        let noop=json!([{"type":"title","value":"fixture"}]);
        assert!(frame(2,48,None,&[0xff]).is_err());
        assert!(frame(2,49,Some([0;16]),b"[]").is_err());
        assert!(frame(2,49,Some([2;16]),b"{}").is_err());
        call(&client,frame(2,48,None,b"").unwrap(),Error::Authentication as i32);
        let token=form(3);
        call(&client,request(session,4,Op::PortableEditCommit(item,token,Edit::Title{value:"forbidden".into()})),stale);
        batch(5,token,noop.clone(),stale);
        let single=call(&client,request(session,6,Op::PortableEditPrepare(item,Selector::Title,Some(proof()))),0);
        batch(7,grant(&serde_json::from_slice(&single[36..]).unwrap()),noop.clone(),stale);
        let token=form(8);
        batch(9,token,json!([{"type":"title","value":"reject"},{"type":"totp","value":"invalid-fixture"}]),Error::Invalid as i32);
        batch(10,token,noop.clone(),stale);
        let token=form(11);
        assert_eq!(batch(12,token,noop.clone(),0).len(),36);
        batch(13,token,noop.clone(),stale);
        let token=form(14);
        call(&client,request(session,15,Op::List(View::Live)),0);
        batch(16,token,noop,stale);
        assert_eq!(&std::fs::read(&path).unwrap(),before.as_ref());
        let token=form(17);
        let receipt=batch(18,token,json!([{"type":"title","value":"updated"},
            {"type":"field","kind":2,"index":0,"value":"second"},{"type":"favorite","value":true}]),2);
        assert_eq!(&receipt[52..68],&item.id);
        assert_ne!(&receipt[68..84],&item.revision);
        call(&client,frame(19,48,None,pass).unwrap(),stale);
        client.close().unwrap();
        let reopened=Engine::unlock(&path,pass,None).unwrap();
        assert_eq!(reopened.history().count(),2);
        let Item::Portable{entry}=reopened.history().preview_heads(View::Live)[0].1 else{panic!()};
        let mut expected=plan.entries[0].clone();
        expected.title="updated".into();
        expected.login.as_mut().unwrap().username=Some("second".into());
        expected.favorite=true;
        assert!(entry==&expected);
    }

    #[test]
    fn imported_reprompt_exact_field_one_time_and_code_only(){
        let dir=tempfile::tempdir().unwrap();let path=dir.path().join("reprompt-fixture");
        let (c,locked)=Client::open(path.clone()).unwrap();
        let pass=||Zeroizing::new(b"synthetic destination password".to_vec());
        let auth=call(&c,request(locked,1,Op::Create(pass())),2);
        let session:Id=auth[20..36].try_into().unwrap();
        let job=c.begin_import_job(session,|_|{
            let bytes=serde_json::to_vec(&serde_json::json!([{"object":"item",
                "id":"00112233-4455-6677-8899-aabbccddeeff","type":1,
                "name":"fixture","favorite":false,"reprompt":1,"notes":"synthetic note",
                "login":{"username":"fake","password":"synthetic imported password","totp":"JBSWY3DPEHPK3PXP"}}])).unwrap();
            Ok(crate::portable_import::prepare_cli(&bytes,[7;32]).unwrap())
        }).unwrap();
        await_review(&c,session,job);c.commit_import(session,job,[2;16],wire::now()+10000).unwrap();
        await_commit(&c,session,[2;16],2);
        let rows=call(&c,request(session,3,Op::List(View::Live)),0);
        let item=crate::history::ItemRef{id:rows[36..52].try_into().unwrap(),revision:rows[52..68].try_into().unwrap()};
        let field=crate::portable_local::FieldId{kind:3,index:0};
        call(&c,request(session,4,Op::PortableField(item,field,None)),Error::Authentication as i32);
        call(&c,request(session,5,Op::PortableField(item,field,Some(Zeroizing::new(b"wrong".to_vec())))),Error::Authentication as i32);
        let correct=call(&c,request(session,6,Op::PortableField(item,field,Some(pass()))),0);
        assert_eq!(&correct[36..],b"synthetic imported password");
        // Proof is one-shot and tied to this selected field operation.
        call(&c,request(session,7,Op::PortableField(item,field,None)),Error::Authentication as i32);
        call(&c,request(session,8,Op::PortableTotp(item,None)),Error::Authentication as i32);
        let code=call(&c,request(session,9,Op::PortableTotp(item,Some(pass()))),0);
        assert_eq!(code.len(),36+23);
        assert!(!code.windows(16).any(|x|x==b"JBSWY3DPEHPK3PXP"));
        use crate::portable_edit::{Edit,Selector};
        let selector=Selector::Field{kind:3,index:0};
        let grant_from=|bytes:&[u8]|->Id{
            let object:serde_json::Value=serde_json::from_slice(&bytes[36..]).unwrap();
            assert!(object["view"]["value"].is_null());
            data_encoding::BASE64URL_NOPAD.decode(object["grant"].as_str().unwrap().as_bytes()).unwrap().try_into().unwrap()
        };
        call(&c,request(session,10,Op::PortableEditPrepare(item,selector.clone(),None)),Error::Authentication as i32);
        let prepared=call(&c,request(session,11,Op::PortableEditPrepare(item,selector.clone(),Some(pass()))),0);
        let grant=grant_from(&prepared);
        call(&c,request(session,12,Op::PortableEditCommit(item,grant,Edit::Title{value:"wrong selector".into()})),Error::StaleItem as i32);
        call(&c,request(session,13,Op::PortableEditCommit(item,grant,Edit::Field{kind:3,index:0,value:Some("new".into())})),Error::StaleItem as i32);
        let prepared=call(&c,request(session,14,Op::PortableEditPrepare(item,selector.clone(),Some(pass()))),0);
        let grant=grant_from(&prepared);let before=std::fs::read(&path).unwrap();
        let reply=call(&c,request(session,15,Op::PortableEditCommit(item,grant,Edit::Field{kind:3,index:0,value:Some("synthetic imported password".into())})),0);
        assert_eq!(reply.len(),36);assert_eq!(std::fs::read(&path).unwrap(),before);
        let prepared=call(&c,request(session,16,Op::PortableEditPrepare(item,selector,Some(pass()))),0);
        let grant=grant_from(&prepared);
        let receipt=call(&c,request(session,17,Op::PortableEditCommit(item,grant,Edit::Field{kind:3,index:0,value:Some("new".into())})),2);
        let updated=crate::history::ItemRef{id:receipt[52..68].try_into().unwrap(),revision:receipt[68..84].try_into().unwrap()};
        assert_eq!(updated.id,item.id);assert_ne!(updated.revision,item.revision);
        call(&c,request(session,18,Op::PortableUndo(updated,None)),Error::Authentication as i32);
        call(&c,request(session,19,Op::PortableUndo(updated,Some(pass()))),2);
        c.close().unwrap();
    }

    #[test]
    fn uncertain_after_publication_reauthenticates_and_reconciles_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fixture");
        let pass = || Zeroizing::new(b"synthetic recovery only".to_vec());
        let (client,locked) = Client::open(path.clone()).unwrap();
        let auth = call(&client,request(locked,1,Op::Create(pass())),2);
        let first:Id = auth[20..36].try_into().unwrap();
        storage::fail_next_directory_sync(path.clone());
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
        Item::Login{notes:None,totp:None,title:"Fixture".into(),origin:"https://example.test".into(),username:"fixture".into(),password:password.into()}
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
        Worker{path,bound:Some(e.id()),engine:Some(e),edit_grant:None,#[cfg(target_os="linux")] browser_list:None,#[cfg(target_os="linux")] sync:None,
            #[cfg(target_os="linux")] portable_ready:None}
    }
    fn supplemental_card(title:&str)->Item {
        Item::Card{title:title.into(),holder:"Synthetic Holder".into(),number:"0000000012345678".into(),
            expiry_month:12,expiry_year:2030,cvv:"913".into()}
    }
    fn supplemental_identity()->Item {
        Item::Identity{title:"Owned identity".into(),name:"Synthetic identity".into(),email:"owned@example.test".into(),
            phone:"0001".into(),address:"Synthetic line one\nSynthetic line two".into()}
    }
    fn local_target(item:ItemRef,kind:u8,field:Option<u8>)->Vec<u8> {
        let mut body=reference(item);body.push(kind);if let Some(field)=field{body.push(field);}body
    }
    #[test]
    fn desktop_typed_supplemental_current_only_and_never_copies_other_fields() {
        let dir=tempfile::tempdir().unwrap();let path=dir.path().join("owned");
        let mut e=Engine::create(&path,PASS,[2;16],||Ok(())).unwrap();
        let first=e.change(&path,[3;16],Change::Insert(supplemental_card("Prior card")),||Ok(())).unwrap().item;
        let card=e.change(&path,[4;16],Change::Replace(first,supplemental_card("Current card")),||Ok(())).unwrap().item;
        let identity=e.change(&path,[5;16],Change::Insert(supplemental_identity()),||Ok(())).unwrap().item;
        let old_identity=e.change(&path,[6;16],Change::Insert(supplemental_identity()),||Ok(())).unwrap().item;
        let tomb=e.change(&path,[7;16],Change::Delete(old_identity),||Ok(())).unwrap().item;
        drop(e);
        let (client,locked)=Client::open(path.clone()).unwrap();
        let auth=call(&client,request(locked,10,2,[0;16],PASS),0);
        let session:Id=auth[20..36].try_into().unwrap();
        let before=std::fs::read(&path).unwrap();let inode=stat(&path);
        // Explicit old compatibility path returns generic card data. New
        // ordinary selected field/preview must not reproduce that exposure.
        let legacy=call(&client,request(session,11,5,[0;16],&reference(card)),0);
        assert!(legacy[36..].windows(16).any(|s|s==b"0000000012345678"));
        assert!(legacy[36..].windows(3).any(|s|s==b"913"));
        let pan=call(&client,request(session,12,22,[0;16],&local_target(card,3,Some(2))),0);
        assert_eq!(&pan[36..],br#"[{"field":"number","value":"0000000012345678"}]"#);
        let cvv=call(&client,request(session,13,22,[0;16],&local_target(card,3,Some(4))),0);
        assert_eq!(&cvv[36..],br#"[{"field":"cvv","value":"913"}]"#);
        let expiry=call(&client,request(session,14,22,[0;16],&local_target(card,3,Some(3))),0);
        assert_eq!(&expiry[36..],br#"[{"field":"expiry","value":"12/2030"}]"#);
        let preview=call(&client,request(session,15,23,[0;16],&local_target(card,3,None)),0);
        assert_eq!(&preview[36..],br#"[{"kind":"card","title":"Current card","holder":"Synthetic Holder","expiry_month":12,"expiry_year":2030,"last_four":"5678","has_cvv":true}]"#);
        let address=call(&client,request(session,16,22,[0;16],&local_target(identity,4,Some(8))),0);
        assert_eq!(&address[36..],br#"[{"field":"address","value":"Synthetic line one\nSynthetic line two"}]"#);
        for (n,opcode,target) in [
            (17,22,local_target(first,3,Some(2))), (18,23,local_target(first,3,None)),
            (19,22,local_target(tomb,4,Some(8))), (20,23,local_target(tomb,4,None)),
            (21,22,local_target(identity,3,Some(2))), (22,23,local_target(card,4,None))] {
            let error=call(&client,request(session,n,opcode,[0;16],&target),STALE);
            assert_eq!(error.len(),36);assert!(error[20..].iter().all(|x|*x==0));
        }
        unchanged(&path,&before,inode);
        // Refusal leaves the current original actor usable for a deliberate new read.
        let again=call(&client,request(session,23,22,[0;16],&local_target(identity,4,Some(6))),0);
        assert_eq!(&again[36..],br#"[{"field":"email","value":"owned@example.test"}]"#);
        unchanged(&path,&before,inode);client.close().unwrap();
    }
    #[test]
    fn desktop_typed_supplemental_keep_clear_and_reconcile_no_resubmit() {
        let dir=tempfile::tempdir().unwrap();let path=dir.path().join("owned");
        let mut e=Engine::create(&path,PASS,[2;16],||Ok(())).unwrap();
        let card=e.change(&path,[3;16],Change::Insert(supplemental_card("Prior card")),||Ok(())).unwrap().item;
        drop(e);
        let (client,locked)=Client::open(path.clone()).unwrap();
        let auth=call(&client,request(locked,10,2,[0;16],PASS),0);
        let session:Id=auth[20..36].try_into().unwrap();
        let prior=std::fs::read(&path).unwrap();let prior_inode=stat(&path);
        let body=br#"{"card":{"title":"Renamed card","holder":"Synthetic Holder","number":"keep","expiry_month":12,"expiry_year":2030,"cvv":"clear"}}"#;
        // Keep cannot construct a new card without a prior current item.
        let invalid=call(&client,request(session,11,24,[41;16],body),Error::Invalid as i32);
        assert_eq!(invalid.len(),36);unchanged(&path,&prior,prior_inode);
        let mut edit=reference(card);edit.extend(body);
        let success=call(&client,request(session,12,25,[42;16],&edit),2);
        let current=ItemRef{id:success[52..68].try_into().unwrap(),revision:success[68..84].try_into().unwrap()};
        assert_eq!(current.id,card.id);assert_ne!(current.revision,card.revision);
        let after=std::fs::read(&path).unwrap();let after_inode=stat(&path);
        let pan=call(&client,request(session,13,22,[0;16],&local_target(current,3,Some(2))),0);
        assert_eq!(&pan[36..],br#"[{"field":"number","value":"0000000012345678"}]"#);
        let cvv=call(&client,request(session,14,22,[0;16],&local_target(current,3,Some(4))),0);
        assert_eq!(&cvv[36..],br#"[{"field":"cvv","value":""}]"#);
        let stale=call(&client,request(session,15,25,[43;16],&edit),STALE);assert_eq!(stale.len(),36);
        unchanged(&path,&after,after_inode);
        // Exact duplicate and conflicting payload alike are never materialized.
        // The original durable ID is the only nonsecret reconciliation basis.
        let duplicate=call(&client,request(session,16,25,[42;16],&edit),Error::Conflict as i32);
        assert_eq!(duplicate.len(),36);unchanged(&path,&after,after_inode);
        let auth=call(&client,request(session,17,2,[0;16],PASS),0);
        let session:Id=auth[20..36].try_into().unwrap();
        let receipt=call(&client,request(session,18,10,[0;16],&[42;16]),0);
        assert_eq!(&receipt[36..],&success[36..]);unchanged(&path,&after,after_inode);
        let conflict=call(&client,request(session,19,24,[42;16],body),Error::Conflict as i32);
        assert_eq!(conflict.len(),36);unchanged(&path,&after,after_inode);
        client.close().unwrap();
    }
    #[test]
    fn desktop_typed_supplemental_ready_copy_rechecks_external_storage() {
        let dir=tempfile::tempdir().unwrap();let path=dir.path().join("owned");
        let mut e=Engine::create(&path,PASS,[2;16],||Ok(())).unwrap();
        let card=e.change(&path,[3;16],Change::Insert(supplemental_card("Prior")),||Ok(())).unwrap().item;
        drop(e);
        let (client,locked)=Client::open(path.clone()).unwrap();
        let auth=call(&client,request(locked,10,2,[0;16],PASS),0);
        let session:Id=auth[20..36].try_into().unwrap();
        let r=request(session,11,22,[0;16],&local_target(card,3,Some(2)));let id=r.id;
        client.submit(r).unwrap();let start=Instant::now();
        let (lease,len)=loop {if let Some(reply)=client.poll(session,id,[61;16]).unwrap(){break reply;}
            assert!(start.elapsed()<Duration::from_secs(125));thread::sleep(Duration::from_millis(1));};
        let mut other=Engine::unlock(&path,PASS,None).unwrap();
        other.change(&path,[4;16],Change::Replace(card,supplemental_card("Successor")),||Ok(())).unwrap();
        let after=other.snapshot();let inode=stat(&path);
        assert_eq!(client.copy(lease,len,|_|panic!("stale typed disclosure")),Err(Error::Conflict));
        unchanged(&path,&after,inode);client.close().unwrap();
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
