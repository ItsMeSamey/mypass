//! Real private native worker fixture over the shared production lease
//! queue. Only compiled for tests, no product route switch/transport guess.
use super::native_commands::{Commands, NativeAccount};
use super::*;
use crate::engine::operation::{CommittedOffer, NativeVault, SealedOrigin};
use crate::history::operation::progress::{Cursor, Writer};
use crate::history::Change;

struct NoAccount;
impl NativeAccount for NoAccount {
    type Guard<'a> = ();
    fn writer(&self) -> Result<Writer> {
        Err(Error::Unavailable)
    }
    fn current(&self, _: Writer) -> Result<()> {
        Err(Error::Unavailable)
    }
    fn seal(&self, _: Writer, _: Option<Cursor>, _: &[u8]) -> Result<SealedOrigin> {
        Err(Error::Unavailable)
    }
    fn committed(&self, _: CommittedOffer) {
        panic!("private unlinked worker cannot publish account offer")
    }
    fn admit_import(&self, _: Writer, _: &NativeVault, _: &Plan) -> Result<()> {
        Err(Error::Unavailable)
    }
}
struct Local<'a> {
    path: &'a Path,
    bound: Option<Id>,
    engine: Option<NativeVault>,
    commands: Commands,
}
fn check_live(live: &impl Fn() -> bool) -> Result<()> {
    if live() {
        Ok(())
    } else {
        Err(Error::Canceled)
    }
}
fn collect(engine: &mut NativeVault, path: &Path, live: &impl Fn() -> bool) -> Result<()> {
    let _report = crate::engine::inbox::collect_native(
        engine,
        path,
        live,
        |vault, id, item| {
            vault.change_local(
                id,
                Change::Insert(item),
                false,
                || check_live(live),
                || check_live(live),
            )
        },
        || check_live(live),
    )?;
    Ok(())
}
impl WorkerState for Local<'_> {
    fn execute_request(
        &mut self,
        r: Request,
        fence: impl FnOnce() -> Result<()> + Send,
        live: impl Fn() -> bool + Sync,
    ) -> Result<(Secret, Option<Id>, Option<crate::totp::Window>)> {
        let Request {
            id,
            durable,
            expected,
            deadline,
            op,
        } = r;
        match op {
            Op::Create(password) => {
                if self.bound.is_some() {
                    return Err(Error::Conflict);
                }
                let session = token()?;
                let mut engine = NativeVault::create(self.path, &password, durable, fence)?;
                collect(&mut engine, self.path, &live)?;
                self.bound = Some(engine.id());
                self.engine = Some(engine);
                Ok((Zeroizing::new(Vec::new()), Some(session), None))
            }
            Op::Unlock(password, link) => {
                if link.is_some() {
                    return Err(Error::Unavailable);
                }
                let session = token()?;
                let mut engine = NativeVault::unlock(
                    self.path,
                    &password,
                    self.bound,
                    |_, _| Err(Error::Authentication),
                    || check_live(&live),
                )?;
                if engine.binding().is_some() {
                    return Err(Error::Unavailable);
                }
                collect(&mut engine, self.path, &live)?;
                self.bound = Some(engine.id());
                self.engine = Some(engine);
                Ok((Zeroizing::new(Vec::new()), Some(session), None))
            }
            op => self.commands.execute::<NoAccount>(
                self.engine.as_mut().ok_or(Error::Locked)?,
                self.path,
                None,
                Request {
                    id,
                    durable,
                    expected,
                    deadline,
                    op,
                },
                fence,
                live,
            ),
        }
    }
    fn clear(&mut self, _: bool) {
        self.engine = None;
        self.commands = Commands::default();
    }
    fn proof(&self) -> Option<ReplySnapshot> {
        self.engine
            .as_ref()
            .map(|e| ReplySnapshot::Operations(e.snapshot()))
    }
    #[cfg(target_os = "linux")]
    fn import_key(&self) -> Option<Zeroizing<[u8; 32]>> {
        self.engine.as_ref().map(NativeVault::import_key)
    }
}
pub(super) fn run(shared: &Shared, path: &Path) -> Result<()> {
    run_loop(
        shared,
        Local {
            path,
            bound: None,
            engine: None,
            commands: Commands::default(),
        },
    )
}

// Private linked native actor exercising the *actual* shared client queue,
// offline account key/session and local operation path. Production still
// selects the old Whole backend; no provider or endpoint is invented here.
#[cfg(feature = "centeral")]
struct Linked<'a> {
    path: &'a Path,
    bound: Option<Id>,
    engine: Option<NativeVault>,
    account: Option<crate::engine::operation::account_codec::AccountSession>,
    commands: Commands,
}
#[cfg(feature = "centeral")]
impl WorkerState for Linked<'_> {
    fn execute_request(
        &mut self,
        r: Request,
        fence: impl FnOnce() -> Result<()> + Send,
        live: impl Fn() -> bool + Sync,
    ) -> Result<(Secret, Option<Id>, Option<crate::totp::Window>)> {
        use crate::engine::operation::account_codec::{unlock_bound, OpenedNative};
        use super::native_account::LocalAccount;
        let Request { id, durable, expected, deadline, op } = r;
        match op {
            // Binding is a reviewed durable operation, never implicit when
            // opening a linked fixture or a caller-supplied account.
            Op::Create(_) => Err(Error::Unavailable),
            Op::Unlock(password, link) => {
                if link.is_some() {
                    return Err(Error::Unavailable);
                }
                let session = token()?;
                let OpenedNative { mut vault, account } =
                    unlock_bound(self.path, &password, self.bound, None, || check_live(&live))?;
                let account = account.ok_or(Error::Authentication)?;
                let adapter = LocalAccount::new(&account, &vault, &live, None)?;
                let writer = adapter.writer()?;
                // Native linked inbox collection uses the same local account
                // operation, never the legacy full vault/publish route.
                let _report = crate::engine::inbox::collect_native(
                    &mut vault,
                    self.path,
                    &live,
                    |native, request, item| native.change_account(
                        request, Change::Insert(item), false, writer,
                        |prior, body| adapter.seal(writer, prior, body),
                        || check_live(&live), || adapter.current(writer),
                        |offer| adapter.committed(offer),
                    ),
                    || adapter.current(writer),
                )?;
                drop(adapter);
                self.bound = Some(vault.id());
                self.engine = Some(vault);
                self.account = Some(account);
                Ok((Zeroizing::new(Vec::new()), Some(session), None))
            }
            op => {
                let engine = self.engine.as_mut().ok_or(Error::Locked)?;
                let account = self.account.as_ref().ok_or(Error::Locked)?;
                // This fixture intentionally leaves derived source index
                // deferred. It proves ordinary offline actor semantics;
                // the independent LocalAccount test covers exact buffered
                // index/flush and no stale publication.
                let adapter = LocalAccount::new(account, engine, &live, None)?;
                self.commands.execute(
                    engine, self.path, Some(&adapter),
                    Request { id, durable, expected, deadline, op },
                    fence, || live(),
                )
            }
        }
    }
    fn clear(&mut self, _: bool) {
        self.account = None;
        self.engine = None;
        self.commands = Commands::default();
    }
    fn proof(&self) -> Option<ReplySnapshot> {
        self.engine.as_ref().map(|e| ReplySnapshot::Operations(e.snapshot()))
    }
    #[cfg(target_os = "linux")]
    fn import_key(&self) -> Option<Zeroizing<[u8; 32]>> {
        self.engine.as_ref().map(NativeVault::import_key)
    }
}
#[cfg(feature = "centeral")]
pub(super) fn run_linked(shared: &Shared, path: &Path) -> Result<()> {
    run_loop(shared, Linked { path, bound: None, engine: None, account: None, commands: Commands::default() })
}
