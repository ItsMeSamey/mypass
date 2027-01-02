//! App-private linked operation adapter. No provider calls or secrets on
//! the transport; a durable local binding and actor lease govern mutations.
//! Derived index failure never repeats a committed credential operation.
use super::native_commands::NativeAccount;
use crate::{
    engine::operation::{
        account_codec::AccountSession, CommittedOffer, NativeVault, SealedOrigin,
    },
    history::operation::progress::{Cursor, Writer},
    portable_import::Plan,
    storage::journal::{locked_catalog::Scope, prefix_index::{AppendIndex, Prefix}},
    Error, Result,
};
use std::cell::{Cell, RefCell};

pub(crate) struct LocalAccount<'a> {
    session: &'a AccountSession,
    live: &'a dyn Fn() -> bool,
    // A single pending derived index; never a per-operation RAM queue.
    index: RefCell<Option<AppendIndex>>,
    rebuild: Cell<bool>,
}
impl<'a> LocalAccount<'a> {
    pub(crate) fn new(
        session: &'a AccountSession,
        engine: &NativeVault,
        live: &'a dyn Fn() -> bool,
        index: Option<AppendIndex>,
    ) -> Result<Self> {
        let writer = session.writer();
        let scope = Scope {
            account: writer.account,
            incarnation: writer.incarnation,
            writer: writer.writer,
        };
        if !live() || engine.binding() != Some(writer) {
            return Err(Error::Authentication);
        }
        // Derived source data never blocks an otherwise authenticated local
        // unlock. A stale/foreign/uncertain index is simply discarded as
        // an offer authority and rebuilt from the exact app-owned journal.
        let index = index.filter(|i| i.scope() == scope && Self::covers(engine, writer, i));
        Ok(Self {
            session,
            live,
            rebuild: Cell::new(index.is_none()),
            index: RefCell::new(index),
        })
    }
    fn prefix_covers(engine: &NativeVault, writer: Writer, prefix: Prefix) -> bool {
        prefix.base.checked_sub(1).and_then(|p| p.checked_add(prefix.count))
            == Some(engine.cursor(writer).map_or(0, |c| c.sequence))
    }
    fn covers(engine: &NativeVault, writer: Writer, index: &AppendIndex) -> bool {
        index.prefix().is_ok_and(|p| Self::prefix_covers(engine, writer, p))
    }
    pub(crate) fn needs_rebuild(&self) -> bool {
        self.rebuild.get()
    }
    /// Borrow the exact already-flushed source index; publication never
    /// reconstructs a new index or copies a whole vault on each edit.
    pub(super) fn with_durable_index<T>(
        &self,
        engine: &NativeVault,
        f: impl FnOnce(&AppendIndex) -> Result<T>,
    ) -> Result<T> {
        let writer = self.writer()?;
        if self.rebuild.get() || engine.binding() != Some(writer) {
            return Err(Error::Unavailable);
        }
        let current = self.index.try_borrow().map_err(|_| Error::Busy)?;
        let index = current.as_ref().ok_or(Error::Unavailable)?;
        if !Self::covers(engine, writer, index) || index.prefix()? != index.durable_prefix()? {
            return Err(Error::Conflict);
        }
        f(index)
    }

    /// Caller may offer a new catalog only after exact native current
    /// proof and one coalesced derived index sync. A dirty/missing index
    /// is rebuilt from the authenticated app-owned journal/checkpoint
    /// by NativeVault, never from provider metadata or a stale prefix.
    pub(crate) fn flush(&self, engine: &NativeVault) -> Result<Prefix> {
        let writer = self.writer()?;
        if self.rebuild.get() || engine.binding() != Some(writer) {
            return Err(Error::Unavailable);
        }
        let mut current = self.index.try_borrow_mut().map_err(|_| Error::Busy)?;
        let Some(index) = current.as_mut() else {
            self.rebuild.set(true);
            return Err(Error::Unavailable);
        };
        if !Self::covers(engine, writer, index) {
            *current = None;
            self.rebuild.set(true);
            return Err(Error::Conflict);
        }
        match engine.flush_source_index(index, |_| self.current(writer)) {
            Ok(prefix) if Self::prefix_covers(engine, writer, prefix)
                && self.current(writer).is_ok() => Ok(prefix),
            Ok(_) => {
                *current = None;
                self.rebuild.set(true);
                Err(Error::Conflict)
            }
            Err(error) => {
                *current = None;
                self.rebuild.set(true);
                Err(error)
            }
        }
    }
}
impl NativeAccount for LocalAccount<'_> {
    type Guard<'b> = &'b AccountSession where Self: 'b;
    fn writer(&self) -> Result<Writer> {
        let writer = self.session.writer();
        let _guard = self.current(writer)?;
        Ok(writer)
    }
    fn current(&self, writer: Writer) -> Result<Self::Guard<'_>> {
        if self.session.writer() != writer {
            return Err(Error::Authentication);
        }
        if !(self.live)() {
            return Err(Error::Canceled);
        }
        // Immutable session borrow retained by the actual native owner
        // callback through fsync. The actor's generation/liveness fence
        // remains independent in NativeVault/Client.
        Ok(self.session)
    }
    fn seal(&self, writer: Writer, prior: Option<Cursor>, payload: &[u8]) -> Result<SealedOrigin> {
        let guard = self.current(writer)?;
        guard.seal(writer, prior, payload)
    }
    fn committed(&self, offer: CommittedOffer) {
        // Called only after journal+anchor+semantic commit. Even a failed
        // cache write is not a failed credential mutation. Mark dirty
        // and rebuild once before any future publication.
        if self.rebuild.get() {
            return;
        }
        let Ok(mut current) = self.index.try_borrow_mut() else {
            self.rebuild.set(true);
            return;
        };
        let Some(index) = current.as_mut() else {
            self.rebuild.set(true);
            return;
        };
        let writer = self.session.writer();
        if offer.append_index_pending(index, || self.current(writer)).is_err() {
            *current = None;
            self.rebuild.set(true);
        }
    }
    fn admit_import(&self, writer: Writer, engine: &NativeVault, _: &Plan) -> Result<()> {
        let _guard = self.current(writer)?;
        if engine.binding() != Some(writer) {
            return Err(Error::Authentication);
        }
        // Existing native import validates the authenticated Plan and exact
        // affected rows; no duplicate full-vault scan or provider size gate.
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{engine::operation::account_codec::{unlock_bound, OpenedNative},
                history::{Change, operation::indexed::LocalMutation}, token, Item};
    #[test]
    fn exact_offline_account_one_pending_index_then_coalesced_flush() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault");
        let password = b"synthetic local account adapter";
        let writer = Writer { account: [41;32], incarnation: [42;32], writer: [43;32] };
        let mut vault = NativeVault::create(&path, password, token().unwrap(), || Ok(())).unwrap();
        vault.bind_account(writer, || -> Result<()> { panic!() }, || Ok(())).unwrap();
        let id = vault.id();
        drop(vault);
        let OpenedNative { mut vault, account } =
            unlock_bound(&path, password, Some(id), Some(writer.account), || Ok(())).unwrap();
        let account = account.unwrap();
        let live = Cell::new(true);
        let alive = || live.get();
        let scope = Scope { account: writer.account, incarnation: writer.incarnation, writer: writer.writer };
        let index = AppendIndex::create(&dir.path().join("index"), scope, [44;32], 1, || Ok(())).unwrap();
        let adapter = LocalAccount::new(&account, &vault, &alive, Some(index)).unwrap();
        let mut stale_prefix = None;
        for n in 0..3 {
            let item = Item::SecureNote { title: format!("synthetic {n}"), body: "offline".into() };
            assert!(matches!(vault.change_account(token().unwrap(), Change::Insert(item), false,
                writer, |prior, body| adapter.seal(writer, prior, body), || Ok(()),
                || adapter.current(writer), |offer| adapter.committed(offer)), Ok(LocalMutation::Updated(_))));
            if n == 1 {
                let prefix = adapter.index.borrow().as_ref().unwrap().prefix().unwrap();
                assert_eq!(prefix.count, 2);
                // Exact valid same-scope behind prefix, independently
                // resumed after the authoritative fourth credential edit.
                std::fs::copy(dir.path().join("index"), dir.path().join("stale-index")).unwrap();
                stale_prefix = Some(prefix);
            }
        }
        assert!(!adapter.needs_rebuild());
        {
            let index = adapter.index.borrow();
            let index = index.as_ref().unwrap();
            assert_eq!(index.prefix().unwrap().count, 3);
            assert_eq!(index.durable_prefix().unwrap().count, 0);
        }
        assert_eq!(adapter.flush(&vault).unwrap().count, 3);
        assert_eq!(adapter.index.borrow().as_ref().unwrap().durable_prefix().unwrap().count, 3);
        // Real checked derived-index failure after authoritative local commit:
        // synthetic corruption must not turn the credential mutation into
        // a failed/retryable user action or allow a stale catalog.
        use std::io::Write;
        std::fs::OpenOptions::new().write(true).open(dir.path().join("index")).unwrap()
            .write_all(b"X").unwrap();
        let item = Item::SecureNote { title: "fourth".into(), body: "retained".into() };
        assert!(matches!(vault.change_account(token().unwrap(), Change::Insert(item), false,
            writer, |prior, body| adapter.seal(writer, prior, body), || Ok(()),
            || adapter.current(writer), |offer| adapter.committed(offer)), Ok(LocalMutation::Updated(_))));
        assert!(adapter.needs_rebuild());
        assert!(adapter.index.borrow().is_none());
        assert!(adapter.flush(&vault).is_err());
        live.set(false);
        assert!(adapter.writer().is_err());
        assert!(adapter.flush(&vault).is_err());
        drop(adapter);
        drop(account);
        let history = vault.history().clone();
        drop(vault);
        let OpenedNative { vault, account } = unlock_bound(&path, password, Some(id), None, || Ok(())).unwrap();
        assert!(vault.history().identical(&history));
        let account = account.unwrap();
        live.set(true);
        let stale = AppendIndex::resume(&dir.path().join("stale-index"), scope, stale_prefix.unwrap(), || Ok(())).unwrap();
        let deferred = LocalAccount::new(&account, &vault, &alive, Some(stale)).unwrap();
        assert!(deferred.index.borrow().is_none());
        assert!(deferred.needs_rebuild());
        assert!(deferred.flush(&vault).is_err());
    }
}
