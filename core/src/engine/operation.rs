//! Actual app-owned native mutation backend. No provider data or private
//! user profile access. Existing Engine callers are not switched here:
//! the coordinated actor and shared typed transport cutover must first
//! preserve all public operations and historical migration/data authority.
use super::*;
use crate::{
    crypto::operation::{JournalAuth, OperationCipher},
    history::operation::{
        checkpoint::{self, Identity},
        indexed::{IndexedHistory, LocalMutation},
        progress::{Acceptance, Authenticated, Frontier},
        RevisionOperation,
    },
    storage::{
        generation::{
            self,
            current::{Base, Snapshot},
            Previous,
        },
        journal::{
            owned_record::{AccountRef, Record},
            Journal,
        },
    },
};
use std::{fs::File, path::PathBuf};

fn epoch() -> Result<[u8; 32]> {
    let mut out = [0; 32];
    getrandom::getrandom(&mut out).map_err(|_| Error::Random)?;
    if out == [0; 32] {
        return Err(Error::Random);
    }
    Ok(out)
}
/// Account-body codec is supplied by the eventual exact shared SDK adapter.
/// It must verify existing reviewed owner's account/roster/incarnation, exact
/// outer ciphertext identity, account AEAD and canonical header before
/// constructing Authenticated. Local reopen callback derives from the local
/// master password, not provider availability; the authenticated journal
/// descriptor identifies its exact historical source. No password persisted.
pub(crate) struct Incoming {
    pub meta: Authenticated,
    pub payload: Zeroizing<Vec<u8>>,
}
/// Exact shared codec supplies the current authenticated writer header
/// and account AEAD body, with no provider I/O. App-owned journal receives
/// this opaque ciphertext directly, never a second full vault snapshot.
pub(crate) struct SealedOrigin {
    pub meta: Authenticated,
    pub ciphertext: Vec<u8>,
}
pub(crate) struct NativeVault {
    path: PathBuf,
    session: Session,
    identity: Identity,
    epoch: [u8; 32],
    base: Arc<Base>,
    current: Arc<Snapshot>,
    journal: Journal,
    auth: JournalAuth,
    history: IndexedHistory,
    frontier: Frontier,
}
impl NativeVault {
    pub(crate) fn history(&self) -> &History {
        self.history.history()
    }
    pub(crate) fn id(&self) -> Id {
        self.identity.vault
    }
    pub(crate) fn creation(&self) -> Id {
        self.identity.created_by
    }
    fn reserved(&self, request: Id) -> bool {
        request == self.identity.created_by || Some(request) == self.identity.migrated_by
    }
    pub(crate) fn known_request(&self, request: Id) -> bool {
        self.reserved(request) || self.history().receipt(request).is_some()
    }
    pub(crate) fn snapshot(&self) -> Arc<Snapshot> {
        self.current.clone()
    }
    pub(crate) fn cursor(
        &self,
        writer: crate::history::operation::progress::Writer,
    ) -> Option<crate::history::operation::progress::Cursor> {
        self.frontier.current(writer)
    }
    pub(crate) fn create<G>(
        path: &Path,
        pass: &[u8],
        request: Id,
        owner: impl FnOnce() -> Result<G>,
    ) -> Result<Self> {
        if request == [0; 16] {
            return Err(Error::Invalid);
        }
        let session = Session::derive(pass, token()?)?;
        let identity = Identity {
            vault: token()?,
            created_by: request,
            migrated_by: None,
        };
        Self::initial(
            path,
            session,
            identity,
            &History::new(),
            Previous::Fresh,
            owner,
        )
    }
    fn initial<G>(
        path: &Path,
        session: Session,
        identity: Identity,
        history: &History,
        previous: Previous<'_>,
        owner: impl FnOnce() -> Result<G>,
    ) -> Result<Self> {
        let epoch = epoch()?;
        let frontier = Frontier::default();
        let body = checkpoint::seal_local_progress(&session, epoch, identity, history, &frontier)?;
        let (pointer, raw, paths) = generation::publish_generation_with_frontier(
            path,
            &session,
            epoch,
            identity,
            history,
            &frontier,
            &body,
            previous,
            owner,
            |_| Ok(()),
        )?;
        Self::open_parts(
            path,
            session,
            pointer,
            &raw,
            &paths,
            |_, _| Err(Error::Authentication),
            || Ok(()),
        )
        .map_err(|_| Error::Uncertain)
    }
    /// Exact data-preserving one-time cutover from already authenticated
    /// legacy local history only after external migration all-peer coverage
    /// proof. No provider deletion, no old file removal. This is an explicit
    /// authorized operation, not automatic compatibility fallback on unlock.
    pub(crate) fn cutover<G>(
        path: &Path,
        legacy: Engine,
        owner: impl FnOnce() -> Result<G>,
    ) -> Result<Self> {
        let Engine {
            session,
            document,
            committed,
        } = legacy;
        let identity = Identity {
            vault: document.vault,
            created_by: document.created_by,
            migrated_by: document.migrated_by,
        };
        Self::initial(
            path,
            session,
            identity,
            &document.history,
            Previous::Legacy(committed.as_slice()),
            owner,
        )
    }
    pub(crate) fn unlock<G>(
        path: &Path,
        pass: &[u8],
        bound: Option<Id>,
        open_account: impl FnMut(AccountRef, &[u8]) -> Result<Incoming>,
        live: impl FnOnce() -> Result<G>,
    ) -> Result<Self> {
        let (session, pointer, raw, paths) = generation::read_pointer(path, pass)?;
        if bound.is_some_and(|id| id != pointer.vault) {
            return Err(Error::Authentication);
        }
        Self::open_parts(path, session, pointer, &raw, &paths, open_account, live)
    }
    fn open_parts<G>(
        path: &Path,
        session: Session,
        pointer: generation::Pointer,
        raw: &[u8; 184],
        paths: &generation::Paths,
        mut open_account: impl FnMut(AccountRef, &[u8]) -> Result<Incoming>,
        live: impl FnOnce() -> Result<G>,
    ) -> Result<Self> {
        let (base, identity, mut history, mut frontier) = Base::open_progress(path, &session, raw)?;
        let auth = JournalAuth::new(&session, identity.vault, pointer.epoch)?;
        let local = OperationCipher::local(&session, identity.vault, pointer.epoch)?;
        // No app state/receipt is visible until the complete authenticated
        // journal replay and exact directory/anchor reconciliation succeeds.
        let mut journal = Journal::open_with_current(
            &paths.journal,
            &auth,
            |record| {
                match Record::decode(record)? {
                    Record::Local(ciphertext) => {
                        let plain = local.open(ciphertext)?;
                        let op = RevisionOperation::decode(&plain)?;
                        if matches!(op.request_id(), r if r==identity.created_by || Some(r)==identity.migrated_by)
                        {
                            return Err(Error::Authentication);
                        }
                        history.apply(&op, || Ok(()))?;
                    }
                    Record::Account(descriptor, ciphertext) => {
                        let incoming = open_account(descriptor, ciphertext)?;
                        if incoming.meta.writer.account != descriptor.account
                            || incoming.meta.writer.incarnation != descriptor.incarnation
                            || incoming.meta.writer.writer != descriptor.writer
                        {
                            return Err(Error::Authentication);
                        }
                        frontier.accept_checked(
                            &mut history,
                            incoming.meta,
                            &incoming.payload,
                            |op| {
                                if op.request_id() == identity.created_by
                                    || Some(op.request_id()) == identity.migrated_by
                                {
                                    Err(Error::Authentication)
                                } else {
                                    Ok(())
                                }
                            },
                            || Ok(()),
                            || Ok(()),
                        )?;
                    }
                }
                Ok(())
            },
            |dir| base.check_locked(dir),
            |_| live(),
        )?;
        let current = base.snapshot(&mut journal, &auth)?;
        Ok(Self {
            path: path.into(),
            session,
            identity,
            epoch: pointer.epoch,
            base,
            current,
            journal,
            auth,
            history,
            frontier,
        })
    }
    fn refresh(&mut self) -> Result<()> {
        self.current = self
            .base
            .snapshot(&mut self.journal, &self.auth)
            .map_err(|_| Error::Uncertain)?;
        Ok(())
    }
    /// Current compact receipt guard used for app read/actor disclosure.
    pub(crate) fn current(&self) -> Result<File> {
        self.current.current(&self.path)
    }
    pub(crate) fn receipt(&self, request: Id) -> Result<Option<Receipt>> {
        let _guard = self.current()?;
        if self.reserved(request) {
            return Ok(None);
        }
        self.history()
            .receipt(request)
            .map(Some)
            .ok_or(Error::Missing)
    }
    pub(crate) fn verify_local_password(&self, pass: &[u8]) -> Result<()> {
        {
            let _guard = self.current()?;
        }
        let candidate = Session::derive(pass, self.session.checkpoint_salt())?;
        let auth = JournalAuth::new(&candidate, self.identity.vault, self.epoch)?;
        let challenge = b"MyPass deliberate current local password verification v1\0";
        auth.verify(challenge, &self.auth.sign(challenge))?;
        let _guard = self.current()?;
        Ok(())
    }
    /// Ordinary unlinked/offline local operation. A no-op/replay confirms
    /// current disk state and current actor, without invoking write fence.
    /// Source app can later offer authenticated semantic history, not full
    /// copies per edit, under exact reviewed new account incarnation.
    pub(crate) fn change_local<G>(
        &mut self,
        request: Id,
        change: Change,
        typed_totp: bool,
        live: impl FnOnce() -> Result<()>,
        owner: impl FnOnce() -> Result<G>,
    ) -> Result<LocalMutation> {
        if self.reserved(request) {
            return Err(Error::Conflict);
        }
        let current = &self.current;
        let path = &self.path;
        let auth = &self.auth;
        let journal = &mut self.journal;
        let cipher = OperationCipher::local(&self.session, self.identity.vault, self.epoch)?;
        let confirm = || {
            let _guard = current.current(path)?;
            live()
        };
        let durable = |op: &RevisionOperation| {
            let mut plain = op.encode()?;
            let body = Record::local(cipher.seal(&mut plain)?)?;
            journal.append_with_current(auth, &body, |dir| {
                current.check_locked(dir)?;
                owner()
            })?;
            Ok(())
        };
        let result = if typed_totp {
            self.history
                .change_totp(request, change, confirm, durable)?
        } else {
            self.history
                .change_local(request, change, confirm, durable)?
        };
        if matches!(result, LocalMutation::Updated(_)) {
            self.refresh()?;
        }
        Ok(result)
    }
    pub(crate) fn edit_portable<G>(
        &mut self,
        request: Id,
        base: ItemRef,
        edit: &crate::portable_edit::Edit,
        live: impl FnOnce() -> Result<()>,
        owner: impl FnOnce() -> Result<G>,
    ) -> Result<Option<Receipt>> {
        if self.reserved(request) {
            return Err(Error::Conflict);
        }
        let current = &self.current;
        let path = &self.path;
        let auth = &self.auth;
        let journal = &mut self.journal;
        let cipher = OperationCipher::local(&self.session, self.identity.vault, self.epoch)?;
        let result = self.history.edit_portable(
            request,
            base,
            edit,
            || {
                let _guard = current.current(path)?;
                live()
            },
            |op| {
                let mut plain = op.encode()?;
                let body = Record::local(cipher.seal(&mut plain)?)?;
                journal.append_with_current(auth, &body, |dir| {
                    current.check_locked(dir)?;
                    owner()
                })?;
                Ok(())
            },
        )?;
        if result.is_some() {
            self.refresh()?;
        }
        Ok(result)
    }
    /// Linked ordinary local mutation. Exact current scope authority is
    /// provided by the actor independently of provider availability. The
    /// source writes a single encrypted operation body in its own journal
    /// and advances the app-only cursor only after durable Journal+anchor.
    /// Derived opaque index/catalog updates happen afterward; never roll
    /// back or misreport an already committed native credential.
    pub(crate) fn change_account<G>(
        &mut self,
        request: Id,
        change: Change,
        typed_totp: bool,
        writer: crate::history::operation::progress::Writer,
        seal: impl FnOnce(
            Option<crate::history::operation::progress::Cursor>,
            &[u8],
        ) -> Result<SealedOrigin>,
        live: impl FnOnce() -> Result<()>,
        owner: impl FnOnce() -> Result<G>,
    ) -> Result<LocalMutation> {
        if self.reserved(request) {
            return Err(Error::Conflict);
        }
        let current = &self.current;
        let path = &self.path;
        let auth = &self.auth;
        let journal = &mut self.journal;
        let frontier = &mut self.frontier;
        let confirm = || {
            let _guard = current.current(path)?;
            live()
        };
        let durable = |op: &RevisionOperation| {
            let plain = op.encode()?;
            let sealed = seal(frontier.current(writer), &plain)?;
            if sealed.meta.writer != writer {
                return Err(Error::Authentication);
            }
            let prepared = frontier.prepare_origin(sealed.meta, &plain)?;
            let (_, record) = Record::account(
                writer.account,
                writer.incarnation,
                writer.writer,
                sealed.ciphertext,
            )?;
            journal.append_with_current(auth, &record, |dir| {
                current.check_locked(dir)?;
                owner()
            })?;
            prepared.commit();
            Ok(())
        };
        let result = if typed_totp {
            self.history
                .change_totp(request, change, confirm, durable)?
        } else {
            self.history
                .change_local(request, change, confirm, durable)?
        };
        if matches!(result, LocalMutation::Updated(_)) {
            self.refresh()?;
        }
        Ok(result)
    }
    /// Exact typed already authenticated peer operation. This journals the
    /// same opaque account envelope once, no full local vault rewrite, and
    /// confirms existing cursor under original lease before returning ACK.
    /// No provider communication occurs here.
    pub(crate) fn accept_account<G>(
        &mut self,
        record: &[u8],
        open_account: impl FnOnce(AccountRef, &[u8]) -> Result<Incoming>,
        live: impl FnOnce() -> Result<()>,
        owner: impl FnOnce() -> Result<G>,
    ) -> Result<Acceptance> {
        let Record::Account(descriptor, ciphertext) = Record::decode(record)? else {
            return Err(Error::Authentication);
        };
        let incoming = open_account(descriptor, ciphertext)?;
        let identity = self.identity;
        if incoming.meta.writer.account != descriptor.account
            || incoming.meta.writer.incarnation != descriptor.incarnation
            || incoming.meta.writer.writer != descriptor.writer
        {
            return Err(Error::Authentication);
        }
        let current = &self.current;
        let path = &self.path;
        let auth = &self.auth;
        let journal = &mut self.journal;
        let result = self.frontier.accept_checked(
            &mut self.history,
            incoming.meta,
            &incoming.payload,
            |op| {
                if op.request_id() == identity.created_by
                    || Some(op.request_id()) == identity.migrated_by
                {
                    Err(Error::Authentication)
                } else {
                    Ok(())
                }
            },
            || {
                journal.append_with_current(auth, record, |dir| {
                    current.check_locked(dir)?;
                    owner()
                })?;
                Ok(())
            },
            || {
                let _guard = current.current(path)?;
                live()
            },
        )?;
        if matches!(result, Acceptance::Committed(_)) {
            self.refresh()?;
        }
        Ok(result)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{history::View, Item};
    fn login(p: &str) -> Item {
        Item::Login {
            title: "fixture".into(),
            origin: "https://example.invalid".into(),
            username: "synthetic".into(),
            password: p.into(),
            notes: None,
            totp: None,
        }
    }
    #[test]
    fn local_create_edit_noop_stale_owner_reopen_and_cutover() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault");
        let pass = b"synthetic operation native";
        let mut app = NativeVault::create(&path, pass, token().unwrap(), || Ok(())).unwrap();
        let old = app.snapshot();
        let r = app
            .change_local(
                token().unwrap(),
                Change::Insert(login("first")),
                false,
                || -> Result<()> {panic!()},
                || Ok(()),
            )
            .unwrap();
        let LocalMutation::Updated(r) = r else {
            panic!("new")
        };
        assert!(old.current(&path).is_err());
        let snapshot = app.snapshot();
        assert_eq!(
            app.change_local(
                token().unwrap(),
                Change::Replace(r.item, login("first")),
                false,
                || Ok(()),
                || -> Result<()> {panic!()}
            ),
            Ok(LocalMutation::Unchanged(r.item))
        );
        assert!(Arc::ptr_eq(&snapshot, &app.snapshot()));
        let mut stale =
            NativeVault::unlock(&path, pass, Some(app.id()), |_, _| -> Result<Incoming> {panic!()}, || Ok(())).unwrap();
        let next = app
            .change_local(
                token().unwrap(),
                Change::Replace(r.item, login("second")),
                false,
                || -> Result<()> {panic!()},
                || Ok(()),
            )
            .unwrap();
        let LocalMutation::Updated(next) = next else {
            panic!("edit")
        };
        assert!(stale
            .change_local(
                token().unwrap(),
                Change::Replace(r.item, login("fork")),
                false,
                || -> Result<()> {panic!()},
                || Ok(())
            )
            .is_err());
        assert_eq!(app.history().count(), 2);
        assert!(app.verify_local_password(b"wrong").is_err());
        app.verify_local_password(pass).unwrap();
        let expected = app.history().clone();
        let id = app.id();
        drop(app);
        drop(stale);
        let reopened =
            NativeVault::unlock(&path, pass, Some(id), |_, _| -> Result<Incoming> {panic!()}, || Ok(())).unwrap();
        assert!(reopened.history().identical(&expected));
        assert_eq!(reopened.history().summaries(View::Live)[0].item, next.item);
        let legacy_path = dir.path().join("legacy");
        let mut legacy = Engine::create(&legacy_path, pass, token().unwrap(), || Ok(())).unwrap();
        legacy
            .change(
                &legacy_path,
                token().unwrap(),
                Change::Insert(login("legacy")),
                || Ok(()),
            )
            .unwrap();
        let oldbytes = legacy.snapshot();
        let expected = legacy.history().clone();
        let current = NativeVault::cutover(&legacy_path, legacy, || Ok(())).unwrap();
        assert!(current.history().identical(&expected));
        assert_eq!(std::fs::read(&legacy_path).unwrap(), *oldbytes);
    }
    // Test-only small app-authenticated header. This is intentionally not
    // the shared MySync OperationHeader parser/ABI or a provider transport.
    use crate::history::operation::progress::{Cursor, Writer};
    use sha2::{Digest, Sha256};
    const GENESIS: [u8; 32] = [9; 32];
    fn fixture_chain(
        writer: Writer,
        sequence: u64,
        prior: [u8; 32],
        digest: [u8; 32],
        len: u64,
    ) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"MyPass synthetic actor header fixture");
        h.update(writer.writer);
        h.update(sequence.to_be_bytes());
        h.update(prior);
        h.update(digest);
        h.update(len.to_be_bytes());
        h.finalize().into()
    }
    fn seal_fixture(
        session: &Session,
        writer: Writer,
        prior: Option<Cursor>,
        payload: &[u8],
    ) -> Result<SealedOrigin> {
        let seq = prior.map_or(1, |p| p.sequence + 1);
        let previous_chain = prior.map_or(GENESIS, |p| p.chain);
        let digest = Sha256::digest(payload).into();
        let len = payload.len() as u64;
        let chain = fixture_chain(writer, seq, previous_chain, digest, len);
        let meta = Authenticated {
            writer,
            genesis: GENESIS,
            previous_chain,
            current: Cursor {
                sequence: seq,
                chain,
                payload_digest: digest,
            },
            body_length: len,
        };
        let mut packed = Zeroizing::new(Vec::new());
        packed.extend_from_slice(&seq.to_be_bytes());
        packed.extend_from_slice(&previous_chain);
        packed.extend_from_slice(&chain);
        packed.extend_from_slice(&digest);
        packed.extend_from_slice(&len.to_be_bytes());
        packed.extend_from_slice(payload);
        let ciphertext =
            OperationCipher::account(session, writer.account, writer.incarnation, writer.writer)?
                .seal(&mut packed)?;
        Ok(SealedOrigin { meta, ciphertext })
    }
    fn open_fixture(
        session: &Session,
        descriptor: AccountRef,
        ciphertext: &[u8],
    ) -> Result<Incoming> {
        let writer = Writer {
            account: descriptor.account,
            incarnation: descriptor.incarnation,
            writer: descriptor.writer,
        };
        let packed =
            OperationCipher::account(session, writer.account, writer.incarnation, writer.writer)?
                .open(ciphertext)?;
        if packed.len() < 112 {
            return Err(Error::Authentication);
        }
        let sequence = u64::from_be_bytes(packed[..8].try_into().unwrap());
        let previous_chain = packed[8..40].try_into().unwrap();
        let chain = packed[40..72].try_into().unwrap();
        let digest = packed[72..104].try_into().unwrap();
        let len = u64::from_be_bytes(packed[104..112].try_into().unwrap());
        if fixture_chain(writer, sequence, previous_chain, digest, len) != chain {
            return Err(Error::Authentication);
        }
        Ok(Incoming {
            meta: Authenticated {
                writer,
                genesis: GENESIS,
                previous_chain,
                current: Cursor {
                    sequence,
                    chain,
                    payload_digest: digest,
                },
                body_length: len,
            },
            payload: Zeroizing::new(packed[112..].to_vec()),
        })
    }
    #[test]
    fn linked_origin_durable_one_body_exact_peer_and_restart() {
        use std::io::Read;
        let dir = tempfile::tempdir().unwrap();
        let source_path = dir.path().join("source");
        let peer_path = dir.path().join("peer");
        let pass = b"synthetic actor account";
        let session = Session::derive(pass, [7; 16]).unwrap();
        let writer = Writer {
            account: [2; 32],
            incarnation: [3; 32],
            writer: [4; 32],
        };
        let mut source =
            NativeVault::create(&source_path, pass, token().unwrap(), || Ok(())).unwrap();
        let mut peer = NativeVault::create(&peer_path, pass, token().unwrap(), || Ok(())).unwrap();
        let prior = source.journal.tail().unwrap();
        let mut expected = None;
        let denied = source.change_account(
            token().unwrap(),
            Change::Insert(login("not committed")),
            false,
            writer,
            |cursor, raw| seal_fixture(&session, writer, cursor, raw),
            || -> Result<()> {panic!()},
            || Err::<(), _>(Error::Canceled),
        );
        assert_eq!(denied, Err(Error::Canceled));
        assert!(source.cursor(writer).is_none());
        assert_eq!(source.history().count(), 0);
        let changed = source
            .change_account(
                token().unwrap(),
                Change::Insert(login("first")),
                false,
                writer,
                |cursor, raw| {
                    let sealed = seal_fixture(&session, writer, cursor, raw)?;
                    expected = Some(AccountRef {
                        account: writer.account,
                        incarnation: writer.incarnation,
                        writer: writer.writer,
                        digest: Sha256::digest(&sealed.ciphertext).into(),
                        len: sealed.ciphertext.len() as u64,
                    });
                    Ok(sealed)
                },
                || -> Result<()> {panic!()},
                || Ok(()),
            )
            .unwrap();
        let LocalMutation::Updated(receipt) = changed else {
            panic!("insert")
        };
        let mut fd = source
            .journal
            .capture_account(&source.auth, prior, expected.unwrap(), || Ok(()))
            .unwrap();
        let mut opaque = Vec::new();
        fd.read_to_end(&mut opaque).unwrap();
        let (_, record) =
            Record::account(writer.account, writer.incarnation, writer.writer, opaque).unwrap();
        let cursor = source.cursor(writer).unwrap();
        assert_eq!(cursor.sequence, 1);
        assert_eq!(
            source.change_account(
                token().unwrap(),
                Change::Replace(receipt.item, login("first")),
                false,
                writer,
                |_, _| -> Result<SealedOrigin> {panic!("no-op seal")},
                || Ok(()),
                || -> Result<()> {panic!("no-op write")}
            ),
            Ok(LocalMutation::Unchanged(receipt.item))
        );
        assert_eq!(source.cursor(writer), Some(cursor));
        assert_eq!(
            peer.accept_account(
                &record,
                |desc, bytes| open_fixture(&session, desc, bytes),
                || -> Result<()> {panic!()},
                || Ok(())
            ),
            Ok(Acceptance::Committed(
                crate::history::operation::Applied::Changed
            ))
        );
        assert_eq!(
            peer.accept_account(
                &record,
                |desc, bytes| open_fixture(&session, desc, bytes),
                || Ok(()),
                || -> Result<()> {panic!()}
            ),
            Ok(Acceptance::Confirmed)
        );
        assert!(peer.history().identical(source.history()));
        assert_eq!(peer.cursor(writer), Some(cursor));
        let expected = source.history().clone();
        drop(source);
        drop(peer);
        drop(session);
        // Actual app-only unlock rederives account cipher; no provider call.
        let session = Session::derive(pass, [7; 16]).unwrap();
        let source = NativeVault::unlock(
            &source_path,
            pass,
            None,
            |desc, bytes| open_fixture(&session, desc, bytes),
            || Ok(()),
        )
        .unwrap();
        let peer = NativeVault::unlock(
            &peer_path,
            pass,
            None,
            |desc, bytes| open_fixture(&session, desc, bytes),
            || Ok(()),
        )
        .unwrap();
        assert!(source.history().identical(&expected));
        assert!(peer.history().identical(&expected));
        assert_eq!(source.cursor(writer), Some(cursor));
        assert_eq!(peer.cursor(writer), Some(cursor));
    }
}
