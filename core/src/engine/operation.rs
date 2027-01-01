//! Actual app-owned native mutation backend. No provider data or private
//! user profile access. Existing Engine callers are not switched here:
//! the coordinated actor and shared typed transport cutover must first
//! preserve all public operations and historical migration/data authority.
use super::*;
use crate::{
    Item,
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
use sha2::Digest;
mod binding;
pub(crate) mod shadow;
#[cfg(feature = "centeral")]
pub(crate) mod account_codec;
#[cfg(feature = "centeral")]
pub(crate) mod legacy_adapter;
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
pub(crate) enum HiddenMutation {
    Attachment { name: String, content: String },
    Archive(bool),
}
impl HiddenMutation {
    fn apply(
        self,
        index: &mut IndexedHistory,
        request: Id,
        parent: ItemRef,
        durable: impl FnOnce(&RevisionOperation) -> Result<()>,
    ) -> Result<Receipt> {
        match self {
            Self::Attachment { name, content } => {
                index.attachment(request, parent, name, content, durable)
            }
            Self::Archive(archived) => index.archive(request, parent, archived, durable),
        }
    }
}
pub(crate) enum PortableMutation<'a> {
    Edit(&'a crate::portable_edit::Edit),
    Form(&'a [crate::portable_edit::Edit]),
    Undo,
}
impl PortableMutation<'_> {
    fn apply(
        self,
        index: &mut IndexedHistory,
        request: Id,
        base: ItemRef,
        confirm: impl FnOnce() -> Result<()>,
        durable: impl FnOnce(&RevisionOperation) -> Result<()>,
    ) -> Result<Option<Receipt>> {
        match self {
            Self::Edit(edit) => index.edit_portable(request, base, edit, confirm, durable),
            Self::Form(edits) => index.edit_portable_form(request, base, edits, confirm, durable),
            Self::Undo => index.undo_portable(request, base, confirm, durable),
        }
    }
}
/// The only ordinary local encrypted write path for every native mutation.
/// Caller has staged exact semantic operations and owns current actor fence.
fn append_local<G>(
    journal: &mut Journal,
    auth: &JournalAuth,
    current: &Snapshot,
    cipher: &OperationCipher,
    mut plain: Zeroizing<Vec<u8>>,
    owner: impl FnOnce() -> Result<G>,
) -> Result<()> {
    let body = Record::local(cipher.seal(&mut plain)?)?;
    journal.append_with_current(auth, &body, |dir| {
        current.check_locked(dir)?;
        owner()
    })?;
    Ok(())
}
/// Exact app-only derived source location after native durable append.
/// No provider path, plaintext, key or per-item provider persistence.
struct OriginLocation {
    descriptor: AccountRef,
    cursor: crate::history::operation::progress::Cursor,
    prior: crate::storage::journal::Tail,
}
pub(crate) struct CommittedOffer {
    pub entry: crate::storage::journal::locked_catalog::Entry,
    pub cursor: crate::history::operation::progress::Cursor,
    pub current: Arc<Snapshot>,
}
impl CommittedOffer {
    /// Derived index is app-owned and may fail independently after native
    /// commit. Caller records dirty/rebuild on error, never retries the
    /// already committed password operation. Exact current generation proof
    /// takes part in original derived index directory lock.
    pub(crate) fn append_index<G>(
        &self,
        index: &mut crate::storage::journal::prefix_index::AppendIndex,
        owner: impl FnOnce() -> Result<G>,
    ) -> Result<crate::storage::journal::prefix_index::Prefix> {
        index.append_with_current(self.entry, |dir| {
            self.current.check_locked(dir)?;
            owner()
        })
    }
    /// Immediate buffered DERIVED metadata before ordinary UI reply. The
    /// exact app journal is authoritative and already fsynced. Source
    /// actor flushes a coalesced prefix only before catalog publication.
    pub(crate) fn append_index_pending<G>(
        &self,
        index: &mut crate::storage::journal::prefix_index::AppendIndex,
        owner: impl FnOnce() -> Result<G>,
    ) -> Result<crate::storage::journal::prefix_index::Prefix> {
        index.append_pending_with_current(self.entry, |dir| {
            self.current.check_locked(dir)?;
            owner()
        })
    }
}
impl OriginLocation {
    fn offer(self, epoch: [u8; 32], current: Arc<Snapshot>) -> CommittedOffer {
        let scope = crate::storage::journal::locked_catalog::Scope {
            account: self.descriptor.account,
            incarnation: self.descriptor.incarnation,
            writer: self.descriptor.writer,
        };
        let child_key =
            crate::storage::journal::prefix_index::child_key(scope, self.cursor.sequence);
        CommittedOffer {
            entry: crate::storage::journal::locked_catalog::Entry {
                child_key,
                digest: self.descriptor.digest,
                len: self.descriptor.len,
                epoch,
                prior: self.prior,
            },
            cursor: self.cursor,
            current,
        }
    }
}
/// The only linked-origin write path: one account-sealed app-owned operation
/// or affected bulk transaction, one Journal+anchor, exact current owner.
fn append_account<G>(
    journal: &mut Journal,
    auth: &JournalAuth,
    current: &Snapshot,
    frontier: &mut Frontier,
    writer: crate::history::operation::progress::Writer,
    plain: Zeroizing<Vec<u8>>,
    seal: impl FnOnce(
        Option<crate::history::operation::progress::Cursor>,
        &[u8],
    ) -> Result<SealedOrigin>,
    owner: impl FnOnce() -> Result<G>,
) -> Result<OriginLocation> {
    let prior = journal.tail()?;
    let sealed = seal(frontier.current(writer), &plain)?;
    if sealed.meta.writer != writer {
        return Err(Error::Authentication);
    }
    let cursor = sealed.meta.current;
    let prepared = frontier.prepare_origin(sealed.meta, &plain)?;
    let (descriptor, body) = Record::account(
        writer.account,
        writer.incarnation,
        writer.writer,
        sealed.ciphertext,
    )?;
    journal.append_with_current(auth, &body, |dir| {
        current.check_locked(dir)?;
        owner()
    })?;
    prepared.commit();
    Ok(OriginLocation {
        descriptor,
        cursor,
        prior,
    })
}
/// Rare app-owned immutable encrypted account checkpoint. Captures exact
/// writer cursor at the one-time bootstrap/rotation, then subsequent
/// ordinary operations reuse this source descriptor and private FD stamp.
pub(crate) struct DurableAccountCheckpoint {
    writer: crate::history::operation::progress::Writer,
    cursor: Option<crate::history::operation::progress::Cursor>,
    source: crate::storage::journal::checkpoint_source::CheckpointSource,
}
impl DurableAccountCheckpoint {
    pub(crate) fn descriptor(
        &self,
    ) -> (
        crate::history::operation::progress::Writer,
        Option<crate::history::operation::progress::Cursor>,
        crate::storage::journal::checkpoint_source::Member,
    ) {
        (self.writer, self.cursor, self.source.member())
    }
    pub(crate) fn source(&self) -> &crate::storage::journal::checkpoint_source::CheckpointSource {
        &self.source
    }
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
    activation: Option<checkpoint::Activation>,
    binding: Option<crate::history::operation::progress::Writer>,
    legacy_progress: crate::history::operation::migration::Progress,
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
    #[cfg(target_os = "linux")]
    pub(crate) fn import_key(&self) -> Zeroizing<[u8; 32]> {
        self.session.import_key(self.id())
    }
    pub(crate) fn deposit_context(&self) -> ([u8; 16], ml_kem::ml_kem_768::DecapsulationKey) {
        (
            self.session.checkpoint_salt(),
            self.session.deposit_key(self.id()),
        )
    }

    pub(crate) fn publish_deposit_key<G>(
        &self,
        bytes: &[u8],
        owner: impl FnOnce() -> Result<G>,
    ) -> Result<()> {
        self.current.publish_deposit_key(bytes, owner)
    }
    pub(crate) fn retire_deposit_frame<G>(
        &self,
        receipt: Receipt,
        item: &Item,
        bytes: &[u8],
        owner: impl FnOnce() -> Result<G>,
    ) -> Result<()> {
        if !self.history.matches_deposit_insert(receipt, item) {
            return Err(Error::Conflict);
        }

        self.current
            .retire_deposit_frame(receipt.request, bytes, owner)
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
            None,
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
        Self::unlock_selected_account(path, pass, bound, None, open_account, live)
    }
    /// A caller explicitly selecting an account cannot trigger even local
    /// journal/anchor recovery for a different authenticated binding.
    pub(crate) fn unlock_selected_account<G>(
        path: &Path,
        pass: &[u8],
        bound: Option<Id>,
        expected_account: Option<[u8; 32]>,
        open_account: impl FnMut(AccountRef, &[u8]) -> Result<Incoming>,
        live: impl FnOnce() -> Result<G>,
    ) -> Result<Self> {
        let (session, pointer, raw, paths) = generation::read_pointer(path, pass)?;
        if bound.is_some_and(|id| id != pointer.vault) {
            return Err(Error::Authentication);
        }
        Self::open_parts(path, session, pointer, &raw, &paths, expected_account, open_account, live)
    }
    fn open_parts<G>(
        path: &Path,
        session: Session,
        pointer: generation::Pointer,
        raw: &[u8; 184],
        paths: &generation::Paths,
        expected_account: Option<[u8; 32]>,
        mut open_account: impl FnMut(AccountRef, &[u8]) -> Result<Incoming>,
        live: impl FnOnce() -> Result<G>,
    ) -> Result<Self> {
        let (base, identity, mut history, mut frontier, activation, mut bound) =
            Base::open_native_state(path, &session, raw)?;
        // Check an already-bound checkpoint before opening any journal.
        // If binding was still in the authenticated journal suffix, the
        // same exact selected account gates its post-replay repair fence.
        if expected_account.is_some_and(|a| bound.is_some_and(|w| w.account != a)) {
            return Err(Error::Authentication);
        }
        let reviewed_binding = std::cell::Cell::new(bound);
        use crate::history::operation::migration::{
            self, Admission, BeginAdmission, FinalAdmission,
        };
        let mut legacy_progress = migration::Progress::default();
        use crate::history::operation::progress::Writer;
        let reserved = [identity.created_by, identity.migrated_by.unwrap_or([0; 16])];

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
                        use crate::history::operation::progress;
                        if binding::is_record(&plain) {
                            if bound.is_some() || legacy_progress.started() || !frontier.is_empty()
                            {
                                return Err(Error::Authentication);
                            }
                            bound = Some(binding::decode(&plain)?);
                            reviewed_binding.set(bound);
                            if expected_account.is_some_and(|a| bound.is_none_or(|w| w.account != a)) {
                                return Err(Error::Authentication);
                            }
                            return Ok(());
                        }
                        if migration::is_begin(&plain) {
                            if activation.is_some() || bound.is_some() {
                                return Err(Error::Authentication);
                            }
                            let (required, coverage, recipient) = migration::decode_begin(&plain)?;
                            match legacy_progress.begin(&required, coverage, recipient)? {
                                BeginAdmission::New(prepared) => prepared.commit(),
                                BeginAdmission::Replay => {}
                            }
                            return Ok(());
                        }
                        if progress::is_checkpoint_record(&plain) {
                            if legacy_progress.pending() {
                                return Err(Error::Authentication);
                            }
                            let (writer, successor, prior, ops) =
                                progress::decode_checkpoint_record(&plain)?;
                            if bound.is_none_or(|local| !binding::same_scope(local, writer)) {
                                return Err(Error::Authentication);
                            }

                            if ops.iter().any(|op| reserved.contains(&op.request_id())) {
                                return Err(Error::Authentication);
                            }
                            let prepared = frontier.prepare_checkpoint(writer, successor, prior)?;
                            if !ops.is_empty() {
                                history.apply_batch(&ops, || Ok(()), || Ok(()))?;
                            }
                            if let Some(prepared) = prepared {
                                prepared.commit();
                            }
                            return Ok(());
                        }
                        if migration::is_record(&plain) {
                            if activation.is_some() {
                                return Err(Error::Authentication);
                            }
                            let (page, ops) = migration::decode(&plain)?;
                            if ops.iter().any(|op| reserved.contains(&op.request_id())) {
                                return Err(Error::Authentication);
                            }
                            match legacy_progress.prepare(page)? {
                                Admission::New(prepared) => {
                                    if !ops.is_empty() {
                                        history.apply_batch(&ops, || Ok(()), || Ok(()))?;
                                    }
                                    prepared.commit();
                                }
                                Admission::Replay => {
                                    if !ops.is_empty()
                                        && history.apply_batch(
                                            &ops,
                                            || Ok(()),
                                            || Err(Error::Authentication),
                                        )? != 0
                                    {
                                        return Err(Error::Authentication);
                                    }
                                }
                            }
                            return Ok(());
                        }
                        if migration::is_final(&plain) {
                            if activation.is_some() {
                                return Err(Error::Authentication);
                            }
                            let (required, coverage, ops) = migration::decode_final(&plain)?;
                            match legacy_progress.finish(&required, coverage)? {
                                FinalAdmission::New(prepared) => {
                                    history.converge_legacy_once(&reserved, |expected| {
                                        if expected.len() != ops.len() {
                                            return Err(Error::Authentication);
                                        }
                                        for (a, b) in expected.iter().zip(&ops) {
                                            if *a.encode()? != *b.encode()? {
                                                return Err(Error::Authentication);
                                            }
                                        }
                                        Ok(())
                                    })?;
                                    prepared.commit();
                                }
                                FinalAdmission::Replay => {
                                    if !ops.is_empty()
                                        && history.apply_batch(
                                            &ops,
                                            || Ok(()),
                                            || Err(Error::Authentication),
                                        )? != 0
                                    {
                                        return Err(Error::Authentication);
                                    }
                                }
                            }
                            return Ok(());
                        }
                        if legacy_progress.pending() {
                            return Err(Error::Authentication);
                        }
                        if bound.is_some() {
                            return Err(Error::Authentication);
                        }
                        let op = crate::history::operation::batch::Semantic::decode(&plain)?;
                        op.validate(|op| {
                            if op.request_id() == identity.created_by
                                || Some(op.request_id()) == identity.migrated_by
                            {
                                Err(Error::Authentication)
                            } else {
                                Ok(())
                            }
                        })?;
                        op.apply(&mut history, || Ok(()), || Ok(()), false)?;
                    }
                    Record::Account(descriptor, ciphertext) => {
                        let writer = Writer {
                            account: descriptor.account,
                            incarnation: descriptor.incarnation,
                            writer: descriptor.writer,
                        };
                        if bound.is_none_or(|local| !binding::same_scope(local, writer)) {
                            return Err(Error::Authentication);
                        }
                        if legacy_progress.pending() {
                            return Err(Error::Authentication);
                        }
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
            |_| {
                if expected_account.is_some_and(|a| reviewed_binding.get().is_none_or(|w| w.account != a)) {
                    return Err(Error::Authentication);
                }
                live()
            },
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
            activation,
            binding: bound,
            legacy_progress,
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
        self.require_unlinked()?;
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
            append_local(journal, auth, current, &cipher, op.encode()?, owner)?;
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
        self.edit_portable_local(request, base, PortableMutation::Edit(edit), live, owner)
    }
    pub(crate) fn edit_portable_local<G>(
        &mut self,
        request: Id,
        base: ItemRef,
        mutation: PortableMutation<'_>,
        live: impl FnOnce() -> Result<()>,
        owner: impl FnOnce() -> Result<G>,
    ) -> Result<Option<Receipt>> {
        self.require_unlinked()?;
        if self.reserved(request) {
            return Err(Error::Conflict);
        }
        let current = &self.current;
        let path = &self.path;
        let auth = &self.auth;
        let journal = &mut self.journal;
        let cipher = OperationCipher::local(&self.session, self.identity.vault, self.epoch)?;
        let result = mutation.apply(
            &mut self.history,
            request,
            base,
            || {
                let _guard = current.current(path)?;
                live()
            },
            |op| {
                append_local(journal, auth, current, &cipher, op.encode()?, owner)?;
                Ok(())
            },
        )?;
        if result.is_some() {
            self.refresh()?;
        }
        Ok(result)
    }
    pub(crate) fn edit_portable_account<G>(
        &mut self,
        request: Id,
        base: ItemRef,
        mutation: PortableMutation<'_>,
        writer: crate::history::operation::progress::Writer,
        seal: impl FnOnce(
            Option<crate::history::operation::progress::Cursor>,
            &[u8],
        ) -> Result<SealedOrigin>,
        live: impl FnOnce() -> Result<()>,
        owner: impl FnOnce() -> Result<G>,
        on_offer: impl FnOnce(CommittedOffer),
    ) -> Result<Option<Receipt>> {
        self.require_origin(writer)?;
        if self.reserved(request) {
            return Err(Error::Conflict);
        }
        let current = &self.current;
        let path = &self.path;
        let auth = &self.auth;
        let journal = &mut self.journal;
        let frontier = &mut self.frontier;
        let mut offer = None;
        let result = mutation.apply(
            &mut self.history,
            request,
            base,
            || {
                let _guard = current.current(path)?;
                live()
            },
            |op| {
                offer = Some(append_account(
                    journal,
                    auth,
                    current,
                    frontier,
                    writer,
                    op.encode()?,
                    seal,
                    owner,
                )?);
                Ok(())
            },
        )?;
        if result.is_some() {
            self.refresh()?;
        }
        if let Some(offer) = offer {
            on_offer(offer.offer(self.epoch, self.current.clone()));
        }
        Ok(result)
    }
    /// Native passkey registration already validates platform UV/RP/selected
    /// generation before reaching this exact reviewed single Plan. No
    /// implicit restore and no whole-history write.
    pub(crate) fn insert_portable_single<G>(
        &mut self,
        plan: &crate::portable_import::Plan,
        owner: impl FnOnce() -> Result<G>,
    ) -> Result<Receipt> {
        self.require_unlinked()?;
        let current = &self.current;
        let auth = &self.auth;
        let journal = &mut self.journal;
        let cipher = OperationCipher::local(&self.session, self.identity.vault, self.epoch)?;
        let reserved = [
            self.identity.created_by,
            self.identity.migrated_by.unwrap_or([0; 16]),
        ];
        let result = self.history.insert_portable_single(plan, &reserved, |op| {
            append_local(journal, auth, current, &cipher, op.encode()?, owner)?;
            Ok(())
        })?;
        self.refresh()?;
        Ok(result)
    }
    pub(crate) fn insert_portable_single_account<G>(
        &mut self,
        plan: &crate::portable_import::Plan,
        writer: crate::history::operation::progress::Writer,
        seal: impl FnOnce(
            Option<crate::history::operation::progress::Cursor>,
            &[u8],
        ) -> Result<SealedOrigin>,
        owner: impl FnOnce() -> Result<G>,
        on_offer: impl FnOnce(CommittedOffer),
    ) -> Result<Receipt> {
        self.require_origin(writer)?;
        let current = &self.current;
        let auth = &self.auth;
        let journal = &mut self.journal;
        let frontier = &mut self.frontier;
        let mut offer = None;
        let reserved = [
            self.identity.created_by,
            self.identity.migrated_by.unwrap_or([0; 16]),
        ];
        let result = self.history.insert_portable_single(plan, &reserved, |op| {
            offer = Some(append_account(
                journal,
                auth,
                current,
                frontier,
                writer,
                op.encode()?,
                seal,
                owner,
            )?);
            Ok(())
        })?;
        self.refresh()?;
        if let Some(offer) = offer {
            on_offer(offer.offer(self.epoch, self.current.clone()));
        }
        Ok(result)
    }
    pub(crate) fn hidden_local<G>(
        &mut self,
        request: Id,
        parent: ItemRef,
        mutation: HiddenMutation,
        owner: impl FnOnce() -> Result<G>,
    ) -> Result<Receipt> {
        self.require_unlinked()?;
        if self.reserved(request) {
            return Err(Error::Conflict);
        }
        let current = &self.current;
        let auth = &self.auth;
        let journal = &mut self.journal;
        let cipher = OperationCipher::local(&self.session, self.identity.vault, self.epoch)?;
        let result = mutation.apply(&mut self.history, request, parent, |op| {
            append_local(journal, auth, current, &cipher, op.encode()?, owner)?;
            Ok(())
        })?;
        self.refresh()?;
        Ok(result)
    }
    pub(crate) fn hidden_account<G>(
        &mut self,
        request: Id,
        parent: ItemRef,
        mutation: HiddenMutation,
        writer: crate::history::operation::progress::Writer,
        seal: impl FnOnce(
            Option<crate::history::operation::progress::Cursor>,
            &[u8],
        ) -> Result<SealedOrigin>,
        owner: impl FnOnce() -> Result<G>,
        on_offer: impl FnOnce(CommittedOffer),
    ) -> Result<Receipt> {
        self.require_origin(writer)?;
        if self.reserved(request) {
            return Err(Error::Conflict);
        }
        let current = &self.current;
        let auth = &self.auth;
        let journal = &mut self.journal;
        let frontier = &mut self.frontier;
        let mut offer = None;
        let result = mutation.apply(&mut self.history, request, parent, |op| {
            offer = Some(append_account(
                journal,
                auth,
                current,
                frontier,
                writer,
                op.encode()?,
                seal,
                owner,
            )?);
            Ok(())
        })?;
        self.refresh()?;
        if let Some(offer) = offer {
            on_offer(offer.offer(self.epoch, self.current.clone()));
        }
        Ok(result)
    }
    /// Exact local portable bulk source import, including original
    /// tombstones. One app-owned journal record for affected revisions.
    pub(crate) fn import_portable<G>(
        &mut self,
        plan: &crate::portable_import::Plan,
        live: impl FnOnce() -> Result<()>,
        owner: impl FnOnce() -> Result<G>,
    ) -> Result<usize> {
        self.require_unlinked()?;
        let current = &self.current;
        let path = &self.path;
        let auth = &self.auth;
        let journal = &mut self.journal;
        let cipher = OperationCipher::local(&self.session, self.identity.vault, self.epoch)?;
        let reserved = [
            self.identity.created_by,
            self.identity.migrated_by.unwrap_or([0; 16]),
        ];
        let inserted = self
            .history
            .import_portable_batch(
                plan,
                &reserved,
                || {
                    let _guard = current.current(path)?;
                    live()
                },
                |ops| {
                    append_local(
                        journal,
                        auth,
                        current,
                        &cipher,
                        crate::history::operation::batch::encode(ops)?,
                        owner,
                    )?;
                    Ok(())
                },
            )
            .map_err(|e| {
                if e == Error::Conflict {
                    Error::ImportConflict
                } else {
                    e
                }
            })?;
        if inserted > 0 {
            self.refresh()?;
        }
        Ok(inserted)
    }
    pub(crate) fn import_portable_account<G>(
        &mut self,
        plan: &crate::portable_import::Plan,
        writer: crate::history::operation::progress::Writer,
        seal: impl FnOnce(
            Option<crate::history::operation::progress::Cursor>,
            &[u8],
        ) -> Result<SealedOrigin>,
        live: impl FnOnce() -> Result<()>,
        owner: impl FnOnce() -> Result<G>,
        on_offer: impl FnOnce(CommittedOffer),
    ) -> Result<usize> {
        self.require_origin(writer)?;
        let current = &self.current;
        let path = &self.path;
        let auth = &self.auth;
        let journal = &mut self.journal;
        let frontier = &mut self.frontier;
        let mut offer = None;
        let reserved = [
            self.identity.created_by,
            self.identity.migrated_by.unwrap_or([0; 16]),
        ];
        let inserted = self
            .history
            .import_portable_batch(
                plan,
                &reserved,
                || {
                    let _guard = current.current(path)?;
                    live()
                },
                |ops| {
                    offer = Some(append_account(
                        journal,
                        auth,
                        current,
                        frontier,
                        writer,
                        crate::history::operation::batch::encode(ops)?,
                        seal,
                        owner,
                    )?);
                    Ok(())
                },
            )
            .map_err(|e| {
                if e == Error::Conflict {
                    Error::ImportConflict
                } else {
                    e
                }
            })?;
        if inserted > 0 {
            self.refresh()?;
        }
        if let Some(offer) = offer {
            on_offer(offer.offer(self.epoch, self.current.clone()));
        }
        Ok(inserted)
    }
    /// Local atomic move-to-trash/restore transaction, only affected
    /// revisions in one app journal record. Replay confirms old durable
    /// whole transaction, never manufacture a new operation.
    pub(crate) fn move_batch<G>(
        &mut self,
        request: Id,
        items: &[ItemRef],
        trash_count: usize,
        live: impl FnOnce() -> Result<()>,
        owner: impl FnOnce() -> Result<G>,
    ) -> Result<Receipt> {
        self.require_unlinked()?;
        let current = &self.current;
        let path = &self.path;
        let auth = &self.auth;
        let journal = &mut self.journal;
        let cipher = OperationCipher::local(&self.session, self.identity.vault, self.epoch)?;
        let identity = self.identity;
        let mut changed = false;
        let receipt = self.history.move_batch(
            request,
            items,
            trash_count,
            identity.created_by,
            identity.migrated_by,
            || {
                let _guard = current.current(path)?;
                live()
            },
            |ops| {
                append_local(
                    journal,
                    auth,
                    current,
                    &cipher,
                    crate::history::operation::batch::encode(ops)?,
                    owner,
                )?;
                changed = true;
                Ok(())
            },
        )?;
        if changed {
            self.refresh()?;
        }
        Ok(receipt)
    }
    /// Linked atomic bulk transaction, one account-encrypted operation and
    /// one writer cursor for the complete exact affected revision batch.
    pub(crate) fn move_batch_account<G>(
        &mut self,
        request: Id,
        items: &[ItemRef],
        trash_count: usize,
        writer: crate::history::operation::progress::Writer,
        seal: impl FnOnce(
            Option<crate::history::operation::progress::Cursor>,
            &[u8],
        ) -> Result<SealedOrigin>,
        live: impl FnOnce() -> Result<()>,
        owner: impl FnOnce() -> Result<G>,
        on_offer: impl FnOnce(CommittedOffer),
    ) -> Result<Receipt> {
        self.require_origin(writer)?;
        let current = &self.current;
        let path = &self.path;
        let auth = &self.auth;
        let journal = &mut self.journal;
        let frontier = &mut self.frontier;
        let mut offer = None;
        let identity = self.identity;
        let mut changed = false;
        let receipt = self.history.move_batch(
            request,
            items,
            trash_count,
            identity.created_by,
            identity.migrated_by,
            || {
                let _guard = current.current(path)?;
                live()
            },
            |ops| {
                offer = Some(append_account(
                    journal,
                    auth,
                    current,
                    frontier,
                    writer,
                    crate::history::operation::batch::encode(ops)?,
                    seal,
                    owner,
                )?);
                changed = true;
                Ok(())
            },
        )?;
        if changed {
            self.refresh()?;
        }
        if let Some(offer) = offer {
            on_offer(offer.offer(self.epoch, self.current.clone()));
        }
        Ok(receipt)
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
        on_offer: impl FnOnce(CommittedOffer),
    ) -> Result<LocalMutation> {
        self.require_origin(writer)?;
        if self.reserved(request) {
            return Err(Error::Conflict);
        }
        let current = &self.current;
        let path = &self.path;
        let auth = &self.auth;
        let journal = &mut self.journal;
        let frontier = &mut self.frontier;
        let mut offer = None;
        let confirm = || {
            let _guard = current.current(path)?;
            live()
        };
        let durable = |op: &RevisionOperation| {
            offer = Some(append_account(
                journal,
                auth,
                current,
                frontier,
                writer,
                op.encode()?,
                seal,
                owner,
            )?);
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
        if let Some(offer) = offer {
            on_offer(offer.offer(self.epoch, self.current.clone()));
        }
        Ok(result)
    }
    pub(crate) fn cleanup_duplicates<G>(
        &mut self,
        request: Id,
        live: impl FnOnce() -> Result<()>,
        owner: impl FnOnce() -> Result<G>,
    ) -> Result<(usize, usize, usize, usize)> {
        self.require_unlinked()?;
        if request == [0; 16] {
            return Err(Error::Invalid);
        }
        let mut plan = self.history().cleanup_plan();
        let counts = (
            plan.trash.len(),
            plan.restore.len(),
            plan.ambiguous,
            plan.groups,
        );
        if plan.trash.is_empty() && plan.restore.is_empty() {
            let _guard = self.current()?;
            live()?;
            return Ok(counts);
        }
        if self.known_request(request) {
            return Err(Error::Conflict);
        }
        plan.trash.append(&mut plan.restore);
        self.move_batch(request, &plan.trash, counts.0, live, owner)?;
        Ok(counts)
    }
    pub(crate) fn cleanup_duplicates_account<G>(
        &mut self,
        request: Id,
        writer: crate::history::operation::progress::Writer,
        seal: impl FnOnce(
            Option<crate::history::operation::progress::Cursor>,
            &[u8],
        ) -> Result<SealedOrigin>,
        live: impl FnOnce() -> Result<()>,
        owner: impl FnOnce() -> Result<G>,
        on_offer: impl FnOnce(CommittedOffer),
    ) -> Result<(usize, usize, usize, usize)> {
        self.require_origin(writer)?;
        if request == [0; 16] {
            return Err(Error::Invalid);
        }
        let mut plan = self.history().cleanup_plan();
        let counts = (
            plan.trash.len(),
            plan.restore.len(),
            plan.ambiguous,
            plan.groups,
        );
        if plan.trash.is_empty() && plan.restore.is_empty() {
            let _guard = self.current()?;
            live()?;
            return Ok(counts);
        }
        if self.known_request(request) {
            return Err(Error::Conflict);
        }
        plan.trash.append(&mut plan.restore);
        self.move_batch_account(
            request,
            &plan.trash,
            counts.0,
            writer,
            seal,
            live,
            owner,
            on_offer,
        )?;
        Ok(counts)
    }
    /// Deliberate user backup may create one complete compact encrypted
    /// checkpoint. It carries all revisions, never provider cursor authority
    /// that a restored independent app may not possess.
    pub(crate) fn backup<G>(&self, dest: &Path, owner: impl FnOnce() -> Result<G>) -> Result<()> {
        self.require_ordinary()?;
        // Cheap refusal only; exact no_name recheck under both actual
        // directory locks still authoritative at publication.
        match std::fs::symlink_metadata(dest) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Ok(_) => return Err(Error::Conflict),
            Err(_) => return Err(Error::Io),
        }
        {
            let _guard = self.current()?;
        }
        let backup_epoch = epoch()?;
        let body =
            checkpoint::seal_local(&self.session, backup_epoch, self.identity, self.history())?;
        let (identity, reopened) = checkpoint::open_local_session(
            &self.session,
            backup_epoch,
            &body,
            Some(self.identity.vault),
        )?;
        if identity != self.identity || !reopened.history().identical(self.history()) {
            return Err(Error::Authentication);
        }
        // Never publish generated ciphertext until actual same-session
        // decrypt + exact identity/history parity passes.
        self.current.backup(dest, &body, owner)
    }
    /// Explicit bootstrap/rare measured account checkpoint, not an
    /// ordinary modification path. Caller has current typed source owner
    /// and actual required recipient ancestry receipts. No provider I/O.
    pub(crate) fn account_checkpoint(
        &self,
        account_session: &Session,
        writer: crate::history::operation::progress::Writer,
        prior: &[checkpoint::PeerPrior],
    ) -> Result<Vec<u8>> {
        self.require_origin(writer)?;
        {
            let _guard = self.current()?;
        }
        let body = checkpoint::seal_account_owned(
            account_session,
            writer,
            self.identity,
            self.history(),
            self.frontier.current(writer),
            prior,
        )?;
        let (identity, reopened, cursor, actual_prior) =
            checkpoint::open_account_owned(account_session, writer, &body)?;
        let mut expected_prior = prior.to_vec();
        expected_prior.sort_unstable_by_key(|p| p.recipient);
        if identity != self.identity
            || !reopened.history().identical(self.history())
            || cursor != self.frontier.current(writer)
            || actual_prior != expected_prior
        {
            return Err(Error::Authentication);
        }
        let _guard = self.current()?;
        Ok(body)
    }
    /// Rare initial/compaction source persistence. App alone validates
    /// semantic checkpoint and exact current generation before durable
    /// immutable ciphertext file; no provider body or per-edit reseal.
    pub(crate) fn persist_account_checkpoint<G>(
        &self,
        account_session: &Session,
        writer: crate::history::operation::progress::Writer,
        prior: &[checkpoint::PeerPrior],
        owner: impl FnOnce(&File) -> Result<G>,
    ) -> Result<DurableAccountCheckpoint> {
        use crate::storage::journal::{checkpoint_source::CheckpointSource, locked_catalog::Scope};
        let cursor = self.frontier.current(writer);
        let body = self.account_checkpoint(account_session, writer, prior)?;
        let scope = Scope {
            account: writer.account,
            incarnation: writer.incarnation,
            writer: writer.writer,
        };
        let source = CheckpointSource::persist(&self.path, scope, &body, |dir| {
            self.current.check_locked(dir)?;
            owner(dir)
        })?;
        Ok(DurableAccountCheckpoint {
            writer,
            cursor,
            source,
        })
    }
    /// App restart: current typed authenticated catalog checkpoint
    /// descriptor, exact source immutable ciphertext, native AEAD/cursor
    /// and current history superset. Reopen in one streaming hash/read
    /// pass, no new checkpoint seal or provider copy.
    pub(crate) fn reopen_account_checkpoint<G>(
        &self,
        account_session: &Session,
        writer: crate::history::operation::progress::Writer,
        member: crate::storage::journal::checkpoint_source::Member,
        through: u64,
        chain: [u8; 32],
        genesis: [u8; 32],
        owner: impl FnOnce(&File) -> Result<G>,
    ) -> Result<DurableAccountCheckpoint> {
        self.require_origin(writer)?;
        use crate::storage::journal::{checkpoint_source::CheckpointSource, locked_catalog::Scope};
        if chain == [0; 32] || genesis == [0; 32] {
            return Err(Error::Authentication);
        }
        let scope = Scope {
            account: writer.account,
            incarnation: writer.incarnation,
            writer: writer.writer,
        };
        let (source, body) =
            CheckpointSource::reopen_with_body(&self.path, scope, member, |dir| {
                self.current.check_locked(dir)?;
                owner(dir)
            })?;
        let (identity, history, cursor, _) =
            checkpoint::open_account_owned(account_session, writer, &body)?;
        if identity != self.identity
            || !self.history().contains_snapshot(history.history())
            || match cursor {
                Some(c) => c.sequence != through || c.chain != chain,
                None => through != 0 || chain != genesis,
            }
            || cursor.is_some_and(|c| {
                self.frontier.current(writer).is_none_or(|now| {
                    now.sequence < c.sequence || (now.sequence == c.sequence && now != c)
                })
            })
        {
            return Err(Error::Authentication);
        }
        let dir = self.current()?;
        source.confirm_locked(&self.path, scope, member, &dir)?;
        Ok(DurableAccountCheckpoint {
            writer,
            cursor,
            source,
        })
    }
    /// Account checkpoint must have exact authenticated reviewed source
    /// writer, source vault identity, and shared OperationFeed through/chain.
    /// Existing receiver may not jump a writer sequence without its exact
    /// app-authenticated prior ancestry proof. Merge only missing unique
    /// semantic history, durable encrypted app cursor record; no local
    /// duplicate opaque full body and no provider file. Returns only after
    /// current native local commit/confirmation.
    pub(crate) fn accept_account_checkpoint<G>(
        &mut self,
        account_session: &Session,
        writer: crate::history::operation::progress::Writer,
        recipient: [u8; 32],
        expected_vault: Id,
        through: u64,
        chain: [u8; 32],
        genesis: [u8; 32],
        body: &[u8],
        live: impl FnOnce() -> Result<()>,
        owner: impl FnOnce() -> Result<G>,
    ) -> Result<usize> {
        self.require_peer(writer)?;
        if self.binding.is_none_or(|local| local.writer != recipient) {
            return Err(Error::Authentication);
        }
        use crate::history::operation::progress;
        if recipient == [0; 32]
            || expected_vault == [0; 16]
            || chain == [0; 32]
            || genesis == [0; 32]
        {
            return Err(Error::Authentication);
        }
        let (identity, incoming, successor, proofs) =
            checkpoint::open_account_owned(account_session, writer, body)?;
        if identity.vault != expected_vault
            || match successor {
                Some(c) => c.sequence != through || c.chain != chain,
                None => through != 0 || chain != genesis,
            }
        {
            return Err(Error::Authentication);
        }
        let prior = proofs
            .iter()
            .find(|p| p.recipient == recipient)
            .map(|p| p.cursor);
        let current = &self.current;
        let path = &self.path;
        let auth = &self.auth;
        let journal = &mut self.journal;
        let prepared = self.frontier.prepare_checkpoint(writer, successor, prior)?;
        let advanced = prepared.is_some();
        let cipher = OperationCipher::local(&self.session, self.identity.vault, self.epoch)?;
        let reserved = [
            self.identity.created_by,
            self.identity.migrated_by.unwrap_or([0; 16]),
        ];
        let mut wrote = false;
        let inserted = self
            .history
            .merge_legacy_raw(incoming.history(), &reserved, |ops| {
                if ops.is_empty() && !advanced {
                    let _guard = current.current(path)?;
                    return live();
                }
                append_local(
                    journal,
                    auth,
                    current,
                    &cipher,
                    progress::encode_checkpoint_record(writer, successor, prior, ops)?,
                    owner,
                )?;
                wrote = true;
                Ok(())
            })?;
        if let Some(prepared) = prepared {
            prepared.commit();
        }
        if wrote {
            self.refresh()?;
        }
        Ok(inserted)
    }
    /// App-private local evidence only. Caller must establish exact current
    /// generation, retained raw shadow and reviewed provider successor
    /// coverage before any external retirement acknowledgement.
    pub(crate) fn activation(&self) -> Option<checkpoint::Activation> {
        self.activation
    }
    pub(crate) fn migration_pending(&self) -> bool {
        self.legacy_progress.pending()
    }
    /// Current raw import is a one-time no-mutation transition. Product
    /// actor must also wait for typed frozen-roster admission before first
    /// begin and for current successor publication before activation. The
    /// durable marker protects native direct callers and restarted apps
    /// even before the first page or while another replica is offline.
    fn require_ordinary(&self) -> Result<()> {
        if self.migration_pending() {
            return Err(Error::Unavailable);
        }
        Ok(())
    }
    pub(crate) fn binding(&self) -> Option<crate::history::operation::progress::Writer> {
        self.binding
    }
    fn require_unlinked(&self) -> Result<()> {
        self.require_ordinary()?;
        if self.binding.is_some() {
            return Err(Error::Unavailable);
        }
        Ok(())
    }
    fn require_origin(&self, writer: crate::history::operation::progress::Writer) -> Result<()> {
        self.require_ordinary()?;
        if !binding::valid(writer) || self.binding != Some(writer) {
            return Err(Error::Authentication);
        }
        Ok(())
    }
    fn require_peer(&self, writer: crate::history::operation::progress::Writer) -> Result<()> {
        self.require_ordinary()?;
        if self
            .binding
            .is_none_or(|local| !binding::same_scope(local, writer))
        {
            return Err(Error::Authentication);
        }
        Ok(())
    }
    /// Initial explicit reviewed account enrollment. Current provider proof
    /// belongs to caller once when linking; subsequent offline source
    /// operations use this exact local durable binding, not network.
    /// No silent rebind/retirement/old account overwrite.
    pub(crate) fn bind_account<G>(
        &mut self,
        writer: crate::history::operation::progress::Writer,
        live: impl FnOnce() -> Result<()>,
        owner: impl FnOnce() -> Result<G>,
    ) -> Result<()> {
        self.require_ordinary()?;
        if !binding::valid(writer) {
            return Err(Error::Authentication);
        }
        if let Some(local) = self.binding {
            if local != writer {
                return Err(Error::Conflict);
            }
            let _guard = self.current()?;
            return live();
        }
        if !self.frontier.is_empty() || self.activation.is_some() {
            return Err(Error::Authentication);
        }
        let cipher = OperationCipher::local(&self.session, self.identity.vault, self.epoch)?;
        append_local(
            &mut self.journal,
            &self.auth,
            &self.current,
            &cipher,
            binding::encode(writer)?,
            owner,
        )?;
        self.binding = Some(writer);
        self.refresh()
    }
    pub(crate) fn begin_legacy<G>(
        &mut self,
        required: &[crate::history::operation::migration::Fence],
        coverage: [u8; 32],
        recipient: [u8; 32],
        live: impl FnOnce() -> Result<()>,
        owner: impl FnOnce() -> Result<G>,
    ) -> Result<()> {
        use crate::history::operation::migration::{self, BeginAdmission};
        if self.activation.is_some() || self.binding.is_some() {
            return Err(Error::Conflict);
        }
        let current = &self.current;
        match self.legacy_progress.begin(required, coverage, recipient)? {
            BeginAdmission::Replay => {
                let _guard = current.current(&self.path)?;
                live()?;
                return Ok(());
            }
            BeginAdmission::New(prepared) => {
                let cipher =
                    OperationCipher::local(&self.session, self.identity.vault, self.epoch)?;
                append_local(
                    &mut self.journal,
                    &self.auth,
                    current,
                    &cipher,
                    migration::encode_begin(required, coverage, recipient)?,
                    owner,
                )?;
                prepared.commit();
            }
        }
        self.refresh()?;
        Ok(())
    }
    /// Native-only migration page. Caller must establish exact frozen
    /// legacy typed scope/replica/core/generation/current owner and AEAD
    /// authenticate/decode the old opaque complete history. No provider
    /// file deletion or re-encryption of full snapshots. Durable app page
    /// receipt only after local journal+anchor and raw union; a tombstone
    /// of historical provider metadata does not delete any app record.
    pub(crate) fn accept_legacy_page<G>(
        &mut self,
        page: crate::history::operation::migration::Page,
        incoming: Option<&History>,
        live: impl FnOnce() -> Result<()>,
        owner: impl FnOnce() -> Result<G>,
    ) -> Result<[u8; 32]> {
        use crate::history::operation::migration::{self, Admission};
        if self.binding.is_some() {
            return Err(Error::Conflict);
        }
        if incoming.is_some() != page.present {
            return Err(Error::Authentication);
        }
        let current = &self.current;
        let path = &self.path;
        let auth = &self.auth;
        let journal = &mut self.journal;
        let cipher = OperationCipher::local(&self.session, self.identity.vault, self.epoch)?;
        let reserved = [
            self.identity.created_by,
            self.identity.migrated_by.unwrap_or([0; 16]),
        ];
        match self.legacy_progress.prepare(page)? {
            Admission::Replay => {
                let _guard = current.current(path)?;
                live()?;
                return Ok(page.durable_receipt);
            }
            Admission::New(prepared) => {
                let write = |ops: &[RevisionOperation]| {
                    append_local(
                        journal,
                        auth,
                        current,
                        &cipher,
                        migration::encode(page, ops)?,
                        owner,
                    )
                };
                if let Some(records) = incoming {
                    self.history.merge_legacy_raw(records, &reserved, write)?;
                } else {
                    write(&[])?;
                }
                prepared.commit();
            }
        }
        self.refresh()?;
        Ok(page.durable_receipt)
    }
    /// Complete all authoritative frozen historical source fences, then
    /// one deterministic convergence. This local marker is not proof that
    /// any provider blob can be removed: require actual published current
    /// account checkpoint/catalog and shared exact final coverage receipt.
    pub(crate) fn converge_legacy<G>(
        &mut self,
        required: &[crate::history::operation::migration::Fence],
        coverage: [u8; 32],
        live: impl FnOnce() -> Result<()>,
        owner: impl FnOnce() -> Result<G>,
    ) -> Result<usize> {
        use crate::history::operation::migration::{self, FinalAdmission};
        if self.binding.is_some() {
            return Err(Error::Conflict);
        }
        let current = &self.current;
        let path = &self.path;
        let auth = &self.auth;
        let journal = &mut self.journal;
        let cipher = OperationCipher::local(&self.session, self.identity.vault, self.epoch)?;
        let reserved = [
            self.identity.created_by,
            self.identity.migrated_by.unwrap_or([0; 16]),
        ];
        let count = match self.legacy_progress.finish(required, coverage)? {
            FinalAdmission::Replay => {
                let _guard = current.current(path)?;
                live()?;
                return Ok(0);
            }
            FinalAdmission::New(prepared) => {
                let count = self.history.converge_legacy_once(&reserved, |ops| {
                    append_local(
                        journal,
                        auth,
                        current,
                        &cipher,
                        migration::encode_final(required, coverage, ops)?,
                        owner,
                    )
                })?;
                prepared.commit();
                count
            }
        };
        self.refresh()?;
        Ok(count)
    }
    /// Missing/uncertain derived source index recovery, only while native
    /// app is unlocked. Review exact current typed writer/roster separately;
    /// no provider discovery or source body persistent copy. Historical
    /// prefix from a compact checkpoint must be proven externally; if this
    /// current journal cannot cover exact upper/chain, report deferred
    /// instead of dropping any required predecessor generation.
    pub(crate) fn rebuild_source_index<G>(
        &self,
        writer: crate::history::operation::progress::Writer,
        before: Option<crate::history::operation::progress::Cursor>,
        generation: [u8; 32],
        open_account: impl FnMut(AccountRef, &[u8]) -> Result<Incoming>,
        owner: impl FnOnce(&File) -> Result<G>,
    ) -> Result<crate::storage::journal::prefix_index::AppendIndex> {
        self.rebuild_source_index_bound(writer, before, generation, None, open_account, owner)
    }
    pub(crate) fn rebuild_source_index_with_checkpoint<G>(
        &self,
        checkpoint: &DurableAccountCheckpoint,
        generation: [u8; 32],
        open_account: impl FnMut(AccountRef, &[u8]) -> Result<Incoming>,
        owner: impl FnOnce(&File) -> Result<G>,
    ) -> Result<crate::storage::journal::prefix_index::AppendIndex> {
        let (writer, before, member) = checkpoint.descriptor();
        use crate::storage::journal::locked_catalog::Scope;
        let scope = Scope {
            account: writer.account,
            incarnation: writer.incarnation,
            writer: writer.writer,
        };
        self.rebuild_source_index_bound(
            writer,
            before,
            generation,
            Some(member),
            open_account,
            |dir| {
                checkpoint
                    .source
                    .confirm_locked(&self.path, scope, member, dir)?;
                owner(dir)
            },
        )
    }
    fn rebuild_source_index_bound<G>(
        &self,
        writer: crate::history::operation::progress::Writer,
        before: Option<crate::history::operation::progress::Cursor>,
        generation: [u8; 32],
        checkpoint: Option<crate::storage::journal::checkpoint_source::Member>,
        mut open_account: impl FnMut(AccountRef, &[u8]) -> Result<Incoming>,
        owner: impl FnOnce(&File) -> Result<G>,
    ) -> Result<crate::storage::journal::prefix_index::AppendIndex> {
        self.require_origin(writer)?;
        use crate::storage::journal::{
            locked_catalog::{Entry, Scope},
            prefix_catalog,
            prefix_index::{self, AppendIndex},
        };
        let current = self.frontier.current(writer);
        let base = before
            .map_or(Some(1), |p| p.sequence.checked_add(1))
            .ok_or(Error::TooLarge)?;
        let scope = Scope {
            account: writer.account,
            incarnation: writer.incarnation,
            writer: writer.writer,
        };
        if current == before {
            let path = prefix_catalog::index_path(&self.path, generation)?;
            return AppendIndex::rebuild_with_checkpoint(
                &path,
                scope,
                generation,
                base,
                checkpoint,
                &[],
                |dir| {
                    self.current.check_locked(dir)?;
                    owner(dir)
                },
            );
        }
        let current = current.ok_or(Error::Conflict)?;
        if current.sequence < base {
            return Err(Error::Conflict);
        }
        let generation_paths = generation::Paths::new_for_app(&self.path, self.epoch)?;
        let mut entries = Vec::<Entry>::new();
        let count = current
            .sequence
            .checked_sub(base)
            .and_then(|n| n.checked_add(1))
            .ok_or(Error::TooLarge)?;
        if count > crate::history::LIMIT as u64 {
            return Err(Error::TooLarge);
        }
        entries
            .try_reserve_exact(count as usize)
            .map_err(|_| Error::Resource)?;
        let mut prior = before;
        // Same active native snapshot under replay lock. Journal validates
        // exact local MAC/anchor and the native account codec decrypts exact
        // authenticated header; source app only, no plaintext to provider.
        Journal::open_positioned_with_current(
            &generation_paths.journal,
            &self.auth,
            |tail, _, record| {
                let Record::Account(desc, body) = Record::decode(record)? else {
                    return Ok(());
                };
                if [desc.account, desc.incarnation, desc.writer]
                    != [writer.account, writer.incarnation, writer.writer]
                {
                    return Ok(());
                }
                let incoming = open_account(desc, body)?;
                if incoming.meta.writer != writer
                    || incoming.meta.body_length != incoming.payload.len() as u64
                    || <[u8; 32]>::from(sha2::Sha256::digest(&*incoming.payload))
                        != incoming.meta.current.payload_digest
                {
                    return Err(Error::Authentication);
                }
                let step = incoming.meta.current;
                if step.sequence < base {
                    return Ok(());
                }
                if prior.map_or(Some(base), |p| p.sequence.checked_add(1)) != Some(step.sequence)
                    || incoming.meta.previous_chain
                        != prior.map_or(incoming.meta.genesis, |p| p.chain)
                    || step.sequence > current.sequence
                {
                    return Err(Error::Conflict);
                }
                entries.push(Entry {
                    child_key: prefix_index::child_key(scope, step.sequence),
                    digest: desc.digest,
                    len: desc.len,
                    epoch: self.epoch,
                    prior: tail,
                });
                prior = Some(step);
                Ok(())
            },
            |dir| self.current.check_locked(dir),
            |_| Ok(()),
        )?;
        if entries.len() as u64 != count || prior != Some(current) {
            return Err(Error::Conflict);
        }
        let path = prefix_catalog::index_path(&self.path, generation)?;
        AppendIndex::rebuild_with_checkpoint(
            &path,
            scope,
            generation,
            base,
            checkpoint,
            &entries,
            |dir| {
                self.current.check_locked(dir)?;
                owner(dir)
            },
        )
    }
    /// Actual source actor flushes only current exact bound writer derived
    /// index, once before publishing a coalesced pending head. No network
    /// wait under local writer lock.
    pub(crate) fn flush_source_index<G>(
        &self,
        index: &mut crate::storage::journal::prefix_index::AppendIndex,
        owner: impl FnOnce(&File) -> Result<G>,
    ) -> Result<crate::storage::journal::prefix_index::Prefix> {
        let scope = index.scope();
        self.require_origin(crate::history::operation::progress::Writer {
            account: scope.account,
            incarnation: scope.incarnation,
            writer: scope.writer,
        })?;
        index.flush_with_current(|dir| {
            self.current.check_locked(dir)?;
            owner(dir)
        })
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
        self.require_ordinary()?;
        let Record::Account(descriptor, ciphertext) = Record::decode(record)? else {
            return Err(Error::Authentication);
        };
        self.require_peer(crate::history::operation::progress::Writer {
            account: descriptor.account,
            incarnation: descriptor.incarnation,
            writer: descriptor.writer,
        })?;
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
impl super::VaultRead for NativeVault {
    fn history(&self) -> &History {
        NativeVault::history(self)
    }
    fn verify_local_password(&self, path: &Path, pass: &[u8]) -> Result<()> {
        if self.path != path {
            return Err(Error::Conflict);
        }
        NativeVault::verify_local_password(self, pass)
    }
    fn current_proof(&self) -> super::CurrentProof {
        super::CurrentProof::Operations(self.snapshot())
    }
}
#[cfg(test)]
pub(super) mod tests {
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
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 184);
        let old = app.snapshot();
        let r = app
            .change_local(
                token().unwrap(),
                Change::Insert(login("first")),
                false,
                || -> Result<()> { panic!() },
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
                || -> Result<()> { panic!() }
            ),
            Ok(LocalMutation::Unchanged(r.item))
        );
        assert!(Arc::ptr_eq(&snapshot, &app.snapshot()));
        let mut stale = NativeVault::unlock(
            &path,
            pass,
            Some(app.id()),
            |_, _| -> Result<Incoming> { panic!() },
            || Ok(()),
        )
        .unwrap();
        let next = app
            .change_local(
                token().unwrap(),
                Change::Replace(r.item, login("second")),
                false,
                || -> Result<()> { panic!() },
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
                || -> Result<()> { panic!() },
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
        let reopened = NativeVault::unlock(
            &path,
            pass,
            Some(id),
            |_, _| -> Result<Incoming> { panic!() },
            || Ok(()),
        )
        .unwrap();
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
        let archive =
            generation::legacy_archive_path(&legacy_path, sha2::Sha256::digest(&*oldbytes).into())
                .unwrap();
        assert_eq!(std::fs::read(&archive).unwrap(), *oldbytes);
        assert_eq!(std::fs::metadata(&legacy_path).unwrap().len(), 184);
        assert!(Engine::unlock(&legacy_path, pass, None).is_err());
    }
    #[test]
    fn local_atomic_batch_cancel_replay_and_reopen_exact() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault");
        let pass = b"synthetic atomic group";
        let mut app = NativeVault::create(&path, pass, token().unwrap(), || Ok(())).unwrap();
        let mut items = Vec::new();
        for n in 0..2 {
            let LocalMutation::Updated(r) = app
                .change_local(
                    token().unwrap(),
                    Change::Insert(login(&n.to_string())),
                    false,
                    || -> Result<()> { panic!() },
                    || Ok(()),
                )
                .unwrap()
            else {
                panic!()
            };
            items.push(r.item);
        }
        let before = app.snapshot();
        let tail = app.journal.tail().unwrap();
        let request = token().unwrap();
        assert_eq!(
            app.move_batch(
                request,
                &items,
                2,
                || -> Result<()> { panic!() },
                || Err::<(), _>(Error::Canceled)
            ),
            Err(Error::Canceled)
        );
        assert!(Arc::ptr_eq(&before, &app.snapshot()));
        assert_eq!(app.journal.tail().unwrap(), tail);
        let receipt = app
            .move_batch(request, &items, 2, || -> Result<()> { panic!() }, || Ok(()))
            .unwrap();
        assert_eq!(app.journal.tail().unwrap().next, tail.next + 1);
        assert_eq!(app.history().summaries(View::Trash).len(), 2);
        let written = app.snapshot();
        assert_eq!(
            app.move_batch(
                request,
                &items,
                2,
                || Ok(()),
                || -> Result<()> { panic!("batch replay write") }
            ),
            Ok(receipt)
        );
        assert!(Arc::ptr_eq(&written, &app.snapshot()));
        let expected = app.history().clone();
        drop(app);
        let reopened = NativeVault::unlock(
            &path,
            pass,
            None,
            |_, _| -> Result<Incoming> { panic!() },
            || Ok(()),
        )
        .unwrap();
        assert!(reopened.history().identical(&expected));
    }
    #[test]
    fn portable_bulk_matches_original_stable_roots_and_tombstones() {
        use serde_json::json;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault");
        let pass = b"synthetic bulk import";
        let mut native = NativeVault::create(&path, pass, token().unwrap(), || Ok(())).unwrap();
        let rows:Vec<_>=(1..=12).map(|n|json!({"object":"item","id":format!("00112233-4455-6677-8899-{n:012x}"),"type":1,"name":format!("Synthetic {n}"),"favorite":false,
            "deletedDate":if n%3==0{Some("2025-01-01T00:00:00.000Z")}else{None},
            "login":{"username":"fixture","password":"synthetic","uris":[{"uri":"https://example.invalid","match":3}]}})).collect();
        let plan =
            crate::portable_import::prepare_cli(&serde_json::to_vec(&rows).unwrap(), [9; 32])
                .unwrap();
        let mut reference = History::new();
        assert_eq!(reference.import_portable(&plan).unwrap(), 12);
        let before = native.snapshot();
        let tail = native.journal.tail().unwrap();
        assert_eq!(
            native.import_portable(
                &plan,
                || -> Result<()> { panic!() },
                || Err::<(), _>(Error::Canceled)
            ),
            Err(Error::Canceled)
        );
        assert!(Arc::ptr_eq(&before, &native.snapshot()));
        assert_eq!(native.journal.tail().unwrap(), tail);
        assert_eq!(
            native
                .import_portable(&plan, || -> Result<()> { panic!() }, || Ok(()))
                .unwrap(),
            12
        );
        assert_eq!(native.journal.tail().unwrap().next, tail.next + 1);
        assert!(native.history().identical(&reference));
        let committed = native.snapshot();
        assert_eq!(
            native
                .import_portable(
                    &plan,
                    || Ok(()),
                    || -> Result<()> { panic!("duplicate import write") }
                )
                .unwrap(),
            0
        );
        assert!(Arc::ptr_eq(&committed, &native.snapshot()));
        drop(native);
        let reopened = NativeVault::unlock(
            &path,
            pass,
            None,
            |_, _| -> Result<Incoming> { panic!() },
            || Ok(()),
        )
        .unwrap();
        assert!(reopened.history().identical(&reference));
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
    pub(in crate::engine) fn seal_fixture(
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
    pub(in crate::engine) fn open_fixture(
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
    fn durable_account_binding_enforces_exact_offline_writer_and_replays_without_provider() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault");
        let pass = b"synthetic offline binding";
        let mut app = NativeVault::create(&path, pass, token().unwrap(), || Ok(())).unwrap();
        let LocalMutation::Updated(root) = app
            .change_local(
                token().unwrap(),
                Change::Insert(login("old")),
                false,
                || -> Result<()> { panic!() },
                || Ok(()),
            )
            .unwrap()
        else {
            panic!()
        };
        let writer = Writer {
            account: [31; 32],
            incarnation: [32; 32],
            writer: [33; 32],
        };
        let initial = app.snapshot();
        assert_eq!(
            app.bind_account(
                writer,
                || -> Result<()> { panic!() },
                || Err::<(), _>(Error::Canceled)
            ),
            Err(Error::Canceled)
        );
        assert!(app.binding().is_none() && Arc::ptr_eq(&initial, &app.snapshot()));
        app.bind_account(writer, || -> Result<()> { panic!() }, || Ok(()))
            .unwrap();
        let bound = app.snapshot();
        app.bind_account(
            writer,
            || Ok(()),
            || -> Result<()> { panic!("binding replay write") },
        )
        .unwrap();
        assert_eq!(
            app.bind_account(
                Writer {
                    writer: [34; 32],
                    ..writer
                },
                || -> Result<()> { panic!() },
                || -> Result<()> { panic!() }
            ),
            Err(Error::Conflict)
        );
        assert!(Arc::ptr_eq(&bound, &app.snapshot()));
        assert!(matches!(
            app.change_local(
                token().unwrap(),
                Change::Replace(root.item, login("wrong")),
                false,
                || -> Result<()> { panic!() },
                || -> Result<()> { panic!("local fallback") }
            ),
            Err(Error::Unavailable)
        ));
        let session = Session::derive(b"synthetic account", [35; 16]).unwrap();
        let wrong = Writer {
            incarnation: [36; 32],
            ..writer
        };
        assert!(matches!(
            app.change_account(
                token().unwrap(),
                Change::Replace(root.item, login("wrong")),
                false,
                wrong,
                |_, _| -> Result<SealedOrigin> { panic!("wrong writer seal") },
                || -> Result<()> { panic!() },
                || -> Result<()> { panic!() },
                |_| panic!()
            ),
            Err(Error::Authentication)
        ));
        let mut deferred = false;
        let LocalMutation::Updated(edit) = app
            .change_account(
                token().unwrap(),
                Change::Replace(root.item, login("offline changed")),
                false,
                writer,
                |prior, payload| seal_fixture(&session, writer, prior, payload),
                || -> Result<()> { panic!() },
                || Ok(()),
                |_| {
                    deferred = true;
                },
            )
            .unwrap()
        else {
            panic!()
        };
        assert!(deferred);
        assert!(app.history().receipt(edit.request).is_some());
        let expected = app.history().clone();
        drop(app);
        drop(session);
        let session = Session::derive(b"synthetic account", [35; 16]).unwrap();
        let app = NativeVault::unlock(
            &path,
            pass,
            None,
            |desc, bytes| open_fixture(&session, desc, bytes),
            || Ok(()),
        )
        .unwrap();
        assert_eq!(app.binding(), Some(writer));
        assert!(app.history().identical(&expected));
        assert_eq!(app.cursor(writer).unwrap().sequence, 1);
    }
    #[test]
    fn native_durable_edits_buffer_derived_index_then_one_flush_and_failure_rebuild() {
        use crate::storage::journal::{locked_catalog::Scope, prefix_catalog, prefix_index};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault");
        let mut vault =
            NativeVault::create(&path, b"synthetic pending source", token().unwrap(), || {
                Ok(())
            })
            .unwrap();
        let session = Session::derive(b"synthetic account pending", [41; 16]).unwrap();
        let writer = Writer {
            account: [42; 32],
            incarnation: [43; 32],
            writer: [44; 32],
        };
        vault
            .bind_account(writer, || -> Result<()> { panic!() }, || Ok(()))
            .unwrap();
        let scope = Scope {
            account: writer.account,
            incarnation: writer.incarnation,
            writer: writer.writer,
        };
        let index_path = prefix_catalog::index_path(&path, [45; 32]).unwrap();
        let mut index = prefix_index::AppendIndex::create_with_current(
            &index_path,
            scope,
            [45; 32],
            1,
            |dir| vault.current.check_locked(dir),
        )
        .unwrap();
        for i in 0..2 {
            let request = token().unwrap();
            let mut indexed = None;
            let result = vault
                .change_account(
                    request,
                    Change::Insert(login(&format!("synthetic {i}"))),
                    false,
                    writer,
                    |prior, payload| seal_fixture(&session, writer, prior, payload),
                    || -> Result<()> { panic!() },
                    || Ok(()),
                    |offer| {
                        indexed = Some(offer.append_index_pending(&mut index, || Ok(())));
                    },
                )
                .unwrap();
            assert!(matches!(result, LocalMutation::Updated(_)));
            assert_eq!(indexed.unwrap().unwrap().count, i + 1);
            assert!(vault.receipt(request).unwrap().is_some());
        }
        assert_eq!(index.prefix().unwrap().count, 2);
        assert_eq!(index.durable_prefix().unwrap().count, 0);
        assert_eq!(
            vault
                .flush_source_index(&mut index, |_| Ok(()))
                .unwrap()
                .count,
            2
        );
        assert_eq!(index.durable_prefix().unwrap().count, 2);
        let third = token().unwrap();
        let mut deferred = None;
        assert!(matches!(
            vault
                .change_account(
                    third,
                    Change::Insert(login("third")),
                    false,
                    writer,
                    |prior, payload| seal_fixture(&session, writer, prior, payload),
                    || -> Result<()> { panic!() },
                    || Ok(()),
                    |offer| {
                        deferred =
                            Some(offer.append_index_pending(&mut index, || {
                                Err::<(), _>(Error::Canceled)
                            }));
                    }
                )
                .unwrap(),
            LocalMutation::Updated(_)
        ));
        assert!(matches!(deferred.unwrap(), Err(Error::Canceled)));
        assert_eq!(index.prefix().unwrap().count, 2);
        assert!(vault.receipt(third).unwrap().is_some());
        let rebuilt = vault
            .rebuild_source_index(
                writer,
                None,
                [46; 32],
                |desc, body| open_fixture(&session, desc, body),
                |_| Ok(()),
            )
            .unwrap();
        assert_eq!(rebuilt.durable_prefix().unwrap().count, 3);
    }
    #[test]
    fn immutable_account_checkpoint_current_cursor_and_later_exact_index_rebuild() {
        use crate::storage::journal::{locked_catalog::Scope, prefix_catalog};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault");
        let mut vault =
            NativeVault::create(&path, b"synthetic source pinned", token().unwrap(), || {
                Ok(())
            })
            .unwrap();
        let session = Session::derive(b"synthetic account pinned", [18; 16]).unwrap();
        let writer = Writer {
            account: [19; 32],
            incarnation: [20; 32],
            writer: [21; 32],
        };
        vault
            .bind_account(writer, || -> Result<()> { panic!() }, || Ok(()))
            .unwrap();
        let LocalMutation::Updated(root) = vault
            .change_account(
                token().unwrap(),
                Change::Insert(login("first")),
                false,
                writer,
                |prior, payload| seal_fixture(&session, writer, prior, payload),
                || -> Result<()> { panic!() },
                || Ok(()),
                |_| {},
            )
            .unwrap()
        else {
            panic!()
        };
        let checkpoint = vault
            .persist_account_checkpoint(&session, writer, &[], |_| Ok(()))
            .unwrap();
        let (_, before, member) = checkpoint.descriptor();
        assert_eq!(before.unwrap().sequence, 1);
        let LocalMutation::Updated(_) = vault
            .change_account(
                token().unwrap(),
                Change::Replace(root.item, login("later")),
                false,
                writer,
                |prior, payload| seal_fixture(&session, writer, prior, payload),
                || -> Result<()> { panic!() },
                || Ok(()),
                |_| {},
            )
            .unwrap()
        else {
            panic!()
        };
        let index = vault
            .rebuild_source_index_with_checkpoint(
                &checkpoint,
                [22; 32],
                |desc, body| open_fixture(&session, desc, body),
                |_| Ok(()),
            )
            .unwrap();
        assert_eq!(index.checkpoint().unwrap(), Some(member));
        let prefix = index.prefix().unwrap();
        assert_eq!((prefix.base, prefix.count), (2, 1));
        let scope = Scope {
            account: writer.account,
            incarnation: writer.incarnation,
            writer: writer.writer,
        };
        let staged =
            prefix_catalog::stage(&session, scope, 1, prefix, b"app synthetic checkpoint feed")
                .unwrap();
        prefix_catalog::persist_with_checkpoint_current(
            &path,
            &staged,
            &index,
            Some(checkpoint.source()),
            |_| Ok(()),
        )
        .unwrap();
        let body = {
            let dir = vault.current().unwrap();
            checkpoint
                .source()
                .read_locked(&path, scope, member, &dir)
                .unwrap()
        };
        let (identity, history, cursor, _) =
            checkpoint::open_account_owned(&session, writer, &body).unwrap();
        assert_eq!(identity.vault, vault.id());
        assert_eq!(cursor, before);
        assert!(vault.history().contains_snapshot(history.history()));
        assert_ne!(history.history().count(), vault.history().count());
        drop(checkpoint);
        drop(index);
        drop(vault);
        let vault = NativeVault::unlock(
            &path,
            b"synthetic source pinned",
            Some(identity.vault),
            |desc, body| open_fixture(&session, desc, body),
            || Ok(()),
        )
        .unwrap();
        let expected = before.unwrap();
        let reopened = vault
            .reopen_account_checkpoint(
                &session,
                writer,
                member,
                expected.sequence,
                expected.chain,
                GENESIS,
                |_| Ok(()),
            )
            .unwrap();
        assert_eq!(reopened.descriptor(), (writer, before, member));
        assert!(vault
            .reopen_account_checkpoint(
                &session,
                writer,
                member,
                expected.sequence + 1,
                expected.chain,
                GENESIS,
                |_| Ok(())
            )
            .is_err());
        drop(reopened);
        drop(session);
        let locked =
            prefix_catalog::LockedPrefixCatalog::open(&path, staged.head, || Ok(())).unwrap();
        let (child, mut fd) = locked
            .open_any_child_by_key(staged.head, member.child_key, || Ok(()))
            .unwrap();
        assert_eq!(
            child.descriptor(),
            (member.child_key, member.digest, member.len)
        );
        let mut received = Vec::new();
        use std::io::Read;
        fd.read_to_end(&mut received).unwrap();
        assert_eq!(received, body);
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
        source
            .bind_account(writer, || -> Result<()> { panic!() }, || Ok(()))
            .unwrap();
        peer.bind_account(
            Writer {
                writer: [5; 32],
                ..writer
            },
            || -> Result<()> { panic!() },
            || Ok(()),
        )
        .unwrap();
        let prior = source.journal.tail().unwrap();
        let mut expected = None;
        let mut offered = None;
        let denied = source.change_account(
            token().unwrap(),
            Change::Insert(login("not committed")),
            false,
            writer,
            |cursor, raw| seal_fixture(&session, writer, cursor, raw),
            || -> Result<()> { panic!() },
            || Err::<(), _>(Error::Canceled),
            |_| panic!("canceled offer"),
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
                || -> Result<()> { panic!() },
                || Ok(()),
                |offer| offered = Some(offer),
            )
            .unwrap();
        let LocalMutation::Updated(receipt) = changed else {
            panic!("insert")
        };
        let offer = offered.take().unwrap();
        let expected = expected.unwrap();
        assert_eq!(offer.entry.prior, prior);
        assert_eq!(offer.entry.digest, expected.digest);
        assert_eq!(offer.entry.len, expected.len);
        assert!(Arc::ptr_eq(&offer.current, &source.snapshot()));
        assert_eq!(offer.cursor.sequence, 1);
        let scope = crate::storage::journal::locked_catalog::Scope {
            account: writer.account,
            incarnation: writer.incarnation,
            writer: writer.writer,
        };
        let index_path =
            crate::storage::journal::prefix_catalog::index_path(&source_path, [10; 32]).unwrap();
        let mut index = crate::storage::journal::prefix_index::AppendIndex::create_with_current(
            &index_path,
            scope,
            [10; 32],
            1,
            |dir| offer.current.check_locked(dir),
        )
        .unwrap();
        let prefix = offer.append_index(&mut index, || Ok(())).unwrap();
        assert_eq!(prefix.count, 1);
        let rebuilt = source
            .rebuild_source_index(
                writer,
                None,
                [11; 32],
                |desc, body| open_fixture(&session, desc, body),
                |_| Ok(()),
            )
            .unwrap();
        assert_eq!(rebuilt.prefix().unwrap().count, 1);
        let rebuilt_path =
            crate::storage::journal::prefix_catalog::index_path(&source_path, [11; 32]).unwrap();
        assert_eq!(
            &std::fs::read(&index_path).unwrap()[144..],
            &std::fs::read(rebuilt_path).unwrap()[144..]
        );
        let empty = source
            .rebuild_source_index(
                writer,
                Some(offer.cursor),
                [12; 32],
                |_, _| -> Result<Incoming> { panic!("empty tail replay") },
                |_| Ok(()),
            )
            .unwrap();
        assert_eq!(empty.prefix().unwrap().count, 0);
        let mut fd = source
            .journal
            .capture_account(&source.auth, prior, expected, || Ok(()))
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
                |_, _| -> Result<SealedOrigin> { panic!("no-op seal") },
                || Ok(()),
                || -> Result<()> { panic!("no-op write") },
                |_| panic!("no-op offer")
            ),
            Ok(LocalMutation::Unchanged(receipt.item))
        );
        assert_eq!(source.cursor(writer), Some(cursor));
        assert_eq!(
            peer.accept_account(
                &record,
                |desc, bytes| open_fixture(&session, desc, bytes),
                || -> Result<()> { panic!() },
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
                || -> Result<()> { panic!() }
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
    #[test]
    fn linked_portable_form_undo_preserves_password_history_and_noop() {
        use crate::portable_edit::Edit;
        use serde_json::json;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault");
        let pass = b"synthetic linked portable";
        let session = Session::derive(pass, [7; 16]).unwrap();
        let writer = Writer {
            account: [2; 32],
            incarnation: [3; 32],
            writer: [4; 32],
        };
        let plan=crate::portable_import::prepare_cli(&serde_json::to_vec(&vec![json!({"object":"item","id":"00112233-4455-6677-8899-aabbccddeeff","type":1,"name":"fixture","favorite":false,
            "login":{"username":"synthetic","password":"old","uris":[{"uri":"https://example.invalid","match":3}]}})]).unwrap(),[7;32]).unwrap();
        let mut app = NativeVault::create(&path, pass, token().unwrap(), || Ok(())).unwrap();
        app.bind_account(writer, || -> Result<()> { panic!() }, || Ok(()))
            .unwrap();
        let root = app
            .insert_portable_single_account(
                &plan,
                writer,
                |cursor, raw| seal_fixture(&session, writer, cursor, raw),
                || Ok(()),
                |_| {},
            )
            .unwrap();
        let edits = [
            Edit::Title {
                value: "edited".into(),
            },
            Edit::Field {
                kind: 3,
                index: 0,
                value: Some("new".into()),
            },
        ];
        let edited = app
            .edit_portable_account(
                token().unwrap(),
                root.item,
                PortableMutation::Form(&edits),
                writer,
                |cursor, raw| seal_fixture(&session, writer, cursor, raw),
                || -> Result<()> { panic!() },
                || Ok(()),
                |_| {},
            )
            .unwrap()
            .unwrap();
        let current = app.snapshot();
        let cursor = app.cursor(writer).unwrap();
        assert_eq!(cursor.sequence, 2);
        let same = Edit::Title {
            value: "edited".into(),
        };
        assert!(app
            .edit_portable_account(
                token().unwrap(),
                edited.item,
                PortableMutation::Edit(&same),
                writer,
                |_, _| -> Result<SealedOrigin> { panic!("no-op sealing") },
                || Ok(()),
                || -> Result<()> { panic!("no-op write") },
                |_| {}
            )
            .unwrap()
            .is_none());
        assert!(Arc::ptr_eq(&current, &app.snapshot()));
        assert_eq!(app.cursor(writer), Some(cursor));
        let undone = app
            .edit_portable_account(
                token().unwrap(),
                edited.item,
                PortableMutation::Undo,
                writer,
                |cursor, raw| seal_fixture(&session, writer, cursor, raw),
                || -> Result<()> { panic!() },
                || Ok(()),
                |_| {},
            )
            .unwrap()
            .unwrap();
        let Some(Item::Portable { entry }) = app.history().current_head(undone.item, View::Live)
        else {
            panic!()
        };
        assert_eq!(entry.title, "fixture");
        assert_eq!(
            entry.login.as_ref().unwrap().password.as_deref(),
            Some("old")
        );
        assert_eq!(
            entry
                .password_history
                .iter()
                .map(|p| p.password.as_str())
                .collect::<Vec<_>>(),
            ["old", "new"]
        );
        assert_eq!(app.cursor(writer).unwrap().sequence, 3);
        let expected = app.history().clone();
        drop(app);
        drop(session);
        let session = Session::derive(pass, [7; 16]).unwrap();
        let reopened = NativeVault::unlock(
            &path,
            pass,
            None,
            |desc, bytes| open_fixture(&session, desc, bytes),
            || Ok(()),
        )
        .unwrap();
        assert!(reopened.history().identical(&expected));
        assert_eq!(reopened.cursor(writer).unwrap().sequence, 3);
    }
    #[test]
    fn hidden_attachment_archive_sequence_and_trash_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault");
        let pass = b"synthetic hidden";
        let mut app = NativeVault::create(&path, pass, token().unwrap(), || Ok(())).unwrap();
        let LocalMutation::Updated(note) = app
            .change_local(
                token().unwrap(),
                Change::Insert(Item::SecureNote {
                    title: "fixture".into(),
                    body: "synthetic".into(),
                }),
                false,
                || -> Result<()> { panic!() },
                || Ok(()),
            )
            .unwrap()
        else {
            panic!()
        };
        let attached = app
            .hidden_local(
                token().unwrap(),
                note.item,
                HiddenMutation::Attachment {
                    name: "fixture.txt".into(),
                    content: "YQ==".into(),
                },
                || Ok(()),
            )
            .unwrap();
        assert_eq!(
            app.history().attachment(note.item, attached.item).unwrap(),
            "YQ=="
        );
        app.hidden_local(
            token().unwrap(),
            note.item,
            HiddenMutation::Archive(true),
            || Ok(()),
        )
        .unwrap();
        assert!(app.history().archived_ids().contains(&note.item.id));
        app.hidden_local(
            token().unwrap(),
            note.item,
            HiddenMutation::Archive(false),
            || Ok(()),
        )
        .unwrap();
        assert!(!app.history().archived_ids().contains(&note.item.id));
        let expected = app.history().clone();
        drop(app);
        let mut app = NativeVault::unlock(
            &path,
            pass,
            None,
            |_, _| -> Result<Incoming> { panic!() },
            || Ok(()),
        )
        .unwrap();
        assert!(app.history().identical(&expected));
        app.hidden_local(
            token().unwrap(),
            note.item,
            HiddenMutation::Archive(true),
            || Ok(()),
        )
        .unwrap();
        assert!(app.history().archived_ids().contains(&note.item.id));
        let LocalMutation::Updated(_) = app
            .change_local(
                token().unwrap(),
                Change::Delete(note.item),
                false,
                || -> Result<()> { panic!() },
                || Ok(()),
            )
            .unwrap()
        else {
            panic!()
        };
        assert!(app.history().attachment(note.item, attached.item).is_err());
        assert!(app
            .hidden_local(
                token().unwrap(),
                note.item,
                HiddenMutation::Archive(false),
                || -> Result<()> { panic!() }
            )
            .is_err());
    }
    #[test]
    fn explicit_compact_backup_never_mutates_current_generation() {
        let dir = tempfile::tempdir().unwrap();
        let destdir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault");
        let dest = destdir.path().join("backup");
        let pass = b"synthetic backup";
        let mut app = NativeVault::create(&path, pass, token().unwrap(), || Ok(())).unwrap();
        app.change_local(
            token().unwrap(),
            Change::Insert(login("fixture")),
            false,
            || -> Result<()> { panic!() },
            || Ok(()),
        )
        .unwrap();
        let before = app.snapshot();
        assert_eq!(
            app.backup(&dest, || Err::<(), _>(Error::Canceled)),
            Err(Error::Canceled)
        );
        assert!(!dest.exists());
        app.backup(&dest, || Ok(())).unwrap();
        assert!(Arc::ptr_eq(&before, &app.snapshot()));
        drop(before.current(&path).unwrap());
        let stored = std::fs::read(&dest).unwrap();
        let (_, _, id, history) = checkpoint::open_local(pass, &stored, Some(app.id())).unwrap();
        assert_eq!(id.vault, app.id());
        assert!(history.history().identical(app.history()));
        assert_eq!(app.backup(&dest, || Ok(())), Err(Error::Conflict));
        assert_eq!(std::fs::read(&dest).unwrap(), stored);
    }
    #[test]
    fn legacy_pages_durable_cursor_restart_all_fences_and_single_convergence() {
        use crate::history::operation::migration::{Fence, Page, Source};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("migration");
        let pass = b"synthetic legacy pages";
        let mut app = NativeVault::create(&path, pass, token().unwrap(), || Ok(())).unwrap();
        let LocalMutation::Updated(root) = app
            .change_local(
                token().unwrap(),
                Change::Insert(login("root")),
                false,
                || -> Result<()> { panic!() },
                || Ok(()),
            )
            .unwrap()
        else {
            panic!()
        };
        let base = app.history().clone();
        let mut left = base.clone();
        let mut right = base.clone();
        left.apply(token().unwrap(), Change::Replace(root.item, login("left")))
            .unwrap();
        let edit = right
            .apply(token().unwrap(), Change::Replace(root.item, login("right")))
            .unwrap();
        right
            .apply(token().unwrap(), Change::Delete(edit.item))
            .unwrap();
        let mut reference = base.clone();
        reference.merge(&left).unwrap();
        reference.merge(&right).unwrap();
        let fence = |replica, upper| Fence {
            source: Source {
                account: [2; 32],
                incarnation: [3; 32],
                replica: [replica; 32],
                core: [4; 32],
                generation: [5; 32],
            },
            upper_exclusive: upper,
            genesis: [6; 32],
            expected_chain: if upper == 0 { [6; 32] } else { [7; 32] },
            canonical_digest: [replica; 32],
        };
        let a = fence(11, 2);
        let b = fence(12, 1);
        let empty = fence(13, 0);
        let page = |fence, index, previous_chain, next_chain, present| Page {
            fence,
            index,
            row_digest: [9; 32],
            previous_chain,
            next_chain,
            durable_receipt: [10; 32],
            present,
        };
        let first = page(a, 0, [6; 32], [14; 32], true);
        let tombstone = page(a, 1, [14; 32], [7; 32], false);
        let remote = page(b, 0, [6; 32], [7; 32], true);
        let required = [a, b, empty];
        let coverage = [16; 32];
        let old = app.snapshot();
        assert_eq!(
            app.begin_legacy(
                &required,
                coverage,
                [15; 32],
                || -> Result<()> { panic!() },
                || Err::<(), _>(Error::Canceled)
            ),
            Err(Error::Canceled)
        );
        assert!(Arc::ptr_eq(&old, &app.snapshot()));
        assert!(!app.migration_pending());
        assert_eq!(
            app.accept_legacy_page(
                first,
                Some(&left),
                || -> Result<()> { panic!() },
                || -> Result<()> { panic!("no begin") }
            ),
            Err(Error::Authentication)
        );
        app.begin_legacy(
            &required,
            coverage,
            [15; 32],
            || -> Result<()> { panic!() },
            || Ok(()),
        )
        .unwrap();
        assert!(app.migration_pending());
        let committed = app.snapshot();
        assert_eq!(
            app.begin_legacy(
                &[a, b],
                coverage,
                [15; 32],
                || -> Result<()> { panic!() },
                || -> Result<()> { panic!("wrong freeze") }
            ),
            Err(Error::Conflict)
        );
        assert_eq!(
            app.begin_legacy(
                &required,
                coverage,
                [15; 32],
                || Ok(()),
                || -> Result<()> { panic!("duplicate begin write") }
            ),
            Ok(())
        );
        assert!(Arc::ptr_eq(&committed, &app.snapshot()));
        drop(app);
        let mut app = NativeVault::unlock(
            &path,
            pass,
            None,
            |_, _| -> Result<Incoming> { panic!() },
            || Ok(()),
        )
        .unwrap();
        assert!(app.migration_pending());
        let frozen = app.snapshot();
        let writer = Writer {
            account: [2; 32],
            incarnation: [3; 32],
            writer: [4; 32],
        };
        let request = token().unwrap();
        assert!(matches!(
            app.change_local(
                request,
                Change::Insert(login("queued")),
                false,
                || -> Result<()> { panic!() },
                || -> Result<()> { panic!("freeze local") }
            ),
            Err(Error::Unavailable)
        ));
        assert!(matches!(
            app.change_account(
                request,
                Change::Insert(login("queued")),
                false,
                writer,
                |_, _| -> Result<SealedOrigin> { panic!() },
                || -> Result<()> { panic!() },
                || -> Result<()> { panic!("freeze account") },
                |_| panic!()
            ),
            Err(Error::Unavailable)
        ));
        assert!(matches!(
            app.move_batch(
                request,
                &[root.item],
                1,
                || -> Result<()> { panic!() },
                || -> Result<()> { panic!("freeze batch") }
            ),
            Err(Error::Unavailable)
        ));
        assert!(matches!(
            app.accept_account(
                &[],
                |_, _| -> Result<Incoming> { panic!() },
                || -> Result<()> { panic!() },
                || -> Result<()> { panic!("freeze incoming") }
            ),
            Err(Error::Unavailable)
        ));
        assert_eq!(
            app.backup(&dir.path().join("frozen-backup"), || -> Result<()> {
                panic!()
            }),
            Err(Error::Unavailable)
        );
        assert!(Arc::ptr_eq(&frozen, &app.snapshot()));
        let old = app.snapshot();
        assert_eq!(
            app.accept_legacy_page(
                first,
                Some(&left),
                || -> Result<()> { panic!() },
                || Err::<(), _>(Error::Canceled)
            ),
            Err(Error::Canceled)
        );
        assert!(Arc::ptr_eq(&old, &app.snapshot()));
        assert!(app.migration_pending());
        assert_eq!(
            app.accept_legacy_page(first, Some(&left), || -> Result<()> { panic!() }, || Ok(()))
                .unwrap(),
            first.durable_receipt
        );
        assert!(app.migration_pending());
        let left_count = app.history().count();
        drop(app);
        let mut app = NativeVault::unlock(
            &path,
            pass,
            None,
            |_, _| -> Result<Incoming> { panic!() },
            || Ok(()),
        )
        .unwrap();
        assert!(app.migration_pending());
        assert_eq!(app.history().count(), left_count);
        let before = app.snapshot();
        assert_eq!(
            app.accept_legacy_page(
                first,
                Some(&left),
                || Ok(()),
                || -> Result<()> { panic!("replay write") }
            )
            .unwrap(),
            first.durable_receipt
        );
        assert!(Arc::ptr_eq(&before, &app.snapshot()));
        app.accept_legacy_page(tombstone, None, || -> Result<()> { panic!() }, || Ok(()))
            .unwrap();
        assert_eq!(app.history().count(), left_count); // provider metadata tombstone does not delete app rows.
        assert!(app
            .converge_legacy(
                &[a, b, empty],
                [16; 32],
                || -> Result<()> { panic!() },
                || -> Result<()> { panic!("missing fence") }
            )
            .is_err());
        app.accept_legacy_page(
            remote,
            Some(&right),
            || -> Result<()> { panic!() },
            || Ok(()),
        )
        .unwrap();
        assert!(app.history().identical(&reference));
        reference.converge().unwrap();
        let count = app
            .converge_legacy(
                &[a, b, empty],
                [16; 32],
                || -> Result<()> { panic!() },
                || Ok(()),
            )
            .unwrap();
        assert!(count > 0);
        assert!(!app.migration_pending());
        assert!(app.history().identical(&reference));
        let committed = app.snapshot();
        assert_eq!(
            app.converge_legacy(
                &[a, b, empty],
                [16; 32],
                || Ok(()),
                || -> Result<()> { panic!("final replay write") }
            )
            .unwrap(),
            0
        );
        assert!(Arc::ptr_eq(&committed, &app.snapshot()));
        drop(app);
        let app = NativeVault::unlock(
            &path,
            pass,
            None,
            |_, _| -> Result<Incoming> { panic!() },
            || Ok(()),
        )
        .unwrap();
        assert!(!app.migration_pending());
        assert_eq!(app.legacy_progress.converged(), Some([16; 32]));
        assert!(app.history().identical(&reference));
        let mut app = app;
        assert!(matches!(
            app.change_local(
                request,
                Change::Insert(login("queued")),
                false,
                || -> Result<()> { panic!() },
                || Ok(())
            ),
            Ok(LocalMutation::Updated(_))
        ));
    }
    #[test]
    fn account_checkpoint_bootstrap_and_exact_existing_cursor_ancestry() {
        let dir = tempfile::tempdir().unwrap();
        let source_path = dir.path().join("source");
        let peer_path = dir.path().join("peer");
        let new_path = dir.path().join("new");
        let pass = b"synthetic account checkpoint";
        let session = Session::derive(pass, [7; 16]).unwrap();
        let writer = Writer {
            account: [2; 32],
            incarnation: [3; 32],
            writer: [4; 32],
        };
        let recipient = [15; 32];
        let mut source =
            NativeVault::create(&source_path, pass, token().unwrap(), || Ok(())).unwrap();
        source
            .bind_account(writer, || -> Result<()> { panic!() }, || Ok(()))
            .unwrap();
        let LocalMutation::Updated(root) = source
            .change_account(
                token().unwrap(),
                Change::Insert(login("first")),
                false,
                writer,
                |cursor, raw| seal_fixture(&session, writer, cursor, raw),
                || -> Result<()> { panic!() },
                || Ok(()),
                |_| {},
            )
            .unwrap()
        else {
            panic!()
        };
        let first = source.cursor(writer).unwrap();
        let first_body = source.account_checkpoint(&session, writer, &[]).unwrap();
        let mut peer = NativeVault::create(&peer_path, pass, token().unwrap(), || Ok(())).unwrap();
        peer.bind_account(
            Writer {
                writer: recipient,
                ..writer
            },
            || -> Result<()> { panic!() },
            || Ok(()),
        )
        .unwrap();
        assert_eq!(
            peer.accept_account_checkpoint(
                &session,
                writer,
                recipient,
                source.id(),
                first.sequence,
                first.chain,
                GENESIS,
                &first_body,
                || -> Result<()> { panic!() },
                || Ok(())
            )
            .unwrap(),
            1
        );
        assert_eq!(peer.cursor(writer), Some(first));
        assert!(peer.history().identical(source.history()));
        source
            .change_account(
                token().unwrap(),
                Change::Replace(root.item, login("second")),
                false,
                writer,
                |cursor, raw| seal_fixture(&session, writer, cursor, raw),
                || -> Result<()> { panic!() },
                || Ok(()),
                |_| {},
            )
            .unwrap();
        let second = source.cursor(writer).unwrap();
        let no_proof = source.account_checkpoint(&session, writer, &[]).unwrap();
        let before = peer.snapshot();
        assert!(matches!(
            peer.accept_account_checkpoint(
                &session,
                writer,
                recipient,
                source.id(),
                second.sequence,
                second.chain,
                GENESIS,
                &no_proof,
                || -> Result<()> { panic!() },
                || -> Result<()> { panic!("no ancestry write") }
            ),
            Err(Error::Conflict)
        ));
        assert!(Arc::ptr_eq(&before, &peer.snapshot()));
        let proven = source
            .account_checkpoint(
                &session,
                writer,
                &[checkpoint::PeerPrior {
                    recipient,
                    cursor: first,
                }],
            )
            .unwrap();
        assert_eq!(
            peer.accept_account_checkpoint(
                &session,
                writer,
                recipient,
                source.id(),
                second.sequence,
                second.chain,
                GENESIS,
                &proven,
                || -> Result<()> { panic!() },
                || Ok(())
            )
            .unwrap(),
            1
        );
        assert_eq!(peer.cursor(writer), Some(second));
        assert!(peer.history().identical(source.history()));
        let replay = peer.snapshot();
        assert_eq!(
            peer.accept_account_checkpoint(
                &session,
                writer,
                recipient,
                source.id(),
                second.sequence,
                second.chain,
                GENESIS,
                &proven,
                || Ok(()),
                || -> Result<()> { panic!("duplicate checkpoint write") }
            )
            .unwrap(),
            0
        );
        assert!(Arc::ptr_eq(&replay, &peer.snapshot()));
        let mut fresh = NativeVault::create(&new_path, pass, token().unwrap(), || Ok(())).unwrap();
        fresh
            .bind_account(
                Writer {
                    writer: [16; 32],
                    ..writer
                },
                || -> Result<()> { panic!() },
                || Ok(()),
            )
            .unwrap();
        assert_eq!(
            fresh
                .accept_account_checkpoint(
                    &session,
                    writer,
                    [16; 32],
                    source.id(),
                    second.sequence,
                    second.chain,
                    GENESIS,
                    &no_proof,
                    || -> Result<()> { panic!() },
                    || Ok(())
                )
                .unwrap(),
            2
        );
        assert!(fresh.history().identical(source.history()));
        let expected = source.history().clone();
        drop(peer);
        drop(fresh);
        let peer = NativeVault::unlock(
            &peer_path,
            pass,
            None,
            |_, _| -> Result<Incoming> { panic!("checkpoint replay is local") },
            || Ok(()),
        )
        .unwrap();
        assert!(peer.history().identical(&expected));
        assert_eq!(peer.cursor(writer), Some(second));
    }
}
