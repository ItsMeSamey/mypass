//! One-time migration preparation outside the active vault. Raw historical
//! shadow remains immutable after complete coverage, never publishes a
//! provisional synthetic convergence to any peer. A current legacy edit
//! remains usable while the shadow is importing or a peer is unavailable.
//! Actual activation and provider retirement receipts are deliberately
//! separate; neither old nor shadow file may be retired by this module.
use super::*;
use crate::history::operation::migration::Fence;

/// Future actor owns this proof and candidate. It is not a provider offer
/// and does not change the canonical active selector.
pub(crate) struct Candidate {
    history: History,
    identity: Identity,
    coverage: [u8; 32],
    active_digest: [u8; 32],
    activation: checkpoint::Activation,
    active: Arc<Vec<u8>>,
    active_path: PathBuf,
    shadow: Arc<Snapshot>,
    shadow_salt: [u8; 16],
    shadow_epoch: [u8; 32],
    shadow_key_proof: [u8; 32],
    stage_epoch: [u8; 32],
}
impl Candidate {
    /// One directory lock validates both exact predecessor and shadow
    /// current authority. Caller of future actual publication must retain
    /// this guard (and the concrete actor/account guard) through pointer
    /// switch and fsync. No network wait under this guard.
    pub(crate) fn current(&self) -> Result<File> {
        let guard = crate::storage::current(&self.active_path, &self.active)?;
        self.shadow.check_locked(&guard)?;
        Ok(guard)
    }
    /// Recheck under the same already held original writer directory lock.
    /// Exact canonical active bytes still compared by future publication.
    pub(crate) fn check_shadow(&self, dir: &File) -> Result<()> {
        self.shadow.check_locked(dir)
    }
    /// Stage candidate without changing canonical pointer or publishing
    /// any provider head. Password is used only for local session derive,
    /// never stored. Marker belongs to the exact retained raw shadow.
    pub(crate) fn stage<G>(
        self,
        password: &[u8],
        owner: impl FnOnce() -> Result<G>,
    ) -> Result<Prepared> {
        {
            let _guard = self.current()?;
        }
        // Ensure supplied password is exact original current authority
        // before preparing new encrypted state. Legacy original is already
        // authenticated in Candidate but a wrong new password must fail.
        let (legacy_session, plain) = Session::open(password, &self.active)?;
        let legacy = super::super::Document::decode(&plain, Some(self.identity.vault))?;
        if legacy.created_by != self.identity.created_by
            || legacy.migrated_by != self.identity.migrated_by
        {
            return Err(Error::Authentication);
        }
        drop(legacy);
        drop(plain);
        // Preserve exact old local password-derived key/salt for pending
        // encrypted browser deposits and import retry artifacts. Native
        // AEAD/MAC derive distinct operation domains + unique epochs.
        if legacy_session.checkpoint_salt() != self.shadow_salt {
            return Err(Error::Authentication);
        }
        let session = legacy_session;
        JournalAuth::new(&session, self.identity.vault, self.shadow_epoch)?.verify(
            b"MyPass private shadow candidate session v1\0",
            &self.shadow_key_proof,
        )?;
        let stage = generation::activation::Stage::prepare(
            &self.active_path,
            &session,
            self.stage_epoch,
            self.identity,
            &self.history,
            self.activation,
            self.active.clone(),
            owner,
            self.shadow.clone(),
        )?;
        let Candidate {
            active_path,
            identity,
            activation,
            ..
        } = self;
        Ok(Prepared {
            stage,
            session: Some(session),
            active_path,
            identity,
            activation_account: activation.account,
        })
    }
}
/// Future actor owns staged candidate until final local writer fence.
/// No user password fsync or provider publication before canonical switch.
pub(crate) struct Prepared {
    stage: generation::activation::Stage,
    session: Option<Session>,
    active_path: PathBuf,
    identity: Identity,
    // Exact authenticated frozen scope carried from the candidate marker.
    // Reopen may not perform repair under a different account binding.
    activation_account: [u8;32],
}
impl Prepared {
    pub(crate) fn activate<G, L>(
        &mut self,
        owner: impl FnOnce() -> Result<G>,
        live: impl FnOnce() -> Result<L>,
    ) -> Result<NativeVault> {
        if self.session.is_none() {
            return Err(Error::Uncertain);
        }
        let (pointer, raw, paths) = self.stage.activate(owner)?;
        let session = self.session.take().ok_or(Error::Uncertain)?;
        NativeVault::open_parts(
            &self.active_path,
            session,
            pointer,
            &raw,
            &paths,
            Some(self.activation_account),
            |_, _| Err(Error::Authentication),
            live,
        )
        .map_err(|_| Error::Uncertain)
    }
    /// Exact unexposed stale candidate reclaim while original app remains
    /// current. Never remove old encrypted archive/actual shadow or a
    /// candidate whose selector was attempted (even uncertain).
    pub(crate) fn discard_unpublished<G>(
        self,
        latest: &Engine,
        owner: impl FnOnce() -> Result<G>,
    ) -> Result<()> {
        if latest.document.vault != self.identity.vault
            || latest.document.created_by != self.identity.created_by
            || latest.document.migrated_by != self.identity.migrated_by
        {
            return Err(Error::Authentication);
        }
        // Exact latest semantic superset of the prior authenticated old
        // vault, not merely same vault ID or a larger revision count.
        // Raw shadow remains exact; any unexposed deterministic convergence
        // can be regenerated from the same raw history plus latest.
        let plain = latest.session.decrypt(self.stage.previous_bytes()?)?;
        let previous = super::super::Document::decode(&plain, Some(self.identity.vault))?;
        if previous.created_by != self.identity.created_by
            || previous.migrated_by != self.identity.migrated_by
            || !latest.history().contains_snapshot(&previous.history)
        {
            return Err(Error::Conflict);
        }
        self.stage.discard_unpublished(&latest.snapshot(), owner)
    }
}
/// Pure app-native proof of exact durable migrated union in an immutable
/// encrypted candidate checkpoint. Does NOT authorize provider deletion
/// or claim any provider current head. Future actual shared typed final
/// receipt must bind exact current published own catalog and this exact
/// opaque checkpoint child digest/len/through/chain + required roster.
pub(crate) struct VerifiedUnion {
    activation: checkpoint::Activation,
    writer: crate::history::operation::progress::Writer,
    digest: [u8; 32],
    len: u64,
    cursor: Option<crate::history::operation::progress::Cursor>,
    canonical: PathBuf,
    active: Arc<Snapshot>,
    shadow: Arc<Snapshot>,
    archive: generation::activation::RetainedArchive,
}
impl VerifiedUnion {
    pub(crate) fn descriptor(
        &self,
    ) -> (
        checkpoint::Activation,
        crate::history::operation::progress::Writer,
        [u8; 32],
        u64,
        Option<crate::history::operation::progress::Cursor>,
    ) {
        (
            self.activation,
            self.writer,
            self.digest,
            self.len,
            self.cursor,
        )
    }
    /// Current exact native local state and retained raw shadow/old archive
    /// under one directory lock. Actual actor/session/current provider
    /// authority separate. Re-run proof with SAME already-sealed checkpoint
    /// after new app edit; no new full snapshot/wire copy required.
    pub(crate) fn current(&self, engine: &NativeVault) -> Result<File> {
        if engine.path != self.canonical
            || !Arc::ptr_eq(&self.active, &engine.snapshot())
            || engine.activation != Some(self.activation)
        {
            return Err(Error::Conflict);
        }
        let guard = self.active.current(&self.canonical)?;
        self.shadow.check_locked(&guard)?;
        self.archive.current()?;
        Ok(guard)
    }
}
fn shadow_path(canonical: &Path) -> Result<PathBuf> {
    let mut name = canonical.file_name().ok_or(Error::Invalid)?.to_os_string();
    name.push(".migration-shadow");
    Ok(canonical.with_file_name(name))
}
impl NativeVault {
    pub(crate) fn stage_legacy_shadow<G>(
        canonical: &Path,
        legacy: &Engine,
        password: &[u8],
        owner: impl FnOnce() -> Result<G>,
    ) -> Result<Self> {
        // Validate current old authority, not raw/untrusted path or password.
        // Release directory lock before independent shadow initialization.
        legacy.verify_local_password(canonical, password)?;
        // Exactly one app-private shadow slot. A restart never creates
        // another speculative directory/generation merely for retry.
        let shadow = shadow_path(canonical)?;
        let identity = Identity {
            vault: legacy.document.vault,
            created_by: legacy.document.created_by,
            migrated_by: legacy.document.migrated_by,
        };
        match std::fs::symlink_metadata(&shadow) {
            Ok(_) => {
                let staged = Self::unlock(
                    &shadow,
                    password,
                    Some(identity.vault),
                    |_, _| Err(Error::Authentication),
                    owner,
                )?;
                if staged.identity != identity
                    || staged.session.checkpoint_salt() != legacy.session.checkpoint_salt()
                    || !staged.frontier.is_empty()
                    || staged.activation.is_some()
                {
                    return Err(Error::Authentication);
                }
                return Ok(staged);
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(Error::Io),
        }
        // Same local vault/key continuity; native separate AEAD and
        // journal domains plus unique shadow epoch prevent key/nonce reuse.
        let session = Session::derive(password, legacy.session.checkpoint_salt())?;
        // The same active file remains authoritative, never replaced. If
        // it advances while historical work is underway final candidate
        // includes exact latest authenticated app-local history.
        Self::initial(
            &shadow,
            session,
            identity,
            &legacy.document.history,
            Previous::Fresh,
            owner,
        )
    }

    /// MyPass alone verifies retained archive+raw frozen shadow and exact
    /// complete deterministic activated union against current native app
    /// and actual encrypted source account checkpoint. No body is sent,
    /// no old provider/local file removed, no password persisted.
    pub(crate) fn prove_legacy_successor<G>(
        &self,
        password: &[u8],
        account_session: &Session,
        writer: crate::history::operation::progress::Writer,
        required: &[Fence],
        coverage: [u8; 32],
        checkpoint_body: &[u8],
        owner: impl Fn() -> Result<G>,
    ) -> Result<VerifiedUnion> {
        let marker = self.activation.ok_or(Error::Authentication)?;
        if writer.account != marker.account
            || writer.incarnation != marker.incarnation
            || writer.writer != marker.writer
            || coverage != marker.coverage
        {
            return Err(Error::Authentication);
        }
        {
            let _guard = self.current()?;
            let _owner = owner()?;
        }
        let shadow = NativeVault::unlock(
            &shadow_path(&self.path)?,
            password,
            Some(self.identity.vault),
            |_, _| Err(Error::Authentication),
            || owner(),
        )?;
        if shadow.identity != self.identity
            || shadow.activation.is_some()
            || !shadow.frontier.is_empty()
        {
            return Err(Error::Authentication);
        }
        shadow.legacy_progress.verify_complete(required, coverage)?;
        if shadow.legacy_progress.completed_frozen_scope()?
            != (marker.account, marker.incarnation, marker.writer, coverage)
        {
            return Err(Error::Authentication);
        }
        let raw = shadow.snapshot();
        let tail = raw.tail();
        if raw.pointer_digest() != marker.shadow_pointer
            || tail.chain != marker.shadow_chain
            || tail.next != marker.shadow_next
            || tail.offset != marker.shadow_offset
        {
            return Err(Error::Authentication);
        }
        let (archive, bytes) =
            generation::activation::RetainedArchive::open(&self.path, marker.active_digest)?;
        let (_old_session, plain) = Session::open(password, &bytes)?;
        let old = super::super::Document::decode(&plain, Some(self.identity.vault))?;
        if old.created_by != self.identity.created_by
            || old.migrated_by != self.identity.migrated_by
        {
            return Err(Error::Authentication);
        }
        let reserved = [
            self.identity.created_by,
            self.identity.migrated_by.unwrap_or([0; 16]),
        ];
        let mut expected = IndexedHistory::new(shadow.history().clone())?;
        expected.merge_legacy_raw(&old.history, &reserved, |_| Ok(()))?;
        expected.converge_legacy_once(&reserved, |_| Ok(()))?;
        let (actual, checkpoint, cursor, _) =
            checkpoint::open_account_owned(account_session, writer, checkpoint_body)?;
        if actual != self.identity
            || !checkpoint.history().contains_snapshot(expected.history())
            || !self.history().contains_snapshot(checkpoint.history())
        {
            return Err(Error::Authentication);
        }
        let result = VerifiedUnion {
            activation: marker,
            writer,
            digest: sha2::Sha256::digest(checkpoint_body).into(),
            len: checkpoint_body.len() as u64,
            cursor,
            canonical: self.path.clone(),
            active: self.snapshot(),
            shadow: raw,
            archive,
        };
        let _guard = result.current(self)?;
        let _owner = owner()?;
        Ok(result)
    }

    /// Actual persisted immutable source checkpoint. Verify its exact
    /// app-owned private descriptor and current snapshot before producing
    /// the local-only union proof for future actual provider final receipt.
    pub(crate) fn prove_durable_legacy_successor<G>(
        &self,
        password: &[u8],
        session: &Session,
        checkpoint: &DurableAccountCheckpoint,
        required: &[Fence],
        coverage: [u8; 32],
        owner: impl Fn() -> Result<G>,
    ) -> Result<VerifiedUnion> {
        let (writer, cursor, member) = checkpoint.descriptor();
        let scope = crate::storage::journal::locked_catalog::Scope {
            account: writer.account,
            incarnation: writer.incarnation,
            writer: writer.writer,
        };
        let body = {
            let dir = self.current()?;
            let _owner = owner()?;
            checkpoint
                .source()
                .read_locked(&self.path, scope, member, &dir)?
        };
        let proof = self
            .prove_legacy_successor(password, session, writer, required, coverage, &body, owner)?;
        let (_, actual, digest, len, through) = proof.descriptor();
        if actual != writer || digest != member.digest || len != member.len || through != cursor {
            return Err(Error::Authentication);
        }
        Ok(proof)
    }

    /// Actual app restart may have lost a prepublication Prepared handle
    /// while original legacy was edited. Authenticate fixed locator under
    /// shadow session; original archive and latest exact semantic superset
    /// permit reclamation of only that unreachable candidate.
    pub(crate) fn recover_stale_ready<G>(
        &self,
        canonical: &Path,
        latest: &Engine,
        owner: impl FnOnce() -> Result<G>,
    ) -> Result<bool> {
        if self.path != shadow_path(canonical)?
            || self.identity.vault != latest.document.vault
            || self.identity.created_by != latest.document.created_by
            || self.identity.migrated_by != latest.document.migrated_by
            || self.activation.is_some()
            || !self.migration_pending()
        {
            return Err(Error::Authentication);
        }
        let current = latest.snapshot();
        let frozen = self.legacy_progress.completed_frozen_scope()?;
        generation::activation::recover_stale_ready(
            canonical,
            &self.session,
            self.identity,
            &current,
            self.snapshot(),
            frozen,
            |old| {
                let plain = latest.session.decrypt(old)?;
                let previous = super::super::Document::decode(&plain, Some(self.identity.vault))?;
                if previous.created_by != self.identity.created_by
                    || previous.migrated_by != self.identity.migrated_by
                    || !latest.history().contains_snapshot(&previous.history)
                {
                    return Err(Error::Conflict);
                }
                let reserved = [
                    self.identity.created_by,
                    self.identity.migrated_by.unwrap_or([0; 16]),
                ];
                let mut expected = IndexedHistory::new(self.history().clone())?;
                expected.merge_legacy_raw(&previous.history, &reserved, |_| Ok(()))?;
                expected.converge_legacy_once(&reserved, |_| Ok(()))?;
                Ok(expected.history().clone())
            },
            owner,
        )
    }

    /// No mutation to raw shadow; exact one-shot convergence on disposable
    /// app-owned candidate. If active changed before final writer fence,
    /// repeat from SAME raw shadow and latest authenticated active history.
    /// No candidate is made visible to provider before selector activation.
    pub(crate) fn prepare_shadow_candidate(
        &self,
        canonical: &Path,
        latest: &Engine,
        required: &[Fence],
        coverage: [u8; 32],
    ) -> Result<Candidate> {
        if self.path != shadow_path(canonical)?
            || self.identity.vault != latest.document.vault
            || self.identity.created_by != latest.document.created_by
            || self.identity.migrated_by != latest.document.migrated_by
            || !self.frontier.is_empty()
        {
            return Err(Error::Authentication);
        }
        self.legacy_progress.verify_complete(required, coverage)?;
        let active = latest.snapshot();
        let shadow = self.snapshot();
        {
            let guard = crate::storage::current(canonical, &active)?;
            shadow.check_locked(&guard)?;
        }
        let mut history = IndexedHistory::new(self.history().clone())?;
        let reserved = [
            self.identity.created_by,
            self.identity.migrated_by.unwrap_or([0; 16]),
        ];
        history.merge_legacy_raw(latest.history(), &reserved, |_| Ok(()))?;
        history.converge_legacy_once(&reserved, |_| Ok(()))?;
        let active_digest = sha2::Sha256::digest(active.as_slice()).into();
        let tail = shadow.tail();
        let (account, incarnation, writer, actual_coverage) =
            self.legacy_progress.completed_frozen_scope()?;
        if actual_coverage != coverage {
            return Err(Error::Authentication);
        }
        let activation = checkpoint::Activation {
            account,
            incarnation,
            writer,
            coverage,
            active_digest,
            shadow_pointer: shadow.pointer_digest(),
            shadow_chain: tail.chain,
            shadow_next: tail.next,
            shadow_offset: tail.offset,
        };
        let mut identity_bytes = Vec::with_capacity(240);
        identity_bytes.extend_from_slice(b"MyPass migration candidate epoch v1\0");
        identity_bytes.extend_from_slice(&activation.encode()?);
        let stage_epoch = self.auth.sign(&identity_bytes);
        if stage_epoch == [0; 32] || stage_epoch == self.epoch {
            return Err(Error::Authentication);
        }
        let result = Candidate {
            history: history.history().clone(),
            identity: self.identity,
            coverage,
            active_digest,
            activation,
            active,
            active_path: canonical.into(),
            shadow,
            shadow_salt: self.session.checkpoint_salt(),
            shadow_epoch: self.epoch,
            shadow_key_proof: self
                .auth
                .sign(b"MyPass private shadow candidate session v1\0"),
            stage_epoch,
        };
        // Exact current pair after potentially expensive merge/convergence.
        // Any concurrent canonical advancement simply invalidates this
        // candidate; old app and raw shadow remain untouched.
        let _guard = result.current()?;
        Ok(result)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::history::operation::migration::{Page, Source};
    use crate::{history::Change, Item};
    fn note(body: &str) -> Item {
        Item::SecureNote {
            title: "synthetic".into(),
            body: body.into(),
        }
    }
    #[test]
    fn shadow_keeps_active_writable_rebases_and_refuses_stale_candidate() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault");
        let password = b"synthetic shadow migration";
        let mut active = Engine::create(&path, password, token().unwrap(), || Ok(())).unwrap();
        let salt = active.session.checkpoint_salt();
        #[cfg(target_os = "linux")]
        let import = active.import_key();
        use ml_kem::KeyExport;
        let deposit = active
            .session
            .deposit_key(active.id())
            .encapsulation_key()
            .to_bytes();
        let root = active
            .change(
                &path,
                token().unwrap(),
                Change::Insert(note("base")),
                || Ok(()),
            )
            .unwrap();
        let mut shadow =
            NativeVault::stage_legacy_shadow(&path, &active, password, || Ok(())).unwrap();
        let old = active.snapshot();
        let mut remote = active.history().clone();
        remote
            .apply(token().unwrap(), Change::Replace(root.item, note("remote")))
            .unwrap();
        let fence = Fence {
            source: Source {
                account: [1; 32],
                incarnation: [2; 32],
                replica: [3; 32],
                core: [4; 32],
                generation: [5; 32],
            },
            upper_exclusive: 1,
            genesis: [6; 32],
            expected_chain: [7; 32],
            canonical_digest: [8; 32],
        };
        let coverage = [9; 32];
        shadow
            .begin_legacy(
                &[fence],
                coverage,
                [15; 32],
                || -> Result<()> { panic!() },
                || Ok(()),
            )
            .unwrap();
        assert!(matches!(
            shadow.prepare_shadow_candidate(&path, &active, &[fence], coverage),
            Err(Error::Missing)
        ));
        let shadow_path = shadow.path.clone();
        drop(shadow);
        let mut shadow =
            NativeVault::stage_legacy_shadow(&path, &active, password, || Ok(())).unwrap();
        assert_eq!(shadow.path, shadow_path);
        assert!(shadow.migration_pending());
        assert_eq!(shadow.history().count(), active.history().count());
        let first = active
            .change(
                &path,
                token().unwrap(),
                Change::Replace(root.item, note("local")),
                || Ok(()),
            )
            .unwrap();
        assert_ne!(&*old, &*active.snapshot());
        shadow
            .accept_legacy_page(
                Page {
                    fence,
                    index: 0,
                    row_digest: [10; 32],
                    previous_chain: [6; 32],
                    next_chain: [7; 32],
                    durable_receipt: [11; 32],
                    present: true,
                },
                Some(&remote),
                || -> Result<()> { panic!() },
                || Ok(()),
            )
            .unwrap();
        drop(shadow);
        let shadow = NativeVault::stage_legacy_shadow(&path, &active, password, || Ok(())).unwrap();
        assert_eq!(shadow.path, shadow_path);
        assert!(shadow.migration_pending());
        let raw = shadow.snapshot();
        let candidate = shadow
            .prepare_shadow_candidate(&path, &active, &[fence], coverage)
            .unwrap();
        let mut expected = shadow.history().clone();
        expected.merge(active.history()).unwrap();
        expected.converge().unwrap();
        assert!(candidate.history.identical(&expected));
        assert!(Arc::ptr_eq(&raw, &shadow.snapshot()));
        let guard = candidate.current().unwrap();
        candidate.check_shadow(&guard).unwrap();
        drop(guard);
        let old_marker = candidate.activation;
        let staged = candidate.stage(password, || Ok(())).unwrap();
        let prepared_paths = staged.stage.fixture_paths();
        let predecessor_body = std::fs::read(&prepared_paths[0]).unwrap();
        let locator = path.with_file_name("vault.migration-ready");
        let ready = std::fs::read(&locator).unwrap();
        assert_eq!(ready[40], 0);
        drop(staged);
        // Synthetic process restart: same exact raw shadow/frozen set and
        // still-current active snapshot reuses same deterministic staged
        // generation, exact ciphertext checkpoint and locator.
        let candidate = shadow
            .prepare_shadow_candidate(&path, &active, &[fence], coverage)
            .unwrap();
        let mut staged = candidate.stage(password, || Ok(())).unwrap();
        assert_eq!(staged.stage.fixture_paths(), prepared_paths);
        assert_eq!(std::fs::read(&prepared_paths[0]).unwrap(), predecessor_body);
        assert_eq!(std::fs::read(&locator).unwrap(), ready);
        let another = active
            .change(
                &path,
                token().unwrap(),
                Change::Replace(first.item, note("later local")),
                || Ok(()),
            )
            .unwrap();
        assert!(matches!(
            staged.activate(
                || -> Result<()> { panic!("stale final fence") },
                || -> Result<()> { panic!("stale reopen") }
            ),
            Err(Error::Conflict)
        ));
        let obsolete = staged.stage.fixture_paths();
        assert!(obsolete.iter().all(|p| p.is_file()));
        let archive = generation::legacy_archive_path(&path, old_marker.active_digest).unwrap();
        assert!(archive.is_file());
        staged.discard_unpublished(&active, || Ok(())).unwrap();
        assert!(obsolete.iter().all(|p| !p.exists()));
        assert!(!locator.exists());
        assert!(archive.is_file());
        assert!(shadow.current().is_ok());
        assert_eq!(std::fs::read(&path).unwrap(), *active.snapshot());
        let next = shadow
            .prepare_shadow_candidate(&path, &active, &[fence], coverage)
            .unwrap();
        assert_ne!(next.active_digest, old_marker.active_digest);
        assert_eq!(next.activation.shadow_pointer, old_marker.shadow_pointer);
        assert_eq!(next.activation.shadow_chain, old_marker.shadow_chain);
        assert_eq!(next.activation.coverage, coverage);
        assert_eq!(next.activation.active_digest, next.active_digest);
        let mut expected = shadow.history().clone();
        expected.merge(active.history()).unwrap();
        expected.converge().unwrap();
        assert!(next.history.identical(&expected));
        assert!(next.history.receipt(another.request).is_some());
        assert!(shadow.migration_pending());
        assert!(Arc::ptr_eq(&raw, &shadow.snapshot()));
        // Original canonical active path is still opened by ordinary Engine.
        let reopened = Engine::unlock(&path, password, Some(active.id())).unwrap();
        assert!(active.history().identical(reopened.history()));
        let marker = next.activation;
        let expected = next.history.clone();
        let old = active.snapshot();
        let mut stage = next.stage(password, || Ok(())).unwrap();
        let actual_paths = stage.stage.fixture_paths();
        let mut native = stage.activate(|| Ok(()), || Ok(())).unwrap();
        assert_eq!(std::fs::read(&locator).unwrap()[40], 1);
        assert_eq!(
            stage.discard_unpublished(&active, || -> Result<()> { panic!("activated deletion") }),
            Err(Error::Uncertain)
        );
        assert!(actual_paths.iter().all(|p| p.is_file()));
        assert!(native.history().identical(&expected));
        assert_eq!(native.activation(), Some(marker));
        assert_eq!(native.binding(), Some(crate::history::operation::progress::Writer {
            account: marker.account, incarnation: marker.incarnation, writer: marker.writer,
        }));
        assert_eq!(native.session.checkpoint_salt(), salt);
        #[cfg(target_os = "linux")]
        assert_eq!(*native.import_key(), *import);
        assert_eq!(
            native
                .session
                .deposit_key(native.id())
                .encapsulation_key()
                .to_bytes(),
            deposit
        );
        let archive = generation::legacy_archive_path(&path, marker.active_digest).unwrap();
        assert_eq!(std::fs::read(&archive).unwrap(), *old);
        assert!(shadow.migration_pending());
        assert!(shadow.current().is_ok());
        assert!(matches!(
            Engine::unlock(&path, password, Some(active.id())),
            Err(Error::Authentication)
        ));
        // Initial exact app-native encrypted account checkpoint; no actual
        // provider head or retirement authority in this fixture.
        let account_session = Session::derive(b"synthetic account union", [14; 16]).unwrap();
        let writer = crate::history::operation::progress::Writer {
            account: marker.account,
            incarnation: marker.incarnation,
            writer: [15; 32],
        };
        let durable = native
            .persist_account_checkpoint(&account_session, writer, &[], |_| Ok(()))
            .unwrap();
        let (_, _, member) = durable.descriptor();
        let scope = crate::storage::journal::locked_catalog::Scope {
            account: writer.account,
            incarnation: writer.incarnation,
            writer: writer.writer,
        };
        let checkpoint_body = {
            let dir = native.current().unwrap();
            durable
                .source()
                .read_locked(&path, scope, member, &dir)
                .unwrap()
        };
        let proof = native
            .prove_durable_legacy_successor(
                password,
                &account_session,
                &durable,
                &[fence],
                coverage,
                || Ok(()),
            )
            .unwrap();
        let descriptor = proof.descriptor();
        assert_eq!(descriptor.0, marker);
        assert!(proof.current(&native).is_ok());
        // Ordinary new local edits remain possible even before any
        // provider ACK. App owns all data, old copies remain retained.
        assert_eq!(native.binding(), Some(writer));
        assert!(matches!(
            native.change_local(
                token().unwrap(),
                Change::Insert(note("wrong local fallback")),
                false,
                || -> Result<()> { panic!() },
                || -> Result<()> { panic!() }
            ),
            Err(Error::Unavailable)
        ));
        assert!(matches!(
            native.change_account(
                token().unwrap(),
                Change::Insert(note("after activation")),
                false,
                writer,
                |prior, payload| super::super::tests::seal_fixture(
                    &account_session,
                    writer,
                    prior,
                    payload
                ),
                || -> Result<()> { panic!() },
                || Ok(()),
                |_| {}
            ),
            Ok(LocalMutation::Updated(_))
        ));
        assert!(matches!(proof.current(&native), Err(Error::Conflict)));
        let later = native
            .prove_durable_legacy_successor(
                password,
                &account_session,
                &durable,
                &[fence],
                coverage,
                || Ok(()),
            )
            .unwrap();
        assert_eq!(later.descriptor(), descriptor);
        let mut damaged = checkpoint_body.clone();
        let n = damaged.len();
        damaged[n - 1] ^= 1;
        assert!(native
            .prove_legacy_successor(
                password,
                &account_session,
                writer,
                &[fence],
                coverage,
                &damaged,
                || Ok(())
            )
            .is_err());
        assert!(archive.is_file());
        assert!(shadow.current().is_ok());
        let latest = native.history().clone();
        drop(native);
        let native = NativeVault::unlock(
            &path,
            password,
            Some(active.id()),
            |desc, bytes| super::super::tests::open_fixture(&account_session, desc, bytes),
            || Ok(()),
        )
        .unwrap();
        assert_eq!(native.binding(), Some(writer));
        assert!(native.history().identical(&latest));
        assert_eq!(native.activation(), Some(marker));
    }
    #[test]
    fn restart_recovers_stale_prepared_locator_and_partial_stage_without_extra_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault");
        let password = b"synthetic stale locator";
        let mut active = Engine::create(&path, password, token().unwrap(), || Ok(())).unwrap();
        active
            .change(&path, token().unwrap(), Change::Insert(note("old")), || {
                Ok(())
            })
            .unwrap();
        let mut shadow =
            NativeVault::stage_legacy_shadow(&path, &active, password, || Ok(())).unwrap();
        let fence = Fence {
            source: Source {
                account: [1; 32],
                incarnation: [2; 32],
                replica: [3; 32],
                core: [4; 32],
                generation: [5; 32],
            },
            upper_exclusive: 0,
            genesis: [6; 32],
            expected_chain: [6; 32],
            canonical_digest: [8; 32],
        };
        let coverage = [9; 32];
        shadow
            .begin_legacy(
                &[fence],
                coverage,
                [15; 32],
                || -> Result<()> { panic!() },
                || Ok(()),
            )
            .unwrap();
        let candidate = shadow
            .prepare_shadow_candidate(&path, &active, &[fence], coverage)
            .unwrap();
        let marker = candidate.activation;
        let prepared = candidate.stage(password, || Ok(())).unwrap();
        let files = prepared.stage.fixture_paths();
        drop(prepared);
        drop(shadow);
        // Same shadow after process restart; active legacy still writable.
        let shadow = NativeVault::stage_legacy_shadow(&path, &active, password, || Ok(())).unwrap();
        assert!(!shadow
            .recover_stale_ready(&path, &active, || -> Result<()> {
                panic!("same current should resume")
            })
            .unwrap());
        active
            .change(
                &path,
                token().unwrap(),
                Change::Insert(note("late current")),
                || Ok(()),
            )
            .unwrap();
        let stale = shadow
            .prepare_shadow_candidate(&path, &active, &[fence], coverage)
            .unwrap();
        assert!(matches!(
            stale.stage(password, || -> Result<()> {
                panic!("previous locator not reclaimed")
            }),
            Err(Error::Conflict)
        ));
        // Synthetic crash/partial earlier staging: missing empty journal is
        // allowed, exact checkpoint/anchor and private archive are proven.
        std::fs::remove_file(&files[1]).unwrap();
        assert!(shadow
            .recover_stale_ready(&path, &active, || Ok(()))
            .unwrap());
        assert!(files.iter().all(|p| !p.exists()));
        assert!(!path.with_file_name("vault.migration-ready").exists());
        assert!(generation::legacy_archive_path(&path, marker.active_digest)
            .unwrap()
            .is_file());
        assert!(shadow.current().is_ok());
        let next = shadow
            .prepare_shadow_candidate(&path, &active, &[fence], coverage)
            .unwrap();
        let mut prepared = next.stage(password, || Ok(())).unwrap();
        let native = prepared.activate(|| Ok(()), || Ok(())).unwrap();
        assert_eq!(native.history().count(), 2);
    }
    #[test]
    fn unexposed_reclaim_keeps_candidate_if_latest_legacy_is_not_exact_superset() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault");
        let password = b"synthetic reclaim regression";
        let mut active = Engine::create(&path, password, token().unwrap(), || Ok(())).unwrap();
        let earlier = active.snapshot();
        active
            .change(
                &path,
                token().unwrap(),
                Change::Insert(note("unique local")),
                || Ok(()),
            )
            .unwrap();
        let mut shadow =
            NativeVault::stage_legacy_shadow(&path, &active, password, || Ok(())).unwrap();
        let fence = Fence {
            source: Source {
                account: [1; 32],
                incarnation: [2; 32],
                replica: [3; 32],
                core: [4; 32],
                generation: [5; 32],
            },
            upper_exclusive: 0,
            genesis: [6; 32],
            expected_chain: [6; 32],
            canonical_digest: [8; 32],
        };
        shadow
            .begin_legacy(
                &[fence],
                [9; 32],
                [15; 32],
                || -> Result<()> { panic!() },
                || Ok(()),
            )
            .unwrap();
        let candidate = shadow
            .prepare_shadow_candidate(&path, &active, &[fence], [9; 32])
            .unwrap();
        let stage = candidate.stage(password, || Ok(())).unwrap();
        let actual_paths = stage.stage.fixture_paths();
        // Synthetic same-vault complete older ciphertext with fewer exact
        // revisions. This is not a supported product rollback operation.
        crate::storage::write(&path, Some(&active.snapshot()), &earlier).unwrap();
        let older = Engine::unlock(&path, password, Some(active.id())).unwrap();
        assert_eq!(
            stage.discard_unpublished(&older, || -> Result<()> { panic!("non-superset deletion") }),
            Err(Error::Conflict)
        );
        assert!(actual_paths.iter().all(|p| p.is_file()));
        assert!(shadow.current().is_ok());
    }
    #[test]
    fn selector_sync_uncertainty_retains_raw_shadow_and_exact_old_archive() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault");
        let password = b"synthetic uncertain shadow";
        let mut active = Engine::create(&path, password, token().unwrap(), || Ok(())).unwrap();
        let receipt = active
            .change(&path, token().unwrap(), Change::Insert(note("old")), || {
                Ok(())
            })
            .unwrap();
        let mut shadow =
            NativeVault::stage_legacy_shadow(&path, &active, password, || Ok(())).unwrap();
        let fence = Fence {
            source: Source {
                account: [1; 32],
                incarnation: [2; 32],
                replica: [3; 32],
                core: [4; 32],
                generation: [5; 32],
            },
            upper_exclusive: 0,
            genesis: [6; 32],
            expected_chain: [6; 32],
            canonical_digest: [8; 32],
        };
        let coverage = [9; 32];
        shadow
            .begin_legacy(
                &[fence],
                coverage,
                [15; 32],
                || -> Result<()> { panic!() },
                || Ok(()),
            )
            .unwrap();
        let candidate = shadow
            .prepare_shadow_candidate(&path, &active, &[fence], coverage)
            .unwrap();
        let marker = candidate.activation;
        let expected = candidate.history.clone();
        let old = active.snapshot();
        let mut staged = candidate.stage(password, || Ok(())).unwrap();
        crate::storage::fail_next_directory_sync(path.clone());
        assert!(matches!(
            staged.activate(
                || Ok(()),
                || -> Result<()> { panic!("uncertain return disclosure") }
            ),
            Err(Error::Uncertain)
        ));
        let actual_paths = staged.stage.fixture_paths();
        assert_eq!(
            std::fs::read(path.with_file_name("vault.migration-ready")).unwrap()[40],
            1
        );
        assert_eq!(
            shadow.recover_stale_ready(&path, &active, || -> Result<()> {
                panic!("attempted recovery")
            }),
            Err(Error::Uncertain)
        );
        assert_eq!(
            staged.discard_unpublished(&active, || -> Result<()> { panic!("uncertain deletion") }),
            Err(Error::Uncertain)
        );
        assert!(actual_paths.iter().all(|p| p.is_file()));
        assert_eq!(
            std::fs::read(generation::legacy_archive_path(&path, marker.active_digest).unwrap())
                .unwrap(),
            *old
        );
        assert!(shadow.current().is_ok());
        assert!(shadow.migration_pending());
        let native = NativeVault::unlock(
            &path,
            password,
            Some(active.id()),
            |_, _| -> Result<Incoming> { panic!() },
            || Ok(()),
        )
        .unwrap();
        assert_eq!(native.activation(), Some(marker));
        assert!(native.history().identical(&expected));
        assert!(native.history().receipt(receipt.request).is_some());
    }
}
