//! Private staged native command dispatch. Existing Worker uses Whole and
//! is deliberately not switched: actual typed account transport, shadow
//! activation and current platform consumers require qualification.
//! No native mutation may call old KV/whole-vault sync fallback.
use super::*;
use crate::engine::{
    operation::{CommittedOffer, HiddenMutation, NativeVault, PortableMutation, SealedOrigin},
    VaultRead,
};
use crate::history::operation::{
    indexed::LocalMutation,
    progress::{Cursor, Writer},
};

/// Implemented only by future reviewed app-local account/session actor,
/// never an IPC caller. current owns exact authenticated APP-LOCAL binding
/// and actor generation through native durable append, independent of
/// daemon/network availability. NativeVault also checks its own binding.
/// Actual provider scope/roster/epoch/current head is checked ONLY for
/// later offer/serve/receipt; never a network wait inside journal lock.
/// Seal is pure app AEAD; committed records deferred local offer/reindex.
pub(crate) trait NativeAccount {
    type Guard<'a>
    where
        Self: 'a;
    fn writer(&self) -> Result<Writer>;
    fn current(&self, expected: Writer) -> Result<Self::Guard<'_>>;
    fn seal(&self, expected: Writer, prior: Option<Cursor>, payload: &[u8])
        -> Result<SealedOrigin>;
    fn committed(&self, offer: CommittedOffer);
    /// Exact app-local reviewed import capability and durable binding,
    /// not a remote network check or old full snapshot size admission.
    /// Native indexed operation validates exact affected rows.
    fn admit_import(&self, expected: Writer, engine: &NativeVault, plan: &Plan) -> Result<()>;
}
#[derive(Default)]
pub(crate) struct Commands {
    edit_grant: Option<crate::portable_edit::Grant>,
}
type Reply = (Secret, Option<Id>, Option<crate::totp::Window>);
fn stale_item<T>(engine: &NativeVault, path: &Path) -> Result<T> {
    let _guard = engine.current_proof().current(path)?;
    Err(Error::StaleItem)
}
fn mutation_reply(result: LocalMutation) -> Secret {
    match result {
        LocalMutation::Unchanged(_) => wire::receipt(None),
        LocalMutation::Updated(receipt) | LocalMutation::Replayed(receipt) => {
            wire::receipt(Some(receipt))
        }
    }
}
impl Commands {
    pub(crate) fn execute<A: NativeAccount>(
        &mut self,
        engine: &mut NativeVault,
        path: &Path,
        account: Option<&A>,
        r: Request,
        fence: impl FnOnce() -> Result<()>,
        actor_live: impl Fn() -> bool,
    ) -> Result<Reply> {
        if !matches!(
            &r.op,
            Op::PortableEditCommit(..) | Op::PortableEditBatch(..)
        ) {
            self.edit_grant = None;
        }
        // Local reads must remain usable while any account transport is
        // offline. Lazily capture one exact app-local writer ONLY for a
        // mutation/offer; all its seal/admission/current fences use that
        // same identity. No read-only operation asks the provider.
        let writer = std::cell::OnceCell::new();
        let expected = || -> Result<Writer> {
            if let Some(current) = writer.get() {
                return Ok(*current);
            }
            let current = account.ok_or(Error::Authentication)?.writer()?;
            writer.set(current).map_err(|_| Error::Conflict)?;
            Ok(current)
        };
        let live = || -> Result<()> {
            let _guard = account.map(|a| a.current(expected()?)).transpose()?;
            if actor_live() {
                Ok(())
            } else {
                Err(Error::Canceled)
            }
        };
        let owner = || {
            let guard = account.map(|a| a.current(expected()?)).transpose()?;
            fence()?;
            Ok(guard)
        };
        macro_rules! change {
            ($id:expr,$change:expr,$typed:expr) => {
                if let Some(a) = account {
                    engine.change_account(
                        $id,
                        $change,
                        $typed,
                        expected()?,
                        |prior, payload| a.seal(expected()?, prior, payload),
                        live,
                        owner,
                        |offer| a.committed(offer),
                    )
                } else {
                    engine.change_local($id, $change, $typed, live, owner)
                }
            };
        }
        macro_rules! portable {
            ($id:expr,$item:expr,$mutation:expr) => {
                if let Some(a) = account {
                    engine.edit_portable_account(
                        $id,
                        $item,
                        $mutation,
                        expected()?,
                        |prior, payload| a.seal(expected()?, prior, payload),
                        live,
                        owner,
                        |offer| a.committed(offer),
                    )
                } else {
                    engine.edit_portable_local($id, $item, $mutation, live, owner)
                }
            };
        }
        macro_rules! hidden {
            ($id:expr,$item:expr,$mutation:expr) => {
                if let Some(a) = account {
                    engine.hidden_account(
                        $id,
                        $item,
                        $mutation,
                        expected()?,
                        |prior, payload| a.seal(expected()?, prior, payload),
                        owner,
                        |offer| a.committed(offer),
                    )
                } else {
                    engine.hidden_local($id, $item, $mutation, owner)
                }
            };
        }
        let payload = match r.op {
            Op::Create(_) | Op::Unlock(..) => return Err(Error::Invalid),
            #[cfg(target_os="linux")]
            Op::UnlockBoot(..)|Op::BootMaterial|Op::BrowserList(..) => return Err(Error::Unavailable),
            #[cfg(all(feature = "centeral", target_os = "linux"))]
            Op::Exchange(_) | Op::ExchangePortable(_) => return Err(Error::Unavailable), // no legacy fallback
            Op::ImportPlan(plan) => {
                let count = if let Some(a) = account {
                    a.admit_import(expected()?, engine, &plan)?;
                    engine.import_portable_account(
                        &plan,
                        expected()?,
                        |prior, payload| a.seal(expected()?, prior, payload),
                        live,
                        owner,
                        |offer| a.committed(offer),
                    )?
                } else {
                    engine.import_portable(&plan, live, owner)?
                };
                Zeroizing::new((count as u64).to_le_bytes().to_vec())
            }
            #[cfg(target_os = "linux")]
            Op::SshIdentities => crate::ssh::identities(engine)?,
            #[cfg(target_os = "linux")]
            Op::SshSign(item, flags, data, password) => {
                crate::ssh::sign(engine, path, item, flags, &data, &password)?
            }
            Op::List(view) => wire::summaries(engine.history().summaries(view)),
            Op::Preview(view, offset) => {
                wire::previews(engine.history().preview_heads(view), offset)?
            }
            Op::PreviewTotp(view, offset) => {
                wire::previews_with_totp(engine.history().preview_heads(view), offset, true)?
            }
            Op::PreviewPortable(view, offset) => {
                wire::previews_portable(engine.history(), view, offset)?
            }
            Op::PortablePreview(item, view) => {
                let Some(crate::Item::Portable { entry }) =
                    engine.history().current_head(item, view)
                else {
                    return stale_item(engine, path);
                };
                crate::portable_local::preview(entry, view == crate::history::View::Live)?
            }
            Op::PortableEditForm(item, proof) => {
                let (grant, form) = crate::portable_edit::Grant::prepare_form(
                    engine,
                    path,
                    item,
                    proof.as_deref().map(Vec::as_slice),
                )?;
                self.edit_grant = Some(grant);
                form
            }
            Op::PortableEditBatch(item, id, edits) => {
                let grant = self.edit_grant.take().ok_or(Error::StaleItem)?;
                grant.admit_form(engine, item, id)?;
                wire::receipt(portable!(r.durable, item, PortableMutation::Form(&edits))?)
            }
            Op::PortableEditPrepare(item, selector, proof) => {
                let (grant, view) = crate::portable_edit::Grant::prepare(
                    engine,
                    path,
                    item,
                    selector,
                    proof.as_deref().map(Vec::as_slice),
                )?;
                self.edit_grant = Some(grant);
                view
            }
            Op::PortableEditCommit(item, id, edit) => {
                let grant = self.edit_grant.take().ok_or(Error::StaleItem)?;
                grant.admit(engine, item, id, &edit.selector())?;
                wire::receipt(portable!(r.durable, item, PortableMutation::Edit(&edit))?)
            }
            Op::PortableUndo(item, proof) => {
                let Some(crate::Item::Portable { entry }) = engine
                    .history()
                    .current_head(item, crate::history::View::Live)
                else {
                    return stale_item(engine, path);
                };
                if entry.reprompt {
                    VaultRead::verify_local_password(
                        &*engine,
                        path,
                        proof.as_deref().ok_or(Error::Authentication)?,
                    )?;
                } else if proof.is_some() {
                    return Err(Error::Invalid);
                }
                wire::receipt(portable!(r.durable, item, PortableMutation::Undo)?)
            }
            Op::PortableField(item, field, proof) => {
                let Some(crate::Item::Portable { entry }) = engine
                    .history()
                    .current_head(item, crate::history::View::Live)
                else {
                    return stale_item(engine, path);
                };
                let verified = if entry.reprompt {
                    VaultRead::verify_local_password(
                        &*engine,
                        path,
                        proof.as_deref().ok_or(Error::Authentication)?,
                    )?;
                    true
                } else {
                    if proof.is_some() {
                        return Err(Error::Invalid);
                    }
                    false
                };
                crate::portable_local::field(entry, field, verified)?
            }
            Op::PortableTotp(item, proof) => {
                let Some(crate::Item::Portable { entry }) = engine
                    .history()
                    .current_head(item, crate::history::View::Live)
                else {
                    return stale_item(engine, path);
                };
                let verified = if entry.reprompt {
                    VaultRead::verify_local_password(
                        &*engine,
                        path,
                        proof.as_deref().ok_or(Error::Authentication)?,
                    )?;
                    true
                } else {
                    if proof.is_some() {
                        return Err(Error::Invalid);
                    }
                    false
                };
                let (code, window) = crate::portable_local::totp(entry, verified)?;
                return Ok((code, None, Some(window)));
            }
            Op::DesktopFillDiscover(query) => {
                crate::portable_web_login::desktop_discover(engine, &query)?
            }
            Op::DesktopFillSelected(query, item, proof) => {
                crate::portable_web_login::desktop_reveal(
                    engine,
                    path,
                    &query,
                    item,
                    proof.as_deref().map(Vec::as_slice),
                )?
            }
            Op::DesktopPasskeyCreate(request, password) => {
                let (registration, reply) = request.prepare_desktop(engine, path, &password)?;
                if let Some(a) = account {
                    registration.publish_native_account_after_uv(
                        engine,
                        expected()?,
                        |prior, payload| a.seal(expected()?, prior, payload),
                        owner,
                        |offer| a.committed(offer),
                    )?;
                } else {
                    registration.publish_native_after_uv(engine, owner)?;
                }
                reply
            }
            Op::DesktopPasskeyDiscover(request) => {
                crate::portable_ceremony::desktop_discover(engine, &request)?
            }
            Op::DesktopPasskeyAssert(request, item, credential, password) => {
                crate::portable_ceremony::desktop_assert(
                    engine,
                    path,
                    &request,
                    item,
                    &credential,
                    &password,
                )?
            }
            Op::Duplicates => {
                let groups = engine.history().duplicate_groups();
                let bytes = serde_json::to_vec(&groups).map_err(|_| Error::Invalid)?;
                if bytes.len() > wire::MAX_REQUEST {
                    return Err(Error::TooLarge);
                }
                zeroize::Zeroizing::new(bytes)
            }
            Op::CleanDuplicates => {
                let id = crate::token()?;
                let (moved, restored, ambiguous, groups) = if let Some(a) = account {
                    engine.cleanup_duplicates_account(
                        id,
                        expected()?,
                        |prior, payload| a.seal(expected()?, prior, payload),
                        live,
                        owner,
                        |offer| a.committed(offer),
                    )?
                } else {
                    engine.cleanup_duplicates(id, live, owner)?
                };
                let mut counts = Zeroizing::new(Vec::with_capacity(16));
                for n in [moved, restored, ambiguous, groups] {
                    counts.extend_from_slice(&(n as u32).to_le_bytes());
                }
                counts
            }
            Op::TrashBatch(items) => wire::receipt(Some(if let Some(a) = account {
                engine.move_batch_account(
                    r.durable,
                    &items,
                    items.len(),
                    expected()?,
                    |prior, payload| a.seal(expected()?, prior, payload),
                    live,
                    owner,
                    |offer| a.committed(offer),
                )?
            } else {
                engine.move_batch(r.durable, &items, items.len(), live, owner)?
            })),
            Op::Archive(parent, flag) => wire::receipt(Some(hidden!(
                r.durable,
                parent,
                HiddenMutation::Archive(flag)
            )?)),
            Op::Attachments(parent) => crate::attachments::list(engine.history(), parent)?,
            Op::ReadAttachment(parent, item) => {
                crate::attachments::decode(engine.history().attachment(parent, item)?)?
            }
            Op::Attach(parent, mut upload) => {
                let receipt = hidden!(
                    r.durable,
                    parent,
                    HiddenMutation::Attachment {
                        name: std::mem::take(&mut upload.name),
                        content: std::mem::take(&mut upload.data)
                    }
                )?;
                wire::receipt(Some(receipt))
            }
            Op::LoginNotes(item) => {
                let Some(crate::Item::Login { notes, .. }) = engine
                    .history()
                    .current_head(item, crate::history::View::Live)
                else {
                    return stale_item(engine, path);
                };
                Zeroizing::new(notes.as_deref().unwrap_or_default().as_bytes().to_vec())
            }
            Op::Read(item) => {
                if engine
                    .history()
                    .current_head(item, crate::history::View::Live)
                    .is_none()
                {
                    return stale_item(engine, path);
                }
                wire::local_copy(engine.history().reveal(item)?)?
            }
            Op::SupplementalField(item, kind, field) => {
                let Some(selected) = engine
                    .history()
                    .current_head(item, crate::history::View::Live)
                    .filter(|selected| kind.matches(selected))
                else {
                    return stale_item(engine, path);
                };
                crate::supplemental::with_field(selected, field, |value| {
                    wire::supplemental_copy(&[value])
                })?
            }
            Op::SupplementalPreview(item, kind) => {
                let Some(selected) = engine
                    .history()
                    .current_head(item, crate::history::View::Live)
                    .filter(|selected| kind.matches(selected))
                else {
                    return stale_item(engine, path);
                };
                wire::supplemental_copy(&[crate::supplemental::EditFields::from_item(selected)?])?
            }
            Op::SupplementalEdit(base, mut edit) => {
                use crate::history::Change;
                // Like separately typed TOTP, never resubmit a
                // secret-bearing durable request or compare its raw
                // fields with a previous revision. Reconcile by the
                // existing authenticated nonsecret receipt instead.
                if engine.known_request(r.durable) {
                    let _guard = engine.current()?;
                    live()?;
                    return Err(Error::Conflict);
                }
                let change = if let Some(base) = base {
                    let Some(prior) = engine
                        .history()
                        .current_head(base, crate::history::View::Live)
                        .filter(|prior| edit.kind().matches(prior))
                    else {
                        return stale_item(engine, path);
                    };
                    Change::Replace(base, edit.materialize(Some(prior))?)
                } else {
                    Change::Insert(edit.materialize(None)?)
                };
                mutation_reply(change!(r.durable, change, false)?)
            }
            Op::TotpOptions(item) => {
                let Some(crate::Item::Totp {
                    algorithm,
                    digits,
                    period,
                    ..
                }) = engine
                    .history()
                    .current_head(item, crate::history::View::Live)
                else {
                    return stale_item(engine, path);
                };
                let alg = match algorithm.as_str() {
                    "SHA1" => 1,
                    "SHA256" => 2,
                    "SHA512" => 3,
                    _ => return Err(Error::Invalid),
                };
                let mut bytes = Zeroizing::new(vec![alg, *digits]);
                bytes.extend_from_slice(&period.to_le_bytes());
                bytes
            }
            Op::TotpMetadata(item, metadata) => {
                if engine.known_request(r.durable) {
                    let _guard = engine.current()?;
                    live()?;
                    return Err(Error::Conflict);
                }
                let Some(crate::Item::Totp { secret_base32, .. }) = engine
                    .history()
                    .current_head(item, crate::history::View::Live)
                else {
                    return stale_item(engine, path);
                };
                let change =
                    crate::history::Change::Replace(item, metadata.with_seed(secret_base32)?);
                mutation_reply(change!(r.durable, change, true)?)
            }
            Op::TotpCode(item) => {
                let Some(current) = engine
                    .history()
                    .current_head(item, crate::history::View::Live)
                else {
                    return stale_item(engine, path);
                };
                let (code, window) = crate::totp::current(current)?;
                return Ok((code, None, Some(window)));
            }
            Op::Edit(change) => {
                if !engine.known_request(r.durable) && !current_change(engine, &change, false)? {
                    return stale_item(engine, path);
                }
                mutation_reply(change!(r.durable, change, false)?)
            }
            Op::EditTotp(change) => {
                if !engine.known_request(r.durable) && !current_change(engine, &change, true)? {
                    return stale_item(engine, path);
                }
                mutation_reply(change!(r.durable, change, true)?)
            }
            Op::Receipt(id) => wire::receipt(engine.receipt(id)?),
            Op::Backup(dest) => {
                engine.backup(&dest, owner)?;
                Zeroizing::new(Vec::new())
            }
        };
        Ok((payload, None, None))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{history::Change, Item};
    struct UnavailableAccount;
    impl NativeAccount for UnavailableAccount {
        type Guard<'a> = ();
        fn writer(&self) -> Result<Writer> {
            Ok(Writer {
                account: [1; 32],
                incarnation: [2; 32],
                writer: [3; 32],
            })
        }
        fn current(&self, _: Writer) -> Result<()> {
            Err(Error::Unavailable)
        }
        fn seal(&self, _: Writer, _: Option<Cursor>, _: &[u8]) -> Result<SealedOrigin> {
            Err(Error::Unavailable)
        }
        fn committed(&self, _: CommittedOffer) {
            panic!("failed linked request published")
        }
        fn admit_import(&self, _: Writer, _: &NativeVault, _: &Plan) -> Result<()> {
            Err(Error::Unavailable)
        }
    }
    struct OfflineReader;
    impl NativeAccount for OfflineReader {
        type Guard<'a> = ();
        fn writer(&self) -> Result<Writer> {
            Err(Error::Unavailable)
        }
        fn current(&self, _: Writer) -> Result<()> {
            panic!("offline local disclosure shouldn't touch provider")
        }
        fn seal(&self, _: Writer, _: Option<Cursor>, _: &[u8]) -> Result<SealedOrigin> {
            panic!()
        }
        fn committed(&self, _: CommittedOffer) {
            panic!()
        }
        fn admit_import(&self, _: Writer, _: &NativeVault, _: &Plan) -> Result<()> {
            panic!()
        }
    }
    fn request(op: Op, durable: Id) -> Request {
        Request {
            id: token().unwrap(),
            durable,
            expected: token().unwrap(),
            deadline: wire::now() + 30_000,
            op,
        }
    }
    fn note(body: &str) -> Item {
        Item::SecureNote {
            title: "synthetic".into(),
            body: body.into(),
        }
    }
    #[test]
    fn native_wire_receipt_noop_cancel_and_linked_failure_without_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault");
        let mut engine =
            NativeVault::create(&path, b"synthetic wire", token().unwrap(), || Ok(())).unwrap();
        let mut commands = Commands::default();
        let id = token().unwrap();
        let mut fences = 0;
        let (receipt, session, window) = commands
            .execute::<UnavailableAccount>(
                &mut engine,
                &path,
                None,
                request(Op::Edit(Change::Insert(note("first"))), id),
                || {
                    fences += 1;
                    Ok(())
                },
                || true,
            )
            .unwrap();
        let row = engine.receipt(id).unwrap().unwrap();
        assert_eq!(*receipt, *wire::receipt(Some(row)));
        assert!(session.is_none() && window.is_none());
        assert_eq!(fences, 1);
        let current = engine.snapshot();
        let (offline, _, _) = commands
            .execute(
                &mut engine,
                &path,
                Some(&OfflineReader),
                request(Op::Read(row.item), token().unwrap()),
                || -> Result<()> { panic!("read write fence") },
                || true,
            )
            .unwrap();
        assert_eq!(*offline, *wire::local_copy(&note("first")).unwrap());
        let (list, _, _) = commands
            .execute(
                &mut engine,
                &path,
                Some(&OfflineReader),
                request(Op::List(crate::history::View::Live), token().unwrap()),
                || -> Result<()> { panic!("list write fence") },
                || true,
            )
            .unwrap();
        assert!(!list.is_empty());
        assert!(Arc::ptr_eq(&current, &engine.snapshot()));
        let noop = request(
            Op::Edit(Change::Replace(row.item, note("first"))),
            token().unwrap(),
        );
        let (receipt, _, _) = commands
            .execute::<UnavailableAccount>(
                &mut engine,
                &path,
                None,
                noop,
                || -> Result<()> { panic!("no-op write fence") },
                || true,
            )
            .unwrap();
        assert!(receipt.is_empty());
        assert!(Arc::ptr_eq(&current, &engine.snapshot()));
        let cancel = request(
            Op::Edit(Change::Replace(row.item, note("later"))),
            token().unwrap(),
        );
        assert!(matches!(
            commands.execute::<UnavailableAccount>(
                &mut engine,
                &path,
                None,
                cancel,
                || Err(Error::Canceled),
                || true
            ),
            Err(Error::Canceled)
        ));
        assert!(Arc::ptr_eq(&current, &engine.snapshot()));
        let next = request(
            Op::Edit(Change::Replace(row.item, note("later"))),
            token().unwrap(),
        );
        let (receipt, _, _) = commands
            .execute::<UnavailableAccount>(&mut engine, &path, None, next, || Ok(()), || true)
            .unwrap();
        assert_eq!(receipt.len(), 49);
        let changed_id: Id = receipt[..16].try_into().unwrap();
        let changed = engine.receipt(changed_id).unwrap().unwrap();
        assert!(!Arc::ptr_eq(&current, &engine.snapshot()));
        let stale = request(
            Op::Edit(Change::Replace(row.item, note("invalid stale"))),
            token().unwrap(),
        );
        assert!(matches!(
            commands.execute::<UnavailableAccount>(
                &mut engine,
                &path,
                None,
                stale,
                || -> Result<()> { panic!("stale write") },
                || true
            ),
            Err(Error::StaleItem)
        ));
        let writer = UnavailableAccount.writer().unwrap();
        engine
            .bind_account(writer, || -> Result<()> { panic!() }, || Ok(()))
            .unwrap();
        let bound = engine.snapshot();
        let linked = request(
            Op::Edit(Change::Replace(changed.item, note("linked"))),
            token().unwrap(),
        );
        assert!(matches!(
            commands.execute(
                &mut engine,
                &path,
                Some(&UnavailableAccount),
                linked,
                || -> Result<()> { panic!("linked fallback") },
                || true
            ),
            Err(Error::Unavailable)
        ));
        assert!(Arc::ptr_eq(&bound, &engine.snapshot()));
        let wrong_local = request(
            Op::Edit(Change::Replace(changed.item, note("wrong local"))),
            token().unwrap(),
        );
        assert!(matches!(
            commands.execute::<UnavailableAccount>(
                &mut engine,
                &path,
                None,
                wrong_local,
                || -> Result<()> { panic!("bound local fallback") },
                || true
            ),
            Err(Error::Unavailable)
        ));
        // Offline linked UI still reads existing exact local app data.
        let (read, _, _) = commands
            .execute(
                &mut engine,
                &path,
                Some(&OfflineReader),
                request(Op::Read(changed.item), token().unwrap()),
                || -> Result<()> { panic!() },
                || true,
            )
            .unwrap();
        assert_eq!(*read, *wire::local_copy(&note("later")).unwrap());
        assert!(Arc::ptr_eq(&bound, &engine.snapshot()));
    }
}
