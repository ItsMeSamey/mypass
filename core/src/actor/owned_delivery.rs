//! App-owned ordinary operation delivery, shared by native actor consumers.
//! Provider authority is an explicit externally verified, current lease;
//! no transport, KV snapshot, or fallback is implemented here.
use super::{native_account::LocalAccount, native_commands::NativeAccount};
use crate::{
    engine::{
        operation::{
            account_codec::{open_peer, VerifiedFeed},
            DurableAccountCheckpoint, NativeVault,
        },
        VaultRead,
    },
    history::operation::progress::{Acceptance, Writer},
    storage::journal::{
        locked_catalog::{Head, Scope},
        owned_record::Record,
        prefix_catalog::{self, LockedPrefixCatalog},
    },
    Error, Id, Result,
};
use mysync_operation_codec::{
    operation_genesis, BodyHead, BodyObjectRef, BodyScope, ChildSelector, OperationCheckpoint,
    OperationFeed,
};
use sha2::{Digest, Sha256};
use std::{fs::File, path::Path};

fn scope(writer: Writer) -> Scope {
    Scope {
        account: writer.account,
        incarnation: writer.incarnation,
        writer: writer.writer,
    }
}
fn typed(writer: Writer) -> BodyScope {
    BodyScope {
        account: writer.account,
        resource_incarnation: writer.incarnation,
    }
}
fn local(head: BodyHead) -> Head {
    Head {
        scope: Scope {
            account: head.scope.account,
            incarnation: head.scope.resource_incarnation,
            writer: head.writer,
        },
        revision: head.revision,
        digest: head.digest,
        len: head.length,
    }
}
fn typed_head(head: Head) -> BodyHead {
    BodyHead {
        scope: BodyScope {
            account: head.scope.account,
            resource_incarnation: head.scope.incarnation,
        },
        writer: head.scope.writer,
        revision: head.revision,
        digest: head.digest,
        length: head.len,
    }
}

/// Stage one ordinary immutable successor, or no work when the exact
/// authenticated provider-current feed already covers the local cursor.
/// The caller must obtain `previous` (including an authenticated absence)
/// through the reviewed typed provider. `authorize` retains the *current*
/// account/incarnation/writer/previous-head lease for this local operation;
/// it must not perform network I/O while a local storage lock is held.
/// Publication of the returned head remains a separate provider operation
/// that revalidates that lease. A checkpoint is a separate deliberate path,
/// never a fallback for ordinary edits or a failed publication.
pub(crate) fn stage_prefix<G>(
    path: &Path,
    vault: &NativeVault,
    owner: &LocalAccount<'_>,
    previous: Option<&VerifiedFeed>,
    checkpoint: Option<&DurableAccountCheckpoint>,
    authorize: impl FnOnce(BodyScope, [u8; 32], Option<BodyHead>) -> Result<G>,
) -> Result<Option<BodyHead>> {
    let writer = owner.writer()?;
    if vault.binding() != Some(writer) || vault.migration_pending() {
        return Err(Error::Unavailable);
    }
    let previous_head = previous.map(VerifiedFeed::head);
    let _authority = authorize(typed(writer), writer.writer, previous_head)?;
    let account = owner.current(writer)?;
    drop(vault.current_proof().current(path)?);
    let genesis = operation_genesis(typed(writer), writer.writer);
    let cursor = vault.cursor(writer);
    let (upper, chain) = cursor.map_or((0, genesis), |c| (c.sequence, c.chain));
    let checkpoint_feed = checkpoint
        .map(|checkpoint| {
            let (checkpoint_writer, at, member) = checkpoint.descriptor();
            if checkpoint_writer != writer {
                return Err(Error::Authentication);
            }
            let (through, chain) = at.map_or((0, genesis), |c| (c.sequence, c.chain));
            if through > upper || (through == upper && chain != cursor.map_or(genesis, |c| c.chain))
            {
                return Err(Error::Conflict);
            }
            Ok(OperationCheckpoint {
                through,
                chain,
                child_key: member.child_key,
                digest: member.digest,
                length: member.len,
            })
        })
        .transpose()?;
    let through = checkpoint_feed.map_or(0, |c| c.through);
    if cursor.is_none() && checkpoint.is_none() {
        // Existing nonempty unlinked history requires deliberate bootstrap.
        return if previous.is_none() && vault.history().count() == 0 {
            Ok(None)
        } else {
            Err(Error::Unavailable)
        };
    }
    let revision = if let Some(old) = previous {
        let head = old.head();
        let feed = old.value();
        if head.scope != typed(writer)
            || head.writer != writer.writer
            || feed.checkpoint != checkpoint_feed
        {
            return Err(Error::Authentication);
        }
        if feed.upper > upper {
            return Err(Error::Conflict);
        }
        if feed.upper == upper {
            return if feed.chain == chain {
                Ok(None)
            } else {
                Err(Error::Conflict)
            };
        }
        head.revision.checked_add(1).ok_or(Error::TooLarge)?
    } else {
        1
    };
    let prefix = owner.flush(vault)?;
    if through.checked_add(1) != Some(prefix.base)
        || upper.checked_sub(through) != Some(prefix.count)
    {
        return Err(Error::Unavailable);
    }
    if let Some(old) = previous {
        let prior = old.prefix();
        // Exact old source index prefix still exists in the same append-only
        // generation. This rejects a fork or stale/rotated local source;
        // checkpoint and lease retirement have their own reviewed path.
        if prior.generation != prefix.generation
            || prior.base != prefix.base
            || old.value().upper.checked_sub(through) != Some(prior.count)
        {
            return Err(Error::Conflict);
        }
        let snapshot = vault.snapshot();
        owner.with_durable_index(vault, |index| {
            prefix_catalog::confirm_prior_current(path, local(old.head()), prior, index, |dir| {
                snapshot.check_locked(dir)?;
                owner.current(writer)
            })
        })?;
    }
    let feed = OperationFeed {
        scope: typed(writer),
        writer: writer.writer,
        checkpoint: checkpoint_feed,
        upper,
        chain,
    };
    let staged = prefix_catalog::stage(
        account.session(),
        scope(writer),
        revision,
        prefix,
        &feed.canonical(),
    )?;
    let snapshot = vault.snapshot();
    owner.with_durable_index(vault, |index| {
        prefix_catalog::persist_with_checkpoint_current(
            path,
            &staged,
            index,
            checkpoint.map(DurableAccountCheckpoint::source),
            |dir| {
                snapshot.check_locked(dir)?;
                owner.current(writer)
            },
        )
    })?;
    Ok(Some(typed_head(staged.head)))
}

/// Immutable on-demand body source, not a repository of copied ciphertext.
/// Every capture requires a fresh exact reviewed provider lease for the
/// requested head (including when the app's vault is locked).
pub(crate) struct SourceCatalog {
    head: BodyHead,
    inner: LockedPrefixCatalog,
}
impl SourceCatalog {
    pub(crate) fn open<G>(
        path: &Path,
        head: BodyHead,
        authorize: impl FnOnce(BodyHead) -> Result<G>,
    ) -> Result<Self> {
        if !head.valid() {
            return Err(Error::Authentication);
        }
        let inner = LockedPrefixCatalog::open(path, local(head), || authorize(head))?;
        Ok(Self { head, inner })
    }
    pub(crate) fn capture_head<G>(
        &self,
        requested: BodyHead,
        authorize: impl FnOnce(BodyHead) -> Result<G>,
    ) -> Result<File> {
        if requested != self.head {
            return Err(Error::Authentication);
        }
        self.inner
            .capture_head(local(requested), || authorize(requested))
    }
    pub(crate) fn capture_child<G>(
        &self,
        requested: ChildSelector,
        authorize: impl FnOnce(ChildSelector) -> Result<G>,
    ) -> Result<(BodyObjectRef, File)> {
        if requested.catalog != self.head {
            return Err(Error::Authentication);
        }
        let (entry, fd) =
            self.inner
                .open_any_child_by_key(local(self.head), requested.child_key, || {
                    authorize(requested)
                })?;
        let (child_key, digest, length) = entry.descriptor();
        let object = BodyObjectRef {
            catalog: self.head,
            child_key,
            digest,
            length,
        };
        if !requested.matches(object) {
            return Err(Error::Authentication);
        }
        Ok((object, fd))
    }
}

/// Accept one exact peer operation under the current reviewed source,
/// recipient and immutable object lease. Move its ciphertext into the
/// existing authenticated journal record; no whole-vault rewrite or
/// provider copy. Return only after durable commit or exact confirmation.
pub(crate) fn accept_child<G>(
    vault: &mut NativeVault,
    owner: &LocalAccount<'_>,
    source: Writer,
    feed: &VerifiedFeed,
    sequence: u64,
    selector: ChildSelector,
    object: BodyObjectRef,
    ciphertext: Vec<u8>,
    live: impl FnOnce() -> Result<()>,
    authorize: impl FnOnce(Writer, Writer, ChildSelector, BodyObjectRef) -> Result<G>,
) -> Result<Acceptance> {
    let recipient = owner.writer()?;
    if recipient == source
        || recipient.account != source.account
        || recipient.incarnation != source.incarnation
        || vault.binding() != Some(recipient)
        || feed.head().scope != typed(source)
        || feed.head().writer != source.writer
        || selector.catalog != feed.head()
        || !selector.matches(object)
    {
        return Err(Error::Authentication);
    }
    let _authority = authorize(recipient, source, selector, object)?;
    let account = owner.current(recipient)?;
    let (descriptor, record) = Record::account(
        source.account,
        source.incarnation,
        source.writer,
        ciphertext,
    )?;
    vault.accept_account(
        &record,
        |d, body| {
            if d != descriptor {
                return Err(Error::Authentication);
            }
            open_peer(
                account.session(),
                source,
                feed,
                sequence,
                selector,
                object,
                body,
            )
        },
        live,
        || owner.current(recipient),
    )
}

/// Deliberate initial/compaction checkpoint acceptance; subsequent
/// ordinary synchronization keeps this same immutable checkpoint reference.
/// Expected source vault and the current typed object must be independently
/// established by the reviewed provider/recipient migration authority.
pub(crate) fn accept_checkpoint<G>(
    vault: &mut NativeVault,
    owner: &LocalAccount<'_>,
    source: Writer,
    expected_vault: Id,
    feed: &VerifiedFeed,
    selector: ChildSelector,
    object: BodyObjectRef,
    ciphertext: &[u8],
    live: impl FnOnce() -> Result<()>,
    authorize: impl FnOnce(Writer, Writer, ChildSelector, BodyObjectRef) -> Result<G>,
) -> Result<usize> {
    let recipient = owner.writer()?;
    if recipient == source
        || recipient.account != source.account
        || recipient.incarnation != source.incarnation
        || vault.binding() != Some(recipient)
        || feed.head().scope != typed(source)
        || feed.head().writer != source.writer
        || object.length != ciphertext.len() as u64
        || object.digest != <[u8; 32]>::from(Sha256::digest(ciphertext))
    {
        return Err(Error::Authentication);
    }
    let descriptor = feed.checkpoint_object(selector, object)?;
    let _authority = authorize(recipient, source, selector, object)?;
    let account = owner.current(recipient)?;
    vault.accept_account_checkpoint(
        account.session(),
        source,
        recipient.writer,
        expected_vault,
        descriptor.through,
        descriptor.chain,
        operation_genesis(typed(source), source.writer),
        ciphertext,
        live,
        || owner.current(recipient),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        engine::operation::account_codec::{unlock_bound, AccountSession, OpenedNative},
        history::{operation::indexed::LocalMutation, Change, Receipt, View},
        storage::journal::prefix_index::{self, AppendIndex},
        token, Item,
    };
    use std::{cell::Cell, io::Read, path::PathBuf};
    const PASS: &[u8] = b"synthetic operation delivery only";

    fn writer(byte: u8) -> Writer {
        Writer {
            account: [31; 32],
            incarnation: [32; 32],
            writer: [byte; 32],
        }
    }
    fn login(n: usize, edit: u8) -> Item {
        Item::Login {
            title: format!("Synthetic {n:04}"),
            origin: format!("https://fixture{n:04}.example.invalid"),
            username: format!("synthetic-{n:04}"),
            password: format!("synthetic-only-{n:04}-{edit}"),
            notes: None,
            totp: None,
        }
    }
    fn new_actor(path: &Path, who: Writer) -> (NativeVault, AccountSession) {
        let mut vault = NativeVault::create(path, PASS, token().unwrap(), || Ok(())).unwrap();
        vault
            .bind_account(
                who,
                || -> Result<()> { panic!("offline lookup") },
                || Ok(()),
            )
            .unwrap();
        let id = vault.id();
        drop(vault);
        let OpenedNative { vault, account } =
            unlock_bound(path, PASS, Some(id), Some(who.account), || Ok(())).unwrap();
        (vault, account.unwrap())
    }
    fn index(path: &Path, vault: &NativeVault, who: Writer, generation: u8) -> AppendIndex {
        AppendIndex::create_with_current(
            &prefix_catalog::index_path(path, [generation; 32]).unwrap(),
            scope(who),
            [generation; 32],
            1,
            |dir| vault.snapshot().check_locked(dir),
        )
        .unwrap()
    }
    fn edit(vault: &mut NativeVault, owner: &LocalAccount<'_>, change: Change) -> Receipt {
        let who = owner.writer().unwrap();
        match vault
            .change_account(
                token().unwrap(),
                change,
                false,
                who,
                |prior, raw| owner.seal(who, prior, raw),
                || Ok(()),
                || owner.current(who),
                |offer| owner.committed(offer),
            )
            .unwrap()
        {
            LocalMutation::Updated(receipt) => receipt,
            _ => panic!("expected actual edit"),
        }
    }
    fn bytes(path: &Path) -> u64 {
        std::fs::read_dir(path)
            .unwrap()
            .map(|entry| {
                let p = entry.unwrap().path();
                let m = std::fs::symlink_metadata(&p).unwrap();
                assert!(!m.file_type().is_symlink());
                if m.is_dir() {
                    bytes(&p)
                } else {
                    assert!(m.is_file());
                    m.len()
                }
            })
            .sum()
    }
    fn paths() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a");
        let b = dir.path().join("b");
        std::fs::create_dir(&a).unwrap();
        std::fs::create_dir(&b).unwrap();
        (dir, a.join("vault"), b.join("vault"))
    }
    // Synthetic admission only. All actual source/recipient crypto, native
    // journal, prefix, current-owner and receipt logic are production calls.
    fn transfer(
        path: &Path,
        source_vault: &NativeVault,
        source_owner: &LocalAccount<'_>,
        recipient: &mut NativeVault,
        recipient_owner: &LocalAccount<'_>,
        prior: Option<&VerifiedFeed>,
        checkpoint: Option<&DurableAccountCheckpoint>,
        after: u64,
    ) -> (VerifiedFeed, u64, u64) {
        let source = source_owner.writer().unwrap();
        let peer = recipient_owner.writer().unwrap();
        let source_lease = Cell::new(true);
        let authorize = || {
            if source_lease.get() {
                Ok(())
            } else {
                Err(Error::Canceled)
            }
        };
        let head = stage_prefix(
            path,
            source_vault,
            source_owner,
            prior,
            checkpoint,
            |scope, writer, previous| {
                assert_eq!(scope, typed(source));
                assert_eq!(writer, source.writer);
                assert_eq!(previous, prior.map(VerifiedFeed::head));
                authorize()
            },
        )
        .unwrap()
        .unwrap();
        let catalog = SourceCatalog::open(path, head, |h| {
            assert_eq!(h, head);
            authorize()
        })
        .unwrap();
        let mut head_bytes = Vec::new();
        catalog
            .capture_head(head, |_| authorize())
            .unwrap()
            .read_to_end(&mut head_bytes)
            .unwrap();
        assert_eq!(head.length, head_bytes.len() as u64);
        let app_source = source_owner.current(source).unwrap();
        let app_recipient = recipient_owner.current(peer).unwrap();
        let verified =
            VerifiedFeed::open(app_recipient.session(), source, head, &head_bytes).unwrap();
        let era = verified.value();
        let mut total = head.length;
        let mut max_child = 0;
        for sequence in after + 1..=era.upper {
            let selector = ChildSelector {
                catalog: head,
                child_key: prefix_index::child_key(scope(source), sequence),
            };
            let (object, mut fd) = catalog
                .capture_child(selector, |s| {
                    assert_eq!(s, selector);
                    authorize()
                })
                .unwrap();
            let mut ciphertext = Vec::new();
            fd.read_to_end(&mut ciphertext).unwrap();
            assert_eq!(object.length, ciphertext.len() as u64);
            total += object.length;
            max_child = max_child.max(object.length);
            if sequence == era.upper {
                let before = recipient.snapshot();
                let wrong = BodyObjectRef {
                    digest: [99; 32],
                    ..object
                };
                assert!(accept_child(
                    recipient,
                    recipient_owner,
                    source,
                    &verified,
                    sequence,
                    selector,
                    wrong,
                    ciphertext.clone(),
                    || Ok(()),
                    |r, s, _, _| {
                        assert_eq!(r, peer);
                        assert_eq!(s, source);
                        Ok(())
                    }
                )
                .is_err());
                assert!(matches!(
                    accept_child(
                        recipient,
                        recipient_owner,
                        source,
                        &verified,
                        sequence,
                        selector,
                        object,
                        ciphertext.clone(),
                        || Ok(()),
                        |_, _, _, _| -> Result<()> { Err(Error::Canceled) }
                    ),
                    Err(Error::Canceled)
                ));
                assert!(std::sync::Arc::ptr_eq(&before, &recipient.snapshot()));
            }
            assert!(matches!(
                accept_child(
                    recipient,
                    recipient_owner,
                    source,
                    &verified,
                    sequence,
                    selector,
                    object,
                    ciphertext.clone(),
                    || Ok(()),
                    |r, s, sel, obj| {
                        assert_eq!((r, s, sel, obj), (peer, source, selector, object));
                        Ok(())
                    }
                )
                .unwrap(),
                Acceptance::Committed(_)
            ));
            if sequence == era.upper {
                let before = recipient.snapshot();
                assert_eq!(
                    accept_child(
                        recipient,
                        recipient_owner,
                        source,
                        &verified,
                        sequence,
                        selector,
                        object,
                        ciphertext,
                        || Ok(()),
                        |_, _, _, _| Ok(())
                    )
                    .unwrap(),
                    Acceptance::Confirmed
                );
                assert!(std::sync::Arc::ptr_eq(&before, &recipient.snapshot()));
                source_lease.set(false);
                assert!(matches!(
                    catalog.capture_child(selector, |_| authorize()),
                    Err(Error::Canceled)
                ));
                source_lease.set(true);
            }
        }
        assert_eq!(recipient.cursor(source), source_vault.cursor(source));
        (
            VerifiedFeed::open(app_source.session(), source, head, &head_bytes).unwrap(),
            total,
            max_child,
        )
    }

    #[test]
    fn paired_500_app_owned_prefix_delivery_noop_reverse_and_reopen() {
        let (_dir, a_path, b_path) = paths();
        let (mut a, a_account) = new_actor(&a_path, writer(33));
        let (mut b, b_account) = new_actor(&b_path, writer(34));
        let a_index = index(&a_path, &a, writer(33), 51);
        let b_index = index(&b_path, &b, writer(34), 52);
        let a_owner = LocalAccount::new(&a_account, &a, &|| true, Some(a_index)).unwrap();
        let b_owner = LocalAccount::new(&b_account, &b, &|| true, Some(b_index)).unwrap();
        let mut receipts = Vec::new();
        for n in 0..500 {
            receipts.push(edit(&mut a, &a_owner, Change::Insert(login(n, 0))));
        }
        let (first, seed_bytes, _) =
            transfer(&a_path, &a, &a_owner, &mut b, &b_owner, None, None, 0);
        assert_eq!(first.value().upper, 500);
        assert!(a.history().identical(b.history()));
        let a_before = bytes(a_path.parent().unwrap());
        assert!(
            stage_prefix(&a_path, &a, &a_owner, Some(&first), None, |_, _, _| Ok(()))
                .unwrap()
                .is_none()
        );
        assert_eq!(bytes(a_path.parent().unwrap()), a_before);
        let updated = edit(
            &mut a,
            &a_owner,
            Change::Replace(receipts[0].item, login(0, 1)),
        );
        let trashed = edit(&mut a, &a_owner, Change::Delete(receipts[1].item));
        let restored = edit(&mut a, &a_owner, Change::Restore(trashed.item));
        let final_trash = edit(&mut a, &a_owner, Change::Delete(receipts[2].item));
        let (second, delta_bytes, max_delta) = transfer(
            &a_path,
            &a,
            &a_owner,
            &mut b,
            &b_owner,
            Some(&first),
            None,
            500,
        );
        assert_eq!(second.head().revision, first.head().revision + 1);
        assert_eq!(second.value().upper, 504);
        assert_eq!(
            a_owner
                .with_durable_index(&a, |i| Ok(i.ancestor_scans()))
                .unwrap(),
            0
        );
        assert!(a.history().identical(b.history()));
        assert!(b.history().current_head(updated.item, View::Live).is_some());
        assert!(b
            .history()
            .current_head(restored.item, View::Live)
            .is_some());
        assert!(b
            .history()
            .current_head(final_trash.item, View::Trash)
            .is_some());
        // Same genuine whole-snapshot encoder used by the old prepare path,
        // no transport-byte claim: compare real encrypted application bodies.
        let account = data_encoding::HEXLOWER.encode(&writer(33).account);
        let device = data_encoding::HEXLOWER.encode(&writer(33).writer);
        let old_session = crate::sync::key(&account, PASS).unwrap();
        let legacy = crate::sync::legacy_fixture_ciphertext(
            &account,
            &old_session,
            a.id(),
            &device,
            a.history().clone(),
        )
        .unwrap();
        assert!(delta_bytes < legacy.len() as u64 && max_delta < legacy.len() as u64);
        let reverse = edit(&mut b, &b_owner, Change::Replace(updated.item, login(0, 2)));
        let (back, reverse_bytes, _) =
            transfer(&b_path, &b, &b_owner, &mut a, &a_owner, None, None, 0);
        assert_eq!(back.value().upper, 1);
        assert!(a.history().identical(b.history()));
        assert!(a.history().current_head(reverse.item, View::Live).is_some());
        let a_id = a.id();
        let b_id = b.id();
        let expected = a.history().clone();
        drop(a_owner);
        drop(b_owner);
        drop(a_account);
        drop(b_account);
        drop(a);
        drop(b);
        let OpenedNative { vault: a, .. } =
            unlock_bound(&a_path, PASS, Some(a_id), Some(writer(33).account), || {
                Ok(())
            })
            .unwrap();
        let OpenedNative { vault: b, .. } =
            unlock_bound(&b_path, PASS, Some(b_id), Some(writer(34).account), || {
                Ok(())
            })
            .unwrap();
        assert!(a.history().identical(&expected) && b.history().identical(&expected));
        assert_eq!(a.cursor(writer(33)).unwrap().sequence, 504);
        assert_eq!(b.cursor(writer(34)).unwrap().sequence, 1);
        eprintln!("synthetic owned bytes seed={seed_bytes} four_edits={delta_bytes} max_child={max_delta} reverse={reverse_bytes} legacy_whole={}",legacy.len());
    }

    #[test]
    fn immutable_checkpoint_bootstrap_then_one_delta_reuses_checkpoint() {
        let (_dir, a_path, b_path) = paths();
        let (mut a, a_account) = new_actor(&a_path, writer(33));
        let (mut b, b_account) = new_actor(&b_path, writer(34));
        let a_index = index(&a_path, &a, writer(33), 61);
        let before = LocalAccount::new(&a_account, &a, &|| true, Some(a_index)).unwrap();
        let mut receipts = Vec::new();
        for n in 0..12 {
            receipts.push(edit(&mut a, &before, Change::Insert(login(n, 0))));
        }
        // Explicit rare bootstrap with no previous provider head, never an
        // automatically resealed per-edit checkpoint.
        let cp = a
            .persist_account_checkpoint(a_account.session(), writer(33), &[], |_| {
                before.current(writer(33))
            })
            .unwrap();
        drop(before);
        let checkpoint_index = a
            .rebuild_source_index_with_checkpoint(
                &cp,
                [62; 32],
                |descriptor, body| a_account.open_journal(descriptor, body),
                |_| Ok(()),
            )
            .unwrap();
        let a_owner = LocalAccount::new(&a_account, &a, &|| true, Some(checkpoint_index)).unwrap();
        let b_index = index(&b_path, &b, writer(34), 63);
        let b_owner = LocalAccount::new(&b_account, &b, &|| true, Some(b_index)).unwrap();
        let head = stage_prefix(&a_path, &a, &a_owner, None, Some(&cp), |_, _, _| Ok(()))
            .unwrap()
            .unwrap();
        let catalog = SourceCatalog::open(&a_path, head, |_| Ok(())).unwrap();
        let mut raw = Vec::new();
        catalog
            .capture_head(head, |_| Ok(()))
            .unwrap()
            .read_to_end(&mut raw)
            .unwrap();
        let feed = VerifiedFeed::open(b_account.session(), writer(33), head, &raw).unwrap();
        let checkpoint = feed.value().checkpoint.unwrap();
        assert_eq!(checkpoint.through, 12);
        let selector = ChildSelector {
            catalog: head,
            child_key: checkpoint.child_key,
        };
        let (object, mut fd) = catalog.capture_child(selector, |_| Ok(())).unwrap();
        let mut body = Vec::new();
        fd.read_to_end(&mut body).unwrap();
        assert_eq!(
            accept_checkpoint(
                &mut b,
                &b_owner,
                writer(33),
                a.id(),
                &feed,
                selector,
                object,
                &body,
                || Ok(()),
                |_, _, _, _| Ok(())
            )
            .unwrap(),
            12
        );
        assert!(a.history().identical(b.history()));
        let snapshot = b.snapshot();
        assert_eq!(
            accept_checkpoint(
                &mut b,
                &b_owner,
                writer(33),
                a.id(),
                &feed,
                selector,
                object,
                &body,
                || Ok(()),
                |_, _, _, _| Ok(())
            )
            .unwrap(),
            0
        );
        assert!(std::sync::Arc::ptr_eq(&snapshot, &b.snapshot()));
        let previous = VerifiedFeed::open(a_account.session(), writer(33), head, &raw).unwrap();
        edit(
            &mut a,
            &a_owner,
            Change::Replace(receipts[0].item, login(0, 1)),
        );
        let (next, delta, _) = transfer(
            &a_path,
            &a,
            &a_owner,
            &mut b,
            &b_owner,
            Some(&previous),
            Some(&cp),
            12,
        );
        assert_eq!(next.value().checkpoint, Some(checkpoint));
        assert_eq!(next.value().upper, 13);
        assert_eq!(
            a_owner
                .with_durable_index(&a, |i| Ok(i.ancestor_scans()))
                .unwrap(),
            0
        );
        assert!(a.history().identical(b.history()));
        assert!(delta < object.length);
        let next_catalog = SourceCatalog::open(&a_path, next.head(), |_| Ok(())).unwrap();
        let (_, mut exact) = next_catalog
            .capture_child(
                ChildSelector {
                    catalog: next.head(),
                    child_key: checkpoint.child_key,
                },
                |_| Ok(()),
            )
            .unwrap();
        let mut same = Vec::new();
        exact.read_to_end(&mut same).unwrap();
        assert_eq!(same, body);
    }
}
