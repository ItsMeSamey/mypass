//! MyPass-only bridge from actual reviewed shared historical provider
//! fences/rows to native app-owned shadow raw history, and exact final
//! receipt after durable native union + actual current published child.
//! No duplicate shared wire parser; provider never sees credential bytes
//! other than already-encrypted opaque historical/current bodies.
use super::account_codec::VerifiedFeed;
use super::*;
use crate::history::operation::migration::{Fence, Page, Source};
use mysync_operation_codec::{
    coverage_digest, BodyObjectRef, BodyScope, ChildSelector, LegacyAck, LegacyCoverageReceipt,
    LegacyFence, LegacyFinalReceipt, LegacyRow,
};
#[derive(Clone, Copy)]
pub(crate) struct Reviewed {
    pub scope: BodyScope,
    pub local: [u8; 32],
}
impl Reviewed {
    fn valid(self) -> bool {
        self.scope.valid() && self.local != [0; 32]
    }
    fn account(self) -> String {
        data_encoding::HEXLOWER.encode(&self.scope.account)
    }
}
fn native_fence(f: LegacyFence) -> Result<Fence> {
    if !f.valid() {
        return Err(Error::Authentication);
    }
    Ok(Fence {
        source: Source {
            account: f.scope.account,
            incarnation: f.scope.resource_incarnation,
            replica: f.source_replica,
            core: f.source_core,
            generation: f.generation,
        },
        upper_exclusive: f.upper_exclusive,
        genesis: f.initial_chain(),
        expected_chain: f.expected_chain,
        canonical_digest: sha2::Sha256::digest(f.canonical()).into(),
    })
}
pub(crate) fn native_required(
    owner: Reviewed,
    required: &[LegacyFence],
) -> Result<(Vec<Fence>, [u8; 32])> {
    if !owner.valid() {
        return Err(Error::Authentication);
    }
    let coverage =
        coverage_digest(owner.scope, owner.local, required).map_err(|_| Error::Authentication)?;
    let mut native = Vec::new();
    native
        .try_reserve_exact(required.len())
        .map_err(|_| Error::Resource)?;
    for f in required {
        native.push(native_fence(*f)?);
    }
    Ok((native, coverage))
}
pub(crate) fn begin<G>(
    shadow: &mut NativeVault,
    reviewed: Reviewed,
    required: &[LegacyFence],
    live: impl FnOnce() -> Result<()>,
    owner: impl FnOnce() -> Result<G>,
) -> Result<()> {
    let (native, coverage) = native_required(reviewed, required)?;
    shadow.begin_legacy(&native, coverage, reviewed.local, live, owner)
}
fn row_receipt(reviewed: Reviewed, fence: LegacyFence, row: LegacyRow) -> [u8; 32] {
    sha2::Sha256::new()
        .chain_update(b"MyPass durable legacy import receipt v1\0")
        .chain_update(fence.canonical())
        .chain_update(row.canonical())
        .chain_update(reviewed.local)
        .finalize()
        .into()
}
pub(crate) fn import_row<G>(
    shadow: &mut NativeVault,
    reviewed: Reviewed,
    session: &Session,
    fence: LegacyFence,
    row: LegacyRow,
    prior: [u8; 32],
    body: Option<&[u8]>,
    live: impl Fn() -> Result<()>,
    owner: impl FnOnce() -> Result<G>,
) -> Result<LegacyAck> {
    if !reviewed.valid() || fence.scope != reviewed.scope || !fence.valid() || !row.valid() {
        return Err(Error::Authentication);
    }
    let chain = row
        .advance(&fence, prior)
        .map_err(|_| Error::Authentication)?;
    let receipt = row_receipt(reviewed, fence, row);
    live()?;
    let incoming = match (row.present, body) {
        (true, Some(bytes)) => {
            if bytes.len() as u64 != row.length
                || <[u8; 32]>::from(sha2::Sha256::digest(bytes)) != row.digest
            {
                return Err(Error::Authentication);
            }
            let source = data_encoding::HEXLOWER.encode(&row.revision_writer);
            let (vault, history) = crate::sync::vault::open_legacy_history(
                session,
                &reviewed.account(),
                &source,
                bytes,
            )?;
            // Remote same-account devices historically have independent
            // vault IDs; local own source is exact current local identity.
            if row.revision_writer == reviewed.local && vault != shadow.id() {
                return Err(Error::Authentication);
            }
            Some(history)
        }
        (false, None) => None, // provider metadata tombstone, not item delete
        _ => return Err(Error::Authentication),
    };
    let page = Page {
        fence: native_fence(fence)?,
        index: row.index,
        row_digest: sha2::Sha256::digest(row.canonical()).into(),
        previous_chain: prior,
        next_chain: chain,
        durable_receipt: receipt,
        present: row.present,
    };
    if shadow.accept_legacy_page(page, incoming.as_ref(), live, owner)? != receipt {
        return Err(Error::Authentication);
    }
    Ok(LegacyAck {
        fence,
        row,
        recipient: reviewed.local,
        durable_import: receipt,
        next_chain: chain,
    })
}
/// Current actual provider successor verified externally by typed owner and
/// authenticated app catalog. Local native proof must match the exact
/// durable checkpoint CHILD of that current catalog, not just a guessed
/// latest head. No provider deletion action in this app function; receipt
/// submission/ack by actual typed broker, all required current peers and
/// exact terminal predecessor leases remains separate.
pub(crate) fn final_receipts<G>(
    active: &NativeVault,
    proof: &super::shadow::VerifiedUnion,
    reviewed: Reviewed,
    required: &[LegacyFence],
    feed: &VerifiedFeed,
    selector: ChildSelector,
    object: BodyObjectRef,
    owner: impl FnOnce(&File) -> Result<G>,
) -> Result<(LegacyCoverageReceipt, Vec<LegacyFinalReceipt>)> {
    let (_, coverage) = native_required(reviewed, required)?;
    let (marker, writer, digest, len, cursor) = proof.descriptor();
    let successor = feed.head();
    let checkpoint = feed.checkpoint_object(selector, object)?;
    let genesis = mysync_operation_codec::operation_genesis(reviewed.scope, reviewed.local);
    let (through, chain) = cursor.map_or((0, genesis), |c| (c.sequence, c.chain));
    if reviewed.scope.account != marker.account
        || reviewed.scope.resource_incarnation != marker.incarnation
        || coverage != marker.coverage
        || marker.writer != reviewed.local
        || writer.account != marker.account
        || writer.incarnation != marker.incarnation
        || writer.writer != reviewed.local
        || successor.scope != reviewed.scope
        || successor.writer != reviewed.local
        || checkpoint.digest != digest
        || checkpoint.length != len
        || checkpoint.through != through
        || checkpoint.chain != chain
    {
        return Err(Error::Authentication);
    }
    let durable_union = sha2::Sha256::new()
        .chain_update(b"MyPass durable legacy union receipt v1\0")
        .chain_update(reviewed.scope.account)
        .chain_update(reviewed.scope.resource_incarnation)
        .chain_update(reviewed.local)
        .chain_update(coverage)
        .chain_update(successor.canonical())
        .finalize()
        .into();
    let receipt = LegacyCoverageReceipt {
        scope: reviewed.scope,
        recipient: reviewed.local,
        coverage_digest: coverage,
        durable_union,
        successor,
    };
    let mut ordered = required.to_vec();
    ordered.sort_unstable_by_key(|f| (f.source_replica, f.source_core));
    let mut individual = Vec::new();
    individual
        .try_reserve_exact(ordered.len())
        .map_err(|_| Error::Resource)?;
    individual.extend(ordered.into_iter().map(|fence| LegacyFinalReceipt {
        fence,
        recipient: reviewed.local,
        durable_union,
        successor,
    }));
    // Exact current app generation and retained raw shadow/old archive;
    // owner callback must retain reviewed actual current provider head and
    // roster/epoch without network wait while original file lock is held.
    let dir = proof.current(active)?;
    let _owner = owner(&dir)?;
    Ok((receipt, individual))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::history::operation::progress::Writer;
    use crate::storage::journal::{locked_catalog::Scope, prefix_catalog};
    use crate::{history::Change, Item};
    use mysync_operation_codec::{operation_genesis, BodyHead, OperationCheckpoint, OperationFeed};
    fn note(body: &str) -> Item {
        Item::SecureNote {
            title: "synthetic".into(),
            body: body.into(),
        }
    }
    #[test]
    fn exact_shared_legacy_row_native_shadow_and_current_published_child_receipt() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault");
        let password = b"synthetic legacy adapter";
        let reviewed = Reviewed {
            scope: BodyScope {
                account: [1; 32],
                resource_incarnation: [2; 32],
            },
            local: [3; 32],
        };
        let remote = [4; 32];
        let session = crate::sync::key(&reviewed.account(), password).unwrap();
        let mut old = Engine::create(&path, password, token().unwrap(), || Ok(())).unwrap();
        let root = old
            .change(&path, token().unwrap(), Change::Insert(note("old")), || {
                Ok(())
            })
            .unwrap();
        let mut remote_history = old.history().clone();
        let remote_edit = remote_history
            .apply(token().unwrap(), Change::Replace(root.item, note("remote")))
            .unwrap();
        let ciphertext = crate::sync::vault::legacy_fixture_ciphertext(
            &reviewed.account(),
            &session,
            [5; 16],
            &data_encoding::HEXLOWER.encode(&remote),
            remote_history,
        )
        .unwrap();
        let row = LegacyRow {
            index: 0,
            slot_writer: remote,
            revision_writer: remote,
            revision: 1,
            mutation_id: [6; 32],
            raw_record_digest: [7; 32],
            digest: sha2::Sha256::digest(&ciphertext).into(),
            length: ciphertext.len() as u64,
            present: true,
        };
        let mut fence = LegacyFence {
            scope: reviewed.scope,
            source_replica: [8; 32],
            source_core: [9; 32],
            generation: [10; 32],
            upper_exclusive: 1,
            expected_chain: [11; 32],
        };
        let prior = fence.initial_chain();
        fence.expected_chain = row.advance(&fence, prior).unwrap();
        let required = [fence];
        let (native_required, coverage) = native_required(reviewed, &required).unwrap();
        let mut shadow =
            NativeVault::stage_legacy_shadow(&path, &old, password, || Ok(())).unwrap();
        begin(
            &mut shadow,
            reviewed,
            &required,
            || -> Result<()> { panic!("begin replay") },
            || Ok(()),
        )
        .unwrap();
        let before = shadow.snapshot();
        let wrong = LegacyRow {
            digest: [12; 32],
            ..row
        };
        assert!(import_row(
            &mut shadow,
            reviewed,
            &session,
            fence,
            wrong,
            prior,
            Some(&ciphertext),
            || Ok(()),
            || -> Result<()> { panic!("wrong body write") }
        )
        .is_err());
        assert!(Arc::ptr_eq(&before, &shadow.snapshot()));
        let ack = import_row(
            &mut shadow,
            reviewed,
            &session,
            fence,
            row,
            prior,
            Some(&ciphertext),
            || Ok(()),
            || Ok(()),
        )
        .unwrap();
        assert_eq!(LegacyAck::decode(&ack.canonical()).unwrap(), ack);
        let committed = shadow.snapshot();
        assert_eq!(
            import_row(
                &mut shadow,
                reviewed,
                &session,
                fence,
                row,
                prior,
                Some(&ciphertext),
                || Ok(()),
                || -> Result<()> { panic!("exact row replay write") }
            )
            .unwrap(),
            ack
        );
        assert!(Arc::ptr_eq(&committed, &shadow.snapshot()));
        let candidate = shadow
            .prepare_shadow_candidate(&path, &old, &native_required, coverage)
            .unwrap();
        let mut ready = candidate.stage(password, || Ok(())).unwrap();
        let native = ready.activate(|| Ok(()), || Ok(())).unwrap();
        assert!(native.history().receipt(remote_edit.request).is_some());
        let writer = Writer {
            account: reviewed.scope.account,
            incarnation: reviewed.scope.resource_incarnation,
            writer: reviewed.local,
        };
        let checkpoint = native
            .persist_account_checkpoint(&session, writer, &[], |_| Ok(()))
            .unwrap();
        let (_, cursor, member) = checkpoint.descriptor();
        assert!(cursor.is_none());
        let genesis = operation_genesis(reviewed.scope, reviewed.local);
        let feed = OperationFeed {
            scope: reviewed.scope,
            writer: reviewed.local,
            checkpoint: Some(OperationCheckpoint {
                through: 0,
                chain: genesis,
                child_key: member.child_key,
                digest: member.digest,
                length: member.len,
            }),
            upper: 0,
            chain: genesis,
        };
        let index = native
            .rebuild_source_index_with_checkpoint(
                &checkpoint,
                [13; 32],
                |_, _| -> Result<Incoming> { panic!("empty source") },
                |_| Ok(()),
            )
            .unwrap();
        let scope = Scope {
            account: writer.account,
            incarnation: writer.incarnation,
            writer: writer.writer,
        };
        let staged = prefix_catalog::stage(
            &session,
            scope,
            1,
            index.prefix().unwrap(),
            &feed.canonical(),
        )
        .unwrap();
        prefix_catalog::persist_with_checkpoint_current(
            &path,
            &staged,
            &index,
            Some(checkpoint.source()),
            |_| Ok(()),
        )
        .unwrap();
        let head = BodyHead {
            scope: reviewed.scope,
            writer: reviewed.local,
            revision: staged.head.revision,
            digest: staged.head.digest,
            length: staged.head.len,
        };
        let verified = VerifiedFeed::open(&session, writer, head, &staged.bytes).unwrap();
        let locked =
            prefix_catalog::LockedPrefixCatalog::open(&path, staged.head, || Ok(())).unwrap();
        let (source, fd) = locked
            .open_any_child_by_key(staged.head, member.child_key, || Ok(()))
            .unwrap();
        let (child_key, digest, length) = source.descriptor();
        drop(fd);
        let selector = ChildSelector {
            catalog: head,
            child_key,
        };
        let object = BodyObjectRef {
            catalog: head,
            child_key,
            digest,
            length,
        };
        let proof = native
            .prove_durable_legacy_successor(
                password,
                &session,
                &checkpoint,
                &native_required,
                coverage,
                || Ok(()),
            )
            .unwrap();
        let (receipt, individual) = final_receipts(
            &native,
            &proof,
            reviewed,
            &required,
            &verified,
            selector,
            object,
            |_| Ok(()),
        )
        .unwrap();
        assert_eq!(
            LegacyCoverageReceipt::decode(&receipt.canonical()).unwrap(),
            receipt
        );
        assert_eq!(individual.len(), 1);
        assert_eq!(
            LegacyFinalReceipt::decode(&individual[0].canonical()).unwrap(),
            individual[0]
        );
        assert_eq!(individual[0].durable_union, receipt.durable_union);
        assert!(final_receipts(
            &native,
            &proof,
            reviewed,
            &required,
            &verified,
            selector,
            BodyObjectRef {
                digest: [14; 32],
                ..object
            },
            |_| -> Result<()> { panic!() }
        )
        .is_err());
        assert!(final_receipts(
            &native,
            &proof,
            reviewed,
            &[],
            &verified,
            selector,
            object,
            |_| -> Result<()> { panic!() }
        )
        .is_err());
    }
}
