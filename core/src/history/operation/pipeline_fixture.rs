//! Actual native app-side paired operation fixture. Provider transport is NOT
//! exercised here: no provider persistence/traffic claim. It exercises the
//! app-owned bytes that the typed provider later streams unchanged.
use super::{
    checkpoint::{self, Identity},
    indexed::IndexedHistory,
    *,
};
use crate::{
    crypto::{
        operation::{JournalAuth, OperationCipher},
        Session,
    },
    portable_edit::Edit,
    storage::{
        generation::{self, Previous},
        journal::{
            locked_catalog::{Entry, Scope},
            owned_record::Record,
            prefix_catalog::{self, LockedPrefixCatalog},
            prefix_index::{self, AppendIndex},
            Journal,
        },
    },
    token,
};
use std::{fs, io::Read, time::Instant};
#[test]
#[ignore = "explicit native app-side 500-login/1000-edit durable paired operation benchmark"]
fn app_owned_online_then_offline_restart_locked_source_and_compact_checkpoint() {
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("source");
    let b = dir.path().join("recipient");
    fs::create_dir(&a).unwrap();
    fs::create_dir(&b).unwrap();
    let source_base = a.join("vault");
    let peer_base = b.join("vault");
    let mut initial = History::new();
    assert_eq!(
        initial
            .import_portable(&super::benchmark::synthetic_plan())
            .unwrap(),
        500
    );
    let source_id = Identity {
        vault: token().unwrap(),
        created_by: token().unwrap(),
        migrated_by: None,
    };
    let peer_id = Identity {
        vault: token().unwrap(),
        created_by: token().unwrap(),
        migrated_by: None,
    };
    let source_password = b"synthetic source local";
    let peer_password = b"synthetic peer local";
    let account_password = b"synthetic shared account";
    let source_session = Session::derive(source_password, [1; 16]).unwrap();
    let mut peer_session = Some(Session::derive(peer_password, [2; 16]).unwrap());
    let account_session = Session::derive(account_password, [3; 16]).unwrap();
    let scope = Scope {
        account: [4; 32],
        incarnation: [5; 32],
        writer: [6; 32],
    };
    let source_epoch = [7; 32];
    let peer_epoch = [8; 32];
    let source_checkpoint =
        checkpoint::seal_local(&source_session, source_epoch, source_id, &initial).unwrap();
    let peer_checkpoint = checkpoint::seal_local(
        peer_session.as_ref().unwrap(),
        peer_epoch,
        peer_id,
        &initial,
    )
    .unwrap();
    let (_, _, source_paths) = generation::publish_generation(
        &source_base,
        &source_session,
        source_epoch,
        source_id,
        &initial,
        &source_checkpoint,
        Previous::Fresh,
        || Ok(()),
        || Ok(()),
    )
    .unwrap();
    let (_, _, peer_paths) = generation::publish_generation(
        &peer_base,
        peer_session.as_ref().unwrap(),
        peer_epoch,
        peer_id,
        &initial,
        &peer_checkpoint,
        Previous::Fresh,
        || Ok(()),
        || Ok(()),
    )
    .unwrap();
    let source_auth = JournalAuth::new(&source_session, source_id.vault, source_epoch).unwrap();
    let mut peer_auth =
        Some(JournalAuth::new(peer_session.as_ref().unwrap(), peer_id.vault, peer_epoch).unwrap());
    let cipher = OperationCipher::account(
        &account_session,
        scope.account,
        scope.incarnation,
        scope.writer,
    )
    .unwrap();
    let mut local = IndexedHistory::new(initial.clone()).unwrap();
    let mut recipient = Some(IndexedHistory::new(initial.clone()).unwrap());
    let mut source_journal = Journal::open(
        &source_paths.journal,
        &source_auth,
        |_| panic!("empty"),
        || Ok(()),
    )
    .unwrap();
    let mut recipient_journal = Some(
        Journal::open(
            &peer_paths.journal,
            peer_auth.as_ref().unwrap(),
            |_| panic!("empty"),
            || Ok(()),
        )
        .unwrap(),
    );
    let mut heads: Vec<_> = initial
        .summaries(View::Live)
        .into_iter()
        .map(|s| s.item)
        .collect();
    let mut ordered_entries = Vec::new();
    let opaque_index_path = prefix_catalog::index_path(&source_base, [10; 32]).unwrap();
    let mut opaque_index =
        AppendIndex::create(&opaque_index_path, scope, [10; 32], 1, || Ok(())).unwrap();
    let mut index_ns = 0u128;
    let mut catalog_ns = 0u128;
    let mut final_catalog = None;
    let mut catalog_bytes_total = 0u64;
    let mut wire = 0u64;
    let mut local_ns = 0u128;
    let mut semantic_ns = 0u128;
    let mut append_ns = 0u128;
    let mut recipient_ns = 0u128;
    for i in 0..1000usize {
        let slot = i % heads.len();
        let old = heads[slot];
        let edit = crate::portable_edit::Edit::Field {
            kind: 3,
            index: 0,
            value: Some(format!("synthetic delta-{i:016x}")),
        };
        let prior = source_journal.tail().unwrap();
        let start = Instant::now();
        let mut outgoing = None;
        let receipt = local
            .edit_portable(
                token().unwrap(),
                old,
                &edit,
                || panic!("actual change"),
                |op| {
                    let started = Instant::now();
                    let mut plain = op.encode()?;
                    let body = cipher.seal(&mut plain)?;
                    let (descriptor, record) =
                        Record::account(scope.account, scope.incarnation, scope.writer, body)?;
                    semantic_ns += started.elapsed().as_nanos();
                    let started = Instant::now();
                    source_journal.append(&source_auth, &record, || Ok(()))?;
                    append_ns += started.elapsed().as_nanos();
                    let entry = Entry {
                        child_key: prefix_index::child_key(scope, i as u64 + 1),
                        digest: descriptor.digest,
                        len: descriptor.len,
                        epoch: source_epoch,
                        prior,
                    };
                    wire += descriptor.len;
                    outgoing = Some((record, entry));
                    Ok(())
                },
            )
            .unwrap()
            .unwrap();
        local_ns += start.elapsed().as_nanos();
        heads[slot] = receipt.item;
        let (record, entry) = outgoing.unwrap();
        // Derived index is AFTER local durable receipt. In production its
        // failure schedules exact journal-derived reconstruction, never rolls
        // back the already committed credential or fabricates failure.
        let started = Instant::now();
        let prefix = opaque_index.append(entry, || Ok(())).unwrap();
        index_ns += started.elapsed().as_nanos();
        ordered_entries.push(entry);
        if i < 100 {
            let started = Instant::now();
            let Record::Account(_, body) = Record::decode(&record).unwrap() else {
                panic!("account record")
            };
            let op = RevisionOperation::decode(&cipher.open(body).unwrap()).unwrap();
            assert_eq!(
                recipient.as_mut().unwrap().apply(&op, || recipient_journal
                    .as_mut()
                    .unwrap()
                    .append(peer_auth.as_ref().unwrap(), &record, || Ok(()))
                    .map(|_| ())),
                Ok(Applied::Changed)
            );
            recipient_ns += started.elapsed().as_nanos();
        }
        if i == 99 {
            assert!(recipient
                .as_ref()
                .unwrap()
                .history()
                .identical(local.history()));
            drop(recipient.take());
            drop(recipient_journal.take());
            drop(peer_auth.take());
            drop(peer_session.take());
        }
        if [0, 9, 99, 999].contains(&i) {
            let started = Instant::now();
            // Constant-size synthetic app feed; actual shared SDK canonical
            // OperationFeed and causal chain belong to coordinated pair.
            let mut feed = [0u8; 40];
            feed[..8].copy_from_slice(&(i as u64 + 1).to_be_bytes());
            feed[8..].copy_from_slice(&[11; 32]);
            let staged =
                prefix_catalog::stage(&account_session, scope, i as u64 + 1, prefix, &feed)
                    .unwrap();
            prefix_catalog::persist(&source_base, &staged, &opaque_index, || Ok(())).unwrap();
            catalog_ns += started.elapsed().as_nanos();
            catalog_bytes_total += staged.head.len;
            final_catalog = Some(staged);
            eprintln!("app_delta_step={} wire_body_bytes={} local_journal_bytes={} local_total_ns={} semantic_ns={} durable_append_ns={} online_recipient_ns={}",
                i+1,wire,source_journal.tail().unwrap().offset,local_ns,semantic_ns,append_ns,recipient_ns);
            eprintln!("app_prefix_step={} index_bytes={} index_ns={} catalog_total_bytes={} catalog_ns={}",i+1,fs::metadata(&opaque_index_path).unwrap().len(),index_ns,catalog_bytes_total,catalog_ns);
        }
    }
    let expected = local.history().clone();
    assert_eq!(expected.count(), 1500);
    let staged = final_catalog.unwrap();
    let head = staged.head;
    let index_bytes = fs::metadata(&opaque_index_path).unwrap().len();
    assert_eq!(index_bytes, 144 + 1000 * prefix_index::ROW as u64);
    drop(opaque_index);
    let source_journal_bytes = source_journal.tail().unwrap().offset;
    let compact = checkpoint::seal_local(&source_session, [9; 32], source_id, &expected).unwrap();
    let (_, _, _, compact_reopen) =
        checkpoint::open_local(source_password, &compact, Some(source_id.vault)).unwrap();
    assert!(compact_reopen.history().identical(&expected));
    drop(local);
    drop(source_journal);
    drop(source_auth);
    drop(source_session);
    drop(cipher);
    drop(account_session);
    assert!(peer_auth.is_none() && peer_session.is_none());
    // Locked origin process: no vault/account session or journal auth retained.
    let locked = LockedPrefixCatalog::open(&source_base, head, || Ok(())).unwrap();
    let mut exact_catalog = Vec::new();
    locked
        .capture_head(head, || Ok(()))
        .unwrap()
        .read_to_end(&mut exact_catalog)
        .unwrap();
    assert_eq!(exact_catalog, staged.bytes);
    // Recipient process restart; reopen only its own durable checkpoint+tail.
    let (peer_session, _, actual_identity, mut recipient) = checkpoint::open_local(
        peer_password,
        &fs::read(&peer_paths.checkpoint).unwrap(),
        Some(peer_id.vault),
    )
    .unwrap();
    assert_eq!(actual_identity, peer_id);
    let peer_auth = JournalAuth::new(&peer_session, peer_id.vault, peer_epoch).unwrap();
    let account_session = Session::derive(account_password, [3; 16]).unwrap();
    let cipher = OperationCipher::account(
        &account_session,
        scope.account,
        scope.incarnation,
        scope.writer,
    )
    .unwrap();
    let mut recipient_journal = Journal::open(
        &peer_paths.journal,
        &peer_auth,
        |record| {
            let Record::Account(h, body) = Record::decode(record)? else {
                return Err(Error::Authentication);
            };
            if h.account != scope.account
                || h.incarnation != scope.incarnation
                || h.writer != scope.writer
            {
                return Err(Error::Authentication);
            }
            assert_eq!(
                recipient.apply(&RevisionOperation::decode(&cipher.open(body)?)?, || Ok(()))?,
                Applied::Changed
            );
            Ok(())
        },
        || Ok(()),
    )
    .unwrap();
    assert_eq!(recipient.history().count(), 600);
    let start = Instant::now();
    let mut offline_wire = 0u64;
    for entry in &ordered_entries[100..] {
        let mut body = Vec::new();
        let (actual, mut fd) = locked
            .open_child_by_key(head, entry.child_key, || Ok(()))
            .unwrap();
        assert_eq!(actual, *entry);
        fd.read_to_end(&mut body).unwrap();
        offline_wire += body.len() as u64;
        let op = RevisionOperation::decode(&cipher.open(&body).unwrap()).unwrap();
        let (_, record) =
            Record::account(scope.account, scope.incarnation, scope.writer, body).unwrap();
        assert_eq!(
            recipient.apply(&op, || recipient_journal
                .append(&peer_auth, &record, || Ok(()))
                .map(|_| ())),
            Ok(Applied::Changed)
        );
    }
    assert!(recipient.history().identical(&expected));
    assert_eq!(recipient.history().count(), 1500);
    let catalog_bytes = staged.bytes.len() as u64;
    let source_size = fs::metadata(source_paths.checkpoint).unwrap().len()
        + source_journal_bytes
        + fs::metadata(source_paths.anchor).unwrap().len()
        + fs::metadata(source_paths.pointer).unwrap().len()
        + index_bytes
        + catalog_bytes_total;
    eprintln!("app_checkpoint_initial_bytes={} app_final_compact_checkpoint_bytes={} app_source_total_bytes={} app_source_index_bytes={} app_catalog_current_bytes={} app_catalog_retained_bytes={} app_offline_wire_body_bytes={} app_offline_fetch_apply_ns={} app_recipient_journal_bytes={}",
        source_checkpoint.len(),compact.len(),source_size,index_bytes,catalog_bytes,catalog_bytes_total,offline_wire,start.elapsed().as_nanos(),recipient_journal.tail().unwrap().offset);
}
