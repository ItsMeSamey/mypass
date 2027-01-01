//! Native realistic imported-login fixture. Only synthetic domains/passwords;
//! actual legacy vault writes for first 100, actual app-journal writes for
//! all 1000. Legacy ciphertext seal sampled at 1/10/100, no claim 1000 full
//! writes measured. Provider transport/catalog overhead separately measured.
use super::*;
use crate::{
    crypto::{
        operation::{JournalAuth, OperationCipher},
        Session,
    },
    engine::Engine,
    portable_edit::Edit,
    portable_import::prepare_cli,
    storage::journal::Journal,
    token,
};
use serde_json::json;
use std::{
    fs::{self, File, OpenOptions},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    time::Instant,
};

pub(super) fn synthetic_plan() -> crate::portable_import::Plan {
    let rows: Vec<_> = (1u64..=500)
        .map(|i| {
            json!({
                "object":"item","id":format!("00112233-4455-6677-8899-{i:012x}"),"type":1,
                "name":format!("Synthetic login {i}"),"favorite":false,
                "notes":format!("Synthetic note {i}: {}", "x".repeat(640+(i%71)as usize)),
                "login":{"username":format!("fixture-{i}@example.invalid"),
                         "password":format!("synthetic-old-{i:016x}"),
                         "uris":[{"uri":format!("https://login{i}.example.invalid"),"match":3}]}
            })
        })
        .collect();
    let plan = prepare_cli(&serde_json::to_vec(&rows).unwrap(), [9; 32]).unwrap();
    assert!(plan.ready_to_commit());
    assert_eq!(plan.entries.len(), 500);
    plan
}
fn identity(path: &std::path::Path) -> (u64, u64, i64, i64, i64, i64) {
    let m = fs::metadata(path).unwrap();
    (
        m.ino(),
        m.len(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
    )
}
#[test]
#[ignore = "explicit native synthetic IO benchmark: 500 login checkpoint and 1000 real durable operation appends"]
fn imported_500_passwords_exact_delta_journal_cost() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault");
    let journal_path = dir.path().join("journal");
    let mut engine = Engine::create(&path, b"synthetic local password", token().unwrap(), || {
        Ok(())
    })
    .unwrap();
    assert_eq!(
        engine
            .import_portable(&path, &synthetic_plan(), || Ok(()))
            .unwrap(),
        500
    );
    let checkpoint = engine.history().clone();
    let checkpoint_bytes = engine.snapshot().len();
    let mut heads: Vec<_> = checkpoint
        .summaries(View::Live)
        .into_iter()
        .map(|s| s.item)
        .collect();
    let session = Session::derive(b"synthetic account password", [1; 16]).unwrap();
    let cipher = OperationCipher::account(&session, [2; 32], [3; 32], [4; 32]).unwrap();
    let auth = JournalAuth::new(&session, engine.id(), [5; 32]).unwrap();
    OpenOptions::new()
        .create_new(true)
        .mode(0o600)
        .write(true)
        .open(&journal_path)
        .unwrap()
        .sync_all()
        .unwrap();
    File::open(dir.path()).unwrap().sync_all().unwrap();
    Journal::initialize_anchor(&journal_path, &auth, || Ok(())).unwrap();
    let anchor_bytes = fs::metadata(journal_path.with_file_name("journal.anchor"))
        .unwrap()
        .len();
    assert_eq!(anchor_bytes, 88);
    let mut journal =
        Journal::open(&journal_path, &auth, |_| panic!("new journal"), || Ok(())).unwrap();
    let mut peer = checkpoint.clone();
    let mut projected = checkpoint.clone();
    let mut old_total = 0u64;
    let mut old_ns = 0u128;
    let mut journal_ns = 0u128;
    let mut encode_ns = 0u128;
    let mut apply_ns = 0u128;
    let mut wire_total = 0u64;
    for i in 0..1000usize {
        let slot = i % heads.len();
        let base = heads[slot];
        let edit = Edit::Field {
            kind: 3,
            index: 0,
            value: Some(format!("synthetic-edited-{i:016x}")),
        };
        let receipt = if i < 100 {
            let t = Instant::now();
            let receipt = engine
                .edit_portable(&path, token().unwrap(), base, &edit, None, || Ok(()))
                .unwrap()
                .unwrap();
            old_ns += t.elapsed().as_nanos();
            old_total += engine.snapshot().len() as u64;
            if [0, 9, 99].contains(&i) {
                let own_before = identity(&path);
                assert!(engine
                    .edit_portable(
                        &path,
                        token().unwrap(),
                        receipt.item,
                        &edit,
                        None,
                        || panic!("no-op published")
                    )
                    .unwrap()
                    .is_none());
                assert_eq!(identity(&path), own_before);
                let t = Instant::now();
                let full = crate::sync::legacy_fixture_ciphertext(
                    &"02".repeat(32),
                    &session,
                    engine.id(),
                    &"04".repeat(32),
                    engine.history().clone(),
                )
                .unwrap();
                eprintln!(
                    "legacy step={} vault_bytes={} full_wire_bytes={} full_wire_seal_ns={}",
                    i + 1,
                    engine.snapshot().len(),
                    full.len(),
                    t.elapsed().as_nanos()
                );
            }
            receipt
        } else {
            let next = projected.edit_portable(base, &edit).unwrap().unwrap();
            projected
                .append_portable(token().unwrap(), base, next)
                .unwrap()
        };
        let source = if i < 100 {
            engine.history()
        } else {
            &projected
        };
        let t = Instant::now();
        let op = RevisionOperation::from_history(source, receipt.item).unwrap();
        let mut encoded = op.encode().unwrap();
        let body = cipher.seal(&mut encoded).unwrap();
        encode_ns += t.elapsed().as_nanos();
        wire_total += body.len() as u64;
        let t = Instant::now();
        journal.append(&auth, &body, || Ok(())).unwrap();
        journal_ns += t.elapsed().as_nanos();
        let t = Instant::now();
        assert_eq!(
            RevisionOperation::decode(&cipher.open(&body).unwrap())
                .unwrap()
                .apply(&mut peer),
            Ok(Applied::Changed)
        );
        apply_ns += t.elapsed().as_nanos();
        if i < 100 {
            assert_eq!(op.apply(&mut projected), Ok(Applied::Changed));
        }
        heads[slot] = receipt.item;
        if [0, 9, 99, 999].contains(&i) {
            eprintln!("delta step={} wire_total={} journal_total={} op_encode_ns={} append_fsync_ns={} recipient_apply_ns={} old_local_write_total={} old_local_write_ns={} anchor_write_total={}",i+1,wire_total,journal.tail().unwrap().offset,encode_ns,journal_ns,apply_ns,old_total,old_ns,anchor_bytes*(i as u64+1));
        }
    }
    assert!(projected.identical(&peer));
    assert_eq!(projected.count(), 1500);
    // Trash/restore exact old revision lineage, no wire plaintext for prior
    // password or previous password-history records.
    let deleted = projected
        .apply(token().unwrap(), Change::Delete(heads[0]))
        .unwrap()
        .item;
    let restored = projected
        .apply(token().unwrap(), Change::Restore(deleted))
        .unwrap()
        .item;
    for item in [deleted, restored] {
        let op = RevisionOperation::from_history(&projected, item).unwrap();
        let body = cipher.seal(&mut op.encode().unwrap()).unwrap();
        journal.append(&auth, &body, || Ok(())).unwrap();
        assert_eq!(op.apply(&mut peer), Ok(Applied::Changed));
        assert_eq!(op.apply(&mut peer), Ok(Applied::Replayed));
    }
    let expected = journal.tail().unwrap();
    drop(journal);
    let mut recovered = checkpoint;
    let reopened = Journal::open(
        &journal_path,
        &auth,
        |body| {
            RevisionOperation::decode(&cipher.open(body)?)?.apply(&mut recovered)?;
            Ok(())
        },
        || Ok(()),
    )
    .unwrap();
    assert_eq!(reopened.tail().unwrap(), expected);
    assert!(recovered.identical(&projected));
    assert!(peer.identical(&projected));
    assert_eq!(fs::metadata(&journal_path).unwrap().len(), expected.offset);
    // Exact 100 old writes vs corresponding encrypted message/append bytes;
    // checkpoint and journal are distinct. No "provider footprint" claim here.
    assert!(old_total > 100 * checkpoint_bytes as u64 / 2);
    eprintln!(
        "checkpoint_bytes={} journal_1002_bytes={} exact_revision_count={}",
        checkpoint_bytes,
        expected.offset,
        recovered.count()
    );
}

#[test]
fn encrypted_passkey_insert_and_password_delta_preserve_exact_private_credential() {
    use crate::portable_ceremony::{desktop_assert, DesktopRequest};
    use data_encoding::BASE64URL_NOPAD;
    use p256::{
        ecdsa::{signature::Verifier, Signature, VerifyingKey},
        pkcs8::EncodePrivateKey,
        SecretKey,
    };
    let private = SecretKey::from_slice(&[17; 32]).unwrap();
    let der = private.to_pkcs8_der().unwrap();
    let item = json!({"object":"item","id":"00112233-4455-6677-8899-aabbccddeeff","type":1,
      "name":"fixture","favorite":false,"login":{"username":"synthetic","password":"synthetic old",
      "fido2Credentials":[{"credentialId":"b64.AQIDBA","keyType":"public-key","keyAlgorithm":"ECDSA",
      "keyCurve":"P-256","keyValue":BASE64URL_NOPAD.encode(der.as_bytes()),"rpId":"rp.invalid",
      "userHandle":"BQYH","counter":"0","discoverable":"true"}]}});
    let plan = prepare_cli(&serde_json::to_vec(&vec![item]).unwrap(), [7; 32]).unwrap();
    assert_eq!(plan.report.passkeys, 1);
    let mut source = History::new();
    source.import_portable(&plan).unwrap();
    let root = source.summaries(View::Live)[0].item;
    let edit = Edit::Field {
        kind: 3,
        index: 0,
        value: Some("synthetic new".into()),
    };
    let next = source.edit_portable(root, &edit).unwrap().unwrap();
    let modified = source
        .append_portable(token().unwrap(), root, next)
        .unwrap()
        .item;
    let op = RevisionOperation::from_history(&source, modified).unwrap();
    assert!(matches!(&op.data, Data::Portable(_)));
    let plain = op.encode().unwrap();
    // Native private key stored only in the initial credential record, not
    // duplicated into ordinary password mutation.
    assert!(!plain
        .windows(b"private_key_pkcs8".len())
        .any(|x| x == b"private_key_pkcs8"));
    let dir = tempfile::tempdir().unwrap();
    let vault = dir.path().join("vault");
    let jp = dir.path().join("journal");
    let recipient_pass = b"synthetic recipient test";
    let mut recipient =
        Engine::create(&vault, recipient_pass, token().unwrap(), || Ok(())).unwrap();
    let session = Session::derive(b"synthetic account key", [1; 16]).unwrap();
    let auth = JournalAuth::new(&session, recipient.id(), [3; 32]).unwrap();
    let cipher = OperationCipher::account(&session, [4; 32], [5; 32], [6; 32]).unwrap();
    OpenOptions::new()
        .create_new(true)
        .mode(0o600)
        .write(true)
        .open(&jp)
        .unwrap()
        .sync_all()
        .unwrap();
    File::open(dir.path()).unwrap().sync_all().unwrap();
    Journal::initialize_anchor(&jp, &auth, || Ok(())).unwrap();
    let mut journal = Journal::open(&jp, &auth, |_| panic!("empty"), || Ok(())).unwrap();
    for r in [root, modified] {
        let op = RevisionOperation::from_history(&source, r).unwrap();
        let mut clear = op.encode().unwrap();
        let opaque = cipher.seal(&mut clear).unwrap();
        journal.append(&auth, &opaque, || Ok(())).unwrap();
    }
    drop(journal);
    let mut history = History::new();
    Journal::open(
        &jp,
        &auth,
        |opaque| {
            RevisionOperation::decode(&cipher.open(opaque)?)?.apply(&mut history)?;
            Ok(())
        },
        || Ok(()),
    )
    .unwrap();
    assert!(history.identical(&source));
    // Explicit existing native engine/signing oracle only; final operation
    // engine accesses reopened checkpoint+journal directly, not full copy.
    recipient.accept_vault(&vault, &history, || Ok(())).unwrap();
    drop(recipient);
    let recipient = Engine::unlock(&vault, recipient_pass, None).unwrap();
    let request = DesktopRequest::parse(
        &serde_json::to_vec(&json!({
            "origin":"https://login.rp.invalid","rpId":"rp.invalid",
            "challenge":BASE64URL_NOPAD.encode(&[8;32]),"allowCredentialIds":["AQIDBA"]
        }))
        .unwrap(),
    )
    .unwrap();
    let bytes = desktop_assert(
        &recipient,
        &vault,
        &request,
        modified,
        &[1, 2, 3, 4],
        recipient_pass,
    )
    .unwrap();
    let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let mut signed = BASE64URL_NOPAD
        .decode(value["authenticatorData"].as_str().unwrap().as_bytes())
        .unwrap();
    let client = BASE64URL_NOPAD
        .decode(value["clientDataJSON"].as_str().unwrap().as_bytes())
        .unwrap();
    signed.extend_from_slice(&Sha256::digest(client));
    let sig = BASE64URL_NOPAD
        .decode(value["signature"].as_str().unwrap().as_bytes())
        .unwrap();
    VerifyingKey::from(private.public_key())
        .verify(&signed, &Signature::from_der(&sig).unwrap())
        .unwrap();
}
