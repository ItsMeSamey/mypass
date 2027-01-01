//! Locked clients can only create a new authenticated envelope in a private vault
//! directory. Only a normal, authenticated unlock can publish and remove one.
use super::Engine;
use crate::{crypto, history::Change, model::Record, storage, token, Error, Id, Item, Result};
use chacha20poly1305::{AeadInPlace, KeyInit, Tag, XChaCha20Poly1305, XNonce};
use data_encoding::HEXLOWER;
use ml_kem::{
    ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey},
    Decapsulate, Encapsulate, KeyExport, TryKeyInit,
};
use std::{
    fs,
    io::{self, Read, Write},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};
use zeroize::{Zeroize, Zeroizing};

const MAGIC: &[u8; 8] = b"MPDROP\0\x01";
const KEY_SIZE: usize = 8 + 16 + 1184;
const HEAD: usize = 8 + 16 + 24 + 1088;
const MAX: usize = 65536;
const LIMIT: usize = 128;

fn sidecar(path: &Path, extension: &str) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push(".deposit-");
    p.push(extension);
    p.into()
}

fn private(path: &Path) -> Result<()> {
    let m = path.symlink_metadata().map_err(|_| Error::Io)?;
    if !m.is_file()
        || m.nlink() != 1
        || m.uid() != unsafe { libc::geteuid() }
        || m.mode() & 0o077 != 0
    {
        return Err(Error::Invalid);
    }
    Ok(())
}

fn pending(path: &Path) -> Result<Vec<(Id, PathBuf)>> {
    let mut files = Vec::new();
    let prefix = sidecar(path, "");
    let prefix = prefix
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or(Error::Invalid)?;
    for file in fs::read_dir(path.parent().ok_or(Error::Invalid)?).map_err(|_| Error::Io)? {
        let file = file.map_err(|_| Error::Io)?;
        let name = file.file_name();
        let Some(hex) = name
            .to_str()
            .and_then(|n| n.strip_prefix(prefix))
            .filter(|id| id.len() == 32)
        else {
            continue;
        };
        let Some(id) = HEXLOWER
            .decode(hex.as_bytes())
            .ok()
            .and_then(|b| Id::try_from(b).ok())
        else {
            continue;
        };
        files.push((id, file.path()));
        if files.len() == LIMIT {
            break;
        }
    }
    Ok(files)
}

fn seal(public: &[u8], record: &Record) -> Result<Vec<u8>> {
    let key = EncapsulationKey::new_from_slice(public).map_err(|_| Error::Invalid)?;
    let (ct, mut secret) = key.encapsulate();
    let cipher = XChaCha20Poly1305::new_from_slice(&secret).map_err(|_| Error::Invalid)?;
    secret.zeroize();
    let nonce = crypto::random::<24>()?;
    let mut frame = Zeroizing::new(Vec::with_capacity(MAX));
    frame.extend_from_slice(MAGIC);
    frame.extend_from_slice(&record.id);
    frame.extend_from_slice(&nonce);
    frame.extend_from_slice(&ct);
    serde_json::to_writer(&mut *frame, record).map_err(|_| Error::Invalid)?;
    if frame.len() > MAX - 16 {
        return Err(Error::TooLarge);
    }
    let (aad, data) = frame.split_at_mut(HEAD);
    let tag = cipher
        .encrypt_in_place_detached(XNonce::from_slice(&nonce), aad, data)
        .map_err(|_| Error::Invalid)?;
    frame.extend_from_slice(&tag);
    Ok(std::mem::take(&mut *frame))
}

fn open(key: &DecapsulationKey, id: Id, frame: &[u8]) -> Result<Record> {
    if !(HEAD + 17..=MAX).contains(&frame.len()) || !frame.starts_with(MAGIC) || frame[8..24] != id
    {
        return Err(Error::Invalid);
    }
    let ct = Ciphertext::try_from(&frame[48..HEAD]).map_err(|_| Error::Invalid)?;
    let mut secret = key.decapsulate(&ct);
    let cipher = XChaCha20Poly1305::new_from_slice(&secret).map_err(|_| Error::Invalid)?;
    secret.zeroize();
    let end = frame.len() - 16;
    let mut plain = Zeroizing::new(frame[HEAD..end].to_vec());
    cipher
        .decrypt_in_place_detached(
            XNonce::from_slice(&frame[24..48]),
            &frame[..HEAD],
            &mut plain,
            Tag::from_slice(&frame[end..]),
        )
        .map_err(|_| Error::Authentication)?;
    let record: Record = serde_json::from_slice(&plain).map_err(|_| Error::Invalid)?;
    if record.id != id || record.deleted.is_some() || !matches!(record.item, Item::Login { .. }) {
        return Err(Error::Invalid);
    }
    record.item.validate()?;
    Ok(record)
}

pub(crate) fn deposit(path: &Path, item: Item) -> Result<()> {
    if !path.is_absolute() || !matches!(item, Item::Login { .. }) {
        return Err(Error::Invalid);
    }
    item.validate()?;
    private(path)?;
    let snapshot = storage::read(path, crypto::MAX_FILE)?;
    let key = sidecar(path, "key");
    private(&key)?;
    let public = storage::read(&key, KEY_SIZE)?;
    let salt = if snapshot.len() >= 64 && snapshot.starts_with(b"MYPASS\x03") {
        Some(<[u8; 16]>::try_from(&snapshot[8..24]).unwrap())
    } else {
        crate::storage::generation::locked_pointer_salt(&snapshot)
    };
    if public.len() != KEY_SIZE
        || !public.starts_with(MAGIC)
        || salt.is_none_or(|salt| public[8..24] != salt)
    {
        return Err(Error::Invalid);
    }
    let id = token()?;
    let frame = seal(
        &public[24..],
        &Record {
            id,
            deleted: None,
            item,
        },
    )?;
    let dest = sidecar(path, &HEXLOWER.encode(&id));
    storage::publish_snapshot(path, &snapshot, &dest, &frame, || {
        if pending(path)?.len() >= LIMIT {
            return Err(Error::TooLarge);
        }
        if storage::read(&key, KEY_SIZE)? != public {
            return Err(Error::Conflict);
        }
        Ok(())
    })
}

#[cfg(all(feature = "centeral", target_os = "linux"))]
pub(crate) fn desktop() -> bool {
    #[derive(serde::Deserialize, Zeroize)]
    #[serde(deny_unknown_fields)]
    #[zeroize(drop)]
    struct Input {
        op: String,
        path: String,
        title: String,
        origin: String,
        username: String,
        password: String,
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX + 1));
    if io::stdin()
        .take(MAX as u64 + 1)
        .read_to_end(&mut bytes)
        .is_err()
        || bytes.len() > MAX
        || bytes.last() != Some(&b'\n')
    {
        return false;
    }
    let Ok(mut input) = serde_json::from_slice::<Input>(&bytes) else {
        return false;
    };
    if input.op != "deposit" {
        return false;
    }
    let item = Item::Login {
        notes: None,
        totp: None,
        title: std::mem::take(&mut input.title),
        origin: std::mem::take(&mut input.origin),
        username: std::mem::take(&mut input.username),
        password: std::mem::take(&mut input.password),
    };
    deposit(Path::new(&input.path), item).is_ok() && io::stdout().write_all(b"OK\n").is_ok()
}

impl Engine {
    // One deterministic, domain-separated key per authenticated local vault.
    // No private key file, background password or server-side key is required.
    pub(crate) fn collect_deposits(&mut self, path: &Path, live: impl Fn() -> bool) -> Result<()> {
        if !live() {
            return Err(Error::Canceled);
        }
        let key = self.session.deposit_key(self.id());
        let mut public = Vec::with_capacity(KEY_SIZE);
        public.extend_from_slice(MAGIC);
        public.extend_from_slice(&self.committed[8..24]);
        public.extend_from_slice(&key.encapsulation_key().to_bytes());
        let name = sidecar(path, "key");
        // An unavailable inbox must not disable normal vault access.
        if !name.try_exists().unwrap_or(true) {
            let _ = storage::publish_snapshot(path, &self.committed, &name, &public, || Ok(()));
        } else if private(&name).is_ok() {
            if let Ok(old) = storage::read(&name, KEY_SIZE) {
                if old != public {
                    let _ = storage::write_guarded(&name, Some(&old), &public, || {
                        if storage::read(path, crypto::MAX_FILE)? != *self.committed {
                            return Err(Error::Conflict);
                        }
                        Ok(())
                    });
                }
            }
        }
        let Ok(files) = pending(path) else {
            return Ok(());
        };
        if files.is_empty() {
            return Ok(());
        }
        let mut next = self.document.clone();
        let mut accepted = Vec::new();
        for (id, file) in files {
            if !live() {
                return Err(Error::Canceled);
            }
            if id == next.created_by || Some(id) == next.migrated_by || private(&file).is_err() {
                continue;
            }
            let Ok(frame) = storage::read(&file, MAX) else {
                continue;
            };
            let Ok(mut record) = open(&key, id, &frame) else {
                continue;
            };
            let item = std::mem::replace(
                &mut record.item,
                Item::SecureNote {
                    title: String::new(),
                    body: String::new(),
                },
            );
            if next.history.apply(id, Change::Insert(item)).is_ok() {
                accepted.push((file, frame));
            }
        }
        if accepted.is_empty() {
            return Ok(());
        }
        if next.history.count() != self.history().count() {
            match self.publish(path, next, || {
                if live() {
                    Ok(())
                } else {
                    Err(Error::Canceled)
                }
            }) {
                Ok(()) => {}
                Err(Error::TooLarge | Error::Busy) => return Ok(()),
                Err(e) => return Err(e),
            }
        }
        // A prior failure may have published the item without syncing the
        // directory. Confirm durability before retiring any replayed request.
        storage::confirm(path, &self.committed)?;
        if let Ok(_guard) = storage::current(path, &self.committed) {
            for (file, frame) in accepted {
                if storage::read(&file, MAX).is_ok_and(|b| b == frame) {
                    let _ = fs::remove_file(file);
                }
            }
        }
        Ok(())
    }
}

/// Native same authenticated app-owned mutation backend, including
/// linked/offline account delta. Caller supplies actual local actor apply
/// route; this module never falls back to whole vault or provider KV.
#[derive(Default, Debug, PartialEq, Eq)]
pub(crate) struct InboxReport {
    pub accepted: usize,
    pub pending: usize,
    pub key_error: Option<Error>,
    pub scan_error: Option<Error>,
    pub retained_errors: Vec<(Id, Error)>,
}
pub(crate) fn collect_native<G>(
    engine: &mut super::operation::NativeVault,
    path: &Path,
    live: impl Fn() -> bool,
    mut apply: impl FnMut(
        &mut super::operation::NativeVault,
        Id,
        Item,
    ) -> Result<crate::history::operation::indexed::LocalMutation>,
    owner: impl Fn() -> Result<G>,
) -> Result<InboxReport> {
    use crate::engine::VaultRead;
    use crate::history::operation::indexed::LocalMutation;
    if !live() {
        return Err(Error::Canceled);
    }
    {
        let _guard = engine.current_proof().current(path)?;
        let _owner = owner()?;
    }
    let (salt, key) = engine.deposit_context();
    let mut public = Vec::with_capacity(KEY_SIZE);
    public.extend_from_slice(MAGIC);
    public.extend_from_slice(&salt);
    public.extend_from_slice(&key.encapsulation_key().to_bytes());
    let mut report = InboxReport::default();
    if let Err(err) = engine.publish_deposit_key(&public, || owner()) {
        // Exact issue visible to actor UI, but inaccessible/invalid inbox
        // sidecar itself need not block normal authenticated vault access.
        {
            let _guard = engine.current_proof().current(path)?;
        }
        report.key_error = Some(err);
    }
    let files = match pending(path) {
        Ok(files) => files,
        Err(err) => {
            report.scan_error = Some(err);
            return Ok(report);
        }
    };
    for (id, file) in files {
        if !live() {
            return Err(Error::Canceled);
        }
        if let Err(err) = private(&file) {
            report.pending += 1;
            report.retained_errors.push((id, err));
            continue;
        }
        let frame = match storage::read(&file, MAX) {
            Ok(frame) => frame,
            Err(err) => {
                report.pending += 1;
                report.retained_errors.push((id, err));
                continue;
            }
        };
        let mut record = match open(&key, id, &frame) {
            Ok(record) => record,
            Err(err) => {
                report.pending += 1;
                report.retained_errors.push((id, err));
                continue;
            }
        };

        let item = std::mem::replace(
            &mut record.item,
            Item::SecureNote {
                title: String::new(),
                body: String::new(),
            },
        );
        let receipt = match apply(engine, id, item.clone()) {
            Ok(LocalMutation::Updated(receipt) | LocalMutation::Replayed(receipt))
                if receipt.request == id =>
            {
                receipt
            }
            Ok(_) => {
                report.pending += 1;
                report.retained_errors.push((id, Error::Authentication));
                continue;
            }
            Err(Error::Canceled) => return Err(Error::Canceled),
            Err(err) => {
                // Malformed/conflicting/stale deposit remains sealed;
                // genuinely stale/uncertain native authority still revokes.
                if matches!(err, Error::Uncertain | Error::Io) {
                    return Err(err);
                }
                {
                    let _guard = engine.current_proof().current(path)?;
                }
                report.pending += 1;
                report.retained_errors.push((id, err));
                continue;
            }
        };
        if !live() {
            return Err(Error::Canceled);
        }
        match engine.retire_deposit_frame(receipt, &item, &frame, || owner()) {
            Ok(()) => report.accepted += 1,
            Err(Error::Canceled) => return Err(Error::Canceled),
            Err(err) => {
                let _guard = engine.current_proof().current(path)?;
                report.pending += 1;
                report.retained_errors.push((id, err));
            }
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::history::View;
    use std::os::unix::fs::{symlink, PermissionsExt};

    const PASS: &[u8] = b"synthetic-local-unlock";
    fn login(title: &str) -> Item {
        Item::Login {
            notes: None,
            totp: None,
            title: title.into(),
            username: "fixture-user".into(),
            origin: "https://deposit.invalid".into(),
            password: "fixture-password".into(),
        }
    }
    fn create(path: &Path) {
        let mut engine = Engine::create(path, PASS, token().unwrap(), || Ok(())).unwrap();
        engine.collect_deposits(path, || true).unwrap();
    }
    #[test]
    fn old_locked_envelope_survives_native_binding_and_new_locked_deposit_replay() {
        use crate::crypto::Session;
        use crate::engine::operation::{
            tests::{open_fixture, seal_fixture},
            NativeVault,
        };
        use crate::history::operation::{
            migration::{Fence, Source},
            progress::Writer,
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault");
        let mut old = Engine::create(&path, PASS, token().unwrap(), || Ok(())).unwrap();
        old.collect_deposits(&path, || true).unwrap();
        let public = storage::read(&sidecar(&path, "key"), KEY_SIZE).unwrap();
        deposit(&path, login("before cutover")).unwrap();
        let (id, frame_path) = pending(&path).unwrap().pop().unwrap();
        let sealed = storage::read(&frame_path, MAX).unwrap();
        let mut shadow = NativeVault::stage_legacy_shadow(&path, &old, PASS, || Ok(())).unwrap();
        let writer = Writer {
            account: [31; 32],
            incarnation: [32; 32],
            writer: [33; 32],
        };
        let fence = Fence {
            source: Source {
                account: writer.account,
                incarnation: writer.incarnation,
                replica: [34; 32],
                core: [35; 32],
                generation: [36; 32],
            },
            upper_exclusive: 0,
            genesis: [37; 32],
            expected_chain: [37; 32],
            canonical_digest: [38; 32],
        };
        shadow
            .begin_legacy(
                &[fence],
                [39; 32],
                writer.writer,
                || -> Result<()> { panic!() },
                || Ok(()),
            )
            .unwrap();
        let candidate = shadow
            .prepare_shadow_candidate(&path, &old, &[fence], [39; 32])
            .unwrap();
        let mut ready = candidate.stage(PASS, || Ok(())).unwrap();
        let mut native = ready.activate(|| Ok(()), || Ok(())).unwrap();
        let pointer = storage::read(&path, crypto::MAX_FILE).unwrap();
        assert_eq!(
            storage::read(&sidecar(&path, "key"), KEY_SIZE).unwrap(),
            public
        );
        let before = native.snapshot();
        deposit(&path, login("after cutover")).unwrap();
        assert_eq!(storage::read(&path, crypto::MAX_FILE).unwrap(), pointer);
        assert!(std::sync::Arc::ptr_eq(&before, &native.snapshot()));
        let session = Session::derive(b"synthetic account inbox", [40; 16]).unwrap();
        let mut offers = 0;
        assert_eq!(
            collect_native(
                &mut native,
                &path,
                || false,
                |_, _, _| panic!("canceled apply"),
                || Ok(())
            ),
            Err(Error::Canceled)
        );
        let report = collect_native(
            &mut native,
            &path,
            || true,
            |vault, id, item| {
                vault.change_account(
                    id,
                    Change::Insert(item),
                    false,
                    writer,
                    |prior, payload| seal_fixture(&session, writer, prior, payload),
                    || Ok(()),
                    || Ok(()),
                    |_| offers += 1,
                )
            },
            || Ok(()),
        )
        .unwrap();
        assert_eq!(report.accepted, 2);
        assert_eq!(report.pending, 0);
        assert_eq!(report.key_error, None);
        assert!(report.retained_errors.is_empty());
        assert_eq!(offers, 2);
        assert!(pending(&path).unwrap().is_empty());
        assert_eq!(
            storage::read(&sidecar(&path, "key"), KEY_SIZE).unwrap(),
            public
        );
        assert!(native.history().receipt(id).is_some());
        let expected = native.history().clone();
        drop(native);
        let mut native = NativeVault::unlock(
            &path,
            PASS,
            Some(old.id()),
            |desc, body| open_fixture(&session, desc, body),
            || Ok(()),
        )
        .unwrap();
        assert!(native.history().identical(&expected));
        // Same valid recipient envelope format and SAME request ID, but
        // different original semantic input. Even if a caller mistakenly
        // returns an existing durable receipt as replay, refuse to retire
        // this distinct authenticated frame. Original identical replay
        // remains write/offer-free below.
        let different = seal(
            &public[24..],
            &Record {
                id,
                deleted: None,
                item: login("distinct replay collision"),
            },
        )
        .unwrap();
        storage::write(&frame_path, None, &different).unwrap();
        let existing = native.history().receipt(id).unwrap();
        let before = native.snapshot();
        let collision = collect_native(
            &mut native,
            &path,
            || true,
            |_, request, _| {
                assert_eq!(request, id);
                Ok(crate::history::operation::indexed::LocalMutation::Replayed(
                    existing,
                ))
            },
            || Ok(()),
        )
        .unwrap();
        assert_eq!(collision.pending, 1);
        assert_eq!(collision.retained_errors, vec![(id, Error::Conflict)]);
        assert_eq!(storage::read(&frame_path, MAX).unwrap(), different);
        assert!(std::sync::Arc::ptr_eq(&before, &native.snapshot()));
        storage::write(&frame_path, Some(&different), &sealed).unwrap();
        let before = native.snapshot();
        let report = collect_native(
            &mut native,
            &path,
            || true,
            |vault, id, item| {
                vault.change_account(
                    id,
                    Change::Insert(item),
                    false,
                    writer,
                    |_, _| -> Result<crate::engine::operation::SealedOrigin> {
                        panic!("duplicate deposit seal")
                    },
                    || Ok(()),
                    || -> Result<()> { panic!("duplicate deposit write") },
                    |_| panic!("duplicate deposit offer"),
                )
            },
            || Ok(()),
        )
        .unwrap();
        assert_eq!(report.accepted, 1);
        assert!(pending(&path).unwrap().is_empty());
        assert!(std::sync::Arc::ptr_eq(&before, &native.snapshot()));
        let mut damaged = sealed;
        let end = damaged.len() - 1;
        damaged[end] ^= 1;
        storage::write(&frame_path, None, &damaged).unwrap();
        let report = collect_native(
            &mut native,
            &path,
            || true,
            |_, _, _| panic!("corrupt deposit apply"),
            || Ok(()),
        )
        .unwrap();
        assert_eq!(report.pending, 1);
        assert_eq!(report.retained_errors, vec![(id, Error::Authentication)]);
        assert_eq!(storage::read(&frame_path, MAX).unwrap(), damaged);
        assert!(shadow.current().is_ok());
    }
    #[test]
    fn locked_insertion_is_sealed_and_replay_is_idempotent() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("vault.mypass");
        create(&path);
        let before = fs::read(&path).unwrap();
        let side = sidecar(&path, "key");
        assert_eq!(side.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        let public = fs::read(&side).unwrap();
        deposit(&path, login("first")).unwrap();
        deposit(&path, login("second")).unwrap();
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(fs::read(&side).unwrap(), public);
        let files = pending(&path).unwrap();
        assert_eq!(files.len(), 2);
        let copy = fs::read(&files[0].1).unwrap();
        for secret in [
            "fixture-password",
            "fixture-user",
            "deposit.invalid",
            "first",
            "second",
        ] {
            assert!(!copy.windows(secret.len()).any(|w| w == secret.as_bytes()));
        }
        assert!(Engine::unlock(&path, b"wrong", None).is_err());
        assert_eq!(pending(&path).unwrap().len(), 2);
        let mut engine = Engine::unlock(&path, PASS, None).unwrap();
        assert_eq!(
            engine.collect_deposits(&path, || false),
            Err(Error::Canceled)
        );
        assert_eq!(fs::read(&path).unwrap(), before);
        engine.collect_deposits(&path, || true).unwrap();
        assert!(pending(&path).unwrap().is_empty());
        let after = fs::read(&path).unwrap();
        let rows = engine.history().summaries(View::Live);
        assert_eq!(rows.len(), 2);
        for title in ["first", "second"] {
            assert!(rows
                .iter()
                .any(|r| engine.history().reveal(r.item).unwrap() == &login(title)));
        }
        storage::write(&files[0].1, None, &copy).unwrap();
        let mut engine = Engine::unlock(&path, PASS, None).unwrap();
        engine.collect_deposits(&path, || true).unwrap();
        assert_eq!(fs::read(&path).unwrap(), after);
        assert!(pending(&path).unwrap().is_empty());
    }
    #[test]
    fn corrupt_envelopes_and_different_vault_keys_stay_pending() {
        let temp = tempfile::tempdir().unwrap();
        let a = temp.path().join("a");
        let b = temp.path().join("b");
        create(&a);
        create(&b);
        let before = fs::read(&b).unwrap();
        deposit(&a, login("first")).unwrap();
        let (id, file) = pending(&a).unwrap().pop().unwrap();
        let bytes = fs::read(&file).unwrap();
        let other = sidecar(&b, &HEXLOWER.encode(&id));
        storage::write(&other, None, &bytes).unwrap();
        let mut engine = Engine::unlock(&b, PASS, None).unwrap();
        engine.collect_deposits(&b, || true).unwrap();
        assert_eq!(fs::read(&b).unwrap(), before);
        assert!(other.exists());
        for pos in [0, 8, 24, 48, HEAD, bytes.len() - 1] {
            let mut corrupt = bytes.clone();
            corrupt[pos] ^= 1;
            fs::write(&file, &corrupt).unwrap();
            let mut engine = Engine::unlock(&a, PASS, None).unwrap();
            engine.collect_deposits(&a, || true).unwrap();
            assert_eq!(engine.history().count(), 0);
            assert!(file.exists());
        }
        deposit(&a, login("valid")).unwrap();
        let mut engine = Engine::unlock(&a, PASS, None).unwrap();
        engine.collect_deposits(&a, || true).unwrap();
        assert_eq!(engine.history().count(), 1);
        assert!(file.exists());
        let key = sidecar(&a, "key");
        fs::remove_file(&key).unwrap();
        symlink(sidecar(&b, "key"), &key).unwrap();
        assert!(deposit(&a, login("denied")).is_err());
        assert!(deposit(
            &a,
            Item::SecureNote {
                title: "note".into(),
                body: "body".into()
            }
        )
        .is_err());
    }
    #[test]
    fn canceled_publication_preserves_envelope_until_next_unlock() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("vault");
        create(&path);
        deposit(&path, login("queued")).unwrap();
        let mut engine = Engine::unlock(&path, PASS, None).unwrap();
        let calls = std::cell::Cell::new(0);
        assert_eq!(
            engine.collect_deposits(&path, || {
                calls.set(calls.get() + 1);
                calls.get() < 3
            }),
            Err(Error::Canceled)
        );
        assert_eq!(engine.history().count(), 0);
        assert_eq!(pending(&path).unwrap().len(), 1);
        let mut engine = Engine::unlock(&path, PASS, None).unwrap();
        engine.collect_deposits(&path, || true).unwrap();
        assert_eq!(engine.history().count(), 1);
        assert!(pending(&path).unwrap().is_empty());
    }
}
