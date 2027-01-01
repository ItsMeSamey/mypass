//! Local app-owned ciphertext only. Provider-facing authenticated transport is
//! deliberately not implemented here: the generic body API owns routing, current
//! roster/incarnation, exact cursor acknowledgements and cancellation.
//! No password, user item names or decrypted history ever enter the spool.
use super::*;
mod retention;
use crate::storage;
const OWNED_BODY_LIMIT: usize = crate::crypto::MAX_FILE;
use std::{
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct OpaqueBody {
    pub(crate) digest: [u8; 32],
    pub(crate) len: u64,
}

impl OpaqueBody {
    pub(crate) fn describe(bytes: &[u8]) -> Result<Self> {
        if !(1..=OWNED_BODY_LIMIT).contains(&bytes.len()) {
            return Err(Error::TooLarge);
        }
        Ok(Self {
            digest: Sha256::digest(bytes).into(),
            len: bytes.len() as u64,
        })
    }
    fn verify(&self, bytes: &[u8]) -> Result<()> {
        if self == &Self::describe(bytes)? {
            Ok(())
        } else {
            Err(Error::Authentication)
        }
    }
}

fn binding(account: &str, writer: &str) -> Result<()> {
    if device(&mut account.as_bytes())? != account || device(&mut writer.as_bytes())? != writer {
        return Err(Error::Invalid);
    }
    Ok(())
}

fn export_path(vault: &Path, account: &str, writer: &str, body: &OpaqueBody) -> Result<PathBuf> {
    binding(account, writer)?;
    if !(1..=OWNED_BODY_LIMIT as u64).contains(&body.len) {
        return Err(Error::TooLarge);
    }
    let parent = vault
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or(Error::Invalid)?;
    // Canonical 64-byte account/writer inputs have fixed lengths. Filename
    // binds both identities to the body and cannot encode a relative path.
    let name = Sha256::new()
        .chain_update(b"mypass-owner-body-v1")
        .chain_update(account.as_bytes())
        .chain_update(writer.as_bytes())
        .chain_update(body.digest)
        .chain_update(body.len.to_be_bytes())
        .finalize();
    Ok(parent.join(format!(
        ".mypass-sync-body-{}",
        data_encoding::HEXLOWER.encode(&name)
    )))
}

/// Persist exact current portable ciphertext after local vault commit. Never
/// overwrite an earlier immutable body, even when that body has the same writer.
pub(crate) fn persist_export(
    vault: &Path,
    account: &str,
    writer: &str,
    session: &Session,
    engine: &Engine,
    bytes: &[u8],
    fence: impl Fn() -> Result<()>,
) -> Result<OpaqueBody> {
    binding(account, writer)?;
    let body = OpaqueBody::describe(bytes)?;
    let (id, records, fields) = decode(session, account, writer, bytes)?;
    if !fields
        || id != engine.id()
        || !records.contains_snapshot(engine.history())
        || !engine.history().contains_snapshot(&records)
    {
        return Err(Error::Conflict);
    }
    let path = export_path(vault, account, writer, &body)?;
    let snapshot = engine.snapshot();
    // Most unchanged exchanges already have the exact immutable body. Do not
    // re-stage and fsync megabytes merely to discover the name exists.
    if std::fs::symlink_metadata(&path).is_ok() {
        storage::confirm_snapshot(vault, &snapshot, &path, bytes, || fence())?;
        return Ok(body);
    }
    match storage::publish_snapshot(vault, &snapshot, &path, bytes, || fence()) {
        Ok(()) => (),
        // Idempotent restart: only the exact existing ciphertext is acceptable.
        Err(Error::Conflict) => {
            storage::confirm_snapshot(vault, &snapshot, &path, bytes, || fence())?;
        }
        Err(e) => return Err(e),
    }
    // Publication and its fsync preceded this final liveness fence. An aborted
    // offer may safely leave its immutable opaque file for retry; no ACK exists.
    fence()?;
    Ok(body)
}

/// Serve a fresh verified immutable descriptor, not a provider-accessible path.
/// Caller MUST establish current typed owner/account/roster/head authority first.
/// Locked operation uses only the already app-owned ciphertext; no decrypt/key.
pub(crate) fn open_export(
    vault: &Path,
    account: &str,
    writer: &str,
    body: &OpaqueBody,
) -> Result<File> {
    let path = export_path(vault, account, writer, body)?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
        .map_err(|_| Error::Io)?;
    let meta = file.metadata().map_err(|_| Error::Io)?;
    // Only immutable owner-private regular files are ever served. This
    // module never opens an export for write. Retirement must wait until
    // every active predecessor lease is terminal: unlink changes inode ctime
    // and intentionally invalidates the provider's exact source FD fence.
    if !meta.is_file()
        || meta.len() != body.len
        || meta.mode() & 0o077 != 0
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.nlink() != 1
    {
        return Err(Error::Conflict);
    }
    let mut digest = Sha256::new();
    let mut count = 0u64;
    let mut scratch = [0u8; 32 * 1024];
    {
        let mut bounded = (&mut file).take(body.len + 1);
        loop {
            let n = bounded.read(&mut scratch).map_err(|_| Error::Io)?;
            if n == 0 {
                break;
            }
            count += n as u64;
            digest.update(&scratch[..n]);
        }
    }
    if count != body.len || digest.finalize().as_slice() != body.digest {
        return Err(Error::Authentication);
    }
    file.seek(SeekFrom::Start(0)).map_err(|_| Error::Io)?;
    Ok(file)
}

fn authenticated_incoming(
    account: &str,
    local: &str,
    writer: &str,
    session: &Session,
    engine: &Engine,
    body: &OpaqueBody,
    bytes: &[u8],
) -> Result<History> {
    binding(account, local)?;
    binding(account, writer)?;
    body.verify(bytes)?;
    let (id, incoming, _) = decode(session, account, writer, bytes)?;
    if writer == local && id != engine.id() {
        return Err(Error::Conflict);
    }
    Ok(incoming)
}

/// Authenticate and durably accept one CURRENT app head with existing v3
/// convergence semantics. The exact typed owner/roster/head fence must be
/// supplied by the live authenticated transport. Success precedes ACK.
pub(crate) fn accept_body(
    path: &Path,
    account: &str,
    local: &str,
    writer: &str,
    session: &Session,
    engine: &mut Engine,
    body: &OpaqueBody,
    bytes: &[u8],
    fence: impl Fn() -> Result<()>,
) -> Result<()> {
    let incoming = authenticated_incoming(account, local, writer, session, engine, body, bytes)?;
    let mut merged = engine.history().clone();
    if !merged.contains_snapshot(&incoming) {
        merged.merge(&incoming)?;
    }
    merged.converge()?;
    if !merged.contains_snapshot(&incoming) {
        return Err(Error::Conflict);
    }
    engine.accept_vault(path, &merged, || fence())?;
    if !engine.history().contains_snapshot(&incoming) {
        return Err(Error::Conflict);
    }
    fence()?;
    Ok(())
}

/// One exact legacy opaque envelope, after immutable migration generation,
/// cursor and rolling chain validation. A historical writer may be retired
/// from the live roster; authority comes only from the existing typed
/// historical scope, not a live writer grant. Repeated writer/pages legal.
/// Do NOT converge per page: intermediate synthetic merge revisions would
/// depend on page boundaries and differ from a one-shot historical union.
/// Every original revision and tombstone is durably merged before ACK.
pub(crate) fn accept_legacy_body(
    path: &Path,
    account: &str,
    local: &str,
    writer: &str,
    session: &Session,
    engine: &mut Engine,
    body: &OpaqueBody,
    bytes: &[u8],
    fence: impl Fn() -> Result<()>,
) -> Result<()> {
    // Only historical old KV frames have the original 3 MiB total bound.
    if !(1..=MAX as u64).contains(&body.len) {
        return Err(Error::TooLarge);
    }
    let incoming = authenticated_incoming(account, local, writer, session, engine, body, bytes)?;
    engine.accept_vault(path, &incoming, || fence())?;
    // On replay accept_vault confirms the existing exact file+parent; on
    // change it fsyncs staged file and directory before returning success.
    if !engine.history().contains_snapshot(&incoming) {
        return Err(Error::Conflict);
    }
    fence()?;
    Ok(())
}

/// A legacy provider *metadata* tombstone has no app item deletion semantics.
/// Proof of current durable encrypted vault is still required before ACK.
pub(crate) fn accept_legacy_metadata(
    path: &Path,
    engine: &Engine,
    fence: impl Fn() -> Result<()>,
) -> Result<()> {
    fence()?;
    storage::confirm(path, &engine.snapshot())?;
    fence()?;
    Ok(())
}

/// Only the still-live owner with verified complete upper fence/chain calls
/// this. Converge once after the exact raw historical union, persist local
/// vault, then persist full immutable export. On final receipt replay pass the
/// exact previous app-owned envelope; prepare verifies and reuses it if the
/// complete history is unchanged. Never retire provider history here.
pub(crate) fn finalize_legacy_export(
    path: &Path,
    account: &str,
    local: &str,
    session: &Session,
    engine: &mut Engine,
    previous: Option<&[u8]>,
    complete_fence: impl Fn() -> Result<()>,
) -> Result<OpaqueBody> {
    // Typed caller proves exact coverage before this starts; the same
    // predicate is checked through local commit and immutable publication.
    persist_current_export(
        path,
        account,
        local,
        session,
        engine,
        previous,
        complete_fence,
    )
}

/// Shared current full app-owned encoder (ordinary steady publish or final
/// migration). No old KV 3 MiB total cap: the real crypto MAX_FILE bound
/// applies. Transport still sends bounded chunks through the SDK. Never
/// split a history by dropping revisions, even on a size/encoding failure.
pub(crate) fn persist_current_export(
    path: &Path,
    account: &str,
    local: &str,
    session: &Session,
    engine: &mut Engine,
    previous: Option<&[u8]>,
    fence: impl Fn() -> Result<()>,
) -> Result<OpaqueBody> {
    use std::borrow::Cow;
    binding(account, local)?;
    fence()?;
    let mut merged = engine.history().clone();
    let mut own = None;
    if let Some(previous) = previous {
        OpaqueBody::describe(previous)?;
        let (id, history, fields) = decode(session, account, local, previous)?;
        if id != engine.id() || !fields {
            return Err(Error::Conflict);
        }
        if !merged.contains_snapshot(&history) {
            merged.merge(&history)?;
        }
        own = Some((history.count(), previous));
    }
    merged.converge()?;
    let (merged, bytes) = if let Some((_, old)) = own.filter(|(n, _)| *n == merged.count()) {
        (merged, Cow::Borrowed(old))
    } else {
        let (records, bytes) = seal_snapshot(
            account,
            session,
            engine.id(),
            local,
            merged,
            OWNED_BODY_LIMIT,
        )?;
        (records, Cow::Owned(bytes))
    };
    engine.accept_vault(path, &merged, || fence())?;
    persist_export(path, account, local, session, engine, &bytes, || fence())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        history::{Change, View},
        token, Item,
    };
    const PASS: &[u8] = b"synthetic app-owned fixture";
    fn item(value: &str) -> Item {
        Item::SecureNote {
            title: "fixture".into(),
            body: value.into(),
        }
    }
    fn seal(account: &str, writer: &str, key: &Session, engine: &Engine) -> Vec<u8> {
        prepare(account, key, engine, writer, None, &mut &[0u8; 4][..])
            .unwrap()
            .1
    }

    #[test]
    fn app_owned_exact_body_reopens_and_rejects_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault");
        let account = "a".repeat(64);
        let writer = "b".repeat(64);
        let mut engine = Engine::create(&path, PASS, token().unwrap(), || Ok(())).unwrap();
        engine
            .change(
                &path,
                token().unwrap(),
                Change::Insert(item("only synthetic")),
                || Ok(()),
            )
            .unwrap();
        let key = key(&account, PASS).unwrap();
        let bytes = seal(&account, &writer, &key, &engine);
        let body =
            persist_export(&path, &account, &writer, &key, &engine, &bytes, || Ok(())).unwrap();
        assert_eq!(
            persist_export(&path, &account, &writer, &key, &engine, &bytes, || Ok(())).unwrap(),
            body
        );
        // Existing-name confirmation must hold the source and body directory
        // writer lock through the exact fence: a cooperating concurrent
        // writer attempting to replace the vault cannot slip between checks.
        let snapshot = engine.snapshot();
        assert_eq!(
            persist_export(&path, &account, &writer, &key, &engine, &bytes, || {
                assert_eq!(
                    storage::write(&path, Some(&snapshot), b"unexpected write"),
                    Err(Error::Busy)
                );
                Ok(())
            })
            .unwrap(),
            body
        );
        drop(engine);
        drop(key);
        let mut opened = open_export(&path, &account, &writer, &body).unwrap();
        let mut received = Vec::new();
        opened.read_to_end(&mut received).unwrap();
        assert_eq!(received, bytes);
        assert!(open_export(&path, &"c".repeat(64), &writer, &body).is_err());
        assert!(open_export(&path, &account, &"c".repeat(64), &body).is_err());
        let mut wrong = body.clone();
        wrong.len += 1;
        assert!(open_export(&path, &account, &writer, &wrong).is_err());
        let p = export_path(&path, &account, &writer, &body).unwrap();
        let mut corruption = bytes.clone();
        corruption[80] ^= 1;
        std::fs::write(p, corruption).unwrap();
        assert!(open_export(&path, &account, &writer, &body).is_err());
    }

    #[test]
    fn historical_same_writer_resumes_with_unique_revisions_and_tombstone() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b, c) = (
            dir.path().join("a"),
            dir.path().join("b"),
            dir.path().join("c"),
        );
        let account = "a".repeat(64);
        let writer = "b".repeat(64);
        let local = "d".repeat(64);
        let key = key(&account, PASS).unwrap();
        let mut origin = Engine::create(&a, PASS, token().unwrap(), || Ok(())).unwrap();
        let mut recipient = Engine::create(&c, PASS, token().unwrap(), || Ok(())).unwrap();
        let root = origin
            .change(
                &a,
                token().unwrap(),
                Change::Insert(item("root")),
                || Ok(()),
            )
            .unwrap()
            .item;
        let first = seal(&account, &writer, &key, &origin);
        // Model an authentic historical writer rollback/fork. Both packets
        // bind to the same account, writer and original vault identity, but
        // the later log entry need not contain a unique earlier revision.
        std::fs::copy(&a, &b).unwrap();
        let mut branch = Engine::unlock(&b, PASS, Some(origin.id())).unwrap();
        origin
            .change(&a, token().unwrap(), Change::Delete(root), || Ok(()))
            .unwrap();
        let deleted = seal(&account, &writer, &key, &origin);
        branch
            .change(
                &b,
                token().unwrap(),
                Change::Replace(root, item("offline edit")),
                || Ok(()),
            )
            .unwrap();
        let edit = seal(&account, &writer, &key, &branch);
        assert!(!origin.history().contains_snapshot(branch.history()));
        let latest = OpaqueBody::describe(&deleted).unwrap();
        assert_ne!(latest, OpaqueBody::describe(&edit).unwrap());
        // Both same-writer frames are fed separately, with a crash/reopen and
        // duplicate before the acknowledgement. No latest-only assumption.
        for (who, payload) in [
            (&writer, &first),
            (&writer, &edit),
            (&writer, &edit),
            (&writer, &deleted),
        ] {
            let desc = OpaqueBody::describe(payload).unwrap();
            accept_legacy_body(
                &c,
                &account,
                &local,
                who,
                &key,
                &mut recipient,
                &desc,
                payload,
                || Ok(()),
            )
            .unwrap();
            drop(recipient);
            recipient = Engine::unlock(&c, PASS, None).unwrap();
        }
        assert!(recipient.history().contains_snapshot(origin.history()));
        assert!(recipient.history().contains_snapshot(branch.history()));
        // Exact one-shot raw union: no synthetic resolution merely because
        // historical pages were acknowledged in separate transactions.
        let mut expected = branch.history().clone();
        expected.merge(origin.history()).unwrap();
        assert!(recipient.history().identical(&expected));
        assert!(Engine::unlock(&c, b"wrong fixture password", None).is_err());
        let before = recipient.snapshot();
        assert_eq!(
            finalize_legacy_export(&c, &account, &local, &key, &mut recipient, None, || Err(
                Error::Canceled
            )),
            Err(Error::Canceled)
        );
        assert_eq!(before, recipient.snapshot());
        // Metadata tombstone never deletes any MyPass revision.
        accept_legacy_metadata(&c, &recipient, || Ok(())).unwrap();
        assert!(recipient.history().identical(&expected));
        expected.converge().unwrap();
        let final_body =
            finalize_legacy_export(&c, &account, &local, &key, &mut recipient, None, || Ok(()))
                .unwrap();
        assert!(recipient.history().identical(&expected));
        let mut prior = Vec::new();
        open_export(&c, &account, &local, &final_body)
            .unwrap()
            .read_to_end(&mut prior)
            .unwrap();
        drop(recipient);
        recipient = Engine::unlock(&c, PASS, None).unwrap();
        assert!(recipient.history().identical(&expected));
        // A lost final ACK may replay the exact same immutable app-owned head.
        assert_eq!(
            finalize_legacy_export(
                &c,
                &account,
                &local,
                &key,
                &mut recipient,
                Some(&prior),
                || Ok(())
            )
            .unwrap(),
            final_body
        );
        assert!(recipient.history().identical(&expected));
        // Existing v3 convergence gives concurrent deletion priority; the
        // authenticated historical offline edit survives in the ancestry,
        // not as a second live item or a fabricated unresolved conflict.
        assert!(recipient
            .history()
            .summaries(View::Trash)
            .iter()
            .any(|v| v.item.id == root.id));
        assert!(!recipient
            .history()
            .summaries(View::Live)
            .iter()
            .any(|v| v.item.id == root.id));
        let desc = OpaqueBody::describe(&edit).unwrap();
        assert_eq!(
            accept_legacy_body(
                &c,
                &account,
                &local,
                &writer,
                &key,
                &mut recipient,
                &desc,
                &edit,
                || Err(Error::Canceled)
            ),
            Err(Error::Canceled)
        );
        let mut tampered = edit.clone();
        tampered[80] ^= 1;
        assert_eq!(
            accept_legacy_body(
                &c,
                &account,
                &local,
                &writer,
                &key,
                &mut recipient,
                &desc,
                &tampered,
                || Ok(())
            ),
            Err(Error::Authentication)
        );
    }
    #[test]
    fn failed_directory_sync_never_issues_import_receipt_and_reopen_replays() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("source");
        let b = dir.path().join("recipient");
        let account = "a".repeat(64);
        let writer = "b".repeat(64);
        let local = "d".repeat(64);
        let key = key(&account, PASS).unwrap();
        let mut origin = Engine::create(&a, PASS, token().unwrap(), || Ok(())).unwrap();
        let mut recipient = Engine::create(&b, PASS, token().unwrap(), || Ok(())).unwrap();
        origin
            .change(
                &a,
                token().unwrap(),
                Change::Insert(item("offline")),
                || Ok(()),
            )
            .unwrap();
        let body = seal(&account, &writer, &key, &origin);
        let desc = OpaqueBody::describe(&body).unwrap();
        storage::fail_next_directory_sync(b.clone());
        assert_eq!(
            accept_legacy_body(
                &b,
                &account,
                &local,
                &writer,
                &key,
                &mut recipient,
                &desc,
                &body,
                || Ok(())
            ),
            Err(Error::Uncertain)
        );
        drop(recipient);
        let mut recipient = Engine::unlock(&b, PASS, None).unwrap();
        accept_legacy_body(
            &b,
            &account,
            &local,
            &writer,
            &key,
            &mut recipient,
            &desc,
            &body,
            || Ok(()),
        )
        .unwrap();
        assert!(recipient.history().contains_snapshot(origin.history()));
    }
    #[test]
    fn current_head_merge_and_replay_converge_before_receipt() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a");
        let b = dir.path().join("b");
        let account = "a".repeat(64);
        let writer = "b".repeat(64);
        let local = "c".repeat(64);
        let key = key(&account, PASS).unwrap();
        let mut origin = Engine::create(&a, PASS, token().unwrap(), || Ok(())).unwrap();
        let mut recipient = Engine::create(&b, PASS, token().unwrap(), || Ok(())).unwrap();
        origin
            .change(
                &a,
                token().unwrap(),
                Change::Insert(item("head")),
                || Ok(()),
            )
            .unwrap();
        let bytes = seal(&account, &writer, &key, &origin);
        let body = OpaqueBody::describe(&bytes).unwrap();
        accept_body(
            &b,
            &account,
            &local,
            &writer,
            &key,
            &mut recipient,
            &body,
            &bytes,
            || Ok(()),
        )
        .unwrap();
        let prior = recipient.snapshot();
        accept_body(
            &b,
            &account,
            &local,
            &writer,
            &key,
            &mut recipient,
            &body,
            &bytes,
            || Ok(()),
        )
        .unwrap();
        assert!(std::sync::Arc::ptr_eq(&prior, &recipient.snapshot()));
        assert!(recipient.history().contains_snapshot(origin.history()));
    }
    #[test]
    fn old_bounded_pages_union_to_larger_native_head_and_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a");
        let b = dir.path().join("b");
        let c = dir.path().join("c");
        let d = dir.path().join("d");
        let account = "a".repeat(64);
        let wa = "b".repeat(64);
        let wb = "c".repeat(64);
        let wc = "d".repeat(64);
        let wd = "e".repeat(64);
        let session = key(&account, PASS).unwrap();
        let mut left = Engine::create(&a, PASS, token().unwrap(), || Ok(())).unwrap();
        let mut right = Engine::create(&b, PASS, token().unwrap(), || Ok(())).unwrap();
        let mut receiver = Engine::create(&c, PASS, token().unwrap(), || Ok(())).unwrap();
        let mut fresh = Engine::create(&d, PASS, token().unwrap(), || Ok(())).unwrap();
        // Build actual valid immutable histories in memory, then one genuine
        // encrypted local commit each. Two old envelopes separately fit 3MiB.
        let mut l = History::new();
        let mut r = History::new();
        for i in 0..26 {
            l.apply(
                token().unwrap(),
                Change::Insert(Item::SecureNote {
                    title: format!("left {i}"),
                    body: "x".repeat(65_536),
                }),
            )
            .unwrap();
            r.apply(
                token().unwrap(),
                Change::Insert(Item::SecureNote {
                    title: format!("right {i}"),
                    body: "y".repeat(65_536),
                }),
            )
            .unwrap();
        }
        left.accept_vault(&a, &l, || Ok(())).unwrap();
        right.accept_vault(&b, &r, || Ok(())).unwrap();
        for (writer, source) in [(&wa, &left), (&wb, &right)] {
            let old = seal(&account, writer, &session, source);
            assert!(old.len() <= MAX);
            accept_legacy_body(
                &c,
                &account,
                &wc,
                writer,
                &session,
                &mut receiver,
                &OpaqueBody::describe(&old).unwrap(),
                &old,
                || Ok(()),
            )
            .unwrap();
        }
        let mut expected = l;
        expected.merge(&r).unwrap();
        assert!(receiver.history().identical(&expected));
        let head =
            finalize_legacy_export(&c, &account, &wc, &session, &mut receiver, None, || Ok(()))
                .unwrap();
        assert!(head.len > MAX as u64 && head.len <= OWNED_BODY_LIMIT as u64);
        drop((receiver, session, left, right));
        // Bounded chunks from app-owned immutable descriptor. No provider
        // disk spool and no key needed to serve the existing head.
        let mut stream = open_export(&c, &account, &wc, &head).unwrap();
        let mut bytes = Vec::new();
        let mut chunk = [0u8; 16 * 1024];
        loop {
            let n = stream.read(&mut chunk).unwrap();
            if n == 0 {
                break;
            }
            bytes.extend_from_slice(&chunk[..n]);
        }
        assert_eq!(OpaqueBody::describe(&bytes).unwrap(), head);
        let session = key(&account, PASS).unwrap();
        assert_eq!(
            accept_legacy_body(
                &d,
                &account,
                &wd,
                &wc,
                &session,
                &mut fresh,
                &head,
                &bytes,
                || Ok(())
            ),
            Err(Error::TooLarge)
        );
        accept_body(
            &d,
            &account,
            &wd,
            &wc,
            &session,
            &mut fresh,
            &head,
            &bytes,
            || Ok(()),
        )
        .unwrap();
        drop(fresh);
        let fresh = Engine::unlock(&d, PASS, None).unwrap();
        assert!(fresh.history().contains_snapshot(&expected));
        let mut reopened = Engine::unlock(&c, PASS, None).unwrap();
        assert!(reopened.history().identical(&expected));
        assert_eq!(
            finalize_legacy_export(
                &c,
                &account,
                &wc,
                &session,
                &mut reopened,
                Some(&bytes),
                || Ok(())
            )
            .unwrap(),
            head
        );
    }
}
