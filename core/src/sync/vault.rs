// All supported record types share a single account-private KV stream.
// The old login snapshot is read only for migration. Unknown versions fail closed.
use super::*;
use std::collections::BTreeSet;
pub(crate) mod app_storage;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Vault {
    version: u8,
    account: String,
    device: String,
    vault: Id,
    records: History,
}

fn decode(
    session: &Session,
    account: &str,
    source: &str,
    bytes: &[u8],
) -> Result<(Id, History, bool)> {
    let plain = session.decrypt(bytes)?;
    if bytes.starts_with(b"MYPASS\x03\x02") {
        let v: Vault = serde_json::from_slice(&plain).map_err(|_| Error::Authentication)?;
        if v.version != 3 || v.device != source || v.account != account || v.vault == [0; 16] {
            return Err(Error::Authentication);
        }
        Ok((v.vault, v.records, true))
    } else {
        let v: Snapshot = serde_json::from_slice(&plain).map_err(|_| Error::Authentication)?;
        if v.device != source
            || v.account != account
            || v.vault == [0; 16]
            || v.logins.logins()?.count() != v.logins.count()
        {
            return Err(Error::Authentication);
        }
        Ok((v.vault, v.logins, false))
    }
}

/// Read-only native one-time migration. Keep authenticated original
/// source account/device/vault identity and validated exact History rather
/// than old verifier's discarded source vault ID. Remote device vault IDs
/// may differ (existing account merge semantics); own writer must match
/// actual local vault at reviewed caller.
pub(crate) fn open_legacy_history(session:&Session,account:&str,source:&str,bytes:&[u8])->Result<(Id,History)>{
    let (vault,history,_)=decode(session,account,source,bytes)?;
    history.validate()?;
    Ok((vault,history))
}

pub(super) fn verify(
    session: &Session,
    account: &str,
    source: &str,
    bytes: &[u8],
) -> Result<History> {
    Ok(decode(session, account, source, bytes)?.1)
}

/// One authenticated complete history encoder. Legacy KV remains bounded by
/// its old framing cap; app-owned head streams use the native crypto limit.
fn seal_snapshot(
    account: &str, session: &Session, vault: Id, owner: &str, records: History, limit: usize,
) -> Result<(History, Vec<u8>)> {
    let doc = Vault { account: account.into(), device: owner.into(), vault, version: 3, records };
    let size = crate::history::serialized_size(&doc)?;
    if size > limit { return Err(Error::TooLarge); }
    let mut buf = Zeroizing::new(Vec::with_capacity(size));
    serde_json::to_writer(&mut *buf, &doc).map_err(|_| Error::Invalid)?;
    let bytes = session.seal_fields(&mut buf)?;
    if bytes.len() > limit { return Err(Error::TooLarge); }
    Ok((doc.records, bytes))
}

#[cfg(test)]
pub(crate) fn legacy_fixture_ciphertext(account:&str,session:&Session,vault:Id,owner:&str,history:History)->Result<Vec<u8>>{
    Ok(seal_snapshot(account,session,vault,owner,history,MAX)?.1)
}
pub(super) fn prepare(
    account: &str,
    session: &Session,
    engine: &Engine,
    owner: &str,
    active: Option<&BTreeSet<String>>,
    stream: &mut impl Read,
) -> Result<(History, Vec<u8>, bool)> {
    let mut records = engine.history().clone();
    let mut seen = BTreeSet::new();
    let mut ready = BTreeSet::new();
    let mut own = None;
    let mut left = 32 * 1024 * 1024;
    loop {
        let len = u32::from_be_bytes(read(stream)?) as usize;
        if len == 0 {
            break;
        }
        if len > MAX || len > left || seen.len() >= 128 {
            return Err(Error::TooLarge);
        }
        left -= len;
        let source = device(stream)?;
        if !seen.insert(source.clone()) || active.is_some_and(|set| !set.contains(&source)) {
            return Err(Error::Invalid);
        }
        let mut bytes = vec![0; len];
        stream.read_exact(&mut bytes).map_err(|_| Error::Io)?;
        let (vault, other, fields) = decode(session, account, &source, &bytes)?;
        // decode authenticates the envelope and validates the complete history.
        // A known subset cannot add revisions. Still check owner, roster, decoder
        // support and the final combined history on every exchange.
        if !records.contains_snapshot(&other) {
            records.merge(&other)?;
        }
        if source == owner {
            if vault != engine.id() {
                return Err(Error::Conflict);
            }
            if fields {
                own = Some((other.count(), bytes));
            }
        }
        if fields {
            ready.insert(source);
        }
    }
    records.converge()?;
    let supported =
        active.is_some_and(|set| set.iter().all(|id| id == owner || ready.contains(id)));
    let bytes = if let Some((_, old)) = own.filter(|(n, _)| *n == records.count()) {
        old
    } else {
        let (history, bytes) = seal_snapshot(account, session, engine.id(), owner, records, MAX)?;
        records = history;
        bytes
    };
    Ok((records, bytes, supported))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        history::{Change, View},
        token, Item,
    };
    fn login(u: &str, p: &str) -> Item {
        Item::Login {
            notes: None,
            totp: None,
            title: "Demo".into(),
            username: u.into(),
            password: p.into(),
            origin: "example.test".into(),
        }
    }
    fn exchange(
        account: &str,
        session: &Session,
        engine: &mut Engine,
        path: &std::path::Path,
        me: &str,
        peers: &[(&str, &[u8])],
    ) -> Vec<u8> {
        let mut bytes = Vec::new();
        for (writer, value) in peers {
            bytes.extend_from_slice(&(value.len() as u32).to_be_bytes());
            bytes.extend_from_slice(writer.as_bytes());
            bytes.extend_from_slice(value);
        }
        bytes.extend_from_slice(&[0; 4]);
        let (records, out, _) =
            prepare(account, session, engine, me, None, &mut bytes.as_slice()).unwrap();
        engine.accept_vault(path, &records, || Ok(())).unwrap();
        out
    }

    #[test]
    fn desktop_and_android_sign_with_each_others_synced_passkeys() {
        cross_device_passkeys(false);
    }

    #[test]
    fn desktop_and_android_sign_with_app_owned_passkey_bodies() {
        cross_device_passkeys(true);
    }

    fn cross_device_passkeys(app_owned: bool) {
        use crate::portable_ceremony::{
            desktop_assert, desktop_discover, native_assert_after_platform_uv, native_discover,
            DesktopCreate, DesktopRequest, NativeRequest, Registration,
        };
        use data_encoding::BASE64URL_NOPAD as b64;
        use p256::{
            ecdsa::{signature::Verifier, Signature, VerifyingKey},
            pkcs8::DecodePublicKey,
        };
        use serde_json::{json, Value};
        fn decode(v: &Value) -> Vec<u8> {
            b64.decode(v.as_str().unwrap().as_bytes()).unwrap()
        }
        fn choice(bytes: &[u8], public: &Value) -> crate::history::ItemRef {
            let rows: Vec<Value> = serde_json::from_slice(bytes).unwrap();
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0]["credentialId"], public["credentialId"]);
            crate::history::ItemRef {
                id: decode(&rows[0]["itemId"]).try_into().unwrap(),
                revision: decode(&rows[0]["revisionId"]).try_into().unwrap(),
            }
        }
        fn verify(public: &Value, signed: &[u8], hash: Option<&[u8]>, handle: &str) {
            let reply: Value = serde_json::from_slice(signed).unwrap();
            assert_eq!(reply["userHandle"], handle);
            assert_eq!(reply["credentialId"], public["credentialId"]);
            let mut auth = decode(&reply["authenticatorData"]);
            assert_eq!(&auth[..32], &Sha256::digest(b"example.org")[..]);
            assert_eq!(auth[32] & 5, 5);
            match hash {
                Some(h) => auth.extend_from_slice(h),
                None => auth.extend_from_slice(&Sha256::digest(decode(&reply["clientDataJSON"]))),
            }
            let key = VerifyingKey::from_public_key_der(&decode(&public["publicKey"])).unwrap();
            key.verify(
                &auth,
                &Signature::from_der(&decode(&reply["signature"])).unwrap(),
            )
            .unwrap();
        }

        let dir = tempfile::tempdir().unwrap();
        let (pa, pb) = (dir.path().join("desktop"), dir.path().join("android"));
        let (account, da, db) = ("c".repeat(64), "a".repeat(64), "b".repeat(64));
        let pass = b"synthetic shared vault";
        let mut desktop = Engine::create(&pa, pass, token().unwrap(), || Ok(())).unwrap();
        let mut phone = Engine::create(&pb, pass, token().unwrap(), || Ok(())).unwrap();
        let web = "https://login.example.org";
        let app = format!("android:apk-key-hash:{}", b64.encode(&[1; 32]));
        // Create independent logins for the same site while offline.
        let create = json!({"origin":web,"rpId":"example.org","username":"desktop-user",
            "userHandle":"AQID","excludeCredentialIds":[],"challenge":b64.encode(&[2;32])});
        let cred = DesktopCreate::parse(&serde_json::to_vec(&create).unwrap())
            .unwrap()
            .register(&mut desktop, &pa, pass, || Ok(()))
            .unwrap();
        let left: Value = serde_json::from_slice(&cred).unwrap();
        let register = json!({"origin":app,"rpId":"example.org","username":"phone-user",
            "userHandle":"BAUG","excludeCredentialIds":[],"clientDataHash":b64.encode(&[3;32])});
        let (staged, public) =
            Registration::prepare(&phone, &serde_json::to_vec(&register).unwrap()).unwrap();
        staged
            .publish_after_platform_uv(&mut phone, &pb, || Ok(()))
            .unwrap();
        let right: Value = serde_json::from_slice(&public).unwrap();
        assert_ne!(left["credentialId"], right["credentialId"]);

        let session = key(&account, pass).unwrap();
        let a = exchange(&account, &session, &mut desktop, &pa, &da, &[]);
        let b = exchange(&account, &session, &mut phone, &pb, &db, &[]);
        for packet in [&a, &b] {
            assert!(!packet.windows(11).any(|s| s == b"example.org"));
        }
        let heads = if app_owned {
            Some((
                app_storage::persist_export(&pa,&account,&da,&session,&desktop,&a,||Ok(())).unwrap(),
                app_storage::persist_export(&pb,&account,&db,&session,&phone,&b,||Ok(())).unwrap(),
            ))
        } else { None };
        // Locked sender can offer the exact immutable ciphertext without a
        // master password or unlocked vault. Recipient must authenticate and
        // durably import inside its own actor before acknowledging.
        drop((desktop, phone, session));
        let delivered = heads.as_ref().map(|(ha,hb)| {
            let mut aa=Vec::new();let mut bb=Vec::new();
            app_storage::open_export(&pa,&account,&da,ha).unwrap().read_to_end(&mut aa).unwrap();
            app_storage::open_export(&pb,&account,&db,hb).unwrap().read_to_end(&mut bb).unwrap();
            assert_eq!(aa,a);assert_eq!(bb,b);(aa,bb)
        });
        let mut desktop = Engine::unlock(&pa, pass, None).unwrap();
        let mut phone = Engine::unlock(&pb, pass, None).unwrap();
        if let (Some((ha,hb)),Some((aa,bb)))=(heads.as_ref(),delivered.as_ref()) {
            let session=key(&account,pass).unwrap();
            let denied=desktop.snapshot();
            assert_eq!(app_storage::accept_body(&pa,&account,&da,&db,&session,&mut desktop,hb,bb,||Err(Error::Canceled)),Err(Error::Canceled));
            assert_eq!(desktop.snapshot(),denied);
            app_storage::accept_body(&pa,&account,&da,&db,&session,&mut desktop,hb,bb,||Ok(())).unwrap();
            app_storage::accept_body(&pb,&account,&db,&da,&session,&mut phone,ha,aa,||Ok(())).unwrap();
            // Prior bodies are authentic but no longer the current complete
            // export after receiving the other offline credential.
            assert_eq!(app_storage::persist_export(&pa,&account,&da,&session,&desktop,&a,||Ok(())),Err(Error::Conflict));
            assert_eq!(app_storage::persist_export(&pb,&account,&db,&session,&phone,&b,||Ok(())),Err(Error::Conflict));
            drop((desktop,phone));
            desktop=Engine::unlock(&pa,pass,None).unwrap();
            phone=Engine::unlock(&pb,pass,None).unwrap();
        } else {
            let peers = [(&da[..], &a[..]), (&db[..], &b[..])];
            exchange(&account,&key(&account,pass).unwrap(),&mut desktop,&pa,&da,&peers);
            exchange(&account,&key(&account,pass).unwrap(),&mut phone,&pb,&db,&peers);
        }
        assert_eq!(desktop.history().count(), 2);
        assert_eq!(phone.history().count(), 2);

        let web_get = json!({"origin":web,"rpId":"example.org","challenge":b64.encode(&[4;32]),
            "allowCredentialIds":[right["credentialId"]]});
        let query = DesktopRequest::parse(&serde_json::to_vec(&web_get).unwrap()).unwrap();
        let item = choice(&desktop_discover(&desktop, &query).unwrap(), &right);
        let signed = desktop_assert(
            &desktop,
            &pa,
            &query,
            item,
            &decode(&right["credentialId"]),
            pass,
        )
        .unwrap();
        verify(&right, &signed, None, "BAUG");

        let hash = Sha256::digest(b"synthetic android client data");
        let app_get = json!({"origin":app,"rpId":"example.org","clientDataHash":b64.encode(&hash),
            "allowCredentialIds":[left["credentialId"]]});
        let query =
            NativeRequest::parse_verified_origin(&serde_json::to_vec(&app_get).unwrap()).unwrap();
        let item = choice(&native_discover(&phone, &query).unwrap(), &left);
        let signed = native_assert_after_platform_uv(
            &phone,
            &pb,
            &query,
            item,
            &decode(&left["credentialId"]),
            None,
        )
        .unwrap();
        verify(&left, &signed, Some(&hash), "AQID");
    }

    #[test]
    fn offline_fields_converge_and_replay_is_stable() {
        let dir = tempfile::tempdir().unwrap();
        let pa = dir.path().join("a");
        let pb = dir.path().join("b");
        let pass = b"synthetic-test-only";
        let mut a = Engine::create(&pa, pass, token().unwrap(), || Ok(())).unwrap();
        let mut b = Engine::create(&pb, pass, token().unwrap(), || Ok(())).unwrap();
        let id = a
            .change(
                &pa,
                token().unwrap(),
                Change::Insert(login("first", "private")),
                || Ok(()),
            )
            .unwrap()
            .item;
        let account = "c".repeat(64);
        let key = key(&account, pass).unwrap();
        let da = "a".repeat(64);
        let db = "b".repeat(64);
        let pull =
            |engine: &mut Engine, path: &std::path::Path, me: &str, peers: &[(&str, &[u8])]| {
                exchange(&account, &key, engine, path, me, peers)
            };
        let initial = pull(&mut a, &pa, &da, &[]);
        pull(&mut b, &pb, &db, &[(&da, &initial)]);
        a.change(
            &pa,
            token().unwrap(),
            Change::Replace(id, login("second", "private")),
            || Ok(()),
        )
        .unwrap();
        b.change(
            &pb,
            token().unwrap(),
            Change::Replace(id, login("first", "changed")),
            || Ok(()),
        )
        .unwrap();
        b.change(
            &pb,
            token().unwrap(),
            Change::Insert(Item::SecureNote {
                title: "test".into(),
                body: "hidden-text".into(),
            }),
            || Ok(()),
        )
        .unwrap();
        let left = pull(&mut a, &pa, &da, &[]);
        let right = pull(&mut b, &pb, &db, &[]);
        assert!(!right.windows(11).any(|v| v == b"hidden-text"));
        drop(a);
        drop(b);
        let mut a = Engine::unlock(&pa, pass, None).unwrap();
        let mut b = Engine::unlock(&pb, pass, None).unwrap();
        let x = pull(&mut a, &pa, &da, &[(&db, &right)]);
        let y = pull(&mut b, &pb, &db, &[(&da, &left)]);
        assert_eq!(x, pull(&mut a, &pa, &da, &[(&da, &x), (&db, &y)]));
        let rows = a.history().summaries(View::Live);
        assert_eq!(rows, b.history().summaries(View::Live));
        assert_eq!(rows.len(), 2);
        let item = rows.iter().find(|s| s.item.id == id.id).unwrap();
        assert!(!item.conflict);
        assert!(a.history().reveal(item.item).unwrap() == &login("second", "changed"));
    }

    #[test]
    fn encrypted_attachment_archive_roundtrip_and_sync_budget() {
        let dir = tempfile::tempdir().unwrap();
        let pa = dir.path().join("sender");
        let pb = dir.path().join("receiver");
        let pass = b"synthetic-test-only";
        let mut a = Engine::create(&pa, pass, token().unwrap(), || Ok(())).unwrap();
        let mut b = Engine::create(&pb, pass, token().unwrap(), || Ok(())).unwrap();
        let item = Item::SecureNote {
            title: "item".into(),
            body: "body".into(),
        };
        let parent = a
            .change(&pa, token().unwrap(), Change::Insert(item), || Ok(()))
            .unwrap()
            .item;
        let data = data_encoding::BASE64.encode(&vec![15; 1024 * 1024]);
        let child = a
            .attach(
                &pa,
                token().unwrap(),
                parent,
                "photo.jpg".into(),
                data.clone(),
                || Ok(()),
            )
            .unwrap()
            .item;
        a.attach(
            &pa,
            token().unwrap(),
            parent,
            "second.jpg".into(),
            data.clone(),
            || Ok(()),
        )
        .unwrap();
        a.archive(&pa, token().unwrap(), parent, true, || Ok(()))
            .unwrap();
        let old = a.snapshot();
        assert_eq!(
            a.attach(
                &pa,
                token().unwrap(),
                parent,
                "third.jpg".into(),
                data.clone(),
                || panic!()
            ),
            Err(Error::TooLarge)
        );
        assert_eq!(a.snapshot().as_slice(), old.as_slice());
        let account = "c".repeat(64);
        let owner = "a".repeat(64);
        let key = key(&account, pass).unwrap();
        let (_, encrypted, _) =
            prepare(&account, &key, &a, &owner, None, &mut &[0u8; 4][..]).unwrap();
        assert!(encrypted.len() <= MAX);
        assert!(!encrypted.windows(9).any(|w| w == b"photo.jpg"));
        let incoming = verify(&key, &account, &owner, &encrypted).unwrap();
        b.accept_vault(&pb, &incoming, || Ok(())).unwrap();
        assert_eq!(b.history().attachments(parent).unwrap().len(), 2);
        assert!(b.history().attachment(parent, child).unwrap() == data);
        assert!(b.history().archived_ids().contains(&parent.id));
        assert_eq!(b.history().summaries(View::Live).len(), 1);
    }

    #[test]
    fn unchanged_sync_still_checks_authority_and_storage() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fixture");
        let mut e = Engine::create(&path, b"synthetic", [1; 16], || Ok(())).unwrap();
        let known = e.history().clone();
        let snapshot = e.snapshot();
        assert_eq!(
            e.accept_vault(&path, &known, || Err(Error::Canceled)),
            Err(Error::Canceled)
        );
        e.accept_vault(&path, &known, || Ok(())).unwrap();
        assert!(std::sync::Arc::ptr_eq(&snapshot, &e.snapshot()));
        let mut other = Engine::unlock(&path, b"synthetic", None).unwrap();
        other
            .change(
                &path,
                [2; 16],
                Change::Insert(login("user", "synthetic")),
                || Ok(()),
            )
            .unwrap();
        assert_eq!(
            e.accept_vault(&path, &known, || Ok(())),
            Err(Error::Conflict)
        );
    }

    // Exclude setup, import, and unlock from the measured intervals. Exercise
    // actual encrypted history, file guards, fsync, and two synthetic writers.
    #[test]
    #[ignore = "local release timing, no network or live vault"]
    fn benchmark_imported_trash_550() {
        use std::time::Instant;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("benchmark");
        let pass = b"synthetic timing fixture";
        let mut engine = Engine::create(&path, pass, token().unwrap(), || Ok(())).unwrap();
        let rows: Vec<_> = (1u32..=550)
            .map(|i| {
                serde_json::json!({
                    "id":format!("{i:08x}-4455-6677-8899-aabbccddeeff"),"type":1,
                    "name":format!("Site {i}"),"favorite":false,"notes":"synthetic note",
                    "login":{"username":"fixture","password":"synthetic login",
                     "uris":[{"uri":format!("https://s{i}.example.test/login"),"match":0}]}
                })
            })
            .collect();
        let plan =
            crate::portable_import::prepare_cli(&serde_json::to_vec(&rows).unwrap(), [3; 32])
                .unwrap();
        assert_eq!(
            engine.import_portable(&path, &plan, || Ok(())).unwrap(),
            550
        );
        let account = "c".repeat(64);
        let owner = "a".repeat(64);
        let peer = "b".repeat(64);
        let key = key(&account, pass).unwrap();
        let snapshot = |e: &Engine, writer: &str| {
            prepare(&account, &key, e, writer, None, &mut &[0u8; 4][..])
                .unwrap()
                .1
        };
        let local = snapshot(&engine, &owner);
        let other = snapshot(&engine, &peer);
        let exchange = |e: &mut Engine, current: &[u8]| {
            let mut input = Vec::new();
            for (id, value) in [(&owner, current), (&peer, other.as_slice())] {
                input.extend_from_slice(&(value.len() as u32).to_be_bytes());
                input.extend_from_slice(id.as_bytes());
                input.extend_from_slice(value);
            }
            input.extend_from_slice(&[0; 4]);
            let before = e.snapshot();
            let start = Instant::now();
            let (records, output, _) =
                prepare(&account, &key, e, &owner, None, &mut input.as_slice()).unwrap();
            e.accept_vault(&path, &records, || Ok(())).unwrap();
            let elapsed = start.elapsed();
            assert!(std::sync::Arc::ptr_eq(&before, &e.snapshot()));
            (elapsed, output)
        };
        let items = engine
            .history()
            .summaries(View::Live)
            .into_iter()
            .take(10)
            .map(|s| s.item)
            .collect();
        let request = token().unwrap();
        let start = Instant::now();
        engine
            .trash_batch(&path, request, items, || Ok(()))
            .unwrap();
        let deletion = start.elapsed();
        let (first, updated) = exchange(&mut engine, &local);
        assert!(updated != local);
        let (unchanged, reused) = exchange(&mut engine, &updated);
        assert!(updated == reused);
        assert_eq!(engine.history().summaries(View::Trash).len(), 10);
        eprintln!("550 synthetic logins, trash 10: {deletion:?}, first exchange: {first:?}, unchanged exchange: {unchanged:?}");
    }
}
