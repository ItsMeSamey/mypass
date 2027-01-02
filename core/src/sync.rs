//! Only this trusted helper sees the master password. Centeral holds opaque
//! snapshots, one per enrolled writer. An old snapshot cannot remove a revision.
use crate::{crypto::Session, engine::Engine, history::History, Error, Id, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    io::{self, Read, Write},
    path::PathBuf,
};
use zeroize::{Zeroize, Zeroizing};

#[cfg(not(all(target_os="linux", feature="mysync-api")))]
use std::process::{Command, Stdio};
#[cfg(target_os="linux")]
mod bridge;
pub(crate) mod vault;
#[cfg(test)]
pub(crate) use vault::legacy_fixture_ciphertext;
const MAX: usize = crate::SYNC_LIMIT;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    path: PathBuf,
    password: String,
    account: String,
    origin: String,
}
impl Drop for Input {
    fn drop(&mut self) {
        self.password.zeroize()
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    account: String,
    device: String,
    vault: Id,
    logins: History,
}

pub(crate) fn key(account: &str, password: &[u8]) -> Result<Session> {
    let salt = Sha256::digest(format!("MyPass/Centeral/logins/v1/{account}"));
    Session::derive(password, salt[..16].try_into().unwrap())
}
#[cfg(target_os="linux")]
pub(crate) fn boot_key(account:&str, material:&[u8])->Result<Session>{
    if account.len()!=64||!account.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())||material.len()!=48{
        return Err(Error::Invalid);
    }
    let salt=Sha256::digest(format!("MyPass/Centeral/logins/v1/{account}"));
    if material[..16]!=salt[..16]{return Err(Error::Authentication);}
    Session::from_boot_material(material)
}
fn read<const N: usize>(r: &mut impl Read) -> Result<[u8; N]> {
    let mut b = [0; N];
    r.read_exact(&mut b).map_err(|_| Error::Io)?;
    Ok(b)
}
fn device(r: &mut impl Read) -> Result<String> {
    let id = read::<64>(r)?;
    // The provider emits canonical lowercase hex. IDs are compared as exact
    // authenticated text, so alternate-case aliases must never become peers
    // of the same raw writer or bypass the local vault identity check.
    if !id.iter().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b)) {
        return Err(Error::Invalid);
    }
    String::from_utf8(id.to_vec()).map_err(|_| Error::Invalid)
}
fn exchange(input: &Input, engine: &mut Engine, stream: &mut impl Read) -> Result<Vec<u8>> {
    let session = key(&input.account, input.password.as_bytes())?;
    exchange_open(&input.path, &input.account, &session, engine, stream)
}

fn exchange_open(
    path: &std::path::Path,
    account: &str,
    session: &Session,
    engine: &mut Engine,
    stream: &mut impl Read,
) -> Result<Vec<u8>> {
    let (merged, output) = merge(account, session, engine, stream)?;
    engine.accept_logins(path, &merged, || Ok(()))?;
    Ok(output)
}

fn merge(
    account: &str,
    session: &Session,
    engine: &Engine,
    stream: &mut impl Read,
) -> Result<(History, Vec<u8>)> {
    let owner = device(stream)?;
    let mut merged = engine.history().logins()?;
    let mut local = None;
    let mut total = 0;
    let mut seen = std::collections::HashSet::new();
    loop {
        let len = u32::from_be_bytes(read(stream)?) as usize;
        if len == 0 {
            break;
        }
        total += len;
        if len > MAX || total > 32 * 1024 * 1024 || seen.len() >= 128 {
            return Err(Error::TooLarge);
        }
        let source = device(stream)?;
        if !seen.insert(source.clone()) {
            return Err(Error::Conflict);
        }
        let mut bytes = vec![0; len];
        stream.read_exact(&mut bytes).map_err(|_| Error::Io)?;
        let plain = session.decrypt(&bytes)?;
        let snap: Snapshot = serde_json::from_slice(&plain).map_err(|_| Error::Authentication)?;
        if snap.account != account
            || snap.device != source
            || snap.vault == [0; 16]
            || snap.logins.logins()?.count() != snap.logins.count()
        {
            return Err(Error::Authentication);
        }
        merged.merge(&snap.logins)?;
        if source == owner {
            if snap.vault != engine.id() {
                return Err(Error::Conflict);
            }
            local = Some((snap.logins, bytes));
        }
    }
    let output = if let Some((_, bytes)) = local.filter(|(h, _)| h.count() == merged.count()) {
        bytes
    } else {
        let snapshot = Snapshot {
            account: account.to_owned(),
            device: owner,
            vault: engine.id(),
            logins: merged.clone(),
        };
        let size = crate::history::serialized_size(&snapshot)?;
        if size + 64 > MAX {
            return Err(Error::TooLarge);
        }
        let mut buf = Zeroizing::new(Vec::with_capacity(size));
        serde_json::to_writer(&mut *buf, &snapshot).map_err(|_| Error::Invalid)?;
        session.seal(&mut buf)?
    };
    Ok((merged, output))
}
fn run(input: Input) -> Result<()> {
    if !input.path.is_absolute()
        || input.account.len() != 64
        || !input.account.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(Error::Invalid);
    }
    let mut engine = Engine::unlock(&input.path, input.password.as_bytes(), None)?;
    if data_encoding::HEXLOWER.encode(&engine.creation()) != input.origin {
        return Err(Error::Conflict);
    }
    #[cfg(target_os="linux")]
    {
        let session=key(&input.account,input.password.as_bytes())?;
        desktop(&input.path,&input.account,&session,&mut engine,||Ok(()),||true)
    }
    #[cfg(not(target_os="linux"))]
    {
        let bridge = std::env::current_exe()
            .map_err(|_| Error::Io)?
            .with_file_name("mysync");
        let mut child = Command::new(bridge).arg("kv")
            .arg(&input.account)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|_| Error::Unavailable)?;
        let result = (|| {
            let mut source = child.stdout.take().ok_or(Error::Io)?;
            let owner = device(&mut source)?;
            let session = key(&input.account, input.password.as_bytes())?;
            let (merged, bytes, _) = vault::prepare(
                &input.account, &session, &engine, &owner, None, &mut source,
            )?;
            engine.accept_vault(&input.path, &merged, || Ok(()))?;
            Ok(bytes)
        })();
        let mut sink = child.stdin.take().ok_or(Error::Io)?;
        let sent = result.and_then(|bytes| {
            sink.write_all(&(bytes.len() as u32).to_be_bytes())
                .and_then(|_| sink.write_all(&bytes))
                .map_err(|_| Error::Io)
        });
        drop(sink);
        if !child.wait().map_err(|_| Error::Io)?.success() {
            return Err(Error::Unavailable);
        }
        sent
    }
}
pub fn sync_stdio() -> bool {
    let mut buf = Zeroizing::new(Vec::with_capacity(65537));
    io::stdin().take(65537).read_to_end(&mut buf).is_ok()
        && buf.len() <= 65536
        && serde_json::from_slice(&buf).is_ok_and(|input| run(input).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        history::{Change, View},
        token, Item,
    };
    fn login(s: &str) -> Item {
        Item::Login {
            notes: None, totp: None,
            title: "Fixture".into(),
            origin: "example.test".into(),
            username: "fixture".into(),
            password: s.into(),
        }
    }
    fn frame(owner: &str, entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = owner.as_bytes().to_vec();
        for (device, b) in entries {
            out.extend((b.len() as u32).to_be_bytes());
            out.extend(device.as_bytes());
            out.extend(*b);
        }
        out.extend([0; 4]);
        out
    }
    fn snapshot_for(session:&Session,account:&str,writer:&str,engine:&Engine)->Vec<u8> {
        let snap=Snapshot {account:account.into(),device:writer.into(),vault:engine.id(),logins:engine.history().logins().unwrap()};
        let mut plain=Zeroizing::new(serde_json::to_vec(&snap).unwrap());
        session.seal(&mut plain).unwrap()
    }
    fn stat(path:&std::path::Path)->(u64,i64,i64) {
        use std::os::unix::fs::MetadataExt;
        let m=std::fs::metadata(path).unwrap();(m.ino(),m.mtime(),m.mtime_nsec())
    }
    fn assert_same(path:&std::path::Path,engine:&Engine,before:&std::sync::Arc<Vec<u8>>,metadata:(u64,i64,i64)) {
        assert!(std::sync::Arc::ptr_eq(before,&engine.snapshot()));
        assert_eq!(std::fs::read(path).unwrap().as_slice(),before.as_slice());
        assert_eq!(stat(path),metadata);
    }
    fn alias_case(owner:&str,source:&str) {
        let dir=tempfile::tempdir().unwrap();
        let path=dir.path().join("owned-current");let foreign=dir.path().join("owned-other");
        let pass=b"synthetic authenticated writer alias fixture";
        let account="c".repeat(64);
        let mut engine=Engine::create(&path,pass,[1;16],||Ok(())).unwrap();
        engine.change(&path,[2;16],Change::Insert(login("synthetic-original")),||Ok(())).unwrap();
        let mut other=Engine::create(&foreign,pass,[3;16],||Ok(())).unwrap();
        other.change(&foreign,[4;16],Change::Insert(login("synthetic-other")),||Ok(())).unwrap();
        assert_ne!(engine.id(),other.id());
        assert_eq!(owner.to_ascii_lowercase(),source.to_ascii_lowercase());assert_ne!(owner,source);
        let session=key(&account,pass).unwrap();
        let envelope=snapshot_for(&session,&account,source,&other);
        let before=engine.snapshot();let metadata=stat(&path);
        let result=exchange_open(&path,&account,&session,&mut engine,&mut frame(owner,&[(source,&envelope)]).as_slice());
        if result.is_ok() {
            eprintln!("alternate-case same raw owner accepted; history count now {}, persisted bytes changed: {}",
                engine.history().count(),std::fs::read(&path).unwrap().as_slice()!=before.as_slice());
        }
        assert!(result.is_err());
        assert_same(&path,&engine,&before,metadata);
    }
    #[test]
    fn canonical_writer_rejects_uppercase_source_alias_of_local_owner() {
        alias_case(&"a".repeat(64),&"A".repeat(64));
    }
    #[test]
    fn canonical_writer_rejects_uppercase_owner_alias_of_lowercase_source() {
        alias_case(&"A".repeat(64),&"a".repeat(64));
    }
    #[test]
    fn canonical_writer_preserves_distinct_lower_peer_own_vault_check_and_replay() {
        let dir=tempfile::tempdir().unwrap();
        let path=dir.path().join("owned-current");let foreign=dir.path().join("owned-other");
        let pass=b"synthetic canonical writer fixture";
        let account="c".repeat(64);let owner="a".repeat(64);let peer="b".repeat(64);
        let mut engine=Engine::create(&path,pass,[1;16],||Ok(())).unwrap();
        engine.change(&path,[2;16],Change::Insert(login("synthetic-own")),||Ok(())).unwrap();
        let mut other=Engine::create(&foreign,pass,[3;16],||Ok(())).unwrap();
        other.change(&foreign,[4;16],Change::Insert(login("synthetic-peer")),||Ok(())).unwrap();
        let session=key(&account,pass).unwrap();
        let wrong=snapshot_for(&session,&account,&owner,&other);
        let before=engine.snapshot();let metadata=stat(&path);
        assert!(matches!(exchange_open(&path,&account,&session,&mut engine,&mut frame(&owner,&[(&owner,&wrong)]).as_slice()),Err(Error::Conflict)));
        assert_same(&path,&engine,&before,metadata);
        let distinct=snapshot_for(&session,&account,&peer,&other);
        let own=exchange_open(&path,&account,&session,&mut engine,&mut frame(&owner,&[(&peer,&distinct)]).as_slice()).unwrap();
        assert_eq!(engine.history().count(),2);
        let before=engine.snapshot();let metadata=stat(&path);
        let replay=exchange_open(&path,&account,&session,&mut engine,&mut frame(&owner,&[(&peer,&distinct),(&owner,&own)]).as_slice()).unwrap();
        assert_eq!(replay,own);assert_same(&path,&engine,&before,metadata);
        // A duplicate raw peer represented as uppercase is not a second
        // device. Even an authenticated second envelope must not be admitted.
        let upper=peer.to_ascii_uppercase();
        let alias=snapshot_for(&session,&account,&upper,&other);
        assert!(exchange_open(&path,&account,&session,&mut engine,&mut frame(&owner,&[(&peer,&distinct),(&upper,&alias)]).as_slice()).is_err());
        assert_same(&path,&engine,&before,metadata);
    }
    #[test]
    fn two_vaults_keep_forks_and_reject_bad_envelopes() {
        let dir = tempfile::tempdir().unwrap();
        let a = "a".repeat(64);
        let b = "b".repeat(64);
        let make = |name: &str| {
            let i = Input {
                path: dir.path().join(name),
                account: "c".repeat(64),
                origin: "".into(),
                password: "test fixture".into(),
            };
            let e = Engine::create(&i.path, i.password.as_bytes(), token().unwrap(), || Ok(()))
                .unwrap();
            (i, e)
        };
        let (ia, mut va) = make("a");
        let (ib, mut vb) = make("b");
        let root = va
            .change(
                &ia.path,
                token().unwrap(),
                Change::Insert(login("private-password")),
                || Ok(()),
            )
            .unwrap()
            .item;
        va.change(
            &ia.path,
            token().unwrap(),
            Change::Insert(Item::SecureNote {
                title: "local".into(),
                body: "only".into(),
            }),
            || Ok(()),
        )
        .unwrap();
        let first = exchange(&ia, &mut va, &mut frame(&a, &[]).as_slice()).unwrap();
        assert!(!first.windows(16).any(|w| w == b"private-password"));
        let second = exchange(&ib, &mut vb, &mut frame(&b, &[(&a, &first)]).as_slice()).unwrap();
        assert_eq!(vb.history().count(), 1);
        assert!(vb.history().reveal(root).unwrap() == &login("private-password"));
        va.change(&ia.path, token().unwrap(), Change::Delete(root), || Ok(()))
            .unwrap();
        vb.change(
            &ib.path,
            token().unwrap(),
            Change::Replace(root, login("offline edit")),
            || Ok(()),
        )
        .unwrap();
        let edit = exchange(
            &ib,
            &mut vb,
            &mut frame(&b, &[(&a, &first), (&b, &second)]).as_slice(),
        )
        .unwrap();
        let both = exchange(
            &ia,
            &mut va,
            &mut frame(&a, &[(&b, &edit), (&a, &first)]).as_slice(),
        )
        .unwrap();
        let replay = exchange(
            &ib,
            &mut vb,
            &mut frame(&b, &[(&a, &both), (&b, &edit)]).as_slice(),
        )
        .unwrap();
        let before = vb.snapshot();
        let old = exchange(
            &ib,
            &mut vb,
            &mut frame(&b, &[(&a, &first), (&b, &replay)]).as_slice(),
        )
        .unwrap();
        assert_eq!(replay, old);
        let mut bad = both.clone();
        bad[65] ^= 1;
        for (id, payload) in [(&a, bad.as_slice()), (&b, &both), (&b, &second[..20])] {
            assert!(exchange(&ib, &mut vb, &mut frame(&b, &[(id, payload)]).as_slice()).is_err());
        }
        assert_eq!(before, vb.snapshot());
        let reopened = Engine::unlock(&ib.path, ib.password.as_bytes(), Some(vb.id())).unwrap();
        assert_eq!(reopened.history().count(), 3);
        for view in [View::Trash, View::Live] {
            assert!(reopened.history().summaries(view)[0].conflict)
        }
    }
}

mod mobile;
pub(crate) mod portable;
pub use mobile::mobile_stdio;

// The Qt actor already owns the unlocked engine. Keep its publication fence
// and send only sealed frames to the sibling provider.
#[cfg(target_os = "linux")]
pub(crate) fn desktop(
    path: &std::path::Path,
    account: &str,
    key: &Session,
    engine: &mut Engine,
    fence: impl FnOnce() -> Result<()> + Send,
    live: impl Fn() -> bool + Sync,
) -> Result<()> {
    bridge::run(account,false,&live,|mut channel|{
        let owner=device(&mut channel.source).map_err(|_|Error::Unavailable)?;
        channel.check_owner(&owner)?;
        let (merged,bytes,_)=vault::prepare(account,key,engine,&owner,None,&mut channel.source)
            .map_err(|_|Error::Unavailable)?;
        if !live(){return Err(Error::Canceled);}
        engine.accept_vault(path,&merged,fence)?;
        if !live(){return Err(Error::Canceled);}
        channel.send(&bytes)?;
        channel.finish()
    })
}
// Discover an existing login history without creating a vault. Verify every
// envelope before the first local write. No password travels on argv.
#[cfg(target_os = "linux")]
pub fn remote_vault(verify: Option<&str>) -> bool {
    let check = || -> Result<()> {
        #[cfg(feature="mysync-api")]
        let (account,owner)=bridge::identity()?;
        #[cfg(not(feature="mysync-api"))]
        let (account,helper)={
            let helper = std::env::current_exe()
                .map_err(|_| Error::Io)?
                .with_file_name("mysync");
            let identity = Command::new(&helper).arg("kv")
                .arg("--identity")
                .output()
                .map_err(|_| Error::Io)?;
            let account = std::str::from_utf8(&identity.stdout)
                .map_err(|_| Error::Invalid)?
                .trim();
            if !identity.status.success()
                || account.len() != 64
                || !account.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(Error::Invalid);
            }
            (account.to_owned(),helper)
        };
        let account=account.as_str();
        let key = if let Some(expected) = verify {
            if account != expected {
                return Err(Error::Conflict);
            }
            let mut pass = Zeroizing::new(Vec::with_capacity(1025));
            io::stdin().take(1025).read_to_end(&mut pass).map_err(|_| Error::Io)?;
            if !(1..=1024).contains(&pass.len()) {
                return Err(Error::Invalid);
            }
            Some(key(account, &pass)?)
        } else {
            None
        };
        #[cfg(feature="mysync-api")]
        let bytes=bridge::discover(account,&owner)?;
        #[cfg(not(feature="mysync-api"))]
        let bytes=Command::new(helper).arg("kv").arg(account)
            .stdin(Stdio::null()).output().map_err(|_|Error::Io)?.stdout;
        let mut data=bytes.as_slice();
        let owner = device(&mut data)?;
        let mut seen = std::collections::HashSet::new();
        let mut merged = History::new();
        loop {
            let len = u32::from_be_bytes(read(&mut data)?) as usize;
            if len == 0 {
                break;
            }
            let source = device(&mut data)?;
            if len > MAX
                || len > data.len()
                || source == owner
                || seen.len() >= 128
                || !seen.insert(source.clone())
            {
                return Err(Error::Conflict);
            }
            let (encrypted, rest) = data.split_at(len);
            data = rest;
            if let Some(session) = key.as_ref() {
                merged.merge(&vault::verify(session,account,&source,encrypted)?)?;
            }
        }
        if seen.is_empty() || !data.is_empty() {
            return Err(Error::Missing);
        }
        if verify.is_none() {
            println!("{account}")
        }
        Ok(())
    };
    check().is_ok()
}

#[cfg(all(test,target_os="linux"))]
mod linked_boot_fixture {
    use super::*;
    #[test]
    fn same_linked_legacy_derived_key_and_exact_account_salt() {
        let account="a".repeat(64);
        let foreign="b".repeat(64);
        let key=key(&account,b"synthetic linked master").unwrap();
        let material=key.boot_material();
        drop(key);
        let restored=boot_key(&account,&*material).unwrap();
        assert_eq!(&*restored.boot_material(),&*material);
        assert!(boot_key(&foreign,&*material).is_err());
        assert!(boot_key(&account,&material[..47]).is_err());
    }
}
