//! Independent typed Centeral resource: no Portable revision ever crosses v1.
//! Broker header is the exact current active roster, not just writers with values.
//! Every peer proves decoder support through its own authenticated v2 envelope.
use super::{device,read};
use crate::{crypto::Session,engine::Engine,history::History,Error,Id,Result};
use serde::{Deserialize,Serialize};
use sha2::{Digest,Sha256};
use std::{collections::BTreeSet,io::Read,path::Path,sync::Arc,time::{Instant,Duration}};
use zeroize::Zeroizing;

pub(crate) const MAGIC: &[u8;8] = b"MPREC2\0\x01";
const MAX: usize = 3*1024*1024;
const TOTAL: usize = 32*1024*1024;
const PEERS: usize = 128;
const VERSION: u8 = 2;

#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot { version:u8,account:String,device:String,vault:Id,records:History }
#[derive(Serialize)]
struct SnapshotRef<'a> {version:u8,account:&'a str,device:&'a str,vault:Id,records:&'a History}

fn canonical_account(account:&str)->bool {
    account.len()==64 && account.bytes().all(|b| b.is_ascii_digit()||(b'a'..=b'f').contains(&b))
}

/// Separate key context prevents an authenticated v1 ciphertext from being a v2 value.
pub(crate) fn key(account:&str,password:&[u8])->Result<Session> {
    if !canonical_account(account) {return Err(Error::Invalid);}
    let salt=Sha256::digest(format!("MyPass/Centeral/records/v2/{account}"));
    Session::derive(password,salt[..16].try_into().unwrap())
}

#[derive(PartialEq,Eq)]
struct Roster {owner:String,active:BTreeSet<String>}
fn roster(stream:&mut impl Read)->Result<Roster> {
    if &read::<8>(stream)?!=MAGIC {return Err(Error::Invalid);}
    let owner=device(stream)?;
    let count=u16::from_be_bytes(read(stream)?) as usize;
    if !(1..=PEERS).contains(&count){return Err(Error::Invalid);}
    let mut active=BTreeSet::new();
    for _ in 0..count {
        let id=device(stream)?;
        if active.last().is_some_and(|last|last>=&id) {return Err(Error::Invalid);}
        active.insert(id);
    }
    if !active.contains(&owner){return Err(Error::Invalid);}
    Ok(Roster{owner,active})
}

fn projected(history:&History)->Result<()> {
    if !history.portable_only(){return Err(Error::Authentication);}
    Ok(())
}

fn snapshot<'a>(account:&'a str,owner:&'a str,vault:Id,records:&'a History)->SnapshotRef<'a> {
    SnapshotRef{version:VERSION,account,device:owner,vault,records}
}

/// Preflight a prospective full projected history before importing locally.
/// Central's per-writer bound includes the exact AEAD header and tag (64 bytes).
pub(crate) fn check_size(account:&str,owner:&str,vault:Id,records:&History)->Result<usize>{
    if !canonical_account(account)||!canonical_account(owner)||vault==[0;16]{return Err(Error::Invalid);}
    projected(records)?;
    let size=crate::history::serialized_size(&snapshot(account,owner,vault,records))?;
    if size.checked_add(64).ok_or(Error::TooLarge)?>MAX{return Err(Error::TooLarge);}
    Ok(size)
}

fn encode(account:&str,owner:&str,vault:Id,records:&History,session:&Session)->Result<Vec<u8>>{
    let size=check_size(account,owner,vault,records)?;
    let mut buf=Zeroizing::new(Vec::with_capacity(size));
    serde_json::to_writer(&mut *buf,&snapshot(account,owner,vault,records)).map_err(|_|Error::Invalid)?;
    session.seal(&mut buf)
}

pub(crate) struct Prepared { roster:Roster,account:String,records:History,bytes:Vec<u8>,all_peers:bool,original:Arc<Vec<u8>> }

/// Parse and authenticate every frame before any engine/storage mutation.
/// A missing v2 peer is not an error for normal sync; it is never capability proof.
pub(crate) fn prepare(account:&str,session:&Session,engine:&Engine,stream:&mut impl Read)->Result<Prepared>{
    if !canonical_account(account){return Err(Error::Invalid);}
    let roster=roster(stream)?;
    let mut merged=engine.history().portable_records()?;
    let mut local=None;
    let mut total=0usize;
    let mut seen=BTreeSet::new();
    loop {
        let len=u32::from_be_bytes(read(stream)?) as usize;
        if len==0{break;}
        total=total.checked_add(len).ok_or(Error::TooLarge)?;
        if len>MAX||total>TOTAL||seen.len()>=PEERS{return Err(Error::TooLarge);}
        let source=device(stream)?;
        if !roster.active.contains(&source)||!seen.insert(source.clone()){return Err(Error::Conflict);}
        let mut bytes=vec![0;len];
        stream.read_exact(&mut bytes).map_err(|_|Error::Io)?;
        let plain=session.decrypt(&bytes)?;
        let snap:Snapshot=serde_json::from_slice(&plain).map_err(|_|Error::Authentication)?;
        if snap.version!=VERSION||snap.account!=account||snap.device!=source||snap.vault==[0;16]{return Err(Error::Authentication);}
        projected(&snap.records)?;
        if source==roster.owner&&snap.vault!=engine.id(){return Err(Error::Conflict);}
        merged.merge(&snap.records)?;
        if source==roster.owner{local=Some((snap.records,bytes));}
    }
    // The local peer is this exact v2 implementation; its proof is emitted by the
    // outgoing envelope below, and is only accepted after the broker's write ACK.
    let all_peers=roster.active.iter().all(|id|id==&roster.owner||seen.contains(id));
    let bytes=if let Some((_,bytes))=local.filter(|(h,_)|h.count()==merged.count()) {bytes}
        else{encode(account,&roster.owner,engine.id(),&merged,session)?};
    Ok(Prepared{roster,account:account.to_owned(),records:merged,bytes,all_peers,original:engine.snapshot()})
}

pub(crate) struct Committed { roster:Roster,account:String,snapshot:Arc<Vec<u8>>,all_peers:bool, pub(crate) bytes:Vec<u8> }
/// Noncloneable one-shot proof for the same unlocked actor and exact durable generation.
/// This is capability evidence, not a peer authorization or an import receipt.
pub(crate) struct Ready {roster:Roster,account:String,snapshot:Arc<Vec<u8>>,issued:Instant}
const PROOF_WINDOW:Duration=Duration::from_secs(30);
pub(crate) struct ImportAdmission { account:String,owner:String,vault:Id }
impl ImportAdmission {
    pub(crate) fn check_size(&self,records:&History)->Result<()> {
        check_size(&self.account,&self.owner,self.vault,records).map(|_|())
    }
}
impl Ready {
    /// A parsed import should request its typed exchange immediately before
    /// committing. Do not retain roster evidence across a long idle UI session.
    pub(crate) fn admit(self,account:&str,engine:&Engine)->Result<ImportAdmission>{
        if self.account!=account||!Arc::ptr_eq(&self.snapshot,&engine.snapshot())||
            !self.roster.active.contains(&self.roster.owner)||self.issued.elapsed()>PROOF_WINDOW{return Err(Error::Conflict);}
        Ok(ImportAdmission{account:self.account,owner:self.roster.owner,vault:engine.id()})
    }
}

impl Prepared {
    pub(crate) fn commit(self,path:&Path,engine:&mut Engine,fence:impl FnOnce()->Result<()>)->Result<Committed>{
        if !Arc::ptr_eq(&self.original,&engine.snapshot()){return Err(Error::Conflict);}
        engine.accept_portable(path,&self.records,fence)?;
        Ok(Committed{roster:self.roster,account:self.account,snapshot:engine.snapshot(),all_peers:self.all_peers,bytes:self.bytes})
    }
}
impl Committed {
    /// Require actual broker acceptance. The caller must pass the receipt from
    /// this exact still-owned transport, not a local inference or a v1 receipt.
    pub(crate) fn acknowledge(self,engine:&Engine,ack:u8)->Result<Option<Ready>> {
        if ack!=1{return Err(Error::Unavailable);}
        if !Arc::ptr_eq(&self.snapshot,&engine.snapshot()){return Err(Error::Conflict);}
        Ok(self.all_peers.then_some(Ready{roster:self.roster,account:self.account,snapshot:self.snapshot,issued:Instant::now()}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{history::Change,Item};
    fn frame(owner:&str,roster:&[&str],frames:&[(&str,&[u8])])->Vec<u8>{
        let mut out=MAGIC.to_vec();out.extend(owner.as_bytes());out.extend((roster.len() as u16).to_be_bytes());
        for id in roster {out.extend(id.as_bytes());}
        for (id,bytes) in frames {out.extend((bytes.len() as u32).to_be_bytes());out.extend(id.as_bytes());out.extend(*bytes);}
        out.extend([0;4]);out
    }
    fn nonportable()->Item{Item::Login{title:"Fixture".into(),origin:"https://example.test".into(),username:"synthetic".into(),password:"synthetic".into()}}
    #[test]
    fn missing_peer_is_not_readiness_even_with_accepted_empty_local_frame(){
        let dir=tempfile::tempdir().unwrap();let path=dir.path().join("vault");let pass=b"synthetic portable fixture";
        let account="c".repeat(64);let a="a".repeat(64);let b="b".repeat(64);
        let session=key(&account,pass).unwrap();let mut engine=Engine::create(&path,pass,[1;16],||Ok(())).unwrap();
        engine.change(&path,[2;16],Change::Insert(nonportable()),||Ok(())).unwrap();
        let old=engine.snapshot();
        let p=prepare(&account,&session,&engine,&mut frame(&a,&[&a,&b],&[]).as_slice()).unwrap();
        let c=p.commit(&path,&mut engine,||Ok(())).unwrap();assert!(Arc::ptr_eq(&old,&engine.snapshot()));
        let plain=session.decrypt(&c.bytes).unwrap();let value:Snapshot=serde_json::from_slice(&plain).unwrap();assert_eq!(value.records.count(),0);
        assert!(c.acknowledge(&engine,1).unwrap().is_none());
    }
    #[test]
    fn readiness_requires_exact_roster_authenticated_peer_and_actual_ack_current_generation(){
        let dir=tempfile::tempdir().unwrap();let path=dir.path().join("vault");let pass=b"synthetic portable fixture";
        let account="c".repeat(64);let a="a".repeat(64);let b="b".repeat(64);
        let session=key(&account,pass).unwrap();let mut engine=Engine::create(&path,pass,[1;16],||Ok(())).unwrap();
        let peer=encode(&account,&b,[8;16],&History::new(),&session).unwrap();
        let wire=frame(&a,&[&a,&b],&[(&b,&peer)]);
        let c=prepare(&account,&session,&engine,&mut wire.as_slice()).unwrap().commit(&path,&mut engine,||Ok(())).unwrap();
        assert!(c.acknowledge(&engine,0).is_err());
        let c=prepare(&account,&session,&engine,&mut wire.as_slice()).unwrap().commit(&path,&mut engine,||Ok(())).unwrap();
        let ready=c.acknowledge(&engine,1).unwrap().unwrap();ready.admit(&account,&engine).unwrap().check_size(&History::new()).unwrap();
        let c=prepare(&account,&session,&engine,&mut wire.as_slice()).unwrap().commit(&path,&mut engine,||Ok(())).unwrap();
        let mut expired=c.acknowledge(&engine,1).unwrap().unwrap();expired.issued=Instant::now()-Duration::from_secs(31);
        assert!(expired.admit(&account,&engine).is_err());
        let c=prepare(&account,&session,&engine,&mut wire.as_slice()).unwrap().commit(&path,&mut engine,||Ok(())).unwrap();
        let ready=c.acknowledge(&engine,1).unwrap().unwrap();
        engine.change(&path,[2;16],Change::Insert(nonportable()),||Ok(())).unwrap();assert!(ready.admit(&account,&engine).is_err());
    }
    #[test]
    fn duplicate_nonmember_malformed_wrong_domain_and_local_vault_mismatch_do_not_touch_disk(){
        let dir=tempfile::tempdir().unwrap();let path=dir.path().join("vault");let pass=b"synthetic portable fixture";
        let account="c".repeat(64);let a="a".repeat(64);let b="b".repeat(64);let x="d".repeat(64);
        let session=key(&account,pass).unwrap();let engine=Engine::create(&path,pass,[1;16],||Ok(())).unwrap();let before=engine.snapshot();
        let peer=encode(&account,&b,[8;16],&History::new(),&session).unwrap();
        let local_wrong=encode(&account,&a,[9;16],&History::new(),&session).unwrap();
        let v1=super::super::key(&account,pass).unwrap();let old=encode(&account,&b,[8;16],&History::new(),&v1).unwrap();
        let malformed=&peer[..peer.len()-1];
        let cases=[frame(&a,&[&a,&b],&[(&b,&peer),(&b,&peer)]),frame(&a,&[&a,&b],&[(&x,&peer)]),
            frame(&a,&[&a,&a],&[]),frame(&a,&[&b,&a],&[]),frame(&a,&[&b],&[]),
            frame(&a,&[&a,&b],&[(&b,malformed)]),frame(&a,&[&a,&b],&[(&b,&old)]),frame(&a,&[&a,&b],&[(&a,&local_wrong)])];
        for wire in cases{assert!(prepare(&account,&session,&engine,&mut wire.as_slice()).is_err());assert!(Arc::ptr_eq(&before,&engine.snapshot()));assert_eq!(std::fs::read(&path).unwrap().as_slice(),before.as_slice());}
    }
    fn rich_plan(note:&str,deleted:bool)->crate::portable_import::Plan {
        use p256::{SecretKey,pkcs8::EncodePrivateKey};
        use data_encoding::BASE64URL_NOPAD;
        let key=SecretKey::from_slice(&[9;32]).unwrap();let der=key.to_pkcs8_der().unwrap();
        let item=serde_json::json!({"object":"item","id":"00112233-4455-6677-8899-aabbccddeeff",
            "type":1,"name":"fixture","notes":note,"favorite":false,
            "deletedDate":if deleted {Some("2025-01-01T00:00:00.000Z")} else {None},
            "login":{"username":"fake","password":"synthetic-private",
                "uris":[{"uri":"https://rp.invalid","match":3}],
                "fido2Credentials":[{"credentialId":"b64.AQIDBA","keyType":"public-key","keyAlgorithm":"ECDSA",
                    "keyCurve":"P-256","keyValue":BASE64URL_NOPAD.encode(der.as_bytes()),"rpId":"rp.invalid",
                    "userHandle":"BQYH","counter":"0","discoverable":"true"}]}});
        crate::portable_import::prepare_cli(&serde_json::to_vec(&vec![item]).unwrap(),[7;32]).unwrap()
    }
    #[test]
    fn rich_peer_tombstone_replay_converges_without_leaking_or_rewriting_local_login() {
        use crate::history::View;
        let dir=tempfile::tempdir().unwrap();let left=dir.path().join("left");let right=dir.path().join("right");
        let pass=b"synthetic peer rich fixture";let account="c".repeat(64);let a="a".repeat(64);let b="b".repeat(64);
        let session=key(&account,pass).unwrap();
        let mut writer=Engine::create(&left,pass,[1;16],||Ok(())).unwrap();
        let mut reader=Engine::create(&right,pass,[3;16],||Ok(())).unwrap();
        let local=reader.change(&right,[4;16],Change::Insert(nonportable()),||Ok(())).unwrap().item;
        let plan=rich_plan("synthetic note",true);assert!(plan.complete());
        assert_eq!(writer.import_portable(&left,&plan,||Ok(())).unwrap(),1);
        let history=writer.history().portable_records().unwrap();assert_eq!(history.count(),2);
        let mut subset=serde_json::to_value(&history).unwrap();subset["revisions"].as_array_mut().unwrap().pop();
        let subset:History=serde_json::from_value(subset).unwrap();assert_eq!(subset.count(),1);
        let full=encode(&account,&a,writer.id(),&history,&session).unwrap();
        assert!(!full.windows(b"synthetic-private".len()).any(|x|x==b"synthetic-private"));
        let stale=encode(&account,&a,writer.id(),&subset,&session).unwrap();
        let wire=frame(&b,&[&a,&b],&[(&a,&full)]);
        let c=prepare(&account,&session,&reader,&mut wire.as_slice()).unwrap().commit(&right,&mut reader,||Ok(())).unwrap();
        assert!(c.acknowledge(&reader,1).unwrap().is_some());
        assert!(reader.history().portable_records().unwrap().identical(&history));
        assert_eq!(reader.history().summaries(View::Trash).len(),1);assert!(reader.history().reveal(local).is_ok());
        assert_eq!(reader.history().logins().unwrap().count(),1);
        let before=reader.snapshot();let wire=frame(&b,&[&a,&b],&[(&a,&stale)]);
        let c=prepare(&account,&session,&reader,&mut wire.as_slice()).unwrap().commit(&right,&mut reader,||Ok(())).unwrap();
        c.acknowledge(&reader,1).unwrap();assert!(Arc::ptr_eq(&before,&reader.snapshot()));
        assert_eq!(reader.history().summaries(View::Trash).len(),1);
        let opened=Engine::unlock(&right,pass,Some(reader.id())).unwrap();assert!(opened.history().portable_records().unwrap().identical(&history));
    }
    #[test]
    fn typed_peer_selected_edit_undo_preserves_original_fido_and_rejects_lineage_forgery(){
        use crate::{history::View,portable_edit::Edit};
        let dir=tempfile::tempdir().unwrap();let left=dir.path().join("left");let right=dir.path().join("right");
        let pass=b"synthetic typed edit peer";let account="c".repeat(64);let a="a".repeat(64);let b="b".repeat(64);
        let session=key(&account,pass).unwrap();let mut writer=Engine::create(&left,pass,[1;16],||Ok(())).unwrap();
        let mut reader=Engine::create(&right,pass,[3;16],||Ok(())).unwrap();
        let plan=rich_plan("original note",false);writer.import_portable(&left,&plan,||Ok(())).unwrap();
        let root=writer.history().summaries(View::Live)[0].item;
        let original=match writer.history().current_head(root,View::Live).unwrap(){Item::Portable{entry}=>entry.clone(),_=>panic!("wrong type")};
        let changed=writer.edit_portable(&left,[4;16],root,&Edit::Field{kind:3,index:0,value:Some("new-password".into())},Some(&account),||Ok(())).unwrap().unwrap();
        let undone=writer.undo_portable(&left,[5;16],changed.item,Some(&account),||Ok(())).unwrap().unwrap();
        let projected=writer.history().portable_records().unwrap();assert_eq!(projected.count(),3);
        let bytes=encode(&account,&a,writer.id(),&projected,&session).unwrap();
        let wire=frame(&b,&[&a,&b],&[(&a,&bytes)]);
        let committed=prepare(&account,&session,&reader,&mut wire.as_slice()).unwrap().commit(&right,&mut reader,||Ok(())).unwrap();
        assert!(committed.acknowledge(&reader,1).unwrap().is_some());
        let received=match reader.history().current_head(undone.item,View::Live).unwrap(){Item::Portable{entry}=>entry,_=>panic!("wrong type")};
        let old=original.login.as_ref().unwrap();let new=received.login.as_ref().unwrap();
        assert!(old.passkeys==new.passkeys);assert_eq!(old.password,new.password);
        assert_eq!(received.password_history.len(),2);
        let before=reader.snapshot();
        let mut tamper=serde_json::to_value(&projected).unwrap();
        tamper["revisions"][1]["record"]["item"]["portable"]["entry"]["source_account"]=serde_json::json!(vec![8u8;32]);
        assert!(serde_json::from_value::<History>(tamper).is_err());
        assert!(Arc::ptr_eq(&before,&reader.snapshot()));
        let wire=frame(&b,&[&a,&b],&[(&a,&bytes)]);
        let committed=prepare(&account,&session,&reader,&mut wire.as_slice()).unwrap().commit(&right,&mut reader,||Ok(())).unwrap();
        committed.acknowledge(&reader,1).unwrap();
        assert!(Arc::ptr_eq(&before,&reader.snapshot()));
    }
    #[test]
    fn competing_same_original_revision_refuses_all_mutation() {
        let dir=tempfile::tempdir().unwrap();let left=dir.path().join("left");let right=dir.path().join("right");
        let pass=b"synthetic peer conflict fixture";let account="c".repeat(64);let a="a".repeat(64);let b="b".repeat(64);
        let session=key(&account,pass).unwrap();let mut one=Engine::create(&left,pass,[1;16],||Ok(())).unwrap();
        let mut two=Engine::create(&right,pass,[3;16],||Ok(())).unwrap();
        one.import_portable(&left,&rich_plan("one",false),||Ok(())).unwrap();
        two.import_portable(&right,&rich_plan("two",false),||Ok(())).unwrap();
        let value=encode(&account,&a,one.id(),&one.history().portable_records().unwrap(),&session).unwrap();
        let wire=frame(&b,&[&a,&b],&[(&a,&value)]);let before=two.snapshot();
        assert!(prepare(&account,&session,&two,&mut wire.as_slice()).is_err());
        assert!(Arc::ptr_eq(&before,&two.snapshot()));assert_eq!(std::fs::read(&right).unwrap().as_slice(),before.as_slice());
    }

}

/// Desktop actor's separate typed exchange. Old helpers reject the new mode;
/// they never see v2 ciphertext. The broker must confirm roster and accepted
/// conditional write, then emit the one-byte ACK before successful exit.
#[cfg(target_os="linux")]
pub(crate) fn desktop(path:&Path,account:&str,session:&Session,engine:&mut Engine,
    fence:impl FnOnce()->Result<()>+Send,live:impl Fn()->bool+Sync)->Result<Option<Ready>> {
    use std::{io::Write,process::{Command,Stdio},thread,time::Duration};
    let bridge=std::env::current_exe().map_err(|_|Error::Unavailable)?.with_file_name("centeral-passwords");
    if !live(){return Err(Error::Canceled);}
    let mut child=Command::new(bridge).arg("--records-v2").arg(account).stdin(Stdio::piped())
        .stdout(Stdio::piped()).stderr(Stdio::null()).spawn().map_err(|_|Error::Unavailable)?;
    let mut source=child.stdout.take().ok_or(Error::Unavailable)?;
    let mut sink=child.stdin.take().ok_or(Error::Unavailable)?;
    thread::scope(|scope|{
        let check=&live;
        let work=scope.spawn(move||->Result<Option<Ready>>{
            let prepared=prepare(account,session,engine,&mut source)?;
            if !check(){return Err(Error::Canceled);}
            let committed=prepared.commit(path,engine,fence)?;
            if !check(){return Err(Error::Canceled);}
            sink.write_all(&(committed.bytes.len() as u32).to_be_bytes()).and_then(|_|sink.write_all(&committed.bytes)).map_err(|_|Error::Unavailable)?;
            drop(sink); // helper validates EOF before conditional write
            let ack=read::<1>(&mut source)?[0];
            // Exact bridge output: no extra data after the acknowledged frame.
            if source.read(&mut [0]).map_err(|_|Error::Io)?!=0||!check(){return Err(Error::Unavailable);}
            committed.acknowledge(engine,ack)
        });
        let success=loop{
            if !live(){let _=child.kill();let _=child.wait();break false;}
            match child.try_wait(){
                Ok(Some(exit))=>break exit.success(),Ok(None)=>thread::sleep(Duration::from_millis(25)),
                Err(_)=>{let _=child.kill();let _=child.wait();break false;}
            }
        };
        let ready=work.join().map_err(|_|Error::Closed)??;
        if success&&live(){Ok(ready)}else{Err(Error::Unavailable)}
    })
}
