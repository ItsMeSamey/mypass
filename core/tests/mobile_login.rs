#![cfg(all(feature = "centeral", target_os = "linux"))]
//! Actual private --mobile helpers, opaque sync frames, and stale UI references.
//! All paths, accounts, and passwords are owned synthetic fixtures.
use serde_json::{json, Value};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::Path,
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
};

const PASS: &str = "synthetic mobile fixture passphrase";

struct Mobile {
    child: Child,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
}
impl Mobile {
    fn open(dir: &Path) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_mypass-sync"))
            .arg("--mobile").current_dir(dir)
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null())
            .spawn().unwrap();
        let input=Some(child.stdin.take().unwrap());
        let output=BufReader::new(child.stdout.take().unwrap());
        Self {child,input,output}
    }
    fn send(&mut self, request: Value) {
        let input=self.input.as_mut().unwrap();
        serde_json::to_writer(&mut *input,&request).unwrap();
        input.write_all(b"\n").unwrap();
        input.flush().unwrap();
    }
    fn rows(&mut self) -> Value {
        let mut line=String::new();
        assert!(self.output.read_line(&mut line).unwrap()>0,"synthetic mobile helper exited");
        serde_json::from_str(&line).unwrap()
    }
    fn request(&mut self, request: Value) -> Value {
        self.send(request);
        self.rows()
    }
    fn exchange(&mut self, account: &str, owner: &str, peers: &[(&str,&[u8])]) -> (Vec<u8>,Value) {
        self.send(json!({"op":"exchange","account":account}));
        let input=self.input.as_mut().unwrap();
        assert_eq!(owner.len(),64); input.write_all(owner.as_bytes()).unwrap();
        for (id,bytes) in peers {
            assert_eq!(id.len(),64);
            input.write_all(&(bytes.len() as u32).to_be_bytes()).unwrap();
            input.write_all(id.as_bytes()).unwrap();
            input.write_all(bytes).unwrap();
        }
        input.write_all(&[0;4]).unwrap(); input.flush().unwrap();
        let mut size=[0;4]; self.output.read_exact(&mut size).unwrap();
        let size=u32::from_be_bytes(size) as usize;
        assert!((1..=3*1024*1024).contains(&size));
        let mut bytes=vec![0;size]; self.output.read_exact(&mut bytes).unwrap();
        (bytes,self.rows())
    }
    fn close(mut self) {
        drop(self.input.take());
        assert!(self.child.wait().unwrap().success());
    }
}
impl Drop for Mobile {
    fn drop(&mut self) {
        drop(self.input.take());
        if matches!(self.child.try_wait(),Ok(None)) {
            let _=self.child.kill(); let _=self.child.wait();
        }
    }
}

fn create(dir: &Path, account: &str) -> Mobile {
    let mut first=Mobile::open(dir);
    assert_eq!(first.request(json!({"op":"create","password":PASS})),json!([]));
    first.close();
    let mut bound=Mobile::open(dir);
    assert_eq!(bound.request(json!({"op":"unlock","password":PASS,"account":account})),json!([]));
    bound
}
fn save(id: &str, password: &str) -> Value {
    json!({"op":"save","id":id,"title":"Synthetic login","origin":"example.test",
        "user":"fixture","password":password})
}
fn item(rows: &Value, deleted: bool) -> String {
    let r=rows.as_array().unwrap();
    assert_eq!(r.len(),1);
    assert_eq!(r[0]["deleted"],deleted); assert_eq!(r[0]["conflict"],false);
    r[0]["id"].as_str().unwrap().to_owned()
}
fn stale() -> Value {json!([{"error":"stale_login"}])}
fn fingerprint(path: &Path) -> (Vec<u8>,u64,i64,i64) {
    let m=fs::metadata(path).unwrap();
    (fs::read(path).unwrap(),m.ino(),m.mtime(),m.mtime_nsec())
}

#[test]
fn same_actor_remote_update_never_creates_stale_trash_branch_or_discloses_old_login() {
    let d=tempfile::tempdir().unwrap();
    let da=d.path().join("a"); let db=d.path().join("b");
    for dir in [&da,&db] {fs::DirBuilder::new().mode(0o700).create(dir).unwrap();}
    let pa=da.join("personal.mypass"); let pb=db.join("personal.mypass");
    let account="c".repeat(64); let a="a".repeat(64); let b="b".repeat(64);
    let mut left=create(&da,&account); let mut right=create(&db,&account);
    let initial=left.request(save("","synthetic-first"));
    let old=item(&initial,false);
    let (first,rows)=left.exchange(&account,&a,&[]); assert_eq!(rows,initial);
    let (prior_right,rows)=right.exchange(&account,&b,&[(&a,&first)]);
    assert_eq!(item(&rows,false),old);
    let edited=right.request(save(&old,"synthetic-new")); let latest=item(&edited,false);
    assert_ne!(latest,old); assert_eq!(&latest[..32],&old[..32]);
    let (remote,rows)=right.exchange(&account,&b,&[(&a,&first),(&b,&prior_right)]);
    assert_eq!(rows,edited);
    // A remains the same unlocked helper whose detail screen captured `old`.
    let (merged,rows)=left.exchange(&account,&a,&[(&a,&first),(&b,&remote)]);
    assert_eq!(item(&rows,false),latest);
    let before=fingerprint(&pa);
    for command in [json!({"op":"trash","id":old}),save(&old,"synthetic-stale"),
        json!({"op":"reveal","id":old}),json!({"op":"restore","id":latest})] {
        assert_eq!(left.request(command),stale(),"stale ref must not create a branch or disclose");
        assert_eq!(fingerprint(&pa),before,"recoverable stale operation wrote the vault");
        assert_eq!(left.request(json!({"op":"logins"})),rows);
    }
    assert_eq!(left.request(json!({"op":"reveal","id":latest})),json!(["synthetic-new"]));
    // A real current delete remains a tombstone. Sync and stale replay retain it.
    let deleted=left.request(json!({"op":"trash","id":latest})); let tomb=item(&deleted,true);
    let (tomb_snapshot,rows)=left.exchange(&account,&a,&[(&a,&merged),(&b,&remote)]);
    assert_eq!(rows,deleted);
    let (right_tomb,rows)=right.exchange(&account,&b,&[(&a,&tomb_snapshot),(&b,&remote)]);
    assert_eq!(rows,deleted); assert_eq!(item(&rows,true),tomb);
    let right_before=fingerprint(&pb);
    let (replay,rows)=right.exchange(&account,&b,&[(&a,&first),(&b,&right_tomb)]);
    assert_eq!(rows,deleted); assert_eq!(replay,right_tomb); assert_eq!(fingerprint(&pb),right_before);
    assert_eq!(right.request(json!({"op":"restore","id":old})),stale());
    assert_eq!(fingerprint(&pb),right_before);
    let restored=right.request(json!({"op":"restore","id":tomb})); let restored_id=item(&restored,false);
    assert_eq!(&restored_id[..32],&tomb[..32]);
    let (recovered,rows)=right.exchange(&account,&b,&[(&a,&tomb_snapshot),(&b,&right_tomb)]);
    assert_eq!(rows,restored);
    let (a_restored,rows)=left.exchange(&account,&a,&[(&a,&tomb_snapshot),(&b,&recovered)]);
    assert_eq!(rows,restored); assert_eq!(left.request(json!({"op":"reveal","id":restored_id})),json!(["synthetic-new"]));
    // Deliberate offline sibling branches still survive; normal login UI
    // cannot silently mutate/disclose a branch newly made conflicted by sync.
    let a_edit=left.request(save(&restored_id,"synthetic-left")); let a_id=item(&a_edit,false);
    let b_edit=right.request(save(&restored_id,"synthetic-right")); let b_id=item(&b_edit,false);
    let (b_conflict,_)=right.exchange(&account,&b,&[(&a,&a_restored),(&b,&recovered)]);
    let (_,forks)=left.exchange(&account,&a,&[(&a,&a_restored),(&b,&b_conflict)]);
    let heads=forks.as_array().unwrap(); assert_eq!(heads.len(),2);
    assert!(heads.iter().all(|r|r["conflict"]==true&&r["deleted"]==false));
    assert!(heads.iter().any(|r|r["id"]==a_id)&&heads.iter().any(|r|r["id"]==b_id));
    let fork_before=fingerprint(&pa);
    for cmd in [json!({"op":"reveal","id":a_id}),save(&a_id,"synthetic-stale"),
        json!({"op":"trash","id":a_id})] {
        assert_eq!(left.request(cmd),stale());
        assert_eq!(left.request(json!({"op":"logins"})),forks);
        assert_eq!(fingerprint(&pa),fork_before);
    }
    // The login command family must not mutate or disclose another item kind.
    let codes=left.request(json!({"op":"enroll","title":"Synthetic code","issuer":"Fixture",
        "user":"fixture","seed":"AAAAAAAAAAAAAAAA"}));
    let code_id=codes[0]["id"].as_str().unwrap();
    let code_before=fingerprint(&pa);
    for cmd in [json!({"op":"trash","id":code_id}),json!({"op":"restore","id":code_id}),
        json!({"op":"reveal","id":code_id}),save(code_id,"synthetic-wrong-kind")] {
        assert_eq!(left.request(cmd),stale());
        assert_eq!(fingerprint(&pa),code_before);
    }
    assert_eq!(left.request(json!({"op":"authenticators"})),codes);
    left.close(); right.close();
}

#[test]
fn same_actor_stale_authenticator_receipt_preserves_vault_and_allows_current_code() {
    let d=tempfile::tempdir().unwrap();
    let path=d.path().join("personal.mypass");
    let mut helper=create(d.path(), &"c".repeat(64));
    let login=helper.request(save("","synthetic-password"));
    let wrong=item(&login,false);
    let live=helper.request(json!({"op":"enroll","title":"Fixture code","issuer":"Fixture",
        "user":"test","seed":"AAAAAAAAAAAAAAAA","period":300}));
    let original=item(&live,false);
    let tomb=helper.request(json!({"op":"trashCode","id":original}));
    let deleted=item(&tomb,true);
    let before=fingerprint(&path);
    let stale=json!([{"error":"stale_code"}]);
    for command in [
        json!({"op":"code","id":original}),json!({"op":"code","id":deleted}),
        json!({"op":"trashCode","id":original}),json!({"op":"trashCode","id":deleted}),
        json!({"op":"restoreCode","id":original}),json!({"op":"code","id":wrong}),
        json!({"op":"trashCode","id":wrong}),json!({"op":"restoreCode","id":wrong}),
        json!({"op":"code","id":"e".repeat(64)}),
    ] {
        assert_eq!(helper.request(command),stale);
        assert_eq!(fingerprint(&path),before);
        assert_eq!(helper.request(json!({"op":"authenticators"})),tomb);
        assert_eq!(helper.request(json!({"op":"logins"})),login);
    }
    let restored=helper.request(json!({"op":"restoreCode","id":deleted}));
    let current=item(&restored,false);
    assert_ne!(current,original);
    let before=fingerprint(&path);
    assert_eq!(helper.request(json!({"op":"restoreCode","id":deleted})),stale);
    assert_eq!(helper.request(json!({"op":"restoreCode","id":current})),stale);
    // Avoid racing the deliberate clock-window terminal guard at a period edge.
    let now=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    if now % 300 == 299 { std::thread::sleep(std::time::Duration::from_millis(1100)); }
    let response=helper.request(json!({"op":"code","id":current}));
    assert_eq!(response.as_array().unwrap().len(),1);
    let code=response[0]["code"].as_str().unwrap();
    assert!(code.len()==6 && code.bytes().all(|c|c.is_ascii_digit()));
    let start=response[0]["start"].as_u64().unwrap();
    let end=response[0]["end"].as_u64().unwrap();
    assert_eq!(end-start,300);
    assert!((1..=300).contains(&response[0]["remaining"].as_u64().unwrap()));
    assert_eq!(fingerprint(&path),before);
    helper.close();
}

#[test]
fn code_bad_ref_and_different_disk_snapshot_still_terminate() {
    let d=tempfile::tempdir().unwrap();
    let path=d.path().join("personal.mypass");
    let mut helper=create(d.path(), &"c".repeat(64));
    let live=helper.request(json!({"op":"enroll","title":"Fixture code","issuer":"Fixture",
        "user":"test","seed":"AAAAAAAAAAAAAAAA"}));
    let original=item(&live,false);
    helper.close();
    let before=fingerprint(&path);
    for bad in ["not-a-reference".to_owned(),"0".repeat(64),"A".repeat(64)] {
        let mut h=Mobile::open(d.path());
        assert_eq!(h.request(json!({"op":"unlock","password":PASS})),json!([]));
        h.send(json!({"op":"code","id":bad}));
        let mut line=String::new();
        assert_eq!(h.output.read_line(&mut line).unwrap(),0);
        assert!(!h.child.wait().unwrap().success());
        assert_eq!(fingerprint(&path),before);
    }
    let mut stale=Mobile::open(d.path());
    stale.request(json!({"op":"unlock","password":PASS}));
    let mut other=Mobile::open(d.path());
    other.request(json!({"op":"unlock","password":PASS}));
    other.request(json!({"op":"trashCode","id":original}));
    let current=fingerprint(&path);
    stale.send(json!({"op":"code","id":original}));
    let mut line=String::new();
    assert_eq!(stale.output.read_line(&mut line).unwrap(),0);
    assert!(!stale.child.wait().unwrap().success());
    assert_eq!(fingerprint(&path),current);
    other.close();
}
