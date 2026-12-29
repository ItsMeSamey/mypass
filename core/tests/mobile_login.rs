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

fn local(request: Value) -> Value { json!({"op":"local","local":request}) }
fn local_list(kind: &str) -> Value { local(json!({"list":{"kind":kind,"offset":0}})) }
fn page_rows(page:&Value,kind:&str)->Value {
    let p=&page.as_array().unwrap()[0];assert_eq!(page.as_array().unwrap().len(),1);
    let fields=p.as_object().unwrap();assert_eq!(fields.len(),5);
    let cursor=p["cursor"].as_str().unwrap();
    assert!(cursor.len()==32 && cursor.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))
        && cursor.bytes().any(|b|b!=b'0'));
    assert_eq!(p["kind"],kind);assert_eq!(p["offset"],0);
    assert_eq!(p["total"].as_u64().unwrap() as usize,p["rows"].as_array().unwrap().len());
    p["rows"].clone()
}
fn card(title: &str, holder: &str, number: Value, cvv: Value) -> Value {
    json!({"card":{"title":title,"holder":holder,"number":number,
        "expiry_month":12,"expiry_year":2030,"cvv":cvv}})
}
fn identity(title: &str) -> Value {
    json!({"identity":{"title":title,"name":"Synthetic Person","email":"fixture@example.test",
        "phone":"000000","address":"Synthetic Address"}})
}
fn local_row(rows: &Value, kind: &str, title: &str, deleted: bool) -> String {
    let rows=page_rows(rows,kind);let row=rows.as_array().unwrap();assert_eq!(row.len(),1);
    let id=row[0]["id"].as_str().unwrap().to_owned();
    assert_eq!(row[0],json!({"id":id,"kind":kind,"title":title,"deleted":deleted,"conflict":false}));
    id
}
fn local_reveal(id: &str,kind: &str,field: &str) -> Value {
    local(json!({"reveal":{"id":id,"kind":kind,"field":field}}))
}

#[test]
fn typed_local_card_identity_keep_clear_reveal_and_trash_never_leak_into_login_sync() {
    let d=tempfile::tempdir().unwrap();
    let a_dir=d.path().join("a");let b_dir=d.path().join("b");
    for dir in [&a_dir,&b_dir] {fs::DirBuilder::new().mode(0o700).create(dir).unwrap();}
    let path=a_dir.join("personal.mypass");
    let account="c".repeat(64);let a="a".repeat(64);let b="b".repeat(64);
    let mut left=create(&a_dir,&account);let mut right=create(&b_dir,&account);
    assert_eq!(page_rows(&left.request(local_list("card")),"card"),json!([]));
    assert_eq!(page_rows(&left.request(local_list("identity")),"identity"),json!([]));
    let invalid=json!([{"error":"invalid_local"}]);let stale=json!([{"error":"stale_local"}]);
    let before=fingerprint(&path);
    assert_eq!(left.request(local(json!({"create":{"item":card("Invalid","Fixture",json!("keep"),json!("clear"))}}))),invalid);
    assert_eq!(fingerprint(&path),before);
    let cards=left.request(local(json!({"create":{"item":card("Fixture card","Fixture Holder",
        json!({"set":{"value":"0000000000000001"}}),json!({"set":{"value":"123"}}))}})));
    let old=local_row(&cards,"card","Fixture card",false);
    assert_eq!(page_rows(&left.request(local_list("card")),"card"),page_rows(&cards,"card"));
    let identities=left.request(local(json!({"create":{"item":identity("Fixture identity")}})));
    let identity_id=local_row(&identities,"identity","Fixture identity",false);
    let before=fingerprint(&path);
    assert_eq!(left.request(local(json!({"edit_fields":{"id":old,"kind":"card"}}))),
        json!([{"kind":"card","title":"Fixture card","holder":"Fixture Holder",
            "expiry_month":12,"expiry_year":2030,"last_four":"0001","has_cvv":true}]));
    assert_eq!(left.request(local_reveal(&old,"card","number")),json!([{"field":"number","value":"0000000000000001"}]));
    assert_eq!(left.request(local_reveal(&old,"card","cvv")),json!([{"field":"cvv","value":"123"}]));
    assert_eq!(left.request(local_reveal(&identity_id,"identity","email")),json!([{"field":"email","value":"fixture@example.test"}]));
    assert_eq!(left.request(local_reveal(&old,"identity","email")),stale);
    assert_eq!(left.request(local(json!({"edit":{"id":old,"item":identity("Wrong kind")}}))),stale);
    assert_eq!(left.request(local(json!({"edit":{"id":old,"item":card("Invalid","Fixture",json!("keep"),
        json!({"set":{"value":""}}))}}))),invalid);
    assert_eq!(fingerprint(&path),before);
    let cards=left.request(local(json!({"edit":{"id":old,"item":card("Renamed","Updated Holder",json!("keep"),json!("keep"))}})));
    let kept=local_row(&cards,"card","Renamed",false);
    assert_ne!(kept,old);assert_eq!(&kept[..32],&old[..32]);
    let before=fingerprint(&path);
    assert_eq!(left.request(local_reveal(&old,"card","number")),stale);
    assert_eq!(left.request(local_reveal(&kept,"card","number")),json!([{"field":"number","value":"0000000000000001"}]));
    assert_eq!(left.request(local_reveal(&kept,"card","cvv")),json!([{"field":"cvv","value":"123"}]));
    assert_eq!(fingerprint(&path),before);
    let revised=left.request(local(json!({"edit":{"id":kept,"item":card("Renamed","Updated Holder",
        json!({"set":{"value":"0000000000000002"}}),json!("clear"))}})));
    let live=local_row(&revised,"card","Renamed",false);
    assert_eq!(left.request(local_reveal(&live,"card","number")),json!([{"field":"number","value":"0000000000000002"}]));
    assert_eq!(left.request(local_reveal(&live,"card","cvv")),json!([{"field":"cvv","value":""}]));
    let deleted=left.request(local(json!({"trash":{"id":live,"kind":"card"}})));
    let tomb=local_row(&deleted,"card","Renamed",true);let before=fingerprint(&path);
    assert_eq!(left.request(local_reveal(&tomb,"card","number")),stale);
    assert_eq!(left.request(local(json!({"restore":{"id":live,"kind":"card"}}))),stale);
    assert_eq!(left.request(local(json!({"restore":{"id":tomb,"kind":"identity"}}))),stale);
    assert_eq!(fingerprint(&path),before);
    let restored=left.request(local(json!({"restore":{"id":tomb,"kind":"card"}})));
    let current=local_row(&restored,"card","Renamed",false);
    assert_eq!(left.request(local_reveal(&current,"card","number")),json!([{"field":"number","value":"0000000000000002"}]));
    let edited_identity=left.request(local(json!({"edit":{"id":identity_id,"item":identity("Identity revised")}})));
    let identity_current=local_row(&edited_identity,"identity","Identity revised",false);
    assert_eq!(left.request(local_reveal(&identity_current,"identity","name")),json!([{"field":"name","value":"Synthetic Person"}]));
    // The old explicit login command family and existing encrypted login-only
    // projection remain isolated from these local card/identity records.
    let login=left.request(save("","synthetic-login"));
    let login_id=item(&login,false);let before=fingerprint(&path);
    assert_eq!(left.request(local_reveal(&login_id,"card","number")),stale);
    assert_eq!(left.request(json!({"op":"reveal","id":current})),json!([{"error":"stale_login"}]));
    assert_eq!(fingerprint(&path),before);
    let (frame,rows)=left.exchange(&account,&a,&[]);assert_eq!(rows,login);
    let (_,peer_rows)=right.exchange(&account,&b,&[(&a,&frame)]);assert_eq!(peer_rows,login);
    assert_eq!(page_rows(&right.request(local_list("card")),"card"),json!([]));
    assert_eq!(page_rows(&right.request(local_list("identity")),"identity"),json!([]));
    assert_eq!(page_rows(&left.request(local_list("card")),"card"),page_rows(&restored,"card"));
    assert_eq!(page_rows(&left.request(local_list("identity")),"identity"),page_rows(&edited_identity,"identity"));
    left.close();right.close();
}

#[test]
fn local_item_malformed_field_and_external_writer_stay_terminal() {
    let d=tempfile::tempdir().unwrap();let path=d.path().join("personal.mypass");
    let mut unauthenticated=Mobile::open(d.path());unauthenticated.send(local_list("card"));
    let mut line=String::new();assert_eq!(unauthenticated.output.read_line(&mut line).unwrap(),0);
    assert!(!unauthenticated.child.wait().unwrap().success());assert!(!path.exists());
    let mut first=create(d.path(),&"c".repeat(64));
    let identities=first.request(local(json!({"create":{"item":identity("Fixture identity")}})));
    let old=local_row(&identities,"identity","Fixture identity",false);first.close();
    let before=fingerprint(&path);
    for command in [
        local_reveal(&old,"identity","number"),
        local(json!({"reveal":{"id":"0".repeat(64),"kind":"identity","field":"name"}})),
        json!({"op":"save","local":{"list":{"kind":"identity","offset":0}}}),
        json!({"op":"local","local":null}),
        local(json!({"list":{"kind":"login","offset":0}})),
        local(json!({"create":{"item":{"card":{"title":"test","holder":"x","number":"keep",
            "expiry_month":1,"expiry_year":2030,"cvv":"clear","extra":"invalid"}}}})),
    ] {
        let mut h=Mobile::open(d.path());h.request(json!({"op":"unlock","password":PASS}));
        h.send(command);let mut line=String::new();assert_eq!(h.output.read_line(&mut line).unwrap(),0);
        assert!(!h.child.wait().unwrap().success());assert_eq!(fingerprint(&path),before);
    }
    let mut stale=Mobile::open(d.path());stale.request(json!({"op":"unlock","password":PASS}));
    let mut other=Mobile::open(d.path());other.request(json!({"op":"unlock","password":PASS}));
    other.request(local(json!({"trash":{"id":old,"kind":"identity"}})));
    let current=fingerprint(&path);stale.send(local_reveal(&old,"identity","name"));
    let mut line=String::new();assert_eq!(stale.output.read_line(&mut line).unwrap(),0);
    assert!(!stale.child.wait().unwrap().success());assert_eq!(fingerprint(&path),current);
    other.close();
}
