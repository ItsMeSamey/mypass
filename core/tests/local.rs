use mypass_core::mypass_local_v2::*;
use std::time::{Instant,Duration};
use zeroize::Zeroizing;

type Id = [u8;16];
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn submit(client: Id, session: Id, id: u8, op: u8, body: &[u8]) -> i32 {
    let durable = if matches!(op,1|6..=9|12|16|17) { id ^ 128 } else { 0 };
    submit_with_receipt(client,session,id,op,body,durable)
}

fn submit_with_receipt(client:Id,session:Id,id:u8,op:u8,body:&[u8],durable:u8) -> i32 {
    let mut req = Zeroizing::new(Vec::with_capacity(59 + body.len()));
    req.extend_from_slice(&2u16.to_le_bytes());
    req.extend_from_slice(&[id;16]);
    req.extend_from_slice(&session);
    req.extend_from_slice(&(mypass_local_v2_now_ms()+120000).to_le_bytes());
    req.push(op);
    req.extend_from_slice(&[durable;16]);
    req.extend_from_slice(body);
    unsafe { mypass_local_v2_submit(client.as_ptr(),req.as_ptr(),req.len()) }
}

fn poll(client: Id, session: Id, admission: u8) -> (Id,usize) {
    let start = Instant::now();
    loop {
        let mut lease = [0;16];
        let mut n = 0;
        match unsafe { mypass_local_v2_poll(client.as_ptr(),session.as_ptr(),[admission;16].as_ptr(),lease.as_mut_ptr(),&mut n) } {
            0 => return (lease,n),
            1 => {
                assert!(start.elapsed() < Duration::from_secs(125));
                std::thread::sleep(Duration::from_millis(1));
            }
            _ => panic!("unexpected poll status"),
        }
    }
}

fn receive(client: Id, session: Id, request: u8, status: i32) -> Zeroizing<Vec<u8>> {
    let (lease,n) = poll(client,session,request);
    let mut out = Zeroizing::new(vec![0;n]);
    unsafe {
        assert_eq!(mypass_local_v2_reply_copy(lease.as_ptr(),out.as_mut_ptr(),n-1),-1);
        assert_eq!(mypass_local_v2_reply_copy(lease.as_ptr(),out.as_mut_ptr(),n),0);
        assert_eq!(mypass_local_v2_reply_copy(lease.as_ptr(),out.as_mut_ptr(),n),-10);
        assert_eq!(mypass_local_v2_reply_free(lease.as_ptr()),0);
        assert_eq!(mypass_local_v2_reply_free(lease.as_ptr()),-10);
    }
    assert!(out[..16] == [request;16]);
    assert_eq!(i32::from_le_bytes(out[16..20].try_into().unwrap()),status);
    out
}

fn stale(client:Id, expected:Id, admission:u8) {
    let mut lease = [0;16];
    let mut n = 0;
    unsafe {
        assert_eq!(mypass_local_v2_cancel(client.as_ptr(),expected.as_ptr(),[admission;16].as_ptr()),-9);
        assert_eq!(mypass_local_v2_poll(client.as_ptr(),expected.as_ptr(),[admission;16].as_ptr(),
                    lease.as_mut_ptr(),&mut n),-9);
    }
    assert!(lease == [0;16] && n == 0);
}

#[test]
fn local_lifecycle_and_reconciliation() {
    let _guard = SERIAL.lock().unwrap();
    let d = tempfile::tempdir().unwrap();
    let vault = d.path().join("fixture");
    let p = vault.as_os_str().as_encoded_bytes();
    let mut client = [0;16];
    let mut locked = [0;16];
    let pass = b"local test only";
    unsafe {
        assert_eq!(mypass_local_v2_open(p.as_ptr(),p.len(),client.as_mut_ptr(),locked.as_mut_ptr()),0);
    }
    assert_eq!(submit(client,locked,1,3,&[]),-9);
    assert_eq!(submit(client,locked,1,1,pass),0);
    let auth = receive(client,locked,1,2);
    let active: Id = auth[20..36].try_into().unwrap();
    assert!(active != locked);
    assert_eq!(submit(client,locked,2,3,&[]),-9);
    let note = br#"{"secure_note":{"title":"sample","body":"synthetic secret"}}"#;
    assert_eq!(submit(client,active,2,6,note),0);
    let inserted = receive(client,active,2,2);
    let reference = &inserted[52..84];
    assert_eq!(submit_with_receipt(client,active,12,6,note,12),-1);
    assert_eq!(submit_with_receipt(client,active,12,6,note,0),-1);
    assert_eq!(submit_with_receipt(client,active,12,6,note,130),0);
    assert!(receive(client,active,12,2)[36..] == inserted[36..]);
    assert_eq!(submit(client,active,3,3,&[]),0);
    let list = receive(client,active,3,0);
    assert_eq!(list.len(),36+41);
    assert!(&list[36..68] == reference);
    assert_eq!(submit(client,active,4,5,reference),0);
    let (lease,n) = poll(client,active,4);
    let mut new = [0;16];
    unsafe {
        assert_eq!(mypass_local_v2_lock_exact(client.as_ptr(),locked.as_ptr(),new.as_mut_ptr()),-9);
        assert_eq!(mypass_local_v2_lock_exact(client.as_ptr(),active.as_ptr(),new.as_mut_ptr()),0);
        let mut out = vec![0;n];
        assert_eq!(mypass_local_v2_reply_copy(lease.as_ptr(),out.as_mut_ptr(),n),-9);
        assert!(out.iter().all(|x| *x == 0));
    }
    assert_eq!(submit(client,active,5,5,reference),-9);
    // Reuse admission 4 in the next locked session. The old lease is still outstanding.
    assert_eq!(submit(client,new,4,2,pass),0);
    stale(client,active,4);
    let unlocked = receive(client,new,4,0);
    let current:Id = unlocked[20..36].try_into().unwrap();
    assert_eq!(submit(client,current,4,5,reference),0);
    stale(client,active,4);
    stale(client,new,4);
    unsafe {
        let mut unused = [0;16];
        let mut size = 0;
        assert_eq!(mypass_local_v2_poll(client.as_ptr(),current.as_ptr(),[99;16].as_ptr(),
            unused.as_mut_ptr(),&mut size),-10);
        assert_eq!(mypass_local_v2_cancel(client.as_ptr(),current.as_ptr(),[99;16].as_ptr()),-10);
        assert_eq!(mypass_local_v2_reply_free(lease.as_ptr()),0);
        assert_eq!(mypass_local_v2_reply_free(lease.as_ptr()),-10);
    }
    assert!(&receive(client,current,4,0)[36..] == note);
    assert_eq!(submit(client,current,4,3,&[]),-6);
    assert_eq!(submit(client,current,7,10,&[130;16]),0);
    assert!(receive(client,current,7,0)[36..] == inserted[36..]);
    assert_eq!(submit(client,current,8,5,reference),0);
    assert!(&receive(client,current,8,0)[36..] == note);
    assert_eq!(submit(client,current,9,8,reference),0);
    let tomb = receive(client,current,9,2);
    assert_eq!(submit(client,current,10,4,&[]),0);
    let trash = receive(client,current,10,0);
    assert_eq!(trash[68],1);
    assert!(trash[36..68] == tomb[52..84]);
    assert_eq!(submit(client,current,11,9,&tomb[52..84]),0);
    let restored = receive(client,current,11,2);
    assert!(restored[52..84] != tomb[52..84]);
    unsafe {
        assert_eq!(mypass_local_v2_close_join(client.as_ptr()),0);
        assert_eq!(mypass_local_v2_close_join(client.as_ptr()),-15);
    }
}

#[test]
fn provider_instance_separation_and_pointer_bounds() {
    let _guard = SERIAL.lock().unwrap();
    let d = tempfile::tempdir().unwrap();
    let vault = d.path().join("same");
    let path = vault.as_os_str().as_encoded_bytes();
    let (mut a,mut b,mut x,mut y) = ([0;16],[0;16],[0;16],[0;16]);
    unsafe {
        assert_eq!(mypass_local_v2_open(std::ptr::null(),0,a.as_mut_ptr(),x.as_mut_ptr()),-1);
        assert_eq!(mypass_local_v2_open(path.as_ptr(),path.len(),a.as_mut_ptr(),x.as_mut_ptr()),0);
        assert_eq!(mypass_local_v2_open(path.as_ptr(),path.len(),b.as_mut_ptr(),y.as_mut_ptr()),0);
        assert!(a != b && x != y);
        assert_eq!(submit(a,y,1,1,b"synthetic"),-9);
        assert_eq!(submit(b,x,1,1,b"synthetic"),-9);
        assert_eq!(mypass_local_v2_submit(a.as_ptr(),std::ptr::null(),0),-1);
        assert_eq!(mypass_local_v2_close_join(a.as_ptr()),0);
        assert_eq!(mypass_local_v2_close_join(b.as_ptr()),0);
    }
    assert!(!vault.exists());
}

#[test]
fn stale_snapshot_cannot_disclose_or_back_up_after_trash() {
    let _guard = SERIAL.lock().unwrap();
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("vault");
    let p = path.as_os_str().as_encoded_bytes();
    let pass = b"synthetic actor isolation";
    let open = |op| {
        let mut client = [0;16];
        let mut locked = [0;16];
        unsafe {
            assert_eq!(mypass_local_v2_open(p.as_ptr(),p.len(),client.as_mut_ptr(),locked.as_mut_ptr()),0);
        }
        assert_eq!(submit(client,locked,1,op,pass),0);
        let auth = receive(client,locked,1,if op == 1 {2} else {0});
        let session: Id = auth[20..36].try_into().unwrap();
        (client,session)
    };
    let (writer,w) = open(1);
    let note = br#"{"secure_note":{"title":"fixture","body":"synthetic"}}"#;
    assert_eq!(submit(writer,w,2,6,note),0);
    let inserted = receive(writer,w,2,2);
    let item = &inserted[52..84];
    let (reader,r) = open(2);
    assert_eq!(submit(reader,r,3,5,item),0);
    let (leased,n) = poll(reader,r,3);
    assert_eq!(submit(writer,w,4,8,item),0);
    let first_tomb = receive(writer,w,4,2);
    let denied = |id: Id, size| {
        let mut bytes = vec![0;size];
        unsafe {
            assert_eq!(mypass_local_v2_reply_copy(id.as_ptr(),bytes.as_mut_ptr(),size),-6);
            assert_eq!(mypass_local_v2_reply_free(id.as_ptr()),0);
        }
        assert!(bytes.iter().all(|&x| x == 0));
    };
    let recover = |old:Id, admission:u8| -> Id {
        assert_eq!(submit(reader,old,admission,3,&[]),-9);
        assert_eq!(submit(reader,old,admission,2,pass),0);
        let auth = receive(reader,old,admission,0);
        let fresh:Id = auth[20..36].try_into().unwrap();
        assert!(fresh != old);
        fresh
    };
    denied(leased,n);
    let r = recover(r,10);
    assert_eq!(submit(reader,r,5,3,&[]),0);
    let (lease,size) = poll(reader,r,5);
    assert_eq!(submit(writer,w,5,9,&first_tomb[52..84]),0);
    let restored = receive(writer,w,5,2);
    denied(lease,size);
    let r = recover(r,11);
    assert_eq!(submit(writer,w,6,8,&restored[52..84]),0);
    let deleted = receive(writer,w,6,2);
    let target = d.path().join("backup");
    assert_eq!(submit(reader,r,6,11,target.as_os_str().as_encoded_bytes()),0);
    let _refusal = receive(reader,r,6,-6);
    assert!(!target.exists());
    let r = recover(r,12);
    assert_eq!(submit(reader,r,13,10,&[134;16]),0);
    assert!(receive(reader,r,13,0)[36..] == deleted[36..]);
    // Missing destination directory must drop both authority and engine.
    let missing = d.path().join("absent").join("copy");
    assert_eq!(submit(reader,r,14,11,missing.as_os_str().as_encoded_bytes()),0);
    let _io = receive(reader,r,14,-4);
    let r = recover(r,15);
    assert_eq!(submit(reader,r,16,10,&[134;16]),0);
    assert!(receive(reader,r,16,0)[36..] == deleted[36..]);
    unsafe {
        assert_eq!(mypass_local_v2_close_join(reader.as_ptr()),0);
        assert_eq!(mypass_local_v2_close_join(writer.as_ptr()),0);
    }
}

#[test]
fn held_lock_never_blocks_actor_shutdown_or_publishes() {
    use std::os::fd::AsRawFd;
    let _guard = SERIAL.lock().unwrap();
    let d = tempfile::tempdir().unwrap();
    let dir = std::fs::File::open(d.path()).unwrap();
    // SAFETY: dir is held until the close_join attempt completes.
    assert_eq!(unsafe { libc::flock(dir.as_raw_fd(),libc::LOCK_EX|libc::LOCK_NB) },0);
    let path = d.path().join("fixture");
    let p = path.as_os_str().as_encoded_bytes();
    let mut handle = [0;16];
    let mut token = [0;16];
    unsafe {
        assert_eq!(mypass_local_v2_open(p.as_ptr(),p.len(),handle.as_mut_ptr(),token.as_mut_ptr()),0);
    }
    assert_eq!(submit(handle,token,1,1,b"synthetic held-lock fixture"),0);
    let _busy = receive(handle,token,1,-14);
    assert_eq!(submit(handle,token,2,1,b"synthetic cancel fixture"),0);
    let status = unsafe { mypass_local_v2_cancel(handle.as_ptr(),token.as_ptr(),[2;16].as_ptr()) };
    assert!(matches!(status,0|-16));
    let (tx,rx) = std::sync::mpsc::channel();
    let closer = std::thread::spawn(move || {
        let code = unsafe { mypass_local_v2_close_join(handle.as_ptr()) };
        let _ = tx.send(code);
    });
    let outcome = rx.recv_timeout(Duration::from_secs(10));
    drop(dir);
    closer.join().unwrap();
    assert_eq!(outcome.unwrap(),0);
    assert!(!path.exists());
    assert_eq!(std::fs::read_dir(d.path()).unwrap().count(),0);
}

#[test]
fn totp_code_lease_is_revoked_by_lock_and_never_returns_seed() {
    let _guard = SERIAL.lock().unwrap();
    let d = tempfile::tempdir().unwrap();
    let vault = d.path().join("fixture");
    let p = vault.as_os_str().as_encoded_bytes();
    let mut client = [0;16];
    let mut locked = [0;16];
    let pass = b"synthetic TOTP actor fixture";
    unsafe {
        assert_eq!(mypass_local_v2_open(p.as_ptr(),p.len(),client.as_mut_ptr(),locked.as_mut_ptr()),0);
    }
    assert_eq!(submit(client,locked,1,15,&[3;32]),-9);
    assert_eq!(submit(client,locked,1,1,pass),0);
    let auth = receive(client,locked,1,2);
    let active: Id = auth[20..36].try_into().unwrap();
    let mut data = Zeroizing::new(vec![1,6,44,1,0,0]); // period 300
    for field in ["Fixture","Issuer","User","AAAAAAAAAAAAAAAA"] {
        data.extend_from_slice(&(field.len() as u16).to_le_bytes());
        data.extend_from_slice(field.as_bytes());
    }
    assert_eq!(submit(client,active,2,16,&data),0);
    let created = receive(client,active,2,2);
    let reference = &created[52..84];
    assert_eq!(submit(client,active,3,5,reference),0);
    assert_eq!(receive(client,active,3,-3).len(),36);
    assert_eq!(submit(client,active,4,15,reference),0);
    let (lease,n) = poll(client,active,4);
    assert_eq!(n,36+17+6);
    let mut next = [0;16];
    unsafe {
        assert_eq!(mypass_local_v2_lock_exact(client.as_ptr(),active.as_ptr(),next.as_mut_ptr()),0);
        let mut out = Zeroizing::new(vec![0;n]);
        assert_eq!(mypass_local_v2_reply_copy(lease.as_ptr(),out.as_mut_ptr(),n),-9);
        assert!(out.iter().all(|&v|v==0));
        assert_eq!(mypass_local_v2_reply_free(lease.as_ptr()),0);
    }
    assert_eq!(submit(client,active,5,15,reference),-9);
    assert_eq!(submit(client,next,5,2,pass),0);
    let auth = receive(client,next,5,0);
    let active: Id = auth[20..36].try_into().unwrap();
    // Bound clock rollover race: expired code leases are rejected, retry
    // with a fresh admission rather than disclosing the old step.
    let mut read = false;
    for id in 6..=8 {
        assert_eq!(submit(client,active,id,15,reference),0);
        let (lease,n) = poll(client,active,id);
        let mut out = Zeroizing::new(vec![0;n]);
        let status = unsafe { mypass_local_v2_reply_copy(lease.as_ptr(),out.as_mut_ptr(),n) };
        assert_eq!(unsafe { mypass_local_v2_reply_free(lease.as_ptr()) },0);
        if status == -16 { assert!(out.iter().all(|&v| v==0)); continue; }
        assert_eq!(status,0);
        assert_eq!(out.len(),59);
        assert_eq!(out[52],6);
        assert!(out[53..].iter().all(u8::is_ascii_digit));
        assert!(!out.windows(16).any(|w|w==b"AAAAAAAAAAAAAAAA"));
        read = true;
        break;
    }
    assert!(read);
    assert_eq!(unsafe { mypass_local_v2_close_join(client.as_ptr()) },0);
}
