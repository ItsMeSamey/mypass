//! Linux-only, user-mediated local Bitwarden CLI import source. Intentionally
//! independent process, never link its GPL/internal SDK or inspect its browser.
//! No ordinary export. Do not expose this to remote IPC or unattended agents.
use crate::portable_import::{self, Plan};
use sha2::{Digest,Sha256};
use serde::Deserialize;
use std::{fs,io::{Read},os::{fd::AsRawFd,unix::fs::MetadataExt},path::{Path,PathBuf},process::{Command,Stdio},sync::{Arc,atomic::{AtomicBool,Ordering}},time::{Duration,Instant}};
use zeroize::Zeroizing;

const MAX_SECRET: usize = 4096;
const MAX_RESPONSE: usize = 32 * 1024 * 1024;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum CliError { Trust, Environment, Process, Authentication, Bounds, Changed, Source, Canceled }

pub(crate) struct TrustedCli(PathBuf);
impl TrustedCli {
    /// An independent package/release verifier provides the exact approved
    /// binary digest; never discover an arbitrary 'bw' through PATH.
    pub(crate) fn verify(path: &Path, expected: &[u8;32]) -> Result<Self,CliError> {
        if expected == &[0;32] { return Err(CliError::Trust); }
        let path=fs::canonicalize(path).map_err(|_|CliError::Trust)?;
        let metadata=fs::metadata(&path).map_err(|_|CliError::Trust)?;
        if !metadata.is_file() || metadata.uid()!=0 || metadata.mode()&0o022!=0 ||
            metadata.mode()&0o111==0 { return Err(CliError::Trust); }
        for parent in path.ancestors().skip(1) {
            let m=fs::metadata(parent).map_err(|_|CliError::Trust)?;
            if !m.is_dir() || m.uid()!=0 || m.mode()&0o022!=0 { return Err(CliError::Trust); }
        }
        let mut file=fs::File::open(&path).map_err(|_|CliError::Trust)?;
        let mut hash=Sha256::new();
        let mut magic=[0u8;4];
        file.read_exact(&mut magic).map_err(|_|CliError::Trust)?;
        if &magic!=b"\x7fELF" { return Err(CliError::Trust); }
        hash.update(magic);
        let mut buf=[0u8;65536];
        loop {
            let n=file.read(&mut buf).map_err(|_|CliError::Trust)?;
            if n==0 { break; }
            hash.update(&buf[..n]);
        }
        if hash.finalize().as_slice()!=expected { return Err(CliError::Trust); }
        Ok(Self(path))
    }
}
struct Session {
    cli: TrustedCli,
    directory: tempfile::TempDir,
    token: Option<Zeroizing<String>>,
    login_attempted: bool,
    terminal: Option<(fs::File,fs::File)>,
    cancel: Option<Arc<AtomicBool>>,
}
#[derive(Deserialize,zeroize::Zeroize,zeroize::ZeroizeOnDrop)]
#[serde(rename_all="camelCase")]
struct Status {
    server_url: String,
    user_id: String,
    last_sync: Option<String>,
    status: String,
}
impl Status {
    fn source_account(&self) -> Result<[u8;32],CliError> {
        if self.status!="unlocked" || self.user_id.len()!=36 || self.user_id=="00000000-0000-0000-0000-000000000000" ||
            !self.user_id.bytes().enumerate().all(|(i,b)| if [8,13,18,23].contains(&i) {b==b'-'} else {b.is_ascii_hexdigit()}) ||
            self.server_url.len()>2048 || self.last_sync.is_none() ||
            !self.server_url.starts_with("https://") { return Err(CliError::Authentication); }
        let mut hash=Sha256::new();
        hash.update(b"MyPass authenticated Bitwarden account v1\0");
        hash.update(self.server_url.as_bytes()); hash.update([0]); hash.update(self.user_id.as_bytes());
        Ok(hash.finalize().into())
    }
}
impl Session {
    fn new(cli:TrustedCli,runtime:&Path)->Result<Self,CliError>{
        // User-owned private runtime: no shared temp, no existing BW session
        // directory. Official client may cache its own encrypted vault here.
        let m=fs::symlink_metadata(runtime).map_err(|_|CliError::Environment)?;
        if !m.is_dir() || m.uid()!=unsafe{libc::geteuid()} || m.mode()&0o077!=0 {
            return Err(CliError::Environment);
        }
        let directory=tempfile::Builder::new().prefix("mypass-bw-").tempdir_in(runtime)
            .map_err(|_|CliError::Environment)?;
        Ok(Self{cli,directory,token:None,login_attempted:false,terminal:None,cancel:None})
    }
    fn command(&self,args:&[&str],session:bool,interactive:bool)->Result<Command,CliError>{
        let mut command=Command::new(&self.cli.0);
        command.args(args).env_clear()
            .env("BITWARDENCLI_APPDATA_DIR",self.directory.path())
            .env("HOME",self.directory.path())
            .env("PATH","/usr/bin:/bin")
            .env("LANG","C.UTF-8")
            .stdin(if interactive {Stdio::inherit()} else {Stdio::null()})
            .stdout(Stdio::piped())
            // Current official Inquirer explicitly writes login prompts to
            // stderr. Only the user's own terminal sees those prompts.
            .stderr(if interactive {Stdio::inherit()} else {Stdio::null()});
        if interactive {
            if let Some((stdin,stderr))=&self.terminal {
                command.stdin(Stdio::from(stdin.try_clone().map_err(|_|CliError::Environment)?))
                    .stderr(Stdio::from(stderr.try_clone().map_err(|_|CliError::Environment)?));
            }
            if let Some(term)=std::env::var_os("TERM") { command.env("TERM",term); }
        }
        if session { command.env("BW_SESSION", self.token.as_ref().ok_or(CliError::Authentication)?.as_str()); }
        Ok(command)
    }
    fn read(&self,args:&[&str],session:bool,interactive:bool,limit:usize)
        ->Result<Zeroizing<Vec<u8>>,CliError>{
        let mut child=self.command(args,session,interactive)?.spawn().map_err(|_|CliError::Process)?;
        let mut bytes=Zeroizing::new(Vec::new());
        let Some(mut out)=child.stdout.take() else { let _=child.kill();let _=child.wait();return Err(CliError::Process); };
        let cleanup=matches!(args.first().copied(),Some("lock"|"logout"));
        let deadline=Instant::now()+if cleanup {Duration::from_secs(5)} else {Duration::from_secs(600)};
        let interrupted=|| Instant::now()>=deadline ||
            (!cleanup && self.cancel.as_ref().is_some_and(|x|x.load(Ordering::Acquire)));
        let read_result=(||{
            let mut chunk=Zeroizing::new([0u8;16384]);
            loop {
                if interrupted() { return Err(CliError::Canceled); }
                let mut p=libc::pollfd{fd:out.as_raw_fd(),events:libc::POLLIN|libc::POLLHUP,revents:0};
                let n=unsafe{libc::poll(&mut p,1,100)};
                if n<0 {
                    if std::io::Error::last_os_error().kind()==std::io::ErrorKind::Interrupted {continue;}
                    return Err(CliError::Process);
                }
                if n==0 {continue;}
                let n=out.read(&mut *chunk).map_err(|_|CliError::Process)?;
                if n==0 {break;}
                if bytes.len().saturating_add(n)>limit {return Err(CliError::Bounds);}
                bytes.extend_from_slice(&chunk[..n]);
            }
            Ok(())
        })();
        drop(out);
        if let Err(e)=read_result {let _=child.kill();let _=child.wait();return Err(e);}
        loop {
            if interrupted() {let _=child.kill();let _=child.wait();return Err(CliError::Canceled);}
            match child.try_wait().map_err(|_|CliError::Process)? {
                Some(status)=>{if !status.success(){return Err(CliError::Process);}break;}
                None=>std::thread::sleep(Duration::from_millis(25)),
            }
        }
        Ok(bytes)
    }
    fn login(&mut self)->Result<(),CliError>{
        // Never pass email/password/MFA/session in argv. Normal official
        // interactive login, no source changes or browser token access.
        self.login_attempted=true;
        let raw=self.read(&["login","--raw"],false,true,MAX_SECRET)?;
        let value=std::str::from_utf8(&raw).map_err(|_|CliError::Authentication)?
            .trim_end_matches(['\r','\n']);
        if value.len()<16 || !value.bytes().all(|b|b.is_ascii_alphanumeric()||b"+/=_-".contains(&b)) {
            return Err(CliError::Authentication);
        }
        self.token=Some(Zeroizing::new(value.to_owned()));
        Ok(())
    }
    fn status(&self)->Result<Status,CliError>{
        let raw=self.read(&["status","--raw"],true,false,16384)?;
        serde_json::from_slice(&raw).map_err(|_|CliError::Authentication)
    }
    fn fetch(&self)->Result<Plan,CliError>{
        // Refresh once, then read the same isolated official encrypted cache.
        // No mutations to source items: list all four live/trash/archive
        // partitions. CLI archive-unavailable fallback can return identical
        // normal items; the planner verifies exact duplicates only.
        self.read(&["sync","--raw"],true,false,16384)?;
        let before=self.status()?;
        let source=before.source_account()?;
        let folders=self.read(&["list","folders","--raw"],true,false,MAX_RESPONSE)?;
        let normal=self.read(&["list","items","--raw"],true,false,MAX_RESPONSE)?;
        let trash=self.read(&["list","items","--trash","--raw"],true,false,MAX_RESPONSE)?;
        let remaining=2*MAX_RESPONSE-normal.len()-trash.len();
        let archived=self.read(&["list","items","--archived","--raw"],true,false,remaining.min(MAX_RESPONSE))?;
        let archived_trash=self.read(&["list","items","--trash","--archived","--raw"],true,false,(remaining-archived.len()).min(MAX_RESPONSE))?;
        let after=self.status()?;
        if after.source_account()?!=source || before.last_sync!=after.last_sync { return Err(CliError::Changed); }
        let mut plan=portable_import::prepare_cli_partitions([&normal,&trash,&archived,&archived_trash],source)
            .map_err(|_|CliError::Source)?;
        portable_import::bind_folders(&mut plan,&folders).map_err(|_|CliError::Source)?;
        Ok(plan)
    }
    fn close(&mut self){
        if self.token.is_some(){
            // These operate only on our new owned app-data/session, not any
            // existing user Bitwarden desktop/browser session.
            let _=self.read(&["lock","--raw"],true,false,MAX_SECRET);
            self.token.take();
        }
        if self.login_attempted {
            self.login_attempted=false;
            let _=self.read(&["logout","--raw"],false,false,MAX_SECRET);
        }
    }
}
impl Drop for Session{fn drop(&mut self){self.close();}}

/// Native window supplies a real foreground terminal pair, retaining the
/// terminal UI while the Rust worker exclusively captures CLI stdout.
pub(crate) fn terminal_plan(cli:TrustedCli,runtime:&Path,stdin:fs::File,stderr:fs::File,
    cancel:Arc<AtomicBool>)->Result<Plan,CliError>{
    let a=stdin.metadata().map_err(|_|CliError::Environment)?;
    let b=stderr.metadata().map_err(|_|CliError::Environment)?;
    if unsafe{libc::isatty(stdin.as_raw_fd())}!=1 || unsafe{libc::isatty(stderr.as_raw_fd())}!=1 ||
        a.rdev()!=b.rdev() {return Err(CliError::Environment);}
    let mut session=Session::new(cli,runtime)?;
    session.terminal=Some((stdin,stderr));session.cancel=Some(cancel);
    session.login()?;
    session.fetch()
}

/// Must be called under explicit foreground user mediation, not a background
/// import automation. Caller reviews sanitized count and performs fenced
/// destination import only after supported peers are ready.
pub(crate) fn interactive_plan(cli:TrustedCli,runtime:&Path)->Result<Plan,CliError>{
    // Current official Inquirer uses terminal stdin/stderr. Do not fake TTY,
    // pass secrets through hidden agent subprocess, or log prompts.
    if unsafe{libc::isatty(libc::STDIN_FILENO)}!=1 ||
       unsafe{libc::isatty(libc::STDERR_FILENO)}!=1 { return Err(CliError::Environment); }
    let mut session=Session::new(cli,runtime)?;
    session.login()?;
    session.fetch()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use crate::{engine::Engine,history::View};
    use p256::{SecretKey,pkcs8::EncodePrivateKey};
    use data_encoding::BASE64URL_NOPAD;
    use serde_json::json;

    // Real local child-process boundary, synthetic owned CLI protocol double.
    // Not the official CLI, no source account or network calls.
    fn fixture(parent:&Path, mode:&str)->TrustedCli {
        let sk=SecretKey::from_slice(&[13;32]).unwrap();
        let der=sk.to_pkcs8_der().unwrap();
        let login=json!({"object":"item","id":"00112233-4455-6677-8899-aabbccddeeff",
            "type":1,"name":"fixture","notes":"synthetic note","favorite":false,
            "login":{"username":"fake","password":"fixture-password",
                "uris":[{"uri":"https://rp.invalid","match":3}],
                "fido2Credentials":[{"credentialId":"b64.AQIDBA","keyType":"public-key",
                    "keyAlgorithm":"ECDSA","keyCurve":"P-256","keyValue":BASE64URL_NOPAD.encode(der.as_bytes()),
                    "rpId":"rp.invalid","userHandle":"BQYH","counter":"0","discoverable":"true"}]}});
        fs::write(parent.join("items.json"),serde_json::to_vec(&vec![login]).unwrap()).unwrap();
        fs::write(parent.join("mode"),mode).unwrap();
        let cli=parent.join("synthetic-bw");
        fs::write(&cli,r#"#!/bin/sh
set -eu
root=$(dirname -- "$0")
mode=$(cat "$root/mode")
test "$HOME" = "$BITWARDENCLI_APPDATA_DIR"
test "$(stat -c %a "$HOME")" = 700
test "$#" -ge 2
test "$#" -le 5
# Sanitize fixture log: command names only, never token, arguments or output.
case "$1" in
 login)
   test "$#" = 2 && test "$2" = --raw && test -z "${BW_SESSION-}"
   printf 'login\n' >> "$root/commands"
   if test "$mode" = bad-login; then printf 'bad\n'; else printf 'syntheticFixtureSessionToken1234\n'; fi
   ;;
 logout)
   test "$#" = 2 && test "$2" = --raw && test -z "${BW_SESSION-}"
   printf 'logout\n' >> "$root/commands"
   ;;
 *)
   test "${BW_SESSION-}" = syntheticFixtureSessionToken1234
   case "$1" in
     sync) test "$#" = 2 && test "$2" = --raw; printf 'sync\n' >> "$root/commands";;
     status)
       test "$#" = 2 && test "$2" = --raw
       printf 'status\n' >> "$root/commands"
       if test -f "$HOME/status-seen" && test "$mode" = changed; then stamp=changed; else stamp=fixture; fi
       touch "$HOME/status-seen"
       printf '{"serverUrl":"https://fixture.invalid","userId":"00112233-4455-6677-8899-aabbccddeeff","lastSync":"%s","status":"unlocked"}\n' "$stamp"
       ;;
     list)
       if test "$2" = folders; then
         test "$#" = 3 && test "$3" = --raw
         printf 'folders\n' >> "$root/commands"; printf '[]'; exit 0
       fi
       test "$2" = items
       printf 'list\n' >> "$root/commands"
       case "$#" in
       3) test "$3" = --raw; cat "$root/items.json";;
       4) test "$4" = --raw; if test "$3" = --archived; then cat "$root/items.json"; else test "$3" = --trash; printf '[]'; fi;;
       5) test "$3" = --trash && test "$4" = --archived && test "$5" = --raw; printf '[]';;
       *) exit 9;;
       esac
       ;;
     lock) test "$#" = 2 && test "$2" = --raw; printf 'lock\n' >> "$root/commands";;
     oversized) head -c 100000 /dev/zero;;
     *) exit 8;;
   esac
 ;;
esac
"#).unwrap();
        fs::set_permissions(&cli,fs::Permissions::from_mode(0o700)).unwrap();
        // Test-only private constructor; production still requires root-owned
        // verified ELF and the independently approved exact digest.
        TrustedCli(cli)
    }
    #[test] fn subprocess_source_to_encrypted_atomic_import(){
        let dir=tempfile::tempdir().unwrap();
        let runtime=dir.path().join("runtime");
        fs::create_dir(&runtime).unwrap();
        fs::set_permissions(&runtime,fs::Permissions::from_mode(0o700)).unwrap();
        let cli=fixture(dir.path(),"normal");
        assert!(matches!(TrustedCli::verify(&cli.0,&[1;32]),Err(CliError::Trust)));
        let p={
            let mut s=Session::new(cli,&runtime).unwrap();
            s.login().unwrap();
            let p=s.fetch().unwrap();
            assert!(p.complete());assert_eq!(p.report.records,1);assert_eq!(p.report.passkeys,1);
            // Bound child output and reap the owned child, no output returned.
            assert!(matches!(s.read(&["oversized","--raw"],true,false,1024),Err(CliError::Bounds)));
            p
        };
        assert_eq!(fs::read_dir(&runtime).unwrap().count(),0);
        let commands=fs::read_to_string(dir.path().join("commands")).unwrap();
        assert_eq!(commands,"login\nsync\nstatus\nfolders\nlist\nlist\nlist\nlist\nstatus\nlock\nlogout\n");
        let file=dir.path().join("synthetic-vault");
        let mut engine=Engine::create(&file,b"fixture synthetic phrase",[1;16],||Ok(())).unwrap();
        assert_eq!(engine.import_portable(&file,&p,||Ok(())),Ok(1));
        assert_eq!(engine.history().summaries(View::Live).len(),1);
        assert_eq!(engine.import_portable(&file,&p,||Ok(())),Ok(0));
    }
    #[test] fn changed_snapshot_and_invalid_token_cleanup(){
        for mode in ["changed","bad-login"] {
            let dir=tempfile::tempdir().unwrap();
            let runtime=dir.path().join("runtime");
            fs::create_dir(&runtime).unwrap();
            fs::set_permissions(&runtime,fs::Permissions::from_mode(0o700)).unwrap();
            {
                let mut s=Session::new(fixture(dir.path(),mode),&runtime).unwrap();
                if mode=="changed" {
                    s.login().unwrap();
                    assert!(matches!(s.fetch(),Err(CliError::Changed)));
                } else {
                    assert_eq!(s.login(),Err(CliError::Authentication));
                }
            }
            assert_eq!(fs::read_dir(&runtime).unwrap().count(),0);
            let commands=fs::read_to_string(dir.path().join("commands")).unwrap();
            assert!(commands.ends_with("logout\n"));
        }
    }
}
