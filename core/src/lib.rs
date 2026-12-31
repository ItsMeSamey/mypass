//! MyPass local review5. Trusted private application only.
mod crypto;
pub mod fields;
mod storage;
mod model;
mod history;
use history::attachments;
mod engine;
mod wire;
mod actor;
mod totp;
mod supplemental;
mod portable_import;
mod portable_local;
#[cfg(target_os="linux")]
mod ssh;
mod portable_edit;
mod portable_ceremony;
mod portable_web_login;
#[cfg(target_os = "linux")]
mod bitwarden_cli;
pub mod mypass_local_v2;
#[cfg(target_os="linux")]
mod registry;

use model::Item;
use zeroize::Zeroizing;
type Id = [u8; 16];
type Secret = Zeroizing<Vec<u8>>;
pub(crate) const SYNC_LIMIT:usize=3*1024*1024;
type Result<T> = std::result::Result<T, Error>;

#[repr(i32)]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum Error {
    Invalid = -1, Authentication = -2, Unavailable = -3, Io = -4,
    TooLarge = -5, Conflict = -6, Uncertain = -7, Random = -8,
    Locked = -9, Missing = -10, Clock = -11, Resource = -12,
    Canceled = -13, Busy = -14, Closed = -15, TooLate = -16, StaleItem = -17, ImportConflict = -18,
}

fn token() -> Result<Id> {
    let id = crypto::random::<16>()?;
    if id == [0;16] { Err(Error::Random) } else { Ok(id) }
}

#[cfg(feature = "centeral")]
mod sync;
#[cfg(feature = "centeral")]
pub use sync::{sync_stdio,mobile_stdio};
#[cfg(all(feature = "centeral", target_os = "linux"))]
pub use sync::remote_vault;

/// Desktop single executable subcommands. The Qt dispatcher calls before any
/// GUI initialization; no caller-supplied paths or credentials in argv.
#[cfg(all(feature="centeral",target_os="linux"))]
#[no_mangle]
pub unsafe extern "C" fn mypass_desktop_command(argc:i32,argv:*const *const libc::c_char)->i32 {
    let protected=unsafe{libc::geteuid()!=0&&libc::getuid()==libc::geteuid()&&
        libc::getgid()==libc::getegid()&&libc::prctl(libc::PR_SET_DUMPABLE,0,0,0,0)==0};
    if !protected{return 1;}
    if !(2..=5).contains(&argc)||argv.is_null(){return 1;}
    let mut args=Vec::with_capacity((argc-1) as usize);
    for &arg in &std::slice::from_raw_parts(argv,argc as usize)[1..]{
        if arg.is_null(){return 1;}
        let len=libc::strnlen(arg,1025);if len>1024{return 1;}
        let Ok(value)=std::str::from_utf8(std::slice::from_raw_parts(arg.cast::<u8>(),len))else{return 1;};
        args.push(value.to_owned());
    }
    match args.first().map(String::as_str){
        Some("registry")=>registry::command(&args[1..]),
        Some("sync")=>{
            let ok=match args.get(1..).unwrap_or_default(){
                []=>sync_stdio(),
                [mode] if mode=="deposit"=>engine::inbox::desktop(),
                [mode] if mode=="--discover"=>remote_vault(None),
                [mode,account] if mode=="--verify"=>remote_vault(Some(account)),
                _=>false,
            };
            if ok{0}else{1}
        }
        _=>1,
    }
}
