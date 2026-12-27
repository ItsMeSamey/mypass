#[cfg(target_os = "android")]
const PR_SET_DUMPABLE: libc::c_int = 4; // Linux prctl.h, absent from Android libc bindings
#[cfg(not(target_os = "android"))]
use libc::PR_SET_DUMPABLE;
fn main() {
    // As in the Qt client, refuse privileged or dumpable execution.
    // SAFETY: these libc calls take only scalar values and no pointers.
    let protected = unsafe {
        libc::geteuid() != 0
            && libc::getuid() == libc::geteuid()
            && libc::getgid() == libc::getegid()
            && libc::prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) == 0
    };
    if !protected
        || !match std::env::args().nth(1).as_deref() {
            Some("--mobile") => mypass_core::mobile_stdio(),
            None => mypass_core::sync_stdio(),
            _ => false,
        }
    {
        std::process::exit(1);
    }
}
