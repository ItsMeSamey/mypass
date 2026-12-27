fn main() {
    // As in the Qt client, refuse privileged or dumpable execution.
    // SAFETY: these libc calls take only scalar values and no pointers.
    let protected = unsafe {
        libc::geteuid() != 0
            && libc::getuid() == libc::geteuid()
            && libc::getgid() == libc::getegid()
            && libc::prctl(libc::PR_SET_DUMPABLE, 0) == 0
    };
    if !protected || !mypass_core::sync_stdio() {
        std::process::exit(1);
    }
}
