//! Local vault locator only; no ciphertext, decryption, credentials or unlock.
//! The UI must independently authenticate the selected vault. All selection
//! state is confined to our private data root, and discovery never creates it.
#[cfg(target_os = "linux")]
mod linux {
    use serde::{Deserialize, Serialize};
    use std::{
        ffi::{CStr, CString, OsStr},
        fs::{File, Metadata},
        io::{self, Read, Write},
        os::{
            fd::{AsRawFd, FromRawFd, RawFd},
            unix::{
                ffi::OsStrExt,
                fs::{FileTypeExt, MetadataExt},
                net::{UnixListener, UnixStream},
            },
        },
        path::{Component, Path, PathBuf},
        time::{Duration, Instant},
    };

    const MAX_ENTRIES: usize = 512;
    const MAX_VAULTS: usize = 128;
    const MAX_STATE: u64 = 512;
    // e3d2431 core encrypted envelope: HEADER 48, TAG 16, body 1..20MiB.
    // Bounds alone do not authenticate ciphertext; the core must unlock it.
    const MIN_VAULT_FILE: u64 = 65;
    const MAX_VAULT_FILE: u64 = 20 * 1024 * 1024 + 64;
    const MAX_PATH: usize = 4000;
    const MAX_WIRE: usize = MAX_PATH * 2 + 128;
    const MAX_RESPONSE: usize = 16 * 1024;
    const IO_DEADLINE: Duration = Duration::from_millis(750);
    // Include a cold systemd activation, still below the GUI's 3s timeout.
    const CLIENT_DEADLINE: Duration = Duration::from_secs(2);
    const IDLE_EXIT: Duration = Duration::from_secs(15);
    const MAX_CLIENTS: usize = 128;
    const STATE: &str = "selection-v1.json";

    fn invalid() -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, "invalid local locator")
    }
    fn uid() -> u32 {
        unsafe { libc::geteuid() }
    }
    fn cname(s: &OsStr) -> io::Result<CString> {
        CString::new(s.as_bytes()).map_err(|_| invalid())
    }
    fn regular(meta: &Metadata) -> bool {
        meta.is_file() && meta.uid() == uid() && meta.nlink() == 1 && meta.mode() & 0o7777 == 0o600
    }
    fn trusted_dir(meta: &Metadata, strict: bool) -> bool {
        meta.is_dir()
            && if strict {
                meta.uid() == uid() && meta.mode() & 0o7777 == 0o700
            } else {
                (meta.uid() == 0 || meta.uid() == uid()) && meta.mode() & 0o022 == 0
            }
    }
    fn open_root() -> io::Result<File> {
        let path = CString::new("/").map_err(|_| invalid())?;
        let fd = unsafe {
            libc::open(
                path.as_ptr(),
                libc::O_DIRECTORY | libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if fd < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(unsafe { File::from_raw_fd(fd) })
        }
    }
    fn open_at(dir: &File, name: &OsStr, flags: i32, mode: u32) -> io::Result<File> {
        let name = cname(name)?;
        let fd = unsafe {
            libc::openat(
                dir.as_raw_fd(),
                name.as_ptr(),
                flags | libc::O_CLOEXEC | libc::O_NOFOLLOW,
                mode as libc::mode_t,
            )
        };
        if fd < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(unsafe { File::from_raw_fd(fd) })
        }
    }
    fn directory_at(dir: &File, name: &OsStr, strict: bool) -> io::Result<File> {
        let child = open_at(dir, name, libc::O_DIRECTORY | libc::O_RDONLY, 0)?;
        if !trusted_dir(&child.metadata()?, strict) {
            return Err(invalid());
        }
        Ok(child)
    }
    fn private_meta(dir: &File, name: &str) -> io::Result<File> {
        let file = open_at(dir, OsStr::new(name), libc::O_PATH, 0)?;
        if !regular(&file.metadata()?) {
            return Err(invalid());
        }
        Ok(file)
    }
    fn private_file(dir: &File, name: &str) -> io::Result<File> {
        // First validate the inode using O_PATH (no FIFO/device side effects).
        // Re-open exactly this descriptor via Linux's own /proc magic link,
        // not an attacker-controlled directory name. The fd remains pinned.
        use std::os::unix::fs::OpenOptionsExt;
        let pinned = private_meta(dir, name)?;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC)
            .open(format!("/proc/self/fd/{}", pinned.as_raw_fd()))?;
        let meta = file.metadata()?;
        if !regular(&meta) || !same_inode(&meta, &pinned.metadata()?) {
            return Err(invalid());
        }
        Ok(file)
    }
    fn same_inode(a: &Metadata, b: &Metadata) -> bool {
        a.dev() == b.dev() && a.ino() == b.ino()
    }
    fn data_base() -> io::Result<PathBuf> {
        if let Some(path) = std::env::var_os("XDG_DATA_HOME").filter(|p| !p.is_empty()) {
            return Ok(path.into());
        }
        let home = std::env::var_os("HOME")
            .filter(|p| !p.is_empty())
            .ok_or_else(invalid)?;
        Ok(PathBuf::from(home).join(".local/share"))
    }
    fn normalized_path(path: &Path) -> io::Result<&[u8]> {
        let mut bytes = path.as_os_str().as_bytes();
        if !path.is_absolute() || bytes.len() > MAX_PATH || path.as_os_str().to_str().is_none() {
            return Err(invalid());
        }
        while bytes.len() > 1 && bytes.ends_with(b"/") {
            bytes = &bytes[..bytes.len() - 1];
        }
        if bytes[1..]
            .split(|b| *b == b'/')
            .any(|p| p.is_empty() || p == b"." || p == b".." || p.contains(&0))
        {
            return Err(invalid());
        }
        Ok(bytes)
    }
    fn walk_private_base(base: &Path, strict: bool) -> io::Result<Option<File>> {
        normalized_path(base)?;
        let mut dir = open_root()?;
        if !trusted_dir(&dir.metadata()?, false) {
            return Err(invalid());
        }
        for part in base.components().skip(1) {
            let Component::Normal(name) = part else {
                return Err(invalid());
            };
            dir = match directory_at(&dir, name, false) {
                Ok(f) => f,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(e),
            };
        }
        let meta = dir.metadata()?;
        if meta.uid() != uid() || (strict && !trusted_dir(&meta, true)) {
            return Err(invalid());
        }
        Ok(Some(dir))
    }
    fn root_at(base: &Path) -> io::Result<Option<File>> {
        let Some(dir) = walk_private_base(base, false)? else {
            return Ok(None);
        };
        match directory_at(&dir, OsStr::new("mypass"), true) {
            Ok(root) => Ok(Some(root)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }
    fn current_root(base: &Path, root: &File) -> io::Result<()> {
        let live = root_at(base)?.ok_or_else(invalid)?;
        if !same_inode(&live.metadata()?, &root.metadata()?) {
            return Err(invalid());
        }
        Ok(())
    }
    fn lock_root(root: &File) -> io::Result<()> {
        if unsafe { libc::flock(root.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    fn valid_origin(s: &str) -> bool {
        s.len() == 32
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            && s.bytes().any(|b| b != b'0')
    }
    fn valid_slot(s: &str) -> bool {
        matches!(s, "personal" | "work") || s.strip_prefix("vault-").is_some_and(valid_origin)
    }
    fn hex(bytes: &[u8]) -> String {
        const H: &[u8] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            out.push(H[(b >> 4) as usize] as char);
            out.push(H[(b & 15) as usize] as char);
        }
        out
    }

    #[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    struct Locator {
        slot: String,
        origin: String,
    }
    #[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    struct Snapshot {
        vaults: Vec<Locator>,
        selected: Option<String>,
        remembered_unavailable: bool,
    }
    #[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    struct Selection {
        version: u8,
        selected: Locator,
    }
    #[derive(Clone)]
    enum Request {
        List,
        Select(Locator),
    }

    fn read_record(dir: &File, name: &str) -> io::Result<Option<(File, [u8; 33])>> {
        let file = match private_file(dir, name) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        if file.metadata()?.len() != 33 {
            return Err(invalid());
        }
        let mut value = [0u8; 33];
        (&file).read_exact(&mut value)?;
        let mut trailing = [0u8; 1];
        if (&file).read(&mut trailing)? != 0 {
            return Err(invalid());
        }
        Ok(Some((file, value)))
    }
    fn verify_record(dir: &File, name: &str, before: Option<&(File, [u8; 33])>) -> io::Result<()> {
        match (before, read_record(dir, name)?) {
            (None, None) => Ok(()),
            (Some((pinned, old)), Some((live, bytes)))
                if same_inode(&pinned.metadata()?, &live.metadata()?) && *old == bytes =>
            {
                Ok(())
            }
            _ => Err(invalid()),
        }
    }
    fn inspect(root: &File, slot: &str) -> io::Result<Locator> {
        if !valid_slot(slot) {
            return Err(invalid());
        }
        let dir = directory_at(root, OsStr::new(slot), true)?;
        // Only inspect vault metadata, never read a byte of its ciphertext.
        let vault = private_meta(&dir, "vault.mypass")?;
        if !(MIN_VAULT_FILE..=MAX_VAULT_FILE).contains(&vault.metadata()?.len()) {
            return Err(invalid());
        }
        let origin = read_record(&dir, "origin")?.ok_or_else(invalid)?;
        let value = &origin.1;
        if value[0] != 1
            || value[1..17].iter().all(|b| *b == 0)
            || value[17..].iter().any(|b| *b != 0)
        {
            return Err(invalid());
        }
        // Match e3d VaultDir::readRecord/prepare(false). CREATE is valid for
        // origin only. A valid pending item edit remains recoverable by the
        // authenticated core; the locator never performs or clears recovery.
        let pending = read_record(&dir, "pending")?;
        if let Some((_, record)) = &pending {
            let operation_valid = match record[0] {
                6 | 16 => record[17..].iter().all(|b| *b == 0),
                7..=9 | 17 => record[17..].iter().any(|b| *b != 0),
                _ => false,
            };
            if !operation_valid || record[1..17].iter().all(|b| *b == 0) {
                return Err(invalid());
            }
        }
        let current = directory_at(root, OsStr::new(slot), true)?;
        let live_vault = private_meta(&current, "vault.mypass")?;
        if !same_inode(&dir.metadata()?, &current.metadata()?)
            || !same_inode(&vault.metadata()?, &live_vault.metadata()?)
            || vault.metadata()?.len() != live_vault.metadata()?.len()
            || !(MIN_VAULT_FILE..=MAX_VAULT_FILE).contains(&live_vault.metadata()?.len())
        {
            return Err(invalid());
        }
        verify_record(&current, "origin", Some(&origin))?;
        verify_record(&current, "pending", pending.as_ref())?;
        Ok(Locator {
            slot: slot.to_owned(),
            origin: hex(&value[1..17]),
        })
    }

    struct Directory(*mut libc::DIR);
    impl Drop for Directory {
        fn drop(&mut self) {
            unsafe { libc::closedir(self.0) };
        }
    }
    fn discover(root: &File) -> io::Result<Vec<Locator>> {
        // fdopendir owns only its duplicate; the original remains anchored.
        // Open a fresh OFD, not dup(), so directory offsets aren't shared.
        let independent = open_at(root, OsStr::new("."), libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
        let fd = std::os::fd::IntoRawFd::into_raw_fd(independent);
        let dir = unsafe { libc::fdopendir(fd) };
        if dir.is_null() {
            unsafe { libc::close(fd) };
            return Err(io::Error::last_os_error());
        }
        let dir = Directory(dir);
        let mut found = Vec::new();
        let mut count = 0usize;
        loop {
            // Linux readdir differentiates EOF from errors via errno.
            unsafe { *libc::__errno_location() = 0 };
            let row = unsafe { libc::readdir(dir.0) };
            if row.is_null() {
                let e = io::Error::last_os_error();
                if e.raw_os_error() == Some(0) {
                    break;
                }
                return Err(e);
            }
            count += 1;
            if count > MAX_ENTRIES {
                return Err(invalid());
            }
            let name = unsafe { CStr::from_ptr((*row).d_name.as_ptr()) };
            let Ok(slot) = name.to_str() else {
                continue;
            };
            if !valid_slot(slot) {
                continue;
            }
            // An incomplete or concurrent slot never appears as a created vault.
            if let Ok(locator) = inspect(root, slot) {
                found.push(locator);
                if found.len() > MAX_VAULTS {
                    return Err(invalid());
                }
            }
        }
        found.sort_by(|a, b| a.slot.cmp(&b.slot));
        if found.windows(2).any(|w| w[0].slot == w[1].slot) {
            return Err(invalid());
        }
        Ok(found)
    }

    // Selection metadata is a non-authoritative locator, not an authentication token.
    fn read_state(root: &File) -> io::Result<Option<(File, Vec<u8>)>> {
        let file = match private_file(root, STATE) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        if file.metadata()?.len() > MAX_STATE {
            return Err(invalid());
        }
        let mut bytes = Vec::new();
        (&file).take(MAX_STATE + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_STATE {
            return Err(invalid());
        }
        Ok(Some((file, bytes)))
    }
    fn parse_state(bytes: &[u8]) -> Option<Selection> {
        let s: Selection = serde_json::from_slice(bytes).ok()?;
        (s.version == 1 && valid_slot(&s.selected.slot) && valid_origin(&s.selected.origin))
            .then_some(s)
    }

    struct Temp<'a> {
        root: &'a File,
        name: CString,
        file: File,
        armed: bool,
    }
    impl Drop for Temp<'_> {
        fn drop(&mut self) {
            if self.armed {
                // Remove only the exact file we own, never an unknown replacement.
                let mut named = std::mem::MaybeUninit::<libc::stat>::uninit();
                let ok = unsafe {
                    libc::fstatat(
                        self.root.as_raw_fd(),
                        self.name.as_ptr(),
                        named.as_mut_ptr(),
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                } == 0;
                if ok {
                    let named = unsafe { named.assume_init() };
                    if self.file.metadata().is_ok_and(|m| {
                        m.dev() == named.st_dev as u64 && m.ino() == named.st_ino as u64
                    }) {
                        unsafe { libc::unlinkat(self.root.as_raw_fd(), self.name.as_ptr(), 0) };
                    }
                }
            }
        }
    }
    fn write_selection(
        base: &Path,
        root: &File,
        selection: &Locator,
        before: Option<&(File, Vec<u8>)>,
    ) -> io::Result<()> {
        let next = serde_json::to_vec(&Selection {
            version: 1,
            selected: selection.clone(),
        })
        .map_err(io::Error::other)?;
        if before.is_some_and(|(_, bytes)| {
            parse_state(bytes)
                .as_ref()
                .is_some_and(|s| s.selected == *selection)
        }) {
            current_root(base, root)?;
            if inspect(root, &selection.slot)? != *selection {
                return Err(invalid());
            }
            match (before, read_state(root)?) {
                (Some((old, bytes)), Some((live, current)))
                    if same_inode(&old.metadata()?, &live.metadata()?) && *bytes == current =>
                {
                    ()
                }
                _ => return Err(invalid()),
            }
            return Ok(());
        }
        let mut random = [0u8; 16];
        getrandom::getrandom(&mut random).map_err(|_| invalid())?;
        let name = format!(".selection-{}.tmp", hex(&random));
        let file = open_at(
            root,
            OsStr::new(&name),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
            0o600,
        )?;
        let mut temp = Temp {
            root,
            name: cname(OsStr::new(&name))?,
            file,
            armed: true,
        };
        if !regular(&temp.file.metadata()?) {
            return Err(invalid());
        }
        temp.file.write_all(&next)?;
        temp.file.sync_all()?;
        current_root(base, root)?;
        if inspect(root, &selection.slot)? != *selection {
            return Err(invalid());
        }
        // Verify same previous locator inode + bytes, or absence, under our root
        // coordinator lock immediately before publication. Same-UID callers are
        // trusted and must cooperate, but a swapped symlink cannot redirect writes.
        match (before, read_state(root)?) {
            (None, None) => (),
            (Some((old, bytes)), Some((live, current)))
                if same_inode(&old.metadata()?, &live.metadata()?) && *bytes == current =>
            {
                ()
            }
            _ => return Err(invalid()),
        }
        let destination = cname(OsStr::new(STATE))?;
        let mut named = std::mem::MaybeUninit::<libc::stat>::uninit();
        if unsafe {
            libc::fstatat(
                root.as_raw_fd(),
                temp.name.as_ptr(),
                named.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        let named = unsafe { named.assume_init() };
        let meta = temp.file.metadata()?;
        if !regular(&meta) || named.st_dev as u64 != meta.dev() || named.st_ino as u64 != meta.ino()
        {
            return Err(invalid());
        }
        let renamed = if before.is_none() {
            unsafe {
                libc::renameat2(
                    root.as_raw_fd(),
                    temp.name.as_ptr(),
                    root.as_raw_fd(),
                    destination.as_ptr(),
                    libc::RENAME_NOREPLACE,
                )
            }
        } else {
            unsafe {
                libc::renameat(
                    root.as_raw_fd(),
                    temp.name.as_ptr(),
                    root.as_raw_fd(),
                    destination.as_ptr(),
                )
            }
        };
        if renamed != 0 {
            return Err(io::Error::last_os_error());
        }
        temp.armed = false;
        // Never report success until durable publication and a verified readback.
        root.sync_all()?;
        current_root(base, root)?;
        let (file, bytes) = read_state(root)?.ok_or_else(invalid)?;
        if !same_inode(&file.metadata()?, &meta)
            || bytes != next
            || inspect(root, &selection.slot)? != *selection
        {
            return Err(invalid());
        }
        Ok(())
    }

    fn snapshot(base: &Path, req: Request) -> io::Result<Snapshot> {
        let Some(root) = root_at(base)? else {
            return match req {
                Request::List => Ok(Snapshot {
                    vaults: vec![],
                    selected: None,
                    remembered_unavailable: false,
                }),
                Request::Select(_) => Err(invalid()),
            };
        };
        lock_root(&root)?;
        current_root(base, &root)?;
        let before = read_state(&root)?;
        let mut vaults = discover(&root)?;
        if let Request::Select(locator) = req {
            if !vaults.contains(&locator) {
                return Err(invalid());
            }
            write_selection(base, &root, &locator, before.as_ref())?;
            vaults = discover(&root)?;
            if !vaults.contains(&locator) {
                return Err(invalid());
            }
            current_root(base, &root)?;
            return Ok(Snapshot {
                vaults,
                selected: Some(locator.slot),
                remembered_unavailable: false,
            });
        }
        let (selected, remembered_unavailable) = match before {
            Some((_, ref bytes)) => match parse_state(bytes) {
                Some(state) if vaults.contains(&state.selected) => {
                    (Some(state.selected.slot), false)
                }
                _ => (None, true),
            },
            None => (
                vaults
                    .iter()
                    .find(|v| v.slot == "personal")
                    .or_else(|| (vaults.len() == 1).then(|| &vaults[0]))
                    .map(|v| v.slot.clone()),
                false,
            ),
        };
        current_root(base, &root)?;
        Ok(Snapshot {
            vaults,
            selected,
            remembered_unavailable,
        })
    }

    fn parse(args: &[&str]) -> io::Result<Request> {
        match args {
            ["list"] => Ok(Request::List),
            ["select", slot, origin] if valid_slot(slot) && valid_origin(origin) => {
                Ok(Request::Select(Locator {
                    slot: (*slot).to_string(),
                    origin: (*origin).to_string(),
                }))
            }
            _ => Err(invalid()),
        }
    }
    fn wire_request(base: &Path, request: &Request) -> io::Result<String> {
        let base = hex(normalized_path(base)?);
        Ok(match request {
            Request::List => format!("BASE {base} LIST\n"),
            Request::Select(locator) => {
                format!("BASE {base} SELECT {} {}\n", locator.slot, locator.origin)
            }
        })
    }
    fn parse_wire(bytes: &[u8], base: &Path) -> io::Result<Request> {
        let s = std::str::from_utf8(bytes)
            .map_err(|_| invalid())?
            .strip_suffix('\n')
            .ok_or_else(invalid)?;
        let mut fields = s.split(' ');
        // The socket-activated user manager and GUI may have different XDG
        // environments. Never silently enumerate/write a different data root.
        if fields.next() != Some("BASE")
            || fields.next() != Some(hex(normalized_path(base)?).as_str())
        {
            return Err(invalid());
        }
        match (fields.next(), fields.next(), fields.next(), fields.next()) {
            (Some("LIST"), None, None, None) => Ok(Request::List),
            (Some("SELECT"), Some(slot), Some(origin), None) => parse(&["select", slot, origin]),
            _ => Err(invalid()),
        }
    }
    fn same_user(stream: &UnixStream) -> bool {
        let mut cred = std::mem::MaybeUninit::<libc::ucred>::uninit();
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let ok = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                cred.as_mut_ptr().cast(),
                &mut len,
            )
        } == 0;
        ok && len as usize == std::mem::size_of::<libc::ucred>()
            && unsafe { cred.assume_init() }.uid == uid()
    }
    fn read_wire(stream: &mut UnixStream, base: &Path) -> io::Result<Request> {
        let deadline = Instant::now() + IO_DEADLINE;
        let mut data = [0u8; MAX_WIRE];
        let mut len = 0;
        loop {
            let left = deadline
                .checked_duration_since(Instant::now())
                .ok_or_else(invalid)?;
            if left.is_zero() || len == data.len() {
                return Err(invalid());
            }
            stream.set_read_timeout(Some(left))?;
            let n = stream.read(&mut data[len..])?;
            if n == 0 {
                return Err(invalid());
            }
            len += n;
            if let Some(pos) = data[..len].iter().position(|b| *b == b'\n') {
                if pos + 1 != len {
                    return Err(invalid());
                }
                return parse_wire(&data[..len], base);
            }
        }
    }
    fn write_json(mut out: impl Write, response: &Snapshot) -> io::Result<()> {
        serde_json::to_writer(&mut out, response).map_err(io::Error::other)?;
        out.write_all(b"\n")
    }
    fn handle(mut stream: UnixStream, base: &Path) {
        if !same_user(&stream) {
            return;
        }
        // Nonblocking listener can inherit flags on accepted socket on other
        // platforms; make our bounded I/O semantics explicit.
        if stream.set_nonblocking(false).is_err()
            || stream.set_write_timeout(Some(IO_DEADLINE)).is_err()
        {
            return;
        }
        let response = read_wire(&mut stream, base).and_then(|req| snapshot(base, req));
        match response {
            Ok(s) => {
                let _ = write_json(&mut stream, &s);
            }
            Err(_) => {
                let _ = stream.write_all(b"{\"error\":\"unavailable\"}\n");
            }
        }
    }
    fn wait_client(fd: RawFd, idle: Duration) -> io::Result<bool> {
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let timeout = idle.as_millis().min(i32::MAX as u128) as i32;
        let n = unsafe { libc::poll(&mut pfd, 1, timeout.max(1)) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if n == 0 {
            return Ok(false);
        }
        if pfd.revents != libc::POLLIN {
            return Err(invalid());
        }
        Ok(true)
    }
    fn serve(listener: UnixListener, base: &Path, idle: Duration) -> io::Result<()> {
        listener.set_nonblocking(true)?;
        let mut until = Instant::now() + idle;
        let mut count = 0;
        while count < MAX_CLIENTS {
            let Some(left) = until.checked_duration_since(Instant::now()) else {
                break;
            };
            match wait_client(listener.as_raw_fd(), left) {
                Ok(false) => break,
                Ok(true) => (),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
            match listener.accept() {
                Ok((stream, _)) => {
                    handle(stream, base);
                    count += 1;
                    until = Instant::now() + idle;
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
    struct Endpoint {
        path: PathBuf,
        socket: File,
    }
    fn socket_endpoint(runtime: &Path) -> io::Result<Option<Endpoint>> {
        // XDG_RUNTIME_DIR must be an existing trusted runtime directory.
        // Missing configuration/directory is not proof the service is absent.
        let runtime_dir = walk_private_base(runtime, true)?.ok_or_else(invalid)?;
        let parent = match directory_at(&runtime_dir, OsStr::new("mypass"), true) {
            Ok(dir) => dir,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let socket = match open_at(&parent, OsStr::new("registry.sock"), libc::O_PATH, 0) {
            Ok(fd) => fd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let meta = socket.metadata()?;
        if !meta.file_type().is_socket()
            || meta.uid() != uid()
            || meta.nlink() != 1
            || meta.mode() & 0o7777 != 0o600
        {
            return Err(invalid());
        }
        Ok(Some(Endpoint {
            path: runtime.join("mypass/registry.sock"),
            socket,
        }))
    }
    fn connect_bounded(path: &Path, deadline: Instant) -> io::Result<UnixStream> {
        let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        let bytes = path.as_os_str().as_bytes();
        if bytes.is_empty() || bytes.len() >= addr.sun_path.len() || bytes.contains(&0) {
            return Err(invalid());
        }
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        for (dst, src) in addr.sun_path.iter_mut().zip(bytes) {
            *dst = *src as libc::c_char;
        }
        let len = (std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1)
            as libc::socklen_t;
        let fd = unsafe {
            libc::socket(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let stream = unsafe { UnixStream::from_raw_fd(fd) };
        if unsafe { libc::connect(fd, (&addr as *const libc::sockaddr_un).cast(), len) } != 0 {
            let error = io::Error::last_os_error();
            // A full Unix backlog can return EAGAIN; fail unavailable, never
            // guess a local fallback while an activation endpoint exists.
            if error.raw_os_error() != Some(libc::EINPROGRESS) {
                return Err(error);
            }
            loop {
                let left = deadline
                    .checked_duration_since(Instant::now())
                    .ok_or_else(invalid)?;
                let mut pfd = libc::pollfd {
                    fd,
                    events: libc::POLLOUT,
                    revents: 0,
                };
                let result = unsafe {
                    libc::poll(
                        &mut pfd,
                        1,
                        left.as_millis().max(1).min(i32::MAX as u128) as i32,
                    )
                };
                if result < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                if result <= 0 || pfd.revents & libc::POLLOUT == 0 {
                    return Err(invalid());
                }
                let mut err = 0i32;
                let mut len = std::mem::size_of::<i32>() as libc::socklen_t;
                if unsafe {
                    libc::getsockopt(
                        fd,
                        libc::SOL_SOCKET,
                        libc::SO_ERROR,
                        (&mut err as *mut i32).cast(),
                        &mut len,
                    )
                } != 0
                    || len as usize != std::mem::size_of::<i32>()
                    || err != 0
                {
                    return Err(invalid());
                }
                break;
            }
        }
        stream.set_nonblocking(false)?;
        Ok(stream)
    }
    fn validate_snapshot(response: &Snapshot, request: &Request) -> io::Result<()> {
        if response.vaults.len() > MAX_VAULTS
            || response
                .vaults
                .iter()
                .any(|v| !valid_slot(&v.slot) || !valid_origin(&v.origin))
            || response.vaults.windows(2).any(|v| v[0].slot >= v[1].slot)
            || response
                .selected
                .as_ref()
                .is_some_and(|slot| !response.vaults.iter().any(|v| &v.slot == slot))
            || (response.remembered_unavailable && response.selected.is_some())
        {
            return Err(invalid());
        }
        if let Request::Select(locator) = request {
            if response.selected.as_deref() != Some(locator.slot.as_str())
                || !response.vaults.contains(locator)
                || response.remembered_unavailable
            {
                return Err(invalid());
            }
        }
        Ok(())
    }
    fn remote_snapshot(base: &Path, request: &Request) -> io::Result<Option<Snapshot>> {
        let runtime = std::env::var_os("XDG_RUNTIME_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .ok_or_else(invalid)?;
        let Some(endpoint) = socket_endpoint(&runtime)? else {
            return Ok(None);
        };
        let deadline = Instant::now() + CLIENT_DEADLINE;
        let mut stream = connect_bounded(&endpoint.path, deadline)?;
        let current = socket_endpoint(&runtime)?.ok_or_else(invalid)?;
        if !same_user(&stream)
            || !same_inode(&endpoint.socket.metadata()?, &current.socket.metadata()?)
        {
            return Err(invalid());
        }
        let message = wire_request(base, request)?;
        let mut sent = 0;
        while sent < message.len() {
            let left = deadline
                .checked_duration_since(Instant::now())
                .ok_or_else(invalid)?;
            if left.is_zero() {
                return Err(invalid());
            }
            stream.set_write_timeout(Some(left))?;
            match stream.write(&message.as_bytes()[sent..]) {
                Ok(0) => return Err(invalid()),
                Ok(n) => sent += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        let mut reply = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            let left = deadline
                .checked_duration_since(Instant::now())
                .ok_or_else(invalid)?;
            if left.is_zero() {
                return Err(invalid());
            }
            stream.set_read_timeout(Some(left))?;
            let n = stream.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            if reply.len() + n > MAX_RESPONSE {
                return Err(invalid());
            }
            reply.extend_from_slice(&chunk[..n]);
        }
        if reply.last() != Some(&b'\n') || reply[..reply.len() - 1].contains(&b'\n') {
            return Err(invalid());
        }
        let result: Snapshot = serde_json::from_slice(&reply).map_err(io::Error::other)?;
        validate_snapshot(&result, request)?;
        Ok(Some(result))
    }
    fn activated_listener() -> io::Result<UnixListener> {
        // systemd provides precisely one listening descriptor starting at fd 3.
        if std::env::var("LISTEN_PID")
            .ok()
            .as_deref()
            .and_then(|s| s.parse::<u32>().ok())
            != Some(std::process::id())
            || std::env::var("LISTEN_FDS").ok().as_deref() != Some("1")
            || std::env::var("LISTEN_FDNAMES").ok().as_deref() != Some("registry")
        {
            return Err(invalid());
        }
        let fd = 3;
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut value = 0i32;
        let mut len = std::mem::size_of::<i32>() as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_TYPE,
                (&mut value as *mut i32).cast(),
                &mut len,
            )
        } != 0
            || len as usize != std::mem::size_of::<i32>()
            || value != libc::SOCK_STREAM
        {
            return Err(invalid());
        }
        len = std::mem::size_of::<i32>() as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_ACCEPTCONN,
                (&mut value as *mut i32).cast(),
                &mut len,
            )
        } != 0
            || len as usize != std::mem::size_of::<i32>()
            || value != 1
        {
            return Err(invalid());
        }
        let listener = unsafe { UnixListener::from_raw_fd(fd) };
        let runtime = PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR").ok_or_else(invalid)?);
        let endpoint = socket_endpoint(&runtime)?.ok_or_else(invalid)?;
        if listener.local_addr()?.as_pathname() != Some(endpoint.path.as_path()) {
            return Err(invalid());
        }
        Ok(listener)
    }
    fn run() -> io::Result<()> {
        if uid() == 0
            || unsafe { libc::getuid() } != uid()
            || unsafe { libc::getgid() } != unsafe { libc::getegid() }
        {
            return Err(invalid());
        }
        unsafe { libc::umask(0o077) };
        let limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) } != 0
            || unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0
        {
            return Err(invalid());
        }
        let args: Vec<String> = std::env::args_os()
            .skip(1)
            .map(|s| s.into_string().map_err(|_| invalid()))
            .collect::<io::Result<_>>()?;
        let args: Vec<_> = args.iter().map(String::as_str).collect();
        let base = data_base()?;
        if args == ["serve"] {
            return serve(activated_listener()?, &base, IDLE_EXIT);
        }
        let req = parse(&args)?;
        normalized_path(&base)?;
        // Local one-shot only if the private activation endpoint is absent.
        // Wrong permissions, peer, path, reply or timeout fail closed.
        let result = match remote_snapshot(&base, &req)? {
            Some(snapshot) => snapshot,
            None => snapshot(&base, req)?,
        };
        write_json(io::stdout().lock(), &result)
    }
    pub(crate) fn main() {
        if run().is_err() {
            // No paths, metadata, credentials, or request contents in diagnostics.
            let _ = io::stderr().write_all(b"MyPass local registry unavailable\n");
            std::process::exit(1);
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::{fs, os::unix::fs::PermissionsExt, thread};
        use tempfile::TempDir;
        fn fixture() -> TempDir {
            // Tests themselves must run under a private synthetic runtime root,
            // as the existing package fixture does. Never use a user data home.
            let base =
                std::env::var_os("XDG_RUNTIME_DIR").expect("private fixture runtime required");
            let temp = tempfile::Builder::new()
                .prefix("my-pass-registry-")
                .tempdir_in(base)
                .unwrap();
            fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
            temp
        }
        fn mkdir(path: &Path) {
            fs::create_dir(path).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        fn private_write(path: &Path, bytes: &[u8]) {
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(path)
                .unwrap();
            f.write_all(bytes).unwrap();
        }
        fn slot(base: &Path, name: &str, ticket: u8) {
            let dir = base.join("mypass").join(name);
            mkdir(&dir);
            private_write(&dir.join("vault.mypass"), &[0u8; MIN_VAULT_FILE as usize]);
            let mut origin = [0u8; 33];
            origin[0] = 1;
            origin[1..17].fill(ticket);
            private_write(&dir.join("origin"), &origin);
        }
        #[test]
        fn first_run_no_write_and_phantoms_rejected() {
            let f = fixture();
            let b = f.path();
            assert!(snapshot(b, Request::List).unwrap().vaults.is_empty());
            assert!(!b.join("mypass").exists());
            mkdir(&b.join("mypass"));
            mkdir(&b.join("mypass/work")); // uncreated
            slot(b, "personal", 3);
            slot(b, "vault-0123456789abcdef0123456789abcdef", 4);
            std::os::unix::fs::symlink(
                "personal",
                b.join("mypass/vault-1123456789abcdef0123456789abcdef"),
            )
            .unwrap();
            let list = snapshot(b, Request::List).unwrap();
            assert_eq!(list.vaults.len(), 2);
            assert_eq!(list.selected.as_deref(), Some("personal"));
            assert!(!list.remembered_unavailable);
            assert!(!b.join("mypass").join(STATE).exists());
        }
        #[test]
        fn incomplete_creation_and_invalid_recovery_do_not_appear() {
            let f = fixture();
            let b = f.path();
            mkdir(&b.join("mypass"));
            slot(b, "personal", 3);
            slot(b, "work", 4);
            let mut record = [0u8; 33];
            record[0] = 1;
            record[1..17].fill(8);
            private_write(&b.join("mypass/work/pending"), &record);
            fs::write(b.join("mypass/personal/vault.mypass"), [0u8; 32]).unwrap();
            assert!(snapshot(b, Request::List).unwrap().vaults.is_empty());
            fs::write(
                b.join("mypass/personal/vault.mypass"),
                [0u8; MIN_VAULT_FILE as usize],
            )
            .unwrap();
            record[0] = 6; // existing INSERT pending, zero target is allowed
            fs::write(b.join("mypass/work/pending"), record).unwrap();
            assert_eq!(snapshot(b, Request::List).unwrap().vaults.len(), 2);
        }
        #[test]
        fn remembered_exact_identity_no_rewrite_and_replacement_denied() {
            let f = fixture();
            let b = f.path();
            mkdir(&b.join("mypass"));
            slot(b, "personal", 3);
            slot(b, "work", 4);
            let locator = Locator {
                slot: "work".into(),
                origin: hex(&[4u8; 16]),
            };
            assert_eq!(
                snapshot(b, Request::Select(locator.clone()))
                    .unwrap()
                    .selected
                    .as_deref(),
                Some("work")
            );
            let first = fs::metadata(b.join("mypass").join(STATE)).unwrap();
            assert_eq!(
                snapshot(b, Request::List).unwrap().selected.as_deref(),
                Some("work")
            );
            snapshot(b, Request::Select(locator.clone())).unwrap();
            let second = fs::metadata(b.join("mypass").join(STATE)).unwrap();
            assert!(same_inode(&first, &second));
            fs::rename(b.join("mypass/work"), b.join("retired-work")).unwrap();
            slot(b, "work", 9);
            let state = fs::read(b.join("mypass").join(STATE)).unwrap();
            let list = snapshot(b, Request::List).unwrap();
            assert!(list.remembered_unavailable && list.selected.is_none());
            assert!(snapshot(b, Request::Select(locator)).is_err());
            assert_eq!(fs::read(b.join("mypass").join(STATE)).unwrap(), state);
        }
        #[test]
        fn rejects_unsafe_state_and_slot_paths() {
            let f = fixture();
            let b = f.path();
            mkdir(&b.join("mypass"));
            slot(b, "personal", 3);
            assert!(parse(&["select", "../personal", "03030303030303030303030303030303"]).is_err());
            let external = b.join("external");
            private_write(&external, b"untouched");
            std::os::unix::fs::symlink(&external, b.join("mypass").join(STATE)).unwrap();
            assert!(snapshot(b, Request::List).is_err());
            assert_eq!(fs::read(external).unwrap(), b"untouched");
            assert!(snapshot(
                b,
                Request::Select(Locator {
                    slot: "personal".into(),
                    origin: hex(&[3u8; 16])
                })
            )
            .is_err());
        }
        #[test]
        fn private_socket_actual_request_idle_exit() {
            let f = fixture();
            let b = f.path();
            mkdir(&b.join("mypass"));
            slot(b, "personal", 7);
            let socket = b.join("registry.sock");
            let listener = UnixListener::bind(&socket).unwrap();
            let base = b.to_owned();
            let started = Instant::now();
            let service =
                thread::spawn(move || serve(listener, &base, Duration::from_millis(250)).unwrap());
            let mut client = UnixStream::connect(&socket).unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            client
                .write_all(wire_request(b, &Request::List).unwrap().as_bytes())
                .unwrap();
            let mut reply = Vec::new();
            client.read_to_end(&mut reply).unwrap();
            let s: Snapshot = serde_json::from_slice(&reply).unwrap();
            assert_eq!(s.selected.as_deref(), Some("personal"));
            assert_eq!(s.vaults[0].origin, hex(&[7u8; 16]));
            assert!(!b.join("mypass").join(STATE).exists());
            let command = wire_request(
                b,
                &Request::Select(Locator {
                    slot: "personal".into(),
                    origin: hex(&[7u8; 16]),
                }),
            )
            .unwrap();
            let mut client = UnixStream::connect(&socket).unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            client.write_all(command.as_bytes()).unwrap();
            let mut reply = Vec::new();
            client.read_to_end(&mut reply).unwrap();
            let selected: Snapshot = serde_json::from_slice(&reply).unwrap();
            assert_eq!(selected.selected.as_deref(), Some("personal"));
            let mut invalid = UnixStream::connect(&socket).unwrap();
            invalid
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            invalid.write_all(b"UNLOCK anything\n").unwrap();
            let mut reply = Vec::new();
            invalid.read_to_end(&mut reply).unwrap();
            assert_eq!(reply, b"{\"error\":\"unavailable\"}\n");
            service.join().unwrap();
            assert!(started.elapsed() >= Duration::from_millis(200));
            assert!(started.elapsed() < Duration::from_secs(5));
            assert_eq!(
                snapshot(b, Request::List).unwrap().selected.as_deref(),
                Some("personal")
            );
        }
    }
}
#[cfg(target_os = "linux")]
fn main() {
    linux::main();
}
#[cfg(not(target_os = "linux"))]
fn main() {
    std::process::exit(1);
}
