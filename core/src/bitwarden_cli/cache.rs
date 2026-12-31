//! Preserve the five original CLI responses, including unparseable rows, for a local retry.
use super::{CliError, MAX_RESPONSE};
use chacha20poly1305::{AeadInPlace, KeyInit, Tag, XChaCha20Poly1305, XNonce};
use std::{
    fs::{File, OpenOptions, Permissions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"MPBWIMP\x01";
const TOTAL: usize = 96 * 1024 * 1024;
const HEADER: usize = 8 + 24 + 16;
const PREFIX: usize = 32 + 5 * 4;
type Responses = [Zeroizing<Vec<u8>>; 5];

fn destination(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".bitwarden-import");
    name.into()
}

pub(super) fn save(
    path: &Path,
    key: &[u8; 32],
    source: [u8; 32],
    parts: [&[u8]; 5],
) -> Result<(), CliError> {
    if parts.iter().any(|p| p.len() > MAX_RESPONSE) {
        return Err(CliError::Bounds);
    }
    let total: usize = parts.iter().map(|p| p.len()).sum();
    if total > TOTAL {
        return Err(CliError::Bounds);
    }
    let mut body = Zeroizing::new(Vec::with_capacity(PREFIX + total));
    body.extend_from_slice(&source);
    for part in parts {
        body.extend_from_slice(&(part.len() as u32).to_le_bytes());
    }
    for part in parts {
        body.extend_from_slice(part);
    }
    let nonce = crate::crypto::random::<24>().map_err(|_| CliError::Environment)?;
    let tag = XChaCha20Poly1305::new(key.into())
        .encrypt_in_place_detached(XNonce::from_slice(&nonce), MAGIC, &mut body)
        .map_err(|_| CliError::Authentication)?;

    let dest = destination(path);
    let dir = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let io = |_| CliError::Environment;
    let parent = File::open(dir).map_err(io)?;
    let mut file = tempfile::NamedTempFile::new_in(dir).map_err(io)?;
    file.as_file()
        .set_permissions(Permissions::from_mode(0o600))
        .map_err(io)?;
    file.write_all(MAGIC).map_err(io)?;
    file.write_all(&nonce).map_err(io)?;
    file.write_all(&tag).map_err(io)?;
    file.write_all(&body).map_err(io)?;
    file.as_file().sync_all().map_err(io)?;
    file.persist_noclobber(dest)
        .map_err(|_| CliError::Environment)?;
    parent.sync_all().map_err(io)
}

pub(super) fn load(path: &Path, key: &[u8; 32]) -> Result<([u8; 32], Responses), CliError> {
    let io = |_| CliError::Environment;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(destination(path))
        .map_err(io)?;
    let info = file.metadata().map_err(io)?;
    if !info.is_file()
        || info.uid() != unsafe { libc::geteuid() }
        || info.mode() & 0o7777 != 0o600
        || info.nlink() != 1
    {
        return Err(CliError::Environment);
    }
    if !((HEADER + PREFIX) as u64..=(HEADER + PREFIX + TOTAL) as u64).contains(&info.len()) {
        return Err(CliError::Bounds);
    }
    let mut header = [0; HEADER];
    file.read_exact(&mut header).map_err(io)?;
    if !header.starts_with(MAGIC) {
        return Err(CliError::Authentication);
    }
    let mut body = Zeroizing::new(vec![0; info.len() as usize - HEADER]);
    file.read_exact(&mut body).map_err(io)?;
    if file.read(&mut [0]).map_err(io)? != 0 {
        return Err(CliError::Changed);
    }
    XChaCha20Poly1305::new(key.into())
        .decrypt_in_place_detached(
            XNonce::from_slice(&header[8..32]),
            MAGIC,
            &mut body,
            Tag::from_slice(&header[32..]),
        )
        .map_err(|_| CliError::Authentication)?;
    let mut parts = Responses::default();
    let mut rest = &body[PREFIX..];
    for (part, len) in parts.iter_mut().zip(body[32..PREFIX].chunks_exact(4)) {
        let n = u32::from_le_bytes(len.try_into().unwrap()) as usize;
        if n > MAX_RESPONSE || n > rest.len() {
            return Err(CliError::Bounds);
        }
        part.extend_from_slice(&rest[..n]);
        rest = &rest[n..];
    }
    if !rest.is_empty() {
        return Err(CliError::Source);
    }
    Ok((body[..32].try_into().unwrap(), parts))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_preserves_malformed_rows_and_never_overwrites() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.mypass");
        let rows: [&[u8]; 5] = [
            b"[{broken",
            b"\xff\0",
            b"",
            b"[]",
            b"synthetic-private-note",
        ];
        save(&path, &[1; 32], [2; 32], rows).unwrap();
        assert!(save(&path, &[3; 32], [4; 32], rows).is_err());
        let (source, parts) = load(&path, &[1; 32]).unwrap();
        assert_eq!(source, [2; 32]);
        for (part, row) in parts.iter().zip(rows) {
            assert!(part.as_slice() == row);
        }
        let bytes = std::fs::read(dir.path().join("vault.mypass.bitwarden-import")).unwrap();
        assert!(!bytes.windows(rows[4].len()).any(|v| v == rows[4]));
    }

    #[test]
    fn retry_rejects_wrong_key_and_tampering() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.mypass");
        save(&path, &[1; 32], [2; 32], [b"[]"; 5]).unwrap();
        assert!(matches!(
            load(&path, &[3; 32]),
            Err(CliError::Authentication)
        ));
        let mut bytes = std::fs::read(destination(&path)).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        std::fs::write(destination(&path), bytes).unwrap();
        assert!(matches!(
            load(&path, &[1; 32]),
            Err(CliError::Authentication)
        ));
    }
}
