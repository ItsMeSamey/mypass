mod columns;
pub(crate) mod operation;
use crate::{Error, Result};
use argon2::{Algorithm, Argon2, Block, Params, Version};
use chacha20poly1305::{AeadInPlace, KeyInit, Tag, XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

const PREFIX: &[u8; 8] = b"MYPASS\x03\x01";
const HEADER: usize = 48;
const TAG: usize = 16;
const MEMORY: u32 = 65536;
#[cfg(test)]
pub(crate) const LEGACY_FILE: usize = 4 * 1024 * 1024 + HEADER + TAG;
pub(crate) const MAX_BODY: usize = 20 * 1024 * 1024;
pub(crate) const MAX_FILE: usize = MAX_BODY + HEADER + TAG;

pub(crate) fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::getrandom(&mut bytes).map_err(|_| Error::Random)?;
    Ok(bytes)
}

fn framed_salt(file: &[u8], prefix: &[u8; 8], limit: usize) -> Result<[u8; 16]> {
    if !(HEADER + TAG + 1..=limit).contains(&file.len()) || !file.starts_with(prefix) {
        return Err(Error::Authentication);
    }
    file[8..24].try_into().map_err(|_| Error::Authentication)
}

pub(crate) struct Session {
    salt: [u8; 16],
    key: Zeroizing<[u8; 32]>,
}

impl Session {
    #[cfg(target_os="linux")]
    pub(crate) fn import_key(&self, vault: crate::Id) -> Zeroizing<[u8;32]> {
        use hmac::{Hmac, KeyInit, Mac};
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&self.key[..]).expect("32 byte key");
        mac.update(b"MyPass/Bitwarden/local-retry/v1");
        mac.update(&vault);
        Zeroizing::new((*mac.finalize().as_bytes()).into())
    }

    pub(crate) fn deposit_key(&self, vault: crate::Id) -> ml_kem::ml_kem_768::DecapsulationKey {
        use hmac::{Hmac, KeyInit, Mac};
        let mut mac = Hmac::<sha2::Sha512>::new_from_slice(&self.key[..]).expect("32 byte key");
        mac.update(b"MyPass/locked-login/ml-kem-768/v1");
        mac.update(&vault);
        let output = mac.finalize();
        ml_kem::ml_kem_768::DecapsulationKey::from_seed(*output.as_bytes())
    }

    // Desktop boot-session material only. This is the fixed derived AEAD
    // key and its salt, never the original authentication password.
    #[cfg(all(target_os="linux",not(target_os="android")))]
    pub(crate) fn boot_material(&self) -> Zeroizing<[u8;48]> {
        let mut material=Zeroizing::new([0;48]);
        material[..16].copy_from_slice(&self.salt);
        material[16..].copy_from_slice(&*self.key);
        material
    }

    #[cfg(all(target_os="linux",not(target_os="android")))]
    pub(crate) fn from_boot_material(bytes: &[u8]) -> Result<Self> {
        if bytes.len()!=48 {return Err(Error::Invalid);}
        let mut key=Zeroizing::new([0;32]);
        key.copy_from_slice(&bytes[16..]);
        Ok(Self{salt:bytes[..16].try_into().map_err(|_| Error::Invalid)?,key})
    }

    pub(crate) fn derive(password: &[u8], salt: [u8; 16]) -> Result<Self> {
        if !(1..=1024).contains(&password.len()) {
            return Err(Error::Invalid);
        }
        let params = Params::new(MEMORY, 3, 1, Some(32)).map_err(|_| Error::Invalid)?;
        let kdf = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut key = Zeroizing::new([0; 32]);
        let mut memory = Zeroizing::new(Vec::<Block>::new());
        memory.try_reserve_exact(MEMORY as usize).map_err(|_| Error::Resource)?;
        memory.resize(MEMORY as usize, Block::default());
        kdf.hash_password_into_with_memory(password, &salt, &mut key[..], &mut memory[..])
            .map_err(|_| Error::Authentication)?;
        Ok(Self { salt, key })
    }

    pub(crate) fn open(password: &[u8], file: &[u8]) -> Result<(Self, Zeroizing<Vec<u8>>)> {
        let session = Self::derive(password, framed_salt(file, if file.starts_with(columns::MAGIC) {columns::MAGIC} else {PREFIX}, MAX_FILE)?)?;
        let plain = session.decrypt(file)?;
        Ok((session, plain))
    }

    pub(crate) fn decrypt(&self, file: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if file.starts_with(columns::MAGIC){return self.open_fields(file);}
        if framed_salt(file, PREFIX, MAX_FILE)? != self.salt { return Err(Error::Authentication); }
        self.authenticated_plain(file)
    }

    #[cfg(test)]
    pub(crate) fn legacy(password: &[u8], file: &[u8]) -> Result<(u8, Zeroizing<Vec<u8>>)> {
        let version = match file.get(6).copied() {
            Some(v @ (1 | 2)) => v,
            _ => return Err(Error::Authentication),
        };
        let mut prefix = *PREFIX;
        prefix[6] = version;
        let session = Self::derive(password, framed_salt(file, &prefix, LEGACY_FILE)?)?;
        Ok((version, session.authenticated_plain(file)?))
    }

    // Only reached after verifying the framing and resource limits.
    fn authenticated_plain(&self, file: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let end = file.len() - TAG;
        let mut plain = Zeroizing::new(file[HEADER..end].to_vec());
        XChaCha20Poly1305::new((&*self.key).into())
            .decrypt_in_place_detached(
                XNonce::from_slice(&file[24..HEADER]),
                &file[..HEADER],
                &mut plain[..],
                Tag::from_slice(&file[end..]),
            )
            .map_err(|_| Error::Authentication)?;
        Ok(plain)
    }

    pub(crate) fn seal(&self, plain: &mut [u8]) -> Result<Vec<u8>> {
        self.encrypt_frame(plain, 3)
    }

    #[cfg(test)]
    pub(super) fn seal_version(&self, plain: &mut [u8], version: u8) -> Result<Vec<u8>> {
        self.encrypt_frame(plain, version)
    }

    fn encrypt_frame(&self, plain: &mut [u8], version: u8) -> Result<Vec<u8>> {
        if !(1..=MAX_BODY).contains(&plain.len()) {
            return Err(Error::TooLarge);
        }
        let nonce = random::<24>()?;
        let mut file = Vec::with_capacity(HEADER + plain.len() + TAG);
        file.extend_from_slice(PREFIX);
        file[6] = version;
        file.extend_from_slice(&self.salt);
        file.extend_from_slice(&nonce);
        let tag = XChaCha20Poly1305::new((&*self.key).into())
            .encrypt_in_place_detached(XNonce::from_slice(&nonce), &file, plain)
            .map_err(|_| Error::Authentication)?;
        file.extend_from_slice(plain);
        file.extend_from_slice(&tag);
        Ok(file)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framing_boundaries_and_mutation_corpus() {
        let s = Session { salt: [2; 16], key: Zeroizing::new([3; 32]) };
        let file = s.seal(&mut [4; 75]).unwrap();
        assert_eq!(&s.decrypt(&file).unwrap()[..], &[4; 75]);
        for end in 0..file.len() {
            assert!(s.decrypt(&file[..end]).is_err());
        }
        for bit in 0..file.len() * 8 {
            let mut changed = file.clone();
            changed[bit / 8] ^= 1 << (bit % 8);
            assert!(s.decrypt(&changed).is_err());
        }
        let mut oversized = file;
        oversized.resize(MAX_FILE + 1, 0);
        assert!(framed_salt(&oversized, PREFIX, MAX_FILE).is_err());
        assert!(s.seal(&mut []).is_err());
        assert!(s.seal(&mut oversized).is_err());
    }
}
