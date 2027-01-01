//! Independent authenticated operation framing. Not accepted by the legacy
//! full-vault decoder. The account operation key is scoped to one authenticated
//! account/resource incarnation/writer; the local one to vault + checkpoint.
//! Neither key, secret hashes nor clear operations are passed to MySync.
use super::{random, Session, MAX_BODY};
use crate::{Error, Id, Result};
use chacha20poly1305::{AeadInPlace, KeyInit as AeadKeyInit, Tag, XChaCha20Poly1305, XNonce};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"MPOP\x01\0\0\0";
const OVERHEAD: usize = 8 + 24 + 16;
pub(crate) struct OperationCipher {
    key: Zeroizing<[u8; 32]>,
    context: [u8; 32],
}
impl OperationCipher {
    fn derive(session: &Session, domain: &[u8], ids: &[&[u8]]) -> Self {
        use hmac::{Hmac, KeyInit, Mac};
        let mut mac = Hmac::<Sha256>::new_from_slice(&session.key[..]).expect("fixed key");
        let mut hash = Sha256::new();
        mac.update(domain);
        hash.update(domain);
        for id in ids {
            mac.update(id);
            hash.update(id);
        }
        Self {
            key: Zeroizing::new((*mac.finalize().as_bytes()).into()),
            context: hash.finalize().into(),
        }
    }
    pub(crate) fn local(session: &Session, vault: Id, checkpoint: [u8; 32]) -> Result<Self> {
        if vault == [0; 16] || checkpoint == [0; 32] {
            return Err(Error::Authentication);
        }
        Ok(Self::derive(
            session,
            b"MyPass local operation journal key v1\0",
            &[&vault, &checkpoint],
        ))
    }
    pub(crate) fn account(
        session: &Session,
        account: [u8; 32],
        incarnation: [u8; 32],
        writer: [u8; 32],
    ) -> Result<Self> {
        if [account, incarnation, writer].contains(&[0; 32]) {
            return Err(Error::Authentication);
        }
        Ok(Self::derive(
            session,
            b"MyPass account operation envelope key v1\0",
            &[&account, &incarnation, &writer],
        ))
    }
    pub(crate) fn local_checkpoint(session: &Session, epoch: [u8; 32]) -> Result<Self> {
        if epoch == [0; 32] {
            return Err(Error::Authentication);
        }
        Ok(Self::derive(
            session,
            b"MyPass local compact checkpoint key v1\0",
            &[&epoch],
        ))
    }
    pub(crate) fn account_checkpoint(
        session: &Session,
        account: [u8; 32],
        incarnation: [u8; 32],
        writer: [u8; 32],
    ) -> Result<Self> {
        if [account, incarnation, writer].contains(&[0; 32]) {
            return Err(Error::Authentication);
        }
        Ok(Self::derive(
            session,
            b"MyPass account compact checkpoint key v1\0",
            &[&account, &incarnation, &writer],
        ))
    }
    pub(crate) fn account_catalog(
        session: &Session,
        account: [u8; 32],
        incarnation: [u8; 32],
        writer: [u8; 32],
    ) -> Result<Self> {
        if [account, incarnation, writer].contains(&[0; 32]) {
            return Err(Error::Authentication);
        }
        Ok(Self::derive(
            session,
            b"MyPass account opaque operation catalog key v1\0",
            &[&account, &incarnation, &writer],
        ))
    }
    fn aad(&self) -> [u8; 40] {
        let mut out = [0; 40];
        out[..8].copy_from_slice(MAGIC);
        out[8..].copy_from_slice(&self.context);
        out
    }
    pub(crate) fn seal(&self, plain: &mut [u8]) -> Result<Vec<u8>> {
        if !(1..=MAX_BODY).contains(&plain.len()) {
            return Err(Error::TooLarge);
        }
        let nonce = random::<24>()?;
        let tag = XChaCha20Poly1305::new((&*self.key).into())
            .encrypt_in_place_detached(XNonce::from_slice(&nonce), &self.aad(), plain)
            .map_err(|_| Error::Authentication)?;
        let mut out = Vec::with_capacity(OVERHEAD + plain.len());
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(plain);
        out.extend_from_slice(&tag);
        Ok(out)
    }
    pub(crate) fn open(&self, bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if !(OVERHEAD + 1..=MAX_BODY + OVERHEAD).contains(&bytes.len()) || !bytes.starts_with(MAGIC)
        {
            return Err(Error::Authentication);
        }
        let end = bytes.len() - 16;
        let mut out = Zeroizing::new(bytes[32..end].to_vec());
        XChaCha20Poly1305::new((&*self.key).into())
            .decrypt_in_place_detached(
                XNonce::from_slice(&bytes[8..32]),
                &self.aad(),
                &mut out,
                Tag::from_slice(&bytes[end..]),
            )
            .map_err(|_| Error::Authentication)?;
        Ok(out)
    }
}
/// MAC for the authoritative local journal header. The same checkpoint binds
/// the per-record order and opaque ciphertext even for account-key ciphertext
/// received or emitted by the application. Distinct from both AEAD keys.
pub(crate) struct JournalAuth(Zeroizing<[u8; 32]>);
impl JournalAuth {
    pub(crate) fn new(session: &Session, vault: Id, checkpoint: [u8; 32]) -> Result<Self> {
        if vault == [0; 16] || checkpoint == [0; 32] {
            return Err(Error::Authentication);
        }
        let key = OperationCipher::derive(
            session,
            b"MyPass local operation journal MAC v1\0",
            &[&vault, &checkpoint],
        );
        Ok(Self(key.key))
    }
    pub(crate) fn sign(&self, bytes: &[u8]) -> [u8; 32] {
        use hmac::{Hmac, KeyInit, Mac};
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.0[..]).expect("fixed key");
        mac.update(bytes);
        (*mac.finalize().as_bytes()).into()
    }
    pub(crate) fn verify(&self, bytes: &[u8], tag: &[u8]) -> Result<()> {
        use hmac::{Hmac, KeyInit, Mac};
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.0[..]).expect("fixed key");
        mac.update(bytes);
        mac.verify_slice(tag).map_err(|_| Error::Authentication)
    }
}

/// Only the app's generation pointer authority. Not interchangeable with
/// operation, checkpoint, journal-header or account crypto.
pub(crate) struct PointerAuth(Zeroizing<[u8; 32]>);
impl PointerAuth {
    pub(crate) fn new(session: &Session, vault: Id) -> Result<Self> {
        if vault == [0; 16] {
            return Err(Error::Authentication);
        }
        Ok(Self(
            OperationCipher::derive(
                session,
                b"MyPass local generation pointer MAC v1\0",
                &[&vault],
            )
            .key,
        ))
    }
    pub(crate) fn sign(&self, bytes: &[u8]) -> [u8; 32] {
        use hmac::{Hmac, KeyInit, Mac};
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.0[..]).expect("fixed key");
        mac.update(bytes);
        (*mac.finalize().as_bytes()).into()
    }
    pub(crate) fn verify(&self, bytes: &[u8], tag: &[u8]) -> Result<()> {
        use hmac::{Hmac, KeyInit, Mac};
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.0[..]).expect("fixed key");
        mac.update(bytes);
        mac.verify_slice(tag).map_err(|_| Error::Authentication)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn independent_scopes_nonce_and_tampering() {
        let session = Session {
            salt: [1; 16],
            key: Zeroizing::new([2; 32]),
        };
        let account = OperationCipher::account(&session, [3; 32], [4; 32], [5; 32]).unwrap();
        let one = account.seal(&mut b"synthetic delta".to_vec()).unwrap();
        let two = account.seal(&mut b"synthetic delta".to_vec()).unwrap();
        assert_ne!(one, two);
        assert_eq!(&account.open(&one).unwrap()[..], b"synthetic delta");
        for c in [
            OperationCipher::account(&session, [9; 32], [4; 32], [5; 32]).unwrap(),
            OperationCipher::account(&session, [3; 32], [9; 32], [5; 32]).unwrap(),
            OperationCipher::account(&session, [3; 32], [4; 32], [9; 32]).unwrap(),
            OperationCipher::local(&session, [3; 16], [4; 32]).unwrap(),
        ] {
            assert!(c.open(&one).is_err());
        }
        assert!(session.decrypt(&one).is_err());
        for i in 0..one.len() {
            let mut corrupt = one.clone();
            corrupt[i] ^= 1;
            assert!(account.open(&corrupt).is_err());
        }
        for i in 0..one.len() {
            assert!(account.open(&one[..i]).is_err());
        }
    }
}

impl Session {
    pub(crate) fn checkpoint_salt(&self) -> [u8; 16] {
        self.salt
    }
}
