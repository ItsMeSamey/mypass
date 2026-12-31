//! Independent encrypted fields for the next vault format. A locked replica
//! stages opaque changes. It never discards the last verified copy on disk.
use crate::crypto::Session;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

type Id = [u8; 16];
const LIMIT: usize = 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Field {
    Name,
    Username,
    Password,
    Notes,
    Passkey(Id),
    Custom(Id),
    Deleted,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Address(pub Id, pub Field);

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct Version(u64, Id);

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Update {
    address: Address,
    version: Version,
    ciphertext: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
    Invalid,
    Conflict,
    Authentication,
    Resource,
}

pub struct Unlocked(Session);

impl Unlocked {
    // The random salt is created once and shared by replicas of this vault.
    pub fn derive(password: &[u8], salt: Id) -> Result<Self, Failure> {
        if salt == [0; 16] {
            return Err(Failure::Invalid);
        }
        Session::derive(password, salt)
            .map(Self)
            .map_err(|_| Failure::Resource)
    }

    pub fn edit(
        &self,
        prior: Option<&Update>,
        address: Address,
        writer: Id,
        value: Option<&[u8]>,
    ) -> Result<Update, Failure> {
        if writer == [0; 16] || address.0 == [0; 16] || value.is_some_and(|v| v.len() > LIMIT) {
            return Err(Failure::Invalid);
        }
        let counter = if let Some(old) = prior {
            if old.address != address {
                return Err(Failure::Invalid);
            }
            self.read(old)?;
            old.version.0.checked_add(1).ok_or(Failure::Resource)?
        } else {
            1
        };
        let version = Version(counter, writer);
        let mut plain = Zeroizing::new(header(address, version)?);
        plain.push(value.is_some() as u8);
        plain.extend_from_slice(value.unwrap_or_default());
        let ciphertext = self.0.seal(&mut plain).map_err(|_| Failure::Resource)?;
        Ok(Update {
            address,
            version,
            ciphertext,
        })
    }

    pub fn read(&self, update: &Update) -> Result<Option<Zeroizing<Vec<u8>>>, Failure> {
        let plain = self
            .0
            .decrypt(&update.ciphertext)
            .map_err(|_| Failure::Authentication)?;
        let binding = header(update.address, update.version)?;
        match plain.strip_prefix(binding.as_slice()) {
            Some([0]) => Ok(None),
            Some([1, value @ ..]) if value.len() <= LIMIT => {
                Ok(Some(Zeroizing::new(value.to_vec())))
            }
            _ => Err(Failure::Authentication),
        }
    }
}

fn header(address: Address, version: Version) -> Result<Vec<u8>, Failure> {
    serde_json::to_vec(&("MyPass/field/v1", address, version)).map_err(|_| Failure::Invalid)
}

#[derive(Default)]
pub struct Replica(BTreeMap<Address, Update>);

impl Replica {
    pub fn get(&self, address: Address) -> Option<&Update> {
        self.0.get(&address)
    }

    /// Compare ciphertext versions with no key. The caller must authenticate
    /// the candidate before promoting it over a previously trusted snapshot.
    pub fn stage(&mut self, update: Update) -> Result<bool, Failure> {
        if update.address.0 == [0; 16]
            || update.version.0 == 0
            || update.version.1 == [0; 16]
            || !(65..=LIMIT + 1024).contains(&update.ciphertext.len())
        {
            return Err(Failure::Invalid);
        }
        if let Some(old) = self.get(update.address) {
            if update.version == old.version && update != *old {
                return Err(Failure::Conflict);
            }
            if update.version <= old.version {
                return Ok(false);
            }
        }
        self.0.insert(update.address, update);
        Ok(true)
    }

    /// Build once per unlock, then filter in memory. Never opens another field.
    pub fn names(&self, key: &Unlocked) -> Result<Vec<(Id, Zeroizing<String>)>, Failure> {
        let mut names = Vec::new();
        for (&Address(id, field), update) in &self.0 {
            if field != Field::Name {
                continue;
            }
            if let Some(bytes) = key.read(update)? {
                let text = std::str::from_utf8(&bytes).map_err(|_| Failure::Invalid)?;
                names.push((id, Zeroizing::new(text.to_owned())));
            }
        }
        Ok(names)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_edits_deletion_and_title_only_search() {
        let key = Unlocked::derive(b"synthetic test only", [8; 16]).unwrap();
        let name = Address([1; 16], Field::Name);
        let notes = Address(name.0, Field::Notes);
        let a = key.edit(None, name, [2; 16], Some(b"old")).unwrap();
        let b = key.edit(None, name, [3; 16], Some(b"new")).unwrap();
        let mut left = Replica::default();
        let mut right = Replica::default();
        for u in [a.clone(), b.clone()] {
            left.stage(u).unwrap();
        }
        for u in [b.clone(), a] {
            right.stage(u).unwrap();
        }
        assert!(left.get(name) == right.get(name));
        let mut bad = key.edit(None, notes, [2; 16], Some(b"sensitive")).unwrap();
        bad.ciphertext[50] ^= 1;
        left.stage(bad).unwrap();
        assert_eq!(
            key.read(left.get(notes).unwrap()),
            Err(Failure::Authentication)
        );
        assert_eq!(left.names(&key).unwrap()[0].1.as_str(), "new");
        let deleted = key.edit(Some(&b), name, [2; 16], None).unwrap();
        left.stage(deleted).unwrap();
        assert!(!left.stage(b.clone()).unwrap());
        assert!(left.names(&key).unwrap().is_empty());
        let mut forged = b;
        forged.address = notes;
        assert_eq!(key.read(&forged), Err(Failure::Authentication));
    }
}
