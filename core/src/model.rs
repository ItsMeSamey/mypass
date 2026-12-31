//! V1 record schema. The enclosing encrypted document carries the version.
use crate::{Error, Result, portable_import::PortableEntry};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

// Declare the schema once. Only the private Serde adapter can serialize an Item.
// Externally tagged variants avoid buffering an untyped object before dispatch.
macro_rules! item_schema {
    (Login { $($(#[$attr:meta])* $field:ident : $ty:ty),+ $(,)? }, $($variants:tt)*) => {
        /// Local sensitive data. Borrow fields when matching, as Drop wipes strings.
        /// Login origins are descriptive text, never authorization to autofill.
        #[derive(Clone, PartialEq, Zeroize, ZeroizeOnDrop)]
        pub enum Item { Login { $($field: $ty),+ }, $($variants)* }

        #[derive(Serialize, Deserialize)]
        #[serde(remote = "Item", deny_unknown_fields, rename_all = "snake_case")]
        pub(crate) enum WireItem { Login { $($(#[$attr])* $field: $ty),+ }, $($variants)* }
    };
}

item_schema! {
    Login {
        title: String, origin: String, username: String, password: String,
        #[serde(default, skip_serializing_if="Option::is_none")]
        notes: Option<String>,
        #[serde(default, skip_serializing_if="Option::is_none")]
        totp: Option<String>,
    },
    SecureNote { title: String, body: String },
    Archive { parent: [u8; 16], archived: bool, sequence: u64 },
    Attachment { parent: [u8; 16], name: String, content: String },
    /// Unpadded uppercase RFC 4648 Base32. Only dedicated code operations disclose digits.
    Totp {
        title: String, issuer: String, account: String, secret_base32: String,
        algorithm: String, digits: u8, period: u32,
    },
    Card {
        title: String, holder: String, number: String,
        expiry_month: u8, expiry_year: u16, cvv: String,
    },
    Identity { title: String, name: String, email: String, phone: String, address: String },
    /// Rich imported records, private encrypted storage only.
    Portable { entry: PortableEntry },
    /// Reserved opaque provider reference. Currently rejected.
    Passkey { reference: String },
    /// Reserved opaque provider reference. Currently rejected.
    Ssh { reference: String },
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub(crate) struct Record {
    pub id: [u8; 16],
    // Require an explicit null or timestamp. Missing must never imply active.
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub deleted: Option<u64>,
    #[serde(with = "WireItem")]
    pub item: Item,
}

fn label(value: &str) -> bool {
    value.len() <= 512 && !value.trim().is_empty()
}

pub(crate) fn base32(value: &str) -> bool {
    // 10..=128 decoded bytes. Reject nonzero unused bits in the final symbol.
    if !(16..=205).contains(&value.len()) {
        return false;
    }
    let mut last = 0;
    for byte in value.bytes() {
        last = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'2'..=b'7' => byte - b'2' + 26,
            _ => return false,
        };
    }
    let unused = (value.len() * 5) % 8;
    unused < 5 && (last & ((1 << unused) - 1)) == 0
}

impl Item {
    pub(crate) fn hidden(&self) -> bool {
        matches!(self,Self::Attachment{..}|Self::Archive{..})
    }

    pub(crate) fn validate(&self) -> Result<()> {
        let valid = match self {
            Self::Login { title, origin, username, password, notes, totp } => {
                if let Some(key) = totp.as_deref().filter(|s| !s.is_empty()) {
                    if key.len() > 8192 {return Err(Error::TooLarge);}
                    crate::portable_local::setup(key).map_err(|_| Error::Invalid)?;
                }
                label(title)
                    && notes.as_ref().is_none_or(|n| n.len() <= 65_536)
                    && origin.len() <= 2048
                    && username.len() <= 1024
                    && !password.is_empty()
                    && password.len() <= 4096
            }
            Self::SecureNote { title, body } => label(title) && body.len() <= 65_536,
            Self::Totp { title, issuer, account, secret_base32, algorithm, digits, period } => {
                label(title)
                    && issuer.len() <= 512
                    && label(account)
                    && base32(secret_base32)
                    && matches!(algorithm.as_str(), "SHA1" | "SHA256" | "SHA512")
                    && matches!(digits, 6 | 8)
                    && (1..=300).contains(period)
            }
            Self::Card { title, holder, number, expiry_month, expiry_year, cvv } => {
                label(title)
                    && holder.len() <= 512
                    && (8..=19).contains(&number.len())
                    && number.bytes().all(|b| b.is_ascii_digit())
                    && (1..=12).contains(expiry_month)
                    && (1000..=9999).contains(expiry_year)
                    && matches!(cvv.len(), 0 | 3 | 4)
                    && cvv.bytes().all(|b| b.is_ascii_digit())
            }
            Self::Identity { title, name, email, phone, address } => {
                label(title)
                    && name.len() <= 512
                    && email.len() <= 512
                    && phone.len() <= 128
                    && address.len() <= 4096
            }
            Self::Archive { parent, sequence, .. } => *parent != [0;16] && *sequence > 0,
            Self::Attachment { parent, name, content } => return crate::attachments::validate(*parent,name,content),
            Self::Portable { entry } => return entry.validate(),
            Self::Passkey { .. } | Self::Ssh { .. } => return Err(Error::Unavailable),
        };
        if valid { Ok(()) } else { Err(Error::Invalid) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_wire_record() {
        let record = Record {
            id: [7; 16],
            deleted: Some(123),
            item: Item::SecureNote { title: "test".into(), body: "synthetic".into() },
        };
        let wire = serde_json::to_vec(&record).unwrap();
        let copy: Record = serde_json::from_slice(&wire).unwrap();
        assert_eq!(copy.id, record.id);
        assert_eq!(copy.deleted, record.deleted);
        assert!(matches!(&copy.item, Item::SecureNote { title, body }
            if title == "test" && body == "synthetic"));
        let mut value = serde_json::to_value(&record).unwrap();
        value["item"]["secure_note"]["extra"] = true.into();
        assert!(serde_json::from_value::<Record>(value).is_err());
        let mut value = serde_json::to_value(&record).unwrap();
        value["extra"] = true.into();
        assert!(serde_json::from_value::<Record>(value).is_err());
        let mut value = serde_json::to_value(&record).unwrap();
        value.as_object_mut().unwrap().remove("deleted");
        assert!(serde_json::from_value::<Record>(value).is_err());
    }

    #[test]
    fn supported_fields_survive_round_trip() {
        let login = |name: &str| Item::Login {
            notes: None, totp: None,
            title: "example".into(),
            origin: "https://example.invalid".into(),
            username: name.into(),
            password: "synthetic".into(),
        };
        let items = [
            login("first"),
            login("second"),
            Item::Totp {
                title: "test".into(),
                issuer: "example".into(),
                account: "first".into(),
                secret_base32: "AAAAAAAAAAAAAAAA".into(),
                algorithm: "SHA256".into(),
                digits: 6,
                period: 30,
            },
            Item::Card {
                title: "test".into(),
                holder: "fixture".into(),
                number: "0000000000000000".into(),
                expiry_month: 12,
                expiry_year: 2030,
                cvv: "000".into(),
            },
            Item::Identity {
                title: "test".into(),
                name: "fixture".into(),
                email: "test@example.invalid".into(),
                phone: String::new(),
                address: String::new(),
            },
        ];
        for (id, item) in items.into_iter().enumerate() {
            assert!(item.validate().is_ok());
            let record = Record {
                id: [id as u8; 16],
                deleted: None,
                item,
            };
            let wire = serde_json::to_vec(&record).unwrap();
            let copy: Record = serde_json::from_slice(&wire).unwrap();
            assert!(copy.item.validate().is_ok());
            assert!(serde_json::to_vec(&copy).unwrap() == wire);
        }
    }

    #[test]
    fn note_limits_are_bytes() {
        let note = |title, body| Item::SecureNote { title, body };
        assert!(note("é".repeat(256), "a".repeat(65_536)).validate().is_ok());
        for invalid in [
            note("é".repeat(257), String::new()),
            note("x".into(), "a".repeat(65_537)),
            note("  ".into(), String::new()),
        ] {
            assert!(matches!(invalid.validate(), Err(Error::Invalid)));
        }
    }

    #[test]
    fn canonical_seed_and_reserved_credentials() {
        assert!(base32("AAAAAAAAAAAAAAAA"));
        assert!(base32("AAAAAAAAAAAAAAAAAE"));
        for bad in ["", "AAAAAAAAAAAAAAAAA", "AAAAAAAAAAAAAAAAAF", "AAAAAAAAAAAAAAA="] {
            assert!(!base32(bad));
        }
        for item in [
            Item::Passkey { reference: "test".into() },
            Item::Ssh { reference: "test".into() },
        ] {
            assert!(matches!(item.validate(), Err(Error::Unavailable)));
        }
    }

    #[test]
    fn explicit_wipe_clears_payload() {
        let mut note = Item::SecureNote { title: "fixture".into(), body: "synthetic".into() };
        note.zeroize();
        assert!(matches!(&note, Item::SecureNote { title, body } if title.is_empty() && body.is_empty()));
    }
}
