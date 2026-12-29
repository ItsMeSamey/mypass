//! Private typed Card/Identity projections shared by mobile and the trusted
//! desktop local actor. This module does not admit reads or publish mutations;
//! each transport must authenticate the exact current head/storage and own receipt.
//! Typed edit materialization uses only the already-admitted prior live item.
use crate::{Error,Item,Result};
use serde::{Deserialize,Serialize};
use zeroize::{Zeroize,ZeroizeOnDrop,Zeroizing};

#[derive(Clone, Copy, Deserialize, Serialize, Zeroize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Kind { Card, Identity }

impl Kind {
    pub(crate) fn matches(self, item: &Item) -> bool {
        matches!((self,item), (Self::Card,Item::Card{..}) | (Self::Identity,Item::Identity{..}))
    }
    // Existing native preview kind numbers; no new generic item type.
    pub(crate) fn local_byte(value:u8)->Result<Self> {
        match value {3=>Ok(Self::Card),4=>Ok(Self::Identity),_=>Err(Error::Invalid)}
    }
}

#[derive(Clone, Copy, Deserialize, Serialize, Zeroize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Field { Holder, Number, Expiry, Cvv, Name, Email, Phone, Address }

impl Field {
    pub(crate) fn local_byte(kind:Kind,value:u8)->Result<Self> {
        match (kind,value) {
            (Kind::Card,1)=>Ok(Self::Holder), (Kind::Card,2)=>Ok(Self::Number),
            (Kind::Card,3)=>Ok(Self::Expiry), (Kind::Card,4)=>Ok(Self::Cvv),
            (Kind::Identity,5)=>Ok(Self::Name), (Kind::Identity,6)=>Ok(Self::Email),
            (Kind::Identity,7)=>Ok(Self::Phone), (Kind::Identity,8)=>Ok(Self::Address),
            _=>Err(Error::Invalid),
        }
    }
}

// Wipe completed individual fields even if deserializing a later field fails.
// The surrounding request and original input byte buffer are also zeroized.
#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(transparent)]
pub(crate) struct Text(String);

impl Text {
    fn take(&mut self) -> String { std::mem::take(&mut self.0) }
}

#[derive(Deserialize, Zeroize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum SecretEdit {
    Keep,
    Set { value: Text },
    Clear,
}

impl SecretEdit {
    fn resolve(&mut self, prior: Option<&str>, allow_clear: bool) -> Result<String> {
        match self {
            Self::Keep => prior.map(str::to_owned).ok_or(Error::Invalid),
            Self::Set { value } if !value.0.is_empty() => Ok(value.take()),
            Self::Clear if allow_clear => Ok(String::new()),
            _ => Err(Error::Invalid),
        }
    }
}

#[derive(Deserialize, Zeroize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Edit {
    Card {
        title: Text, holder: Text, number: SecretEdit,
        expiry_month: u8, expiry_year: u16, cvv: SecretEdit,
    },
    Identity {
        title: Text, name: Text, email: Text, phone: Text, address: Text,
    },
}

impl Edit {
    pub(crate) fn kind(&self) -> Kind {
        match self { Self::Card{..} => Kind::Card, Self::Identity{..} => Kind::Identity }
    }
    pub(crate) fn materialize(&mut self, prior: Option<&Item>) -> Result<Item> {
        if prior.is_some_and(|p| !self.kind().matches(p)) { return Err(Error::Invalid); }
        let item = match self {
            Self::Card{title,holder,number,expiry_month,expiry_year,cvv} => {
                let (old_number,old_cvv) = match prior {
                    Some(Item::Card{number,cvv,..}) => (Some(number.as_str()),Some(cvv.as_str())),
                    None => (None,None),
                    _ => return Err(Error::Invalid),
                };
                // If the second sensitive field is invalid, wipe the first
                // temporary before returning. Neither field becomes a mutation.
                let mut number = Zeroizing::new(number.resolve(old_number,false)?);
                let mut cvv = Zeroizing::new(cvv.resolve(old_cvv,true)?);
                Item::Card {
                    title:title.take(),holder:holder.take(),number:std::mem::take(&mut *number),
                    expiry_month:*expiry_month,expiry_year:*expiry_year,cvv:std::mem::take(&mut *cvv),
                }
            }
            Self::Identity{title,name,email,phone,address} => Item::Identity {
                title:title.take(),name:name.take(),email:email.take(),
                phone:phone.take(),address:address.take(),
            },
        };
        item.validate()?;
        Ok(item)
    }
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum EditFields<'a> {
    Card {
        title: &'a str, holder: &'a str, expiry_month: u8, expiry_year: u16,
        last_four: &'a str, has_cvv: bool,
    },
    Identity {
        title: &'a str, name: &'a str, email: &'a str, phone: &'a str, address: &'a str,
    },
}

impl<'a> EditFields<'a> {
    pub(crate) fn from_item(item: &'a Item) -> Result<Self> {
        Ok(match item {
        Item::Card{title,holder,number,expiry_month,expiry_year,cvv} => EditFields::Card{
            title,holder,expiry_month:*expiry_month,expiry_year:*expiry_year,
            last_four:number.get(number.len().checked_sub(4).ok_or(Error::Invalid)?..).ok_or(Error::Invalid)?,
            has_cvv:!cvv.is_empty(),
        },
        Item::Identity{title,name,email,phone,address} => EditFields::Identity{title,name,email,phone,address},
        _ => return Err(Error::Invalid),
        })
    }
}

#[derive(Serialize)]
pub(crate) struct FieldValue<'a> { field: Field, value: &'a str }

pub(crate) fn with_field<T>(item: &Item,field: Field,reply:impl FnOnce(FieldValue<'_>)->Result<T>) -> Result<T> {
    let value: &str = match (item,field) {
        (Item::Card{holder,..},Field::Holder) => holder,
        (Item::Card{number,..},Field::Number) => number,
        (Item::Card{expiry_month,expiry_year,..},Field::Expiry) => {
            let display=Zeroizing::new(format!("{:02}/{}",expiry_month,expiry_year));
            return reply(FieldValue{field,value:&display});
        }
        (Item::Card{cvv,..},Field::Cvv) => cvv,
        (Item::Identity{name,..},Field::Name) => name,
        (Item::Identity{email,..},Field::Email) => email,
        (Item::Identity{phone,..},Field::Phone) => phone,
        (Item::Identity{address,..},Field::Address) => address,
        _ => return Err(Error::Invalid),
    };
    // Both transports serialize the exact selected field, never a generic record.
    reply(FieldValue{field,value})
}
