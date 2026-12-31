//! Private import preparation only. Neither provider credentials nor source items
//! are modified; a caller must use an authenticated, generation-fenced atomic
//! destination transaction. Never serialize this plan through the generic item API.
use data_encoding::{BASE64URL_NOPAD, HEXLOWER_PERMISSIVE};
use p256::{pkcs8::DecodePrivateKey, SecretKey};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use std::collections::{BTreeMap,BTreeSet};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const MAX_INPUT: usize = 32 * 1024 * 1024;
const MAX_RECORDS: usize = 12_288;
const MAX_PASSKEYS: usize = 64;
const MAX_ITEM: usize = 512 * 1024;

/// Sanitized report, suitable for UI messages; never includes source data.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Issue {
    MalformedOrUnknown, UnsupportedRecord, Organization, Attachment, Reprompt,
    UnsupportedPasskey, DuplicateItem, DuplicatePasskey, MissingFolder, Bounds,
}
#[derive(Default, Debug)]
pub struct Report {
    pub records: usize,
    pub accepted: usize,
    pub passkeys: usize,
    pub rejected: Vec<(usize, Issue)>,
    pub passkey_errors: BTreeMap<usize,&'static str>,
    pub default_uri_count:usize,
}
#[derive(Clone, PartialEq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct PortableEntry {
    pub source_account: [u8; 32],
    /// Original null URI match remains null. Explicit source account default
    /// is recorded separately, never inferred from destination preferences.
    #[serde(default)]
    pub source_default_match: Option<u8>,
    pub id: [u8; 16],
    pub folder_id: Option<String>,
    pub folder_name: Option<String>,
    pub title: String,
    pub notes: Option<String>,
    pub favorite: bool,
    pub reprompt: bool,
    pub created: Option<String>,
    pub modified: Option<String>,
    pub deleted: Option<String>,
    pub archived: Option<String>,
    pub fields: Vec<Field>,
    pub password_history: Vec<PreviousPassword>,
    pub login: Option<PortableLogin>,
    pub supplement: Option<PortableSupplement>,
}
#[derive(Clone, PartialEq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Field {
    pub name: Option<String>,
    pub value: Option<String>,
    #[serde(rename = "type")]
    pub kind: u8,
    pub linked_id: Option<u32>,
}
#[derive(Clone, PartialEq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PreviousPassword {
    pub password: String,
    pub last_used_date: Option<String>,
}
#[derive(Clone, PartialEq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct Uri {
    pub uri: Option<String>,
    #[serde(rename = "match")]
    pub match_mode: Option<u8>,
}
#[derive(Clone, PartialEq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct PortableLogin {
    pub username: Option<String>,
    pub password: Option<String>,
    pub totp: Option<String>,
    pub urls: Vec<Uri>,
    pub password_revision_date: Option<String>,
    pub http_authentication_enabled: Option<bool>,
    pub passkeys: Vec<PortablePasskey>,
}
// Preserve all official cipher data fields exactly; do not coerce rich card,
// identity or document records into the narrower legacy local item variants.
macro_rules! optional_fields {
    ($name:ident { $($f:ident),* $(,)? }) => {
        #[derive(Clone, PartialEq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
        #[serde(deny_unknown_fields, rename_all="camelCase")]
        pub struct $name { $(pub $f: Option<String>,)* }
    }
}
optional_fields!(PortableCard {cardholder_name,brand,number,exp_month,exp_year,code});
optional_fields!(PortableIdentity {title,first_name,middle_name,last_name,address1,address2,address3,
    city,state,postal_code,country,company,email,phone,ssn,username,passport_number,license_number});
optional_fields!(PortableBank {bank_name,name_on_account,account_type,account_number,routing_number,
    branch_number,pin,swift_code,iban,bank_contact_phone});
optional_fields!(PortableDriverLicense {first_name,middle_name,last_name,date_of_birth,license_number,
    issuing_country,issuing_state,issue_date,expiration_date,issuing_authority,license_class});
optional_fields!(PortablePassport {surname,given_name,date_of_birth,sex,birth_place,nationality,
    issuing_country,passport_number,passport_type,national_identification_number,issuing_authority,
    issue_date,expiration_date});
#[derive(Clone, PartialEq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields, rename_all="camelCase")]
pub struct PortableSshKey {
    pub private_key: String, pub public_key: String, pub key_fingerprint: String,
}
#[derive(Clone, PartialEq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields, rename_all="snake_case")]
pub enum PortableSupplement {
    Card(PortableCard), Identity(PortableIdentity), Ssh(PortableSshKey),
    Bank(PortableBank), DriverLicense(PortableDriverLicense), Passport(PortablePassport),
}

#[derive(Clone, PartialEq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct PortablePasskey {
    pub credential_id: Vec<u8>,
    pub rp_id: String,
    pub rp_name: Option<String>,
    pub username: Option<String>,
    pub display_name: Option<String>,
    pub user_handle: Vec<u8>,
    /// Original validated ES256 PKCS#8 DER; never returned by generic reads.
    pub private_key_pkcs8: Vec<u8>,
    pub created: Option<String>,
    // Omit for previously imported discoverable keys so their encoding remains stable.
    #[serde(default,skip_serializing_if="std::ops::Not::not")]
    pub requires_credential_id: bool,
}
impl PortableEntry {
    pub(crate) fn deleted_at(&self) -> crate::Result<Option<u64>> {
        self.deleted.as_deref().map(|s| {
            let time = time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339)
                .map_err(|_| crate::Error::Invalid)?;
            u64::try_from(time.unix_timestamp()).map_err(|_| crate::Error::Invalid)
        }).transpose()
    }
    pub(crate) fn validate(&self) -> crate::Result<()> {
        use crate::Error;
        if self.source_account == [0;32] || self.id == [0;16] ||
           self.title.trim().is_empty() || self.title.len() > 512 ||
           self.notes.as_ref().is_some_and(|s| s.len() > 65_536) ||
           self.fields.len() > 1024 || self.password_history.len() > 1024 ||
           self.fields.iter().any(|f| f.kind > 3 ||
               f.name.as_ref().is_some_and(|s| s.len() > 4096) ||
               f.value.as_ref().is_some_and(|s| s.len() > 65_536)) {
            return Err(Error::Invalid)
        }
        self.deleted_at()?;
        if self.source_default_match.is_some_and(|m|m>5){return Err(Error::Invalid);}
        if self.login.is_some() && self.supplement.is_some() { return Err(Error::Invalid); }
        if let Some(PortableSupplement::Ssh(key))=&self.supplement {
            if key.private_key.trim().is_empty() || key.private_key.len()>65_536 ||
               key.public_key.len()>16_384 || key.key_fingerprint.len()>1024 { return Err(Error::Invalid); }
        }
        if let Some(l) = &self.login {
            if l.urls.len() > 1024 || l.passkeys.len() > MAX_PASSKEYS ||
                l.urls.iter().any(|u| u.match_mode.is_some_and(|m| m > 5) ||
                    u.uri.as_ref().is_some_and(|s| s.len() > 8192)) { return Err(Error::Invalid) }
            let mut ids = BTreeSet::new();
            for key in &l.passkeys {
                if !key.valid() || !ids.insert((&key.rp_id, &key.credential_id)) { return Err(Error::Invalid) }
            }
        }
        crate::history::serialized_size(self).and_then(|n| if n <= MAX_ITEM { Ok(()) } else { Err(Error::TooLarge) })
    }
}
impl PortablePasskey {
    fn valid(&self) -> bool {
        !self.credential_id.is_empty() && self.credential_id.len() <= 1023 &&
        (self.requires_credential_id || !self.user_handle.is_empty()) && self.user_handle.len() <= 64 && scope(&self.rp_id) &&
        self.private_key_pkcs8.len() <= 4096 && SecretKey::from_pkcs8_der(&self.private_key_pkcs8).is_ok()
    }
    // Only the native, verified-RP, unlocked ceremony may call this on an
    // exact current live unconflicted record. No private-key export or free-form sign.
    #[cfg(test)]
    pub(crate) fn assertion(&self,rp:&str,id:&[u8],hash:&[u8;32])->crate::Result<([u8;37],Vec<u8>)>{
        self.assertion_for_source(&[0;32],rp,id,hash)
    }
    pub(crate) fn assertion_for_source(&self, source:&[u8;32],rp: &str, credential_id: &[u8], verified_client_data_hash: &[u8;32])
        -> crate::Result<([u8;37], Vec<u8>)> {
        use p256::ecdsa::{signature::Signer, Signature, SigningKey};
        use sha2::{Digest, Sha256};
        if rp != self.rp_id || credential_id != self.credential_id || !self.valid() {
            return Err(crate::Error::Authentication)
        }
        let sk = SecretKey::from_pkcs8_der(&self.private_key_pkcs8).map_err(|_| crate::Error::Authentication)?;
        let key = SigningKey::from(sk);
        let mut auth = [0u8;37];
        auth[..32].copy_from_slice(&Sha256::digest(rp.as_bytes()));
        // A fresh vault key is backup eligible. Local persistence alone
        // provides no evidence of a second copy. Keep imported flags intact.
        auth[32] = if *source == crate::portable_ceremony::vault_source() { 0x0d } else { 0x1d };
        let mut input = [0u8;69];
        input[..37].copy_from_slice(&auth);
        input[37..].copy_from_slice(verified_client_data_hash);
        let signature: Signature = key.sign(&input);
        Ok((auth,signature.to_der().as_bytes().to_vec()))
    }
}

pub struct Plan {
    pub entries: Vec<PortableEntry>,
    pub report: Report,
}
impl Plan {
    /// Commit callers must not silently proceed with an incomplete import.
    pub fn complete(&self) -> bool { self.report.rejected.is_empty() }
    pub fn ready_to_commit(&self)->bool {
        self.complete()&&self.entries.iter().all(|entry|entry.source_default_match.is_some()||
            !entry.login.as_ref().is_some_and(|l|l.urls.iter().any(|u|u.uri.is_some()&&u.match_mode.is_none())))
    }
    pub fn set_source_default(&mut self,mode:u8)->Result<(),Issue>{
        if mode>5{return Err(Issue::MalformedOrUnknown);}
        if self.entries.iter().any(|entry|entry.source_default_match.is_some_and(|previous|previous!=mode)){
            return Err(Issue::MalformedOrUnknown);
        }
        for entry in &mut self.entries{
            if entry.login.as_ref().is_some_and(|l|l.urls.iter().any(|u|u.uri.is_some()&&u.match_mode.is_none())){
                entry.source_default_match=Some(mode);
            }
        }
        Ok(())
    }
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct CliPasskey {
    credential_id: String,
    key_type: String,
    key_algorithm: String,
    key_curve: String,
    key_value: String,
    rp_id: String,
    rp_name: Option<String>,
    user_name: Option<String>,
    user_display_name: Option<String>,
    user_handle: Option<String>,
    counter: String,
    discoverable: String,
    creation_date: Option<String>,
}
#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct CliLogin {
    username: Option<String>,
    password: Option<String>,
    totp: Option<String>,
    #[serde(default, deserialize_with = "null_vec")]
    uris: Vec<Uri>,
    #[serde(default, deserialize_with = "null_vec")]
    fido2_credentials: Vec<CliPasskey>,
    password_revision_date: Option<String>,
    http_authentication_enabled: Option<bool>,
}
fn null_vec<'de, D, T>(d: D) -> Result<Vec<T>, D::Error>
where D: serde::Deserializer<'de>, T: Deserialize<'de> {
    Option::<Vec<T>>::deserialize(d).map(Option::unwrap_or_default)
}

// Own decrypted text in a wiping wrapper even if a later record field fails.
struct SecretText(Zeroizing<String>);
impl<'de> Deserialize<'de> for SecretText {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d).map(|s| Self(Zeroizing::new(s)))
    }
}
impl std::ops::Deref for SecretText {
    type Target = str;
    fn deref(&self) -> &str { self.0.as_str() }
}

// Keep unsupported sensitive subdocuments borrowed from the caller's wipeable
// input; no dynamically typed JSON tree, never echo a Serde error with secret data.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct CliEntry<'a> {
    id: SecretText,
    object: Option<String>,
    #[serde(rename = "type")]
    kind: u8,
    folder_id: Option<SecretText>,
    organization_id: Option<SecretText>,
    #[serde(default, deserialize_with = "null_vec")]
    collection_ids: Vec<SecretText>,
    name: SecretText,
    notes: Option<SecretText>,
    favorite: bool,
    reprompt: Option<u8>,
    creation_date: Option<SecretText>,
    revision_date: Option<SecretText>,
    deleted_date: Option<SecretText>,
    archived_date: Option<SecretText>,
    #[serde(default, deserialize_with = "null_vec")]
    fields: Vec<Field>,
    #[serde(default, deserialize_with = "null_vec")]
    password_history: Vec<PreviousPassword>,
    login: Option<CliLogin>,
    #[serde(borrow)]
    secure_note: Option<&'a RawValue>,
    card: Option<PortableCard>,
    identity: Option<PortableIdentity>,
    ssh_key: Option<PortableSshKey>,
    bank_account: Option<PortableBank>,
    drivers_license: Option<PortableDriverLicense>,
    passport: Option<PortablePassport>,
    #[serde(borrow)]
    data: Option<&'a RawValue>,
    #[serde(default, borrow, deserialize_with = "null_vec")]
    attachments: Vec<&'a RawValue>,
}

fn uuid(s: &str) -> Option<[u8; 16]> {
    if s.len() != 36 || !s.is_ascii() ||
       ![8,13,18,23].iter().all(|i| s.as_bytes()[*i] == b'-') { return None }
    let raw: String = s.chars().filter(|c| *c != '-').collect();
    HEXLOWER_PERMISSIVE.decode(raw.as_bytes()).ok()?.try_into().ok()
}
fn decode(s: &str, max: usize) -> Option<Zeroizing<Vec<u8>>> {
    if s.len() > max.saturating_mul(2) { return None }
    let encoding=if s.ends_with('='){data_encoding::BASE64URL}else{BASE64URL_NOPAD};
    let value = Zeroizing::new(encoding.decode(s.as_bytes()).ok()?);
    if value.is_empty() || value.len() > max { return None }
    Some(value)
}
fn scope(rp: &str) -> bool {
    !rp.is_empty() && rp.len() <= 253 && rp.is_ascii() &&
        rp.split('.').all(|label| !label.is_empty() && label.len() <= 63 &&
            !label.starts_with('-') && !label.ends_with('-') &&
            label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}
fn passkey(src: &CliPasskey) -> Result<PortablePasskey, &'static str> {
    if src.key_type != "public-key" {return Err("credential type");}
    if src.key_algorithm != "ECDSA" {return Err("algorithm is not ECDSA");}
    if src.key_curve != "P-256" {return Err("curve is not P-256");}
    if !scope(&src.rp_id) {return Err("relying party format");}
    let cid = if let Some(b64) = src.credential_id.strip_prefix("b64.") {
        decode(b64, 1023).ok_or("credential ID encoding")?
    } else {
        Zeroizing::new(uuid(&src.credential_id).ok_or("credential ID format")?.to_vec())
    };
    let der = decode(&src.key_value, 4096).ok_or("key encoding")?;
    SecretKey::from_pkcs8_der(&der).map_err(|_| "key format is not P-256 PKCS#8")?;
    if src.counter != "0" {return Err("nonzero or missing signature counter");}
    let requires_credential_id=match src.discoverable.as_str(){
        "true"=>false,"false"=>true,_=>return Err("invalid discoverability flag")
    };
    let handle=match src.user_handle.as_deref(){
        None|Some("") if requires_credential_id=>Zeroizing::new(Vec::new()),
        Some(value)=>decode(value,64).ok_or("user handle encoding or length")?,
        None=>return Err("missing user handle"),
    };
    Ok(PortablePasskey {
        requires_credential_id, credential_id: cid.to_vec(), rp_id: src.rp_id.clone(),
        rp_name: src.rp_name.clone(), username: src.user_name.clone(),
        display_name: src.user_display_name.clone(), user_handle: handle.to_vec(),
        private_key_pkcs8: der.to_vec(), created: src.creation_date.clone(),
    })
}
fn unwrapped(v: Option<SecretText>) -> Option<String> { v.map(|x| x.to_string()) }

fn entry(mut src: CliEntry<'_>, source_account: [u8;32], key_error: &mut Option<&'static str>) -> Result<PortableEntry, Issue> {
    if src.object.as_deref().is_some_and(|x| x != "item") { return Err(Issue::MalformedOrUnknown) }
    if src.organization_id.is_some() || !src.collection_ids.is_empty() { return Err(Issue::Organization) }
    if !src.attachments.is_empty() { return Err(Issue::Attachment) }
    if src.reprompt.unwrap_or(0) > 1 { return Err(Issue::Reprompt) }
    if src.data.is_some() { return Err(Issue::UnsupportedRecord) }
    let payload_count=[src.login.is_some(),src.secure_note.is_some(),src.card.is_some(),
        src.identity.is_some(),src.ssh_key.is_some(),src.bank_account.is_some(),
        src.drivers_license.is_some(),src.passport.is_some()].into_iter().filter(|x|*x).count();
    if payload_count != 1 { return Err(Issue::MalformedOrUnknown); }
    let supplement=match src.kind {
        1|2=>None,
        3=>Some(PortableSupplement::Card(src.card.take().ok_or(Issue::MalformedOrUnknown)?)),
        4=>Some(PortableSupplement::Identity(src.identity.take().ok_or(Issue::MalformedOrUnknown)?)),
        5=>Some(PortableSupplement::Ssh(src.ssh_key.take().ok_or(Issue::MalformedOrUnknown)?)),
        6=>Some(PortableSupplement::Bank(src.bank_account.take().ok_or(Issue::MalformedOrUnknown)?)),
        7=>Some(PortableSupplement::DriverLicense(src.drivers_license.take().ok_or(Issue::MalformedOrUnknown)?)),
        8=>Some(PortableSupplement::Passport(src.passport.take().ok_or(Issue::MalformedOrUnknown)?)),
        _=>return Err(Issue::UnsupportedRecord),
    };
    if src.fields.iter().any(|f| f.kind > 3) { return Err(Issue::UnsupportedRecord) }
    let login = match src.kind {
        1 if src.secure_note.is_none() => {
            let mut l = src.login.take().ok_or(Issue::MalformedOrUnknown)?;
            if l.fido2_credentials.len() > MAX_PASSKEYS ||
                l.uris.iter().any(|u| u.match_mode.is_some_and(|m| m > 5)) {
                return Err(Issue::Bounds)
            }
            let passkeys: Result<Vec<_>, _> = l.fido2_credentials.iter().map(|k|
                passkey(k).map_err(|reason|{*key_error=Some(reason);Issue::UnsupportedPasskey})).collect();
            Some(PortableLogin {
                username: l.username.take(), password: l.password.take(), totp: l.totp.take(),
                urls: std::mem::take(&mut l.uris), passkeys: passkeys?,
                password_revision_date: l.password_revision_date.take(),
                http_authentication_enabled: l.http_authentication_enabled,
            })
        }
        2 if src.login.is_none() => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Note { #[serde(rename = "type")] kind: u8 }
            let n: Note = serde_json::from_str(src.secure_note.ok_or(Issue::MalformedOrUnknown)?.get())
                .map_err(|_| Issue::MalformedOrUnknown)?;
            if n.kind != 0 { return Err(Issue::UnsupportedRecord) }
            None
        }
        3..=8 if supplement.is_some()=>None,
        _ => return Err(Issue::UnsupportedRecord)
    };
    let id = uuid(&src.id).ok_or(Issue::MalformedOrUnknown)?;
    if src.name.trim().is_empty() || src.name.len() > 512 { return Err(Issue::Bounds) }
    Ok(PortableEntry {
        source_account, source_default_match:None, id, title: src.name.to_string(), notes: unwrapped(src.notes),
        folder_id: unwrapped(src.folder_id), folder_name: None, favorite: src.favorite,
        reprompt: src.reprompt.unwrap_or(0)==1,
        created: unwrapped(src.creation_date), modified: unwrapped(src.revision_date),
        deleted: unwrapped(src.deleted_date), archived: unwrapped(src.archived_date),
        fields: src.fields, password_history: src.password_history, login, supplement,
    })
}

/// Official authenticated CLI list/get item array, NOT a Bitwarden export file.
/// Caller keeps stdout in a bounded Zeroizing buffer; it must never log output or
/// use a command-line session token. Pure preparation, no writes or network.
pub fn prepare_cli(input: &[u8], source_account: [u8;32]) -> Result<Plan, Issue> {
    if source_account == [0;32] { return Err(Issue::MalformedOrUnknown) }
    if input.len() > MAX_INPUT { return Err(Issue::Bounds) }
    let rows: Vec<&RawValue> = serde_json::from_slice(input).map_err(|_| Issue::MalformedOrUnknown)?;
    prepare_rows(rows,source_account)
}

/// Official CLI partitions [normal,trash,archived,archived+trash]. If archiving
/// is unavailable the current CLI silently returns the normal partition again.
/// Accept that fallback only for byte-identical same-state duplicate records,
/// and refuse a torn/conflicting snapshot rather than hiding a source item.
pub(crate) fn prepare_cli_partitions<'a>(input: [&'a [u8];4], source_account: [u8;32]) -> Result<Plan,Issue> {
    if source_account == [0;32] { return Err(Issue::MalformedOrUnknown); }
    let total=input.iter().try_fold(0usize,|n,b|n.checked_add(b.len())).ok_or(Issue::Bounds)?;
    if total > MAX_INPUT*2 || input.iter().any(|b|b.len()>MAX_INPUT) { return Err(Issue::Bounds); }
    #[derive(Deserialize)]
    #[serde(rename_all="camelCase")]
    struct State { id: SecretText, deleted_date: Option<SecretText>, archived_date: Option<SecretText> }
    let mut rows=Vec::new();
    let mut seen:BTreeMap<[u8;16],(usize,&RawValue)>=BTreeMap::new();
    for (partition,data) in input.into_iter().enumerate() {
        let list:Vec<&RawValue>=serde_json::from_slice(data).map_err(|_|Issue::MalformedOrUnknown)?;
        if list.len()>MAX_RECORDS { return Err(Issue::Bounds); }
        for row in list {
            let state:State=serde_json::from_str(row.get()).map_err(|_|Issue::MalformedOrUnknown)?;
            let id=uuid(&state.id).ok_or(Issue::MalformedOrUnknown)?;
            if state.deleted_date.is_some()!=(partition%2==1) { return Err(Issue::MalformedOrUnknown); }
            let archived=state.archived_date.is_some();
            if archived!=(partition>=2) {
                if partition>=2 && !archived && seen.get(&id).is_some_and(|(first,old)|
                    *first==partition-2 && old.get()==row.get()) {
                    continue;
                }
                return Err(Issue::DuplicateItem);
            }
            if seen.insert(id,(partition,row)).is_some() { return Err(Issue::DuplicateItem); }
            rows.push(row);
            if rows.len()>MAX_RECORDS { return Err(Issue::Bounds); }
        }
    }
    prepare_rows(rows,source_account)
}

/// Resolve exact official source folder names, separately from item secrets.
pub(crate) fn bind_folders(plan:&mut Plan,input:&[u8]) -> Result<(),Issue> {
    if input.len()>MAX_INPUT { return Err(Issue::Bounds); }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Folder { object:Option<String>,id:Option<SecretText>,name:SecretText }
    let source:Vec<Folder>=serde_json::from_slice(input).map_err(|_|Issue::MalformedOrUnknown)?;
    if source.len()>MAX_RECORDS { return Err(Issue::Bounds); }
    let mut names=BTreeMap::new();
    for folder in source {
        if folder.object.as_deref().is_some_and(|x|!matches!(x,"folder"|"my-folder")) ||
           folder.name.len()>4096 { return Err(Issue::MalformedOrUnknown); }
        if let Some(id)=folder.id {
            let id=uuid(&id).ok_or(Issue::MalformedOrUnknown)?;
            if names.insert(id,folder.name).is_some() { return Err(Issue::DuplicateItem); }
        }
    }
    for entry in &mut plan.entries {
        if let Some(id)=entry.folder_id.as_deref() {
            let id=uuid(id).ok_or(Issue::MalformedOrUnknown)?;
            entry.folder_name=Some(names.get(&id).ok_or(Issue::MissingFolder)?.to_string());
        }
    }
    Ok(())
}

fn prepare_rows(rows: Vec<&RawValue>, source_account:[u8;32]) -> Result<Plan,Issue> {
    if rows.len() > MAX_RECORDS { return Err(Issue::Bounds) }
    let mut plan = Plan { entries: Vec::new(), report: Report { records: rows.len(), ..Default::default() } };
    let mut ids = BTreeSet::new();
    let mut key_ids = BTreeSet::new();
    for (i, row) in rows.iter().enumerate() {
        let mut key_error=None;
        let staged = (|| {
            if row.get().len() > MAX_ITEM { return Err(Issue::Bounds) }
            let src = serde_json::from_str::<CliEntry<'_>>(row.get()).map_err(|_| Issue::MalformedOrUnknown)?;
            let item = entry(src, source_account,&mut key_error)?;
            item.validate().map_err(|_| Issue::Bounds)?;
            if ids.contains(&item.id) { return Err(Issue::DuplicateItem) }
            let mut item_keys = BTreeSet::new();
            if let Some(l) = &item.login {
                for key in &l.passkeys {
                    let id = (key.rp_id.clone(), key.credential_id.clone());
                    if key_ids.contains(&id) || !item_keys.insert(id) {
                        return Err(Issue::DuplicatePasskey)
                    }
                }
            }
            ids.insert(item.id);
            key_ids.extend(item_keys);
            Ok(item)
        })();
        if let Some(reason)=key_error {plan.report.passkey_errors.insert(i,reason);}
        match staged {
            Ok(item) => {
                plan.report.passkeys += item.login.as_ref().map_or(0, |l| l.passkeys.len());
                plan.report.default_uri_count+=item.login.as_ref().map_or(0,|l|
                    l.urls.iter().filter(|u|u.uri.is_some()&&u.match_mode.is_none()).count());
                plan.entries.push(item);
            }
            Err(issue) => plan.report.rejected.push((i, issue)),
        }
    }
    plan.report.accepted = plan.entries.len();
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::pkcs8::EncodePrivateKey;
    use serde_json::{json, Value};

    // Synthetic fixture reproducing the current official CLI's typed list/get
    // response, independent of user accounts, existing vaults and browser state.
    fn synthetic() -> Value {
        let sk = SecretKey::from_slice(&[1; 32]).unwrap();
        let der = sk.to_pkcs8_der().unwrap();
        json!({
            "object":"item","id":"00112233-4455-6677-8899-aabbccddeeff","type":1,
            "folderId":"11aabbcc-4455-6677-8899-aabbccddeeff","organizationId":null,
            "collectionIds":[],"name":"fixture","notes":"two\nlines","favorite":true,
            "reprompt":0,"creationDate":"2025-01-02T03:04:05.000Z",
            "revisionDate":"2025-02-02T03:04:05.000Z","deletedDate":null,
            "archivedDate":null,
            "fields":[{"name":"fixture","value":"synthetic","type":1,"linkedId":null}],
            "passwordHistory":[{"password":"older-fixture","lastUsedDate":"2025-01-01T00:00:00Z"}],
            "login":{"username":"fake","password":"synthetic-1","totp":null,
                "uris":[{"uri":"https://one.invalid","match":0},
                        {"uri":"https://two.invalid/path","match":3}],
                "passwordRevisionDate":null,"httpAuthenticationEnabled":false,
                "fido2Credentials":[{"credentialId":"aabbccdd-1122-3344-5566-778899aabbcc",
                    "keyType":"public-key","keyAlgorithm":"ECDSA","keyCurve":"P-256",
                    "keyValue":BASE64URL_NOPAD.encode(der.as_bytes()),
                    "rpId":"fixture.invalid","rpName":"fixture","userName":"fake",
                    "userDisplayName":"fake name","userHandle":"AQID","counter":"0",
                    "discoverable":"true","creationDate":"2025-01-01T00:00:00Z"}]}})
    }
    fn plan(items: Vec<Value>) -> Plan {
        prepare_cli(&serde_json::to_vec(&items).unwrap(), [7;32]).unwrap()
    }
    #[test] fn source_default_is_explicit_and_original_null_preserved(){
        let mut item=synthetic();item["login"]["uris"][0]["match"]=json!(null);
        let mut p=plan(vec![item]);assert!(p.complete());assert!(!p.ready_to_commit());
        assert_eq!(p.report.default_uri_count,1);
        p.set_source_default(1).unwrap();assert!(p.ready_to_commit());
        assert_eq!(p.entries[0].source_default_match,Some(1));
        assert_eq!(p.entries[0].login.as_ref().unwrap().urls[0].match_mode,None);
        assert!(p.set_source_default(0).is_err());
        assert_eq!(p.entries[0].source_default_match,Some(1));
    }
    #[test] fn passkey_summary_exposes_presence_only_for_unrestricted_entries() {
        for reprompt in [0,1] {
            let mut login=synthetic();
            login["folderId"]=Value::Null;
            login["reprompt"]=json!(reprompt);
            let mut h=crate::history::History::new();
            assert_eq!(h.import_portable(&plan(vec![login])).unwrap(),1);
            let rows=crate::wire::previews_portable(&h,crate::history::View::Live,0).unwrap();
            assert_eq!(rows[8+32]&64!=0,reprompt==0);
            assert!(!rows.windows(15).any(|w|w==b"fixture.invalid"));
        }
    }
    #[test] fn exact_login_and_portable_key() {
        let original = synthetic();
        let expected = BASE64URL_NOPAD.decode(original["login"]["fido2Credentials"][0]["keyValue"].as_str().unwrap().as_bytes()).unwrap();
        let p = plan(vec![original]);
        assert!(p.complete()); assert_eq!(p.report.passkeys,1);
        let rec = &p.entries[0];
        assert_eq!(rec.notes.as_deref(),Some("two\nlines"));
        assert_eq!(rec.fields[0].value.as_deref(),Some("synthetic"));
        assert_eq!(rec.password_history[0].password,"older-fixture");
        let login = rec.login.as_ref().unwrap();
        assert_eq!(login.password.as_deref(),Some("synthetic-1"));
        assert_eq!(login.urls.len(),2); assert_eq!(login.urls[1].match_mode,Some(3));
        let key = &login.passkeys[0];
        assert_eq!(key.credential_id, [0xaa,0xbb,0xcc,0xdd,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc]);
        assert_eq!(key.user_handle,[1,2,3]); assert!(key.private_key_pkcs8 == expected);
    }
    #[test] fn padded_handle_keeps_bytes() {
        let mut item=synthetic();
        item["login"]["fido2Credentials"][0]["userHandle"]=json!("AQI=");
        let p=plan(vec![item]);
        assert_eq!(p.entries[0].login.as_ref().unwrap().passkeys[0].user_handle,[1,2]);
    }
    #[test] fn unsupported_never_degrades_login() {
        for (field, val) in [("counter",json!("1")),("keyAlgorithm",json!("ML-DSA")),
            ("keyValue",json!("AQID")),("discoverable",json!("unknown")),
            ("userHandle",json!("")),("rpId",json!("https://fixture.invalid"))] {
            let mut item = synthetic(); item["login"]["fido2Credentials"][0][field] = val;
            let p = plan(vec![item]); assert!(!p.complete()); assert!(p.entries.is_empty());
            assert_eq!(p.report.rejected,vec![(0,Issue::UnsupportedPasskey)]);assert!(p.report.passkey_errors.contains_key(&0));
        }
    }
    #[test] fn reject_unknown_org_attachment_and_duplicate() {
        for (field,value,issue) in [("unknown",json!("fixture"),Issue::MalformedOrUnknown),
            ("organizationId",json!("fixture"),Issue::Organization),
            ("attachments",json!([{"id":"fixture"}]),Issue::Attachment),
            ("reprompt",json!(2),Issue::Reprompt)] {
            let mut item = synthetic(); item[field] = value;
            let p = plan(vec![item]); assert_eq!(p.report.rejected,vec![(0,issue)]);
        }
        let item = synthetic();
        let p = plan(vec![item.clone(),item]);
        assert!(!p.complete()); assert_eq!(p.report.rejected,vec![(1,Issue::DuplicateItem)]);
        let first = synthetic(); let mut second = first.clone();
        second["id"] = json!("00112233-4455-6677-8899-aabbccddee00");
        let p = plan(vec![first,second]);
        assert!(!p.complete()); assert_eq!(p.report.rejected,vec![(1,Issue::DuplicatePasskey)]);
    }
    #[test] fn all_known_supplementary_fields_and_reprompt_preserved() {
        let data=[
            (3,"card",json!({"cardholderName":"fixture","brand":"fixture","number":"0000","expMonth":"01","expYear":"2031","code":"000"})),
            (4,"identity",json!({"firstName":"one","middleName":"two","lastName":"three","address1":"a","address2":"b","address3":"c","ssn":"synthetic","passportNumber":"fixture","licenseNumber":"fixture"})),
            (5,"sshKey",json!({"privateKey":"synthetic-private","publicKey":"synthetic-public","keyFingerprint":"synthetic-fingerprint"})),
            (6,"bankAccount",json!({"bankName":"fixture","iban":"fixture","pin":"0000","branchNumber":"fixture"})),
            (7,"driversLicense",json!({"licenseNumber":"fixture","issuingState":"fixture","licenseClass":"fixture"})),
            (8,"passport",json!({"surname":"fixture","nationalIdentificationNumber":"fixture","passportType":"fixture"})),
        ];
        for (kind,field,value) in data {
            let mut item=json!({"object":"item","id":"00112233-4455-6677-8899-aabbccddeeff",
                "type":kind,"name":"fixture","favorite":false,"reprompt":1,"notes":"synthetic",
                "folderId":"11aabbcc-4455-6677-8899-aabbccddeeff"});
            item[field]=value;
            let mut p=plan(vec![item]);assert!(p.complete());assert!(p.entries[0].reprompt);
            assert!(p.entries[0].supplement.is_some());
            let folders=serde_json::to_vec(&json!([{"object":"my-folder","id":"11aabbcc-4455-6677-8899-aabbccddeeff","name":"Folder/subfolder"}])).unwrap();
            bind_folders(&mut p,&folders).unwrap();
            assert_eq!(p.entries[0].folder_name.as_deref(),Some("Folder/subfolder"));
            assert_eq!(bind_folders(&mut p,b"[]"),Err(Issue::MissingFolder));
        }
    }
    #[test] fn partitions_preserve_trash_archive_and_exact_fallback() {
        let make_note=|suffix,deleted,archived| json!({"object":"item",
            "id":format!("00112233-4455-6677-8899-aabbccddee{suffix}"),"type":2,
            "name":"partition fixture","notes":"synthetic","favorite":false,
            "secureNote":{"type":0},"deletedDate":deleted,"archivedDate":archived});
        let normal=serde_json::to_vec(&vec![make_note("00",None::<&str>,None::<&str>)]).unwrap();
        let trash=serde_json::to_vec(&vec![make_note("01",Some("2025-01-01T00:00:00Z"),None::<&str>)]).unwrap();
        let archived=serde_json::to_vec(&vec![make_note("02",None::<&str>,Some("2025-02-01T00:00:00Z"))]).unwrap();
        let both=serde_json::to_vec(&vec![make_note("03",Some("2025-01-01T00:00:00Z"),Some("2025-02-01T00:00:00Z"))]).unwrap();
        let p=prepare_cli_partitions([&normal,&trash,&archived,&both],[7;32]).unwrap();
        assert!(p.complete());assert_eq!(p.report.records,4);
        assert!(p.entries[3].deleted.is_some()&&p.entries[3].archived.is_some());
        let fallback=prepare_cli_partitions([&normal,&trash,&normal,&trash],[7;32]).unwrap();
        assert!(fallback.complete());assert_eq!(fallback.report.records,2);
        let mut changed:Vec<Value>=serde_json::from_slice(&normal).unwrap();
        changed[0]["notes"]=json!("changed fixture");
        let changed=serde_json::to_vec(&changed).unwrap();
        assert!(matches!(prepare_cli_partitions([&normal,&trash,&changed,&trash],[7;32]),Err(Issue::DuplicateItem)));
        assert!(matches!(prepare_cli_partitions([&trash,&normal,&archived,&both],[7;32]),Err(Issue::MalformedOrUnknown)));
    }
    #[test] fn canonical_b64_and_secure_note() {
        let mut item = synthetic();
        item["login"]["fido2Credentials"][0]["credentialId"] = json!("b64.AQID");
        let p = plan(vec![item]); assert!(p.complete());
        assert_eq!(p.entries[0].login.as_ref().unwrap().passkeys[0].credential_id,[1,2,3]);
        let note = json!({"object":"item","id":"00112233-4455-6677-8899-aabbccddeeff",
            "type":2,"name":"fixture note","notes":"synthetic\ntext","favorite":false,
            "secureNote":{"type":0},"deletedDate":"2025-01-01T00:00:00Z"});
        let p = plan(vec![note]); assert!(p.complete());
        assert_eq!(p.entries[0].notes.as_deref(),Some("synthetic\ntext"));
        assert!(p.entries[0].deleted.is_some());
    }
}

#[cfg(test)]
mod atomic_tests {
    use super::*;
    use crate::{engine::Engine, history::{Change,View}, model::Item, Error};
    use p256::{ecdsa::{signature::Verifier, Signature, VerifyingKey}, pkcs8::EncodePrivateKey};
    use serde_json::json;
    use sha2::{Digest,Sha256};

    fn plan(note: &str, deleted: bool, source: [u8;32]) -> Plan {
        let sk = SecretKey::from_slice(&[9;32]).unwrap();
        let der = sk.to_pkcs8_der().unwrap();
        let item = json!({"object":"item","id":"00112233-4455-6677-8899-aabbccddeeff",
            "type":1,"name":"fixture","notes":note,"favorite":false,
            "deletedDate":if deleted {Some("2025-01-01T00:00:00.000Z")} else {None},
            "login":{"username":"fake","password":"synthetic-private",
                "uris":[{"uri":"https://rp.invalid","match":3}],
                "fido2Credentials":[{"credentialId":"b64.AQIDBA","keyType":"public-key",
                    "keyAlgorithm":"ECDSA","keyCurve":"P-256","keyValue":BASE64URL_NOPAD.encode(der.as_bytes()),
                    "rpId":"rp.invalid","userHandle":"BQYH","counter":"0","discoverable":"true"}]}});
        prepare_cli(&serde_json::to_vec(&vec![item]).unwrap(), source).unwrap()
    }
    const PASS: &[u8]=b"synthetic fixture only";
    #[test] fn atomic_existing_data_idempotence_and_rollback() {
        let dir=tempfile::tempdir().unwrap();
        let file=dir.path().join("synthetic-vault");
        let mut eng=Engine::create(&file,PASS,[1;16],||Ok(())).unwrap();
        let existing=eng.change(&file,[2;16],Change::Insert(Item::SecureNote {
            title:"old".into(),body:"existing fixture".into()}),||Ok(())).unwrap().item;
        let before=eng.snapshot();
        let p=plan("exact note",false,[7;32]);
        assert!(p.complete());
        assert_eq!(eng.import_portable(&file,&p,||Err(Error::Canceled)),Err(Error::Canceled));
        assert_eq!(&*eng.snapshot(),&*before);
        assert_eq!(eng.history().summaries(View::Live).len(),1);
        assert_eq!(eng.import_portable(&file,&p,||Ok(())),Ok(1));
        assert!(eng.history().reveal(existing).is_ok());
        let once=eng.snapshot();
        assert_eq!(eng.import_portable(&file,&p,||Ok(())),Ok(0));
        assert_eq!(&*eng.snapshot(),&*once);
        let conflict=plan("modified",false,[7;32]);
        assert_eq!(eng.import_portable(&file,&conflict,||Ok(())),Err(Error::ImportConflict));
        let other=plan("duplicate passkey",false,[8;32]);
        assert_eq!(eng.import_portable(&file,&other,||Ok(())),Err(Error::ImportConflict));
        assert_eq!(&*eng.snapshot(),&*once);
        let reopened=Engine::unlock(&file,PASS,Some(eng.id())).unwrap();
        assert_eq!(reopened.history().summaries(View::Live).len(),2);
        let item=reopened.history().summaries(View::Live).into_iter().find(|r| r.item!=existing).unwrap().item;
        assert!(matches!(reopened.history().reveal(item),Err(Error::Unavailable)));
        let private=reopened.history().current_head(item,View::Live).unwrap();
        assert!(matches!(crate::wire::local_copy(private),Err(Error::Unavailable)));
        // No plaintext secrets in the durable encrypted envelope.
        assert!(!once.windows(b"synthetic-private".len()).any(|x|x==b"synthetic-private"));
        let hash=[11;32];
        let (auth,sig)=reopened.history().portable_assertion(item,"rp.invalid",&[1,2,3,4],&hash).unwrap();
        assert_eq!(&auth[..32],Sha256::digest(b"rp.invalid").as_slice());
        assert_eq!(&auth[32..],&[0x1d,0,0,0,0]);
        let original=SecretKey::from_slice(&[9;32]).unwrap();
        let vk=VerifyingKey::from(original.public_key());
        let mut signed=auth.to_vec();signed.extend_from_slice(&hash);
        vk.verify(&signed,&Signature::from_der(&sig).unwrap()).unwrap();
        assert_eq!(reopened.history().portable_assertion(item,"wrong.invalid",&[1,2,3,4],&hash),Err(Error::Authentication));
        assert_eq!(reopened.history().portable_assertion(item,"rp.invalid",&[1,2,3,5],&hash),Err(Error::Authentication));
        // A local delete remains authoritative on import replay.
        let mut reopened=reopened;
        let tomb=reopened.change(&file,[3;16],Change::Delete(item),||Ok(())).unwrap().item;
        assert_eq!(reopened.import_portable(&file,&p,||Ok(())),Ok(0));
        assert_eq!(reopened.history().summaries(View::Trash)[0].item,tomb);
        assert_eq!(reopened.history().portable_assertion(item,"rp.invalid",&[1,2,3,4],&hash),Err(Error::Missing));
    }
    #[test] fn source_trash_is_not_resurrected() {
        let dir=tempfile::tempdir().unwrap();
        let file=dir.path().join("synthetic-vault");
        let mut eng=Engine::create(&file,PASS,[1;16],||Ok(())).unwrap();
        let p=plan("trash fixture",true,[7;32]);
        assert_eq!(eng.import_portable(&file,&p,||Ok(())),Ok(1));
        assert!(eng.history().summaries(View::Live).is_empty());
        let rows=eng.history().summaries(View::Trash);
        assert_eq!(rows[0].deleted,Some(1735689600));
        assert_eq!(eng.import_portable(&file,&p,||Ok(())),Ok(0));
        assert_eq!(eng.history().summaries(View::Trash),rows);
        let reopened=Engine::unlock(&file,PASS,Some(eng.id())).unwrap();
        assert_eq!(reopened.history().summaries(View::Trash),rows);
    }
}
