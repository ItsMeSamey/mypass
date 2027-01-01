//! Append-only revision forest, one root per item. Parents precede children.
//! Heads (including tombstones) are retained until superseded on that branch.
//! A stale but known base creates a visible sibling rather than losing either
//! edit. No conflict resolution, pruning, clock ordering or transport in v1.
//! The caller commits the complete candidate history in one encrypted write.
//! TOTP snapshots from authenticated storage are validated and retained.
//! Generic local disclosure and mutation still reject TOTP; dedicated code
//! operations may access only an exact, live, unconflicted revision.
#[cfg(feature="centeral")]
mod converge;
pub(crate) mod attachments;
pub(crate) mod operation;
mod archive;
mod duplicates;
pub(crate) use duplicates::CleanupPlan;
mod trash;
use crate::crypto::{random, MAX_BODY};
use crate::model::Record;
use crate::{Error, Id, Item, Result};
use serde::{de, Deserialize, Deserializer, Serialize};
use std::{
    collections::{HashMap, HashSet},
    fmt, io,
    time::{SystemTime, UNIX_EPOCH},
};

pub(crate) const LIMIT: usize = 12_288;
#[cfg(test)]
const LEGACY_LIMIT: usize = 4096;
// Envelope excludes the history. A transition adds three 16-byte IDs,
// keys, flags, timestamp and separators to an existing record.
const ENVELOPE: usize = 512;
const TRANSITION: usize = 512;
const ZERO: Id = [0; 16];

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct ItemRef {
    pub id: Id,
    pub revision: Id,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum View {
    Live,
    Trash,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Summary {
    pub item: ItemRef,
    pub deleted: Option<u64>,
    /// Multiple heads across either view, including live versus deleted.
    pub conflict: bool,
}

pub enum Change {
    Insert(Item),
    Replace(ItemRef, Item),
    Delete(ItemRef),
    Restore(ItemRef),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Receipt {
    pub request: Id,
    pub item: ItemRef,
    /// Conflict observed at the original commit, independent of later merges.
    pub conflict: bool,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Revision {
    request: Id,
    revision: Id,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    parent: Option<Id>,
    #[serde(default,skip_serializing_if="Vec::is_empty")]
    also: Vec<Id>,
    conflict: bool,
    record: Record,
}

impl Revision {
    fn parents(&self)->impl Iterator<Item=Id> + '_ { self.parent.into_iter().chain(self.also.iter().copied()) }
    fn reference(&self) -> ItemRef {
        ItemRef { id: self.record.id, revision: self.revision }
    }

    fn receipt(&self) -> Receipt {
        Receipt { request: self.request, item: self.reference(), conflict: self.conflict }
    }

    fn matches(&self, change: &Change) -> bool {
        let base = |r: &ItemRef| r.id == self.record.id && Some(r.revision) == self.parent;
        match change {
            Change::Insert(item) => self.parent.is_none() && item == &self.record.item,
            Change::Replace(r, item) => base(r) && self.record.deleted.is_none()
                && item == &self.record.item,
            Change::Delete(r) => base(r) && self.record.deleted.is_some(),
            Change::Restore(r) => base(r) && self.record.deleted.is_none(),
        }
    }

    fn same(&self, other: &Self) -> bool {
        self.receipt() == other.receipt() && self.parent == other.parent && self.also == other.also
            && self.record.deleted == other.record.deleted && self.record.item == other.record.item
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(try_from = "Wire")]
pub(crate) struct History {
    revisions: Vec<Revision>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    #[serde(deserialize_with = "bounded")]
    revisions: Vec<Revision>,
}

fn bounded<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Vec<Revision>, D::Error> {
    struct Entries;
    impl<'de> de::Visitor<'de> for Entries {
        type Value = Vec<Revision>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("bounded revision list")
        }
        fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A)
            -> std::result::Result<Self::Value, A::Error>
        {
            let mut out = Vec::new();
            while let Some(entry) = seq.next_element::<Revision>()? {
                if out.len() == LIMIT {
                    return Err(de::Error::custom("revision limit"));
                }
                out.push(entry);
            }
            Ok(out)
        }
    }
    d.deserialize_seq(Entries)
}

impl TryFrom<Wire> for History {
    type Error = &'static str;
    fn try_from(wire: Wire) -> std::result::Result<Self, Self::Error> {
        let history = Self { revisions: wire.revisions };
        history.validate().map_err(|_| "invalid history")?;
        Ok(history)
    }
}

// Check canonical encoded size without creating another plaintext buffer.
// The enclosing document and ciphertext limits are enforced by the caller.
struct Budget(usize);
impl io::Write for Budget {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 = self.0.checked_sub(bytes.len()).ok_or(io::ErrorKind::WriteZero)?;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> { Ok(()) }
}

pub(crate) fn serialized_size<T: Serialize>(value: &T) -> Result<usize> {
    let mut remaining = Budget(MAX_BODY);
    serde_json::to_writer(&mut remaining, value).map_err(|_| Error::TooLarge)?;
    Ok(MAX_BODY - remaining.0)
}

// Separate local access from storage validation. Never compare user-supplied
// TOTP content to a stored snapshot, even when replaying an old request.
fn require_local_access(item: &Item) -> Result<()> {
    if matches!(item, Item::Totp { .. } | Item::Portable { .. } | Item::Attachment { .. } | Item::Archive { .. }) {
        return Err(Error::Unavailable);
    }
    Ok(())
}

fn portable_identity(entry:&crate::portable_import::PortableEntry,domain:&[u8])->Id {
    use sha2::{Digest,Sha256};
    let mut hash=Sha256::new();
    hash.update(b"MyPass portable import v1\0");
    hash.update(entry.source_account);hash.update(entry.id);hash.update(domain);
    let digest=hash.finalize();
    digest[..16].try_into().expect("fixed digest length")
}

fn fresh() -> Result<Id> {
    let id = random()?;
    if id == ZERO { Err(Error::Random) } else { Ok(id) }
}

impl History {
    pub(crate) fn new() -> Self {
        Self { revisions: Vec::new() }
    }

    pub(crate) fn identical(&self, other: &Self) -> bool {
        self.count() == other.count() &&
            self.revisions.iter().zip(&other.revisions).all(|(a,b)| a.same(b))
    }

    // Only for authenticated, individually validated incoming snapshots.
    // Revisions may be ordered differently on independently merged devices.
    // Require every field and ancestry link to agree, not just the IDs.
    #[cfg(feature="centeral")]
    pub(crate) fn contains_snapshot(&self, incoming: &Self) -> bool {
        if incoming.count() > self.count() { return false; }
        if self.revisions.iter().zip(&incoming.revisions).all(|(a,b)| a.same(b)) {
            return true;
        }
        let local: HashMap<_,_> = self.revisions.iter().map(|r| (r.revision,r)).collect();
        incoming.revisions.iter().all(|row|
            local.get(&row.revision).is_some_and(|prior| prior.same(row)))
    }

    pub(crate) fn count(&self) -> usize { self.revisions.len() }
    pub(crate) fn has_portable(&self) -> bool {
        self.revisions.iter().any(|r| matches!(&r.record.item, Item::Portable {..}))
    }

    /// One source account plus source item ID defines stable import identity.
    /// Independent imports of the same original item converge on one revision;
    /// changed content or collision is a conflict, never overwrite/restore.
    pub(crate) fn import_portable(&mut self, plan: &crate::portable_import::Plan) -> Result<usize> {
        if !plan.ready_to_commit() { return Err(Error::Invalid); }
        let mut ids: HashSet<_> = self.revisions.iter().map(|r| r.record.id).collect();
        let mut requests: HashSet<_> = self.revisions.iter().map(|r| r.request).collect();
        let mut revisions: HashSet<_> = self.revisions.iter().map(|r| r.revision).collect();
        let roots: HashMap<_,_> = self.revisions.iter().filter(|r| r.parent.is_none())
            .map(|r| (r.record.id,r)).collect();
        let mut passkey_ids = HashSet::new();
        for prior in roots.values() {
            if let Item::Portable {entry} = &prior.record.item {
                if let Some(login) = &entry.login {
                    for key in &login.passkeys {
                        passkey_ids.insert((key.rp_id.clone(),key.credential_id.clone()));
                    }
                }
            }
        }
        let mut pending = Vec::new();
        let mut inserted = 0;
        for entry in &plan.entries {
            entry.validate()?;
            if entry.folder_id.is_some() && entry.folder_name.is_none(){return Err(Error::Invalid);}
            let id = portable_identity(entry,b"item");
            let root = portable_identity(entry,b"root");
            let request = portable_identity(entry,b"request");
            let deleted = entry.deleted_at()?;
            let item = Item::Portable {entry:entry.clone()};
            // Compare authenticated original source identity only; local later
            // edits/tombstones remain intact. Never resurrect an imported item.
            if let Some(prior) = roots.get(&id) {
                if prior.record.item != item || prior.revision != root || prior.request != request {
                    return Err(Error::Conflict)
                }
                continue;
            }
            if [id, root, request].contains(&ZERO) || !ids.insert(id) ||
               !requests.insert(request) || !revisions.insert(root) { return Err(Error::Conflict); }
            if let Some(l) = &entry.login {
                for key in &l.passkeys {
                    if !passkey_ids.insert((key.rp_id.clone(),key.credential_id.clone())) {
                        return Err(Error::Conflict);
                    }
                }
            }
            let record = Record{id,deleted:None,item};
            if let Some(at) = deleted {
                let dr = portable_identity(entry,b"deleted revision");
                let dq = portable_identity(entry,b"deleted request");
                if [dr,dq].contains(&ZERO) || !requests.insert(dq) || !revisions.insert(dr) {
                    return Err(Error::Conflict)
                }
                let mut tomb=record.clone(); tomb.deleted=Some(at);
                pending.push(Revision{also:vec![],request,revision:root,parent:None,conflict:false,record});
                pending.push(Revision{also:vec![],request:dq,revision:dr,parent:Some(root),conflict:false,record:tomb});
            } else {
                pending.push(Revision{also:vec![],request,revision:root,parent:None,conflict:false,record});
            }
            inserted += 1;
            if self.revisions.len() + pending.len() > LIMIT { return Err(Error::TooLarge); }
        }
        if pending.is_empty() { return Ok(0); }
        let before=self.revisions.len();
        self.revisions.extend(pending);
        if let Err(e)=self.validate() { self.revisions.truncate(before); return Err(e); }
        Ok(inserted)
    }

    /// Trusted native mediation must establish origin/RP and user verification
    /// before entering this method. No stale, trashed or sibling credentials.
    #[cfg(test)]
    pub(crate) fn portable_assertion(&self, item: ItemRef, rp: &str,
        credential_id: &[u8], verified_client_data_hash: &[u8;32]) -> Result<([u8;37],Vec<u8>)> {
        let Some(Item::Portable {entry})=self.current_head(item,View::Live) else {
            return Err(Error::Missing)
        };
        // The current private signing boundary has no reauthentication proof;
        // never downgrade a source master-password-reprompt policy.
        if entry.reprompt { return Err(Error::Authentication); }
        let login=entry.login.as_ref().ok_or(Error::Unavailable)?;
        let key=login.passkeys.iter().find(|k| k.rp_id==rp && k.credential_id==credential_id)
            .ok_or(Error::Authentication)?;
        key.assertion(rp,credential_id,verified_client_data_hash)
    }

    #[cfg(test)]
    pub(crate) fn import_v1(records: Vec<Record>) -> Result<Self> {
        if records.len() > LEGACY_LIMIT { return Err(Error::TooLarge); }
        let mut revisions = Vec::with_capacity(records.len() * 2);
        for record in records {
            record.item.validate()?;
            let root = fresh()?;
            let deleted = record.deleted;
            let mut live = record;
            live.deleted = None;
            let tombstone = deleted.map(|time| {
                let mut copy = live.clone();
                copy.deleted = Some(time);
                copy
            });
            revisions.push(Revision { also:vec![],
                request: fresh()?, revision: root, parent: None, conflict: false, record: live,
            });
            if let Some(record) = tombstone {
                revisions.push(Revision { also:vec![],
                    request: fresh()?, revision: fresh()?, parent: Some(root), conflict: false, record,
                });
            }
        }
        let history = Self { revisions };
        history.validate()?;
        Ok(history)
    }

    // Count exact escaped snapshot sizes without materializing plaintext.
    // Each inserted/replaced live head reserves ONE delete/restore cycle.
    // A tombstone reserves its restore. A restored head has no remaining
    // reservation, so a second delete may return TooLarge. Edits based on
    // superseded revisions also require spare capacity for the new branch.
    fn check_size(&self) -> Result<()> {
        let mut remaining = Budget(MAX_BODY - ENVELOPE);
        serde_json::to_writer(&mut remaining, self).map_err(|_| Error::TooLarge)?;
        let parents: HashSet<Id> = self.revisions.iter().flat_map(Revision::parents).collect();
        let deleted: HashSet<Id> = self.revisions.iter()
            .filter(|r| r.record.deleted.is_some()).map(|r| r.revision).collect();
        let mut slots = LIMIT.checked_sub(self.count()).ok_or(Error::TooLarge)?;
        for head in self.revisions.iter().filter(|r| !parents.contains(&r.revision)) {
            if head.record.item.hidden(){continue;}
            let credits = if head.record.deleted.is_some() { 1 }
                else if head.parent.is_some_and(|p| deleted.contains(&p)) { 0 }
                else { 2 };
            slots = slots.checked_sub(credits).ok_or(Error::TooLarge)?;
            for step in 0..credits {
                // The first credit of two covers delete. Its overhead
                // must include the worst-case growth of the next reserve.
                let overhead = TRANSITION + if credits == 2 && step == 0 { 16 } else { 0 };
                remaining.0 = remaining.0.checked_sub(overhead).ok_or(Error::TooLarge)?;
                serde_json::to_writer(&mut remaining, &head.record).map_err(|_| Error::TooLarge)?;
            }
        }
        Ok(())
    }

    pub(crate) fn validate(&self) -> Result<()> {
        if self.revisions.len() > LIMIT {
            return Err(Error::TooLarge);
        }
        let mut notes=HashSet::new();
        let mut visible=HashSet::new();
        let mut known: HashMap<Id, &Record> = HashMap::new();
        let mut requests = HashSet::new();
        let mut parents = HashSet::new();
        let mut roots = HashSet::new();
        let mut portable_passkeys=HashSet::new();
        let mut branched = HashSet::new();
        for rev in &self.revisions {
            let row = &rev.record;
            if row.id == ZERO || rev.request == ZERO || rev.revision == ZERO
                || !requests.insert(rev.request) || row.item.validate().is_err()
            {
                return Err(Error::Authentication);
            }
            if !row.item.hidden() {visible.insert(row.id);}
            if let Item::Archive{parent,sequence,..}=&row.item {
                if rev.parent.is_some() || !visible.contains(parent) || *sequence>LIMIT as u64 {return Err(Error::Authentication);}
            }
            if attachments::is_note(&row.item) {notes.insert(row.id);}
            if let Item::Attachment{parent,..}=&row.item {
                if rev.parent.is_some() || !notes.contains(parent) {return Err(Error::Authentication);}
            }
            if !rev.also.is_empty() {
                if rev.parent.is_none() || rev.also.windows(2).any(|w|w[0]>=w[1]) {return Err(Error::Authentication);}
                for extra in &rev.also {
                    if Some(*extra)==rev.parent || known.get(extra).is_none_or(|p|p.id!=row.id) {
                        return Err(Error::Authentication);
                    }
                    parents.insert(*extra);
                }
            }
            match rev.parent {
                None => {
                    if row.deleted.is_some() || !roots.insert(row.id) {
                        return Err(Error::Authentication);
                    }
                    if let Item::Portable{entry}=&row.item {
                        if entry.folder_id.is_some()&&entry.folder_name.is_none(){return Err(Error::Authentication);}
                        if entry.source_default_match.is_none()&&entry.login.as_ref().is_some_and(|l|
                            l.urls.iter().any(|u|u.uri.is_some()&&u.match_mode.is_none())){return Err(Error::Authentication);}
                        if row.id!=portable_identity(entry,b"item") ||
                           rev.revision!=portable_identity(entry,b"root") ||
                           rev.request!=portable_identity(entry,b"request") {return Err(Error::Authentication);}
                        if let Some(login)=&entry.login {
                            for key in &login.passkeys {
                                if !portable_passkeys.insert((&key.rp_id,&key.credential_id)) {return Err(Error::Authentication);}
                            }
                        }
                    }
                }
                Some(id) => {
                    let prior = known.get(&id).ok_or(Error::Authentication)?;
                    if prior.id != row.id || (prior.deleted.is_some() && row.deleted.is_some() && (rev.also.is_empty() || prior.deleted!=row.deleted))
                        || ((prior.deleted.is_some() || row.deleted.is_some()) && prior.item != row.item)
                    {
                        return Err(Error::Authentication);
                    }
                    match (&prior.item,&row.item) {
                        (Item::Attachment{..}|Item::Archive{..},_)=>return Err(Error::Authentication),
                        (Item::Portable{entry:a},Item::Portable{entry:b}) if
                            crate::portable_edit::same_lineage(a,b)=>{},
                        (Item::Portable{..},_)|(_,Item::Portable{..})=>return Err(Error::Authentication),
                        _=>{},
                    }
                    if !parents.insert(id) {
                        branched.insert(row.id);
                    }
                }
            }
            // Independently authored siblings may both have observed no conflict.
            if (rev.conflict && !branched.contains(&row.id))
                || known.insert(rev.revision, row).is_some()
            {
                return Err(Error::Authentication);
            }
        }
        self.check_size()
    }

    pub(crate) fn receipt(&self, request: Id) -> Option<Receipt> {
        self.revisions.iter().find(|r| r.request == request).map(Revision::receipt)
    }

    fn find(&self, item: ItemRef) -> Result<&Revision> {
        self.revisions.iter().find(|r| r.reference() == item).ok_or(Error::Missing)
    }

    // Normal UI entries are not offline branch operations. Inspect only
    // this item's parent set, rather than allocating all preview rows.
    pub(crate) fn current_head(&self, item: ItemRef, view: View) -> Option<&Item> {
        let selected = self.find(item).ok()?;
        if selected.record.deleted.is_some() != (view == View::Trash) { return None; }
        let parents: HashSet<_> = self.revisions.iter().filter(|r| r.record.id == item.id)
            .flat_map(Revision::parents).collect();
        let mut heads = self.revisions.iter().filter(|r| r.record.id == item.id && !parents.contains(&r.revision));
        if heads.next()?.reference() != item || heads.next().is_some() { return None; }
        Some(&selected.record.item)
    }

    pub(crate) fn reveal(&self, item: ItemRef) -> Result<&Item> {
        let rev = self.find(item)?;
        if rev.record.deleted.is_some() || self.revisions.iter().any(|r| r.parents().any(|id|id==item.revision)) {
            return Err(Error::Missing);
        }
        require_local_access(&rev.record.item)?;
        Ok(&rev.record.item)
    }

    // No arbitrary historical seed, tombstone, or unresolved sibling disclosure.
    pub(crate) fn totp_item(&self, item: ItemRef) -> Result<&Item> {
        let rev = self.find(item)?;
        if rev.record.deleted.is_some() || self.revisions.iter().any(|r| r.parents().any(|id|id==item.revision)) {
            return Err(Error::Missing);
        }
        if !matches!(&rev.record.item, Item::Totp { .. }) {
            return Err(Error::Unavailable);
        }
        let parents: HashSet<_> = self.revisions.iter().flat_map(Revision::parents).collect();
        if self.revisions.iter().any(|r| r.record.id == item.id && r.revision != item.revision &&
            !parents.contains(&r.revision)) {
            return Err(Error::Conflict);
        }
        Ok(&rev.record.item)
    }

    pub(crate) fn preview_heads(&self, view: View) -> Vec<(Summary, &Item)> {
        let parents: HashSet<_> = self.revisions.iter().flat_map(Revision::parents).collect();
        let mut counts = HashMap::new();
        let mut out = Vec::new();
        for r in &self.revisions {
            if !parents.contains(&r.revision) && !r.record.item.hidden() {
                *counts.entry(r.record.id).or_insert(0usize) += 1;
                if r.record.deleted.is_some() == (view == View::Trash) {
                    out.push((Summary { item: r.reference(), deleted: r.record.deleted, conflict: false }, &r.record.item));
                }
            }
        }
        for (s, _) in &mut out {
            s.conflict = counts[&s.item.id] > 1;
        }
        out.sort_unstable_by_key(|(s, _)| s.item);
        out
    }

    pub(crate) fn summaries(&self, view: View) -> Vec<Summary> {
        self.preview_heads(view).into_iter().map(|(s, _)| s).collect()
    }

    /// Reusing a request is idempotent only for the same action, base and data.
    /// Only the selected, current unconflicted portable record can be
    /// changed by this native typed path. No generic replacement API.
    pub(crate) fn edit_portable(&self,base:ItemRef,edit:&crate::portable_edit::Edit)->Result<Option<crate::portable_import::PortableEntry>>{
        let Some(Item::Portable{entry})=self.current_head(base,View::Live) else{return Err(Error::StaleItem);};
        let mut next=entry.clone();
        crate::portable_edit::apply(&mut next,edit)?;
        if &next==entry{return Ok(None);}
        Ok(Some(next))
    }

    pub(crate) fn undo_portable(&self,base:ItemRef)->Result<Option<crate::portable_import::PortableEntry>>{
        let Some(Item::Portable{entry})=self.current_head(base,View::Live) else{return Err(Error::StaleItem);};
        let selected=self.find(base)?;
        let parent=selected.parent.ok_or(Error::Unavailable)?;
        let prior=self.find(ItemRef{id:base.id,revision:parent})?;
        if prior.record.deleted.is_some(){return Err(Error::Unavailable);}
        let Item::Portable{entry:previous}=&prior.record.item else{return Err(Error::Authentication);};
        let next=crate::portable_edit::undo(entry,previous)?;
        if &next==entry{return Ok(None);}
        Ok(Some(next))
    }

    pub(crate) fn append_portable(&mut self,request:Id,base:ItemRef,next:crate::portable_import::PortableEntry)->Result<Receipt>{
        if request==ZERO||self.receipt(request).is_some(){return Err(Error::Conflict);}
        if self.revisions.len()>=LIMIT{return Err(Error::TooLarge);}
        let Some(Item::Portable{entry:prior})=self.current_head(base,View::Live) else{return Err(Error::StaleItem);};
        if !crate::portable_edit::same_lineage(prior,&next){return Err(Error::Authentication);}
        let revision=fresh()?;
        if self.revisions.iter().any(|r|r.revision==revision){return Err(Error::Random);}
        let row=Revision{also:vec![],request,revision,parent:Some(base.revision),conflict:false,
            record:Record{id:base.id,deleted:None,item:Item::Portable{entry:next}}};
        let receipt=row.receipt();self.revisions.push(row);
        if let Err(e)=self.check_size(){self.revisions.pop();return Err(e);}
        Ok(receipt)
    }

    pub(crate) fn apply(&mut self, request: Id, change: Change) -> Result<Receipt> {
        self.apply_inner(request,change,false)
    }

    // Explicit, separately framed seed submission; generic read/edit remains denied.
    pub(crate) fn apply_totp(&mut self, request: Id, change: Change) -> Result<Receipt> {
        match &change {
            Change::Insert(item @ Item::Totp {..}) | Change::Replace(_,item @ Item::Totp {..}) =>
                item.validate()?,
            _ => return Err(Error::Unavailable),
        }
        self.apply_inner(request,change,true)
    }

    // Shared optional Login semantics for the ordinary mutation and the
    // read-only unchanged check: omission preserves, explicit empty clears.
    fn inherit_login_optional(&self, base: Option<ItemRef>, item: &mut Item) -> Result<()> {
        if let (Some(base), Item::Login{notes,totp,..})=(base,item) {
            if let Item::Login{notes:prior_notes,totp:prior_totp,..}=&self.find(base)?.record.item {
                if notes.is_none(){notes.clone_from(prior_notes);}
                if totp.is_none(){totp.clone_from(prior_totp);}
            }
        }
        Ok(())
    }
    fn clear_empty_login_optional(item:&mut Item){
        if let Item::Login{notes,totp,..}=item {
            if notes.as_deref()==Some(""){*notes=None;}
            if totp.as_deref()==Some(""){*totp=None;}
        }
    }
    /// Ordinary local authenticated Save only. Exact current unconflicted
    /// base, no durable mutation request issued, no clone of whole History.
    /// A stale/offline sibling or submitted nonempty setup key is never
    /// treated as unchanged; protected typed replay semantics are untouched.
    pub(crate) fn unchanged_local_replace(&self,change:&Change)->Result<bool>{
        let Change::Replace(base,proposed)=change else{return Ok(false);};
        require_local_access(proposed)?;
        let Some(prior)=self.current_head(*base,View::Live) else{return Ok(false);};
        require_local_access(prior)?;
        if matches!(proposed,Item::Login{totp:Some(key),..} if !key.is_empty()) {return Ok(false);}
        match (prior,proposed){
            (Item::Login{..},Item::Login{..})=>{
                let mut effective=proposed.clone();
                self.inherit_login_optional(Some(*base),&mut effective)?;
                Self::clear_empty_login_optional(&mut effective);
                effective.validate()?;
                let (Item::Login{title:a,origin:b,username:c,password:d,notes:e,totp:f},
                     Item::Login{title:x,origin:y,username:z,password:w,notes:v,totp:u})=(prior,&effective) else{return Ok(false);};
                // The setup key is either inherited or explicitly cleared;
                // compare presence only, never submitted key bytes.
                Ok(a==x&&b==y&&c==z&&d==w&&e==v&&f.is_some()==u.is_some())
            }
            (Item::SecureNote{..},Item::SecureNote{..})=>{proposed.validate()?;Ok(prior==proposed)}
            _=>Ok(false),
        }
    }

    fn apply_inner(&mut self, request: Id, mut change: Change, typed: bool) -> Result<Receipt> {
        if request == ZERO {
            return Err(Error::Invalid);
        }
        if let Change::Insert(item) | Change::Replace(_, item) = &change {
            if !typed { require_local_access(item)?; }
        }
        let base = match &change {
            Change::Insert(_) => None,
            Change::Replace(r, _) | Change::Delete(r) | Change::Restore(r) => Some(*r),
        };
        let replay = self.revisions.iter().find(|r| r.request == request);
        // A missing optional input means preserve the current value. Only an
        // explicit empty string removes one. Never compare submitted seeds on replay.
        if let Change::Replace(_,item) | Change::Insert(item) = &mut change {
            self.inherit_login_optional(base,item)?;
            if let Item::Login{totp,..}=item {
                if replay.is_some() && (totp.is_some() || matches!(replay.map(|r|&r.record.item),Some(Item::Login{totp:Some(_),..}))) {
                    return Err(Error::Conflict);
                }
            }
            Self::clear_empty_login_optional(item);
        }
        if let Some(r) = replay {
            // Seed-bearing mutations never compare submitted secrets against
            // existing stored ones. The authenticated caller reconciles an
            // uncertain write by lookup of its durable receipt, not re-submit.
            if typed || !r.matches(&change) { return Err(Error::Conflict); }
        }
        let prior = if let Some(b) = base {
            let r = self.find(b)?;
            if r.record.item.hidden() {return Err(Error::Unavailable);}
            if matches!(&change, Change::Replace(_, _)) {
                if typed {
                    if !matches!(&r.record.item, Item::Totp {..}) { return Err(Error::Unavailable); }
                    if replay.is_none() { self.totp_item(b)?; }
                } else {
                    require_local_access(&r.record.item)?;
                }
            }
            if r.record.deleted.is_some() != matches!(&change, Change::Restore(_)) {
                return Err(if replay.is_some() { Error::Conflict } else { Error::Missing });
            }
            Some(r)
        } else {
            None
        };
        if let Some(r) = replay {
            return Ok(r.receipt());
        }
        if self.revisions.len() >= LIMIT {
            return Err(Error::TooLarge);
        }
        let id = match base {
            Some(b) => b.id,
            None => {
                let id = fresh()?;
                if self.revisions.iter().any(|r| r.record.id == id) {
                    return Err(Error::Random);
                }
                id
            }
        };
        let revision = fresh()?;
        if self.revisions.iter().any(|r| r.revision == revision) {
            return Err(Error::Random);
        }
        let (item, deleted) = match change {
            Change::Insert(item) | Change::Replace(_, item) => {
                item.validate()?;
                (item, None)
            }
            Change::Delete(_) => {
                let timestamp = SystemTime::now().duration_since(UNIX_EPOCH)
                    .map_err(|_| Error::Clock)?.as_secs();
                (prior.ok_or(Error::Missing)?.record.item.clone(), Some(timestamp))
            }
            Change::Restore(_) => (prior.ok_or(Error::Missing)?.record.item.clone(), None),
        };
        // Any existing head other than the specified base survives this append.
        let parents: HashSet<_> = self.revisions.iter().flat_map(Revision::parents).collect();
        let conflict = self.revisions.iter().any(|r| r.record.id == id
            && Some(r.reference()) != base && !parents.contains(&r.revision));
        let next = Revision { also:vec![],
            request, revision, parent: base.map(|b| b.revision), conflict,
            record: Record { id, deleted, item },
        };
        let receipt = next.receipt();
        self.revisions.push(next);
        if let Err(e) = self.check_size() {
            self.revisions.pop();
            return Err(e);
        }
        Ok(receipt)
    }

    /// Union of two authenticated histories of the same vault. The caller
    /// must establish that identity and durably commit the result. No I/O.
    #[allow(dead_code)]
    pub(crate) fn merge(&mut self, other: &Self) -> Result<()> {
        self.validate()?;
        other.validate()?;
        let existing: HashMap<_, _> = self.revisions.iter().map(|r| (r.revision, r)).collect();
        let requests: HashSet<_> = self.revisions.iter().map(|r| r.request).collect();
        let mut next = self.clone();
        for r in &other.revisions {
            if let Some(local) = existing.get(&r.revision) {
                if !local.same(r) {
                    return Err(Error::Conflict);
                }
            } else {
                if requests.contains(&r.request) {
                    return Err(Error::Conflict);
                }
                if next.revisions.len() >= LIMIT {
                    return Err(Error::TooLarge);
                }
                next.revisions.push(r.clone());
            }
        }
        next.validate()?;
        *self = next;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn note(body: &str) -> Item {
        Item::SecureNote { title: "fixture".into(), body: body.into() }
    }

    fn initial() -> (History, ItemRef) {
        let mut h = History::new();
        let id = h.apply([1; 16], Change::Insert(note("first"))).unwrap().item;
        (h, id)
    }

    fn reopen(h: &History) -> History {
        serde_json::from_slice(&serde_json::to_vec(h).unwrap()).unwrap()
    }

    #[cfg(feature="centeral")]
    #[test]
    fn known_snapshot_requires_matching_contents_not_order_or_count() {
        let (mut local, _) = initial();
        let prefix = local.clone();
        local.apply([2;16],Change::Insert(note("second"))).unwrap();
        assert!(local.contains_snapshot(&prefix));
        assert!(!prefix.contains_snapshot(&local));
        let mut remote = local.clone();
        remote.revisions.reverse();
        remote.validate().unwrap();
        assert!(local.contains_snapshot(&remote));
        remote.revisions[0].record.item = note("changed");
        remote.validate().unwrap();
        assert!(!local.contains_snapshot(&remote));
        assert_eq!(local.merge(&remote),Err(Error::Conflict));
    }

    #[test]
    fn stale_cas_forks_and_receipts_survive_reopening() {
        let (mut h, root) = initial();
        let a = h.apply([2; 16], Change::Replace(root, note("second"))).unwrap();
        let b = h.apply([3; 16], Change::Replace(root, note("third"))).unwrap();
        assert!(!a.conflict && b.conflict);
        let mut reopened = reopen(&h);
        assert_eq!(reopened.receipt([2; 16]), Some(a));
        assert_eq!(reopened.apply([3; 16], Change::Replace(root, note("third"))), Ok(b));
        assert_eq!(reopened.apply([3; 16], Change::Replace(root, note("fourth"))), Err(Error::Conflict));
        assert_eq!(reopened.apply([3; 16], Change::Restore(root)), Err(Error::Conflict));
        let heads = reopened.summaries(View::Live);
        assert_eq!(heads.len(), 2);
        assert!(heads.iter().all(|s| s.conflict));
        assert!(reopened.reveal(a.item).unwrap() == &note("second"));
        assert!(reopened.reveal(b.item).unwrap() == &note("third"));
        assert!(matches!(reopened.reveal(root), Err(Error::Missing)));
        assert_eq!(reopened.revisions.len(), 3);
    }

    #[test]
    fn forty_five_day_partition_preserves_delete_and_edit_in_both_orders() {
        let (mut local, root) = initial();
        let mut offline = local.clone();
        let tomb = local.apply([2; 16], Change::Delete(root)).unwrap();
        // Synthetic epoch seconds, 45 days before the simulated reunion.
        let reunion = 1_800_000_000;
        let deleted = reunion - 45 * 86_400;
        local.revisions[1].record.deleted = Some(deleted);
        let mut local = reopen(&local);
        let edit = offline.apply([3; 16], Change::Replace(root, note("offline"))).unwrap();
        let before = local.clone();
        local.merge(&offline).unwrap();
        offline.merge(&before).unwrap();
        local.merge(&offline).unwrap();
        for view in [View::Live, View::Trash] {
            assert_eq!(local.summaries(view), offline.summaries(view));
        }
        assert_eq!(local.summaries(View::Trash), vec![Summary {
            item: tomb.item, deleted: Some(deleted), conflict: true,
        }]);
        assert_eq!(local.summaries(View::Live), vec![Summary {
            item: edit.item, deleted: None, conflict: true,
        }]);
        assert!(matches!(local.reveal(tomb.item), Err(Error::Missing)));
        assert_eq!(local.apply([2; 16], Change::Delete(root)), Ok(tomb));
        let restored = local.apply([4; 16], Change::Restore(tomb.item)).unwrap();
        assert!(restored.conflict);
        assert_eq!(local.apply([4; 16], Change::Replace(tomb.item, note("first"))), Err(Error::Conflict));
        local.merge(&before).unwrap();
        let restored_history = reopen(&local);
        assert!(restored_history.summaries(View::Trash).is_empty());
        assert!(restored_history.reveal(restored.item).unwrap() == &note("first"));
        assert!(restored_history.reveal(edit.item).unwrap() == &note("offline"));
        assert_eq!(restored_history.receipt([2; 16]), Some(tomb));
        assert_eq!(restored_history.revisions.len(), 4);
    }

    #[test]
    fn late_collision_rolls_back_entire_merge() {
        let (mut local, root) = initial();
        let mut other = local.clone();
        local.apply([3; 16], Change::Delete(root)).unwrap();
        other.apply([2; 16], Change::Insert(note("unique"))).unwrap();
        other.apply([3; 16], Change::Replace(root, note("conflict"))).unwrap();
        assert_eq!(local.merge(&other), Err(Error::Conflict));
        assert!(local.receipt([2; 16]).is_none());
        assert_eq!(local.revisions.len(), 2);
        let mut changed = local.clone();
        for r in &mut changed.revisions {
            r.record.item = note("changed");
        }
        assert_eq!(local.merge(&changed), Err(Error::Conflict));
        assert!(local.revisions[0].record.item == note("first"));
    }

    #[test]
    fn malformed_decoded_graphs_are_rejected() {
        let (mut h, root) = initial();
        h.apply([2; 16], Change::Delete(root)).unwrap();
        let reject = |mutated: History| {
            let bytes = serde_json::to_vec(&mutated).unwrap();
            assert!(serde_json::from_slice::<History>(&bytes).is_err());
        };
        let mut bad = h.clone();
        bad.revisions[1].record.item = note("substituted");
        reject(bad);
        let mut bad = h.clone();
        bad.revisions[1].request = [1; 16];
        reject(bad);
        let mut bad = h.clone();
        bad.revisions[1].record.id = ZERO;
        reject(bad);
        let mut bad = h.clone();
        bad.revisions[1].revision = root.revision;
        reject(bad);
        let mut bad = h.clone();
        bad.revisions[1].conflict = true;
        reject(bad);
        h.revisions.reverse();
        reject(h);
    }

    fn seed() -> Item {
        Item::Totp {
            title: "fixture".into(), issuer: "test".into(), account: "synthetic".into(),
            secret_base32: "AAAAAAAAAAAAAAAA".into(), algorithm: "SHA1".into(),
            digits: 6, period: 30,
        }
    }

    #[test]
    fn encrypted_v1_totp_snapshots_survive_migration_and_reopen_without_access() {
        use crate::{crypto::Session, engine::Engine, storage};
        use zeroize::Zeroizing;
        #[derive(Serialize)]
        struct Legacy { schema: u8, records: Vec<Record> }
        let fixture = Legacy { schema: 1, records: vec![
            Record { id: [1; 16], deleted: None, item: seed() },
            Record { id: [2; 16], deleted: Some(123), item: seed() },
        ] };
        let pass = b"synthetic migration test";
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("v1");
        let dest = dir.path().join("migrated");
        let mut bytes = Zeroizing::new(serde_json::to_vec(&fixture).unwrap());
        let frame = Session::derive(pass, [3; 16]).unwrap().seal_version(&mut bytes, 1).unwrap();
        storage::write(&src, None, &frame).unwrap();
        Engine::migrate(&src, &dest, pass, [4; 16], || Ok(())).unwrap();
        let mut engine = Engine::unlock(&dest, pass, None).unwrap();
        let live = engine.history().summaries(View::Live)[0].item;
        let trash = engine.history().summaries(View::Trash)[0];
        assert_eq!(live.id, [1; 16]);
        assert_eq!((trash.item.id, trash.deleted), ([2; 16], Some(123)));
        assert!(matches!(engine.history().reveal(live), Err(Error::Unavailable)));
        assert!(crate::totp::current(engine.history().totp_item(live).unwrap()).is_ok());
        assert!(matches!(engine.history().totp_item(trash.item),Err(Error::Missing)));
        let tomb = engine.change(&dest, [5; 16], Change::Delete(live), || Ok(())).unwrap();
        for (n, base) in [(6, tomb.item), (7, trash.item)] {
            engine.change(&dest, [n; 16], Change::Restore(base), || Ok(())).unwrap();
        }
        drop(engine);
        let reopened = Engine::unlock(&dest, pass, None).unwrap();
        let h = reopened.history();
        assert_eq!(h.count(), 6);
        assert!(h.revisions.iter().all(|r| r.record.item == seed()));
        assert!(h.summaries(View::Trash).is_empty());
        assert_eq!(h.summaries(View::Live).len(), 2);
        for s in h.summaries(View::Live) {
            assert!(matches!(h.reveal(s.item), Err(Error::Unavailable)));
        }
    }

    #[test]
    fn typed_totp_seed_edits_replay_and_live_revision_only() {
        let mut h = History::new();
        let first = h.apply_totp([1;16],Change::Insert(seed())).unwrap();
        assert_eq!(h.apply_totp([1;16],Change::Insert(seed())),Err(Error::Conflict));
        assert_eq!(h.receipt([1;16]),Some(first));
        assert!(matches!(h.reveal(first.item),Err(Error::Unavailable)));
        assert!(h.totp_item(first.item).is_ok());
        let mut changed = seed();
        if let Item::Totp {secret_base32,..}=&mut changed { *secret_base32="BBBBBBBBBBBBBBBB".into(); }
        let replacement = h.apply_totp([2;16],Change::Replace(first.item,changed.clone())).unwrap();
        assert_eq!(h.apply_totp([2;16],Change::Replace(first.item,changed.clone())),Err(Error::Conflict));
        assert_eq!(h.receipt([2;16]),Some(replacement));
        assert_eq!(h.apply_totp([2;16],Change::Replace(first.item,seed())),Err(Error::Conflict));
        assert!(matches!(h.totp_item(first.item),Err(Error::Missing)));
        assert_eq!(h.apply_totp([3;16],Change::Replace(first.item,seed())),Err(Error::Missing));
        assert!(h.totp_item(replacement.item).unwrap() == &changed);
        let tomb = h.apply([4;16],Change::Delete(replacement.item)).unwrap();
        assert!(matches!(h.totp_item(tomb.item),Err(Error::Missing)));
        let restored = h.apply([5;16],Change::Restore(tomb.item)).unwrap();
        assert!(h.totp_item(restored.item).unwrap() == &changed);
        assert!(matches!(h.reveal(restored.item),Err(Error::Unavailable)));
        assert_eq!(h.apply_totp([6;16],Change::Insert(note("ordinary"))),Err(Error::Unavailable));
        let mut sibling = h.clone();
        h.apply_totp([7;16],Change::Replace(restored.item,seed())).unwrap();
        sibling.apply_totp([8;16],Change::Replace(restored.item,changed)).unwrap();
        h.merge(&sibling).unwrap();
        for row in h.summaries(View::Live) {
            assert!(matches!(h.totp_item(row.item),Err(Error::Conflict)));
        }
    }

    #[test]
    fn current_head_matches_previews_for_live_trash_history_and_mixed_siblings() {
        fn prove(h: &History) {
            h.validate().unwrap();
            for view in [View::Live, View::Trash] {
                let all = h.preview_heads(view);
                for r in &h.revisions {
                    let reference = r.reference();
                    let expected = all.iter().find_map(|(row,item)|
                        (row.item == reference && !row.conflict).then_some(*item));
                    let actual = h.current_head(reference,view);
                    assert!(match (expected,actual) {
                        (None,None) => true,
                        (Some(a),Some(b)) => std::ptr::eq(a,b),
                        _ => false,
                    });
                    if view == View::Live {
                        let code = matches!(expected,Some(Item::Totp {..}));
                        assert_eq!(h.totp_item(reference).is_ok(),code);
                    }
                }
            }
        }
        let (mut h, _) = initial();
        let initial = h.apply_totp([31;16],Change::Insert(seed())).unwrap();
        prove(&h);
        let replacement = h.apply_totp([32;16],Change::Replace(initial.item,seed())).unwrap();
        prove(&h);
        let tomb = h.apply([33;16],Change::Delete(replacement.item)).unwrap();
        prove(&h);
        let restored = h.apply([34;16],Change::Restore(tomb.item)).unwrap();
        prove(&h);
        let mut sibling = h.clone();
        h.apply_totp([35;16],Change::Replace(restored.item,seed())).unwrap();
        sibling.apply([36;16],Change::Delete(restored.item)).unwrap();
        h.merge(&sibling).unwrap();
        prove(&h);
    }

    #[test]
    fn stored_only_gate_covers_replay_merge_and_validation() {
        let imported = History::import_v1(vec![
            Record { id: [9; 16], deleted: None, item: seed() },
        ]).unwrap();
        let root = imported.revisions[0].reference();
        let replay = imported.revisions[0].request;
        let (mut local, ordinary) = initial();
        local.merge(&reopen(&imported)).unwrap();
        let before = local.clone();
        assert_eq!(local.apply(replay, Change::Insert(seed())), Err(Error::Unavailable));
        assert_eq!(local.apply([2; 16], Change::Replace(root, note("other"))), Err(Error::Unavailable));
        assert_eq!(local.apply([3; 16], Change::Replace(ordinary, seed())), Err(Error::Unavailable));
        assert!(matches!(local.reveal(root), Err(Error::Unavailable)));
        assert!(local.identical(&before));
        let mut invalid = seed();
        if let Item::Totp { period, .. } = &mut invalid { *period = 0; }
        assert!(matches!(History::import_v1(vec![
            Record { id: [9; 16], deleted: None, item: invalid.clone() },
        ]), Err(Error::Invalid)));
        let mut bad = imported;
        bad.revisions[0].record.item = invalid;
        assert!(serde_json::from_slice::<History>(&serde_json::to_vec(&bad).unwrap()).is_err());
    }

    #[test]
    fn limits_and_unavailable_items_are_atomic() {
        let mut h = History::new();
        assert_eq!(h.apply(ZERO, Change::Insert(note("invalid"))), Err(Error::Invalid));
        assert_eq!(h.apply([1; 16], Change::Insert(seed())), Err(Error::Unavailable));
        assert!(h.revisions.is_empty());
        // Worst-case JSON escaping reaches the byte ceiling in a few revisions.
        let payload = "\0".repeat(65_536);
        for n in 1u8..=24 {
            let result = h.apply([n; 16], Change::Insert(note(&payload)));
            if result == Err(Error::TooLarge) {
                assert_eq!(h.revisions.len(), usize::from(n - 1));
                assert!(h.receipt([n; 16]).is_none());
                h.validate().unwrap();
                return;
            }
            assert!(result.is_ok());
        }
        panic!("expected byte ceiling");
    }
}

#[cfg(test)]
mod reserve_tests {
    use super::*;

    #[test]
    fn all_legacy_live_heads_have_transition_capacity() {
        let records = (1..=4096u128).map(|i| Record {
            id: i.to_le_bytes(), deleted: None,
            item: Item::SecureNote { title: "test".into(), body: String::new() },
        }).collect();
        let mut h = History::import_v1(records).unwrap();
        let item = h.summaries(View::Live)[0].item;
        let note = Item::SecureNote { title: "overflow".into(), body: String::new() };
        assert_eq!(h.apply(fresh().unwrap(),Change::Insert(note)),Err(Error::TooLarge));
        let tomb = h.apply(fresh().unwrap(),Change::Delete(item)).unwrap();
        let live = h.apply(fresh().unwrap(),Change::Restore(tomb.item)).unwrap();
        assert!(h.reveal(live.item).is_ok());
        assert_eq!(h.apply(fresh().unwrap(), Change::Delete(live.item)), Err(Error::TooLarge));
        assert!(h.reveal(live.item).is_ok());
        assert_eq!(h.count(),4098);
        h.validate().unwrap();
    }
}

#[cfg(feature = "centeral")]
impl History {
    pub(crate) fn portable_only(&self)->bool { self.revisions.iter().all(|r|matches!(&r.record.item,Item::Portable{..})) }
    pub(crate) fn portable_records(&self)->Result<Self> {
        let rows=self.revisions.iter().filter(|r|matches!(&r.record.item,Item::Portable{..}));
        let projected=Self{revisions:rows.cloned().collect()};
        projected.validate()?;
        Ok(projected)
    }

    pub(crate) fn logins(&self) -> Result<Self> {
        let rows = self.revisions.iter().filter(|r| matches!(r.record.item, Item::Login { .. }));
        let filtered = Self { revisions: rows.cloned().collect() };
        // Never include another record type to complete a mixed lineage.
        filtered.validate()?;
        Ok(filtered)
    }
}
