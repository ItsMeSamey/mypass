//! Source-held exact semantic revision operation for the append-only app
//! journal and account-encrypted operation feed. Never replay Change using
//! new IDs or timestamps. Before/after digests are PRIVATE encrypted payload
//! fields, not provider-visible metadata or password guesses.
use super::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "snake_case")]
enum OptionalText {
    Clear,
    Set(String),
}
impl OptionalText {
    fn diff(old: &Option<String>, next: &Option<String>) -> Option<Self> {
        if old == next {
            None
        } else {
            Some(match next {
                None => Self::Clear,
                Some(v) => Self::Set(v.clone()),
            })
        }
    }
    fn assign(&self, out: &mut Option<String>) {
        out.zeroize();
        *out = match self {
            Self::Clear => None,
            Self::Set(v) => Some(v.clone()),
        };
    }
}
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct LoginPatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    origin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    notes: Option<OptionalText>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    totp: Option<OptionalText>,
}
fn changed<T: Clone + PartialEq>(old: &T, next: &T) -> Option<T> {
    (old != next).then(|| next.clone())
}
impl LoginPatch {
    fn between(old: &Item, new: &Item) -> Option<Self> {
        let (
            Item::Login {
                title: a,
                origin: b,
                username: c,
                password: d,
                notes: e,
                totp: f,
            },
            Item::Login {
                title: x,
                origin: y,
                username: z,
                password: w,
                notes: v,
                totp: u,
            },
        ) = (old, new)
        else {
            return None;
        };
        Some(Self {
            title: changed(a, x),
            origin: changed(b, y),
            username: changed(c, z),
            password: changed(d, w),
            notes: OptionalText::diff(e, v),
            totp: OptionalText::diff(f, u),
        })
    }
    fn apply(&self, old: &Item) -> Result<Item> {
        let mut item = old.clone();
        let Item::Login {
            title,
            origin,
            username,
            password,
            notes,
            totp,
        } = &mut item
        else {
            return Err(Error::Authentication);
        };
        for (out, change) in [
            (title, &self.title),
            (origin, &self.origin),
            (username, &self.username),
            (password, &self.password),
        ] {
            if let Some(change) = change {
                out.zeroize();
                out.clone_from(change);
            }
        }
        if let Some(change) = &self.notes {
            change.assign(notes);
        }
        if let Some(change) = &self.totp {
            change.assign(totp);
        }
        item.validate()?;
        Ok(item)
    }
}
use crate::portable_import::{Field, PortableEntry, PortableSupplement, PreviousPassword, Uri};

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct PortablePatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    notes: Option<OptionalText>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    favorite: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fields: Option<Vec<Field>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    password_history_suffix: Vec<PreviousPassword>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    username: Option<OptionalText>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    password: Option<OptionalText>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    totp: Option<OptionalText>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    urls: Option<Vec<Uri>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    supplement: Option<PortableSupplement>,
}
impl PortablePatch {
    fn between(old: &Item, new: &Item) -> Result<Option<Self>> {
        let (Item::Portable { entry: a }, Item::Portable { entry: b }) = (old, new) else {
            return Ok(None);
        };
        if !crate::portable_edit::same_lineage(a, b) {
            return Err(Error::Authentication);
        }
        let (username, password, totp, urls) = match (&a.login, &b.login) {
            (Some(a), Some(b)) => (
                OptionalText::diff(&a.username, &b.username),
                OptionalText::diff(&a.password, &b.password),
                OptionalText::diff(&a.totp, &b.totp),
                changed(&a.urls, &b.urls),
            ),
            (None, None) => (None, None, None, None),
            _ => return Err(Error::Authentication),
        };
        let patch = Self {
            title: changed(&a.title, &b.title),
            notes: OptionalText::diff(&a.notes, &b.notes),
            favorite: changed(&a.favorite, &b.favorite),
            fields: changed(&a.fields, &b.fields),
            password_history_suffix: b.password_history[a.password_history.len()..].to_vec(),
            username,
            password,
            totp,
            urls,
            supplement: if a.supplement == b.supplement {
                None
            } else {
                b.supplement.clone()
            },
        };
        // Fail closed if a future mutable schema field is forgotten.
        if patch.apply(a)? != *new {
            return Err(Error::Authentication);
        }
        Ok(Some(patch))
    }
    fn apply(&self, old: &PortableEntry) -> Result<Item> {
        let mut entry = old.clone();
        if let Some(v) = &self.title {
            entry.title.zeroize();
            entry.title.clone_from(v);
        }
        if let Some(v) = &self.notes {
            v.assign(&mut entry.notes);
        }
        if let Some(v) = self.favorite {
            entry.favorite = v;
        }
        if let Some(v) = &self.fields {
            entry.fields.zeroize();
            entry.fields.clone_from(v);
        }
        if self.password_history_suffix.len()
            > 1024usize
                .checked_sub(entry.password_history.len())
                .ok_or(Error::Authentication)?
        {
            return Err(Error::TooLarge);
        }
        entry
            .password_history
            .extend_from_slice(&self.password_history_suffix);
        if self.username.is_some()
            || self.password.is_some()
            || self.totp.is_some()
            || self.urls.is_some()
        {
            let login = entry.login.as_mut().ok_or(Error::Authentication)?;
            if let Some(v) = &self.username {
                v.assign(&mut login.username);
            }
            if let Some(v) = &self.password {
                v.assign(&mut login.password);
            }
            if let Some(v) = &self.totp {
                v.assign(&mut login.totp);
            }
            if let Some(v) = &self.urls {
                login.urls.zeroize();
                login.urls.clone_from(v);
            }
        }
        if let Some(v) = &self.supplement {
            entry.supplement.zeroize();
            entry.supplement = Some(v.clone());
        }
        if !crate::portable_edit::same_lineage(old, &entry) {
            return Err(Error::Authentication);
        }
        entry.validate()?;
        Ok(Item::Portable { entry })
    }
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "snake_case")]
enum Data {
    // New item, attachment or one actually modified non-Login item. Never
    // include the whole vault. Typed field patches for other variants follow
    // the same exact reconstruction before/after validation.
    Full {
        #[serde(with = "crate::model::WireItem")]
        item: Item,
    },
    Login(LoginPatch),
    Portable(PortablePatch),
    Keep, // Delete/restore or identical resulting item: inherit parent bytes.
}

/// Packed canonical operation metadata; item patch data remains typed Serde
/// to reuse the actual existing schema. No padding, base64 or decimal ID arrays
/// in the per-operation header.
pub(crate) struct RevisionOperation {
    version: u8,
    request: Id,
    revision: Id,
    item: Id,
    parent: Option<Id>,
    also: Vec<Id>,
    dependencies: Vec<Id>,
    conflict: bool,
    deleted: Option<u64>,
    before: Option<[u8; 32]>,
    after: [u8; 32],
    data: Data,
}
const OP_MAGIC: &[u8; 4] = b"MPRO";
const OP_BASE: usize = 4 + 1 + 1 + 16 * 3 + 32 + 2 + 2 + 4;
struct Decoder<'a>(&'a [u8]);
impl<'a> Decoder<'a> {
    fn slice(&mut self, n: usize) -> Result<&'a [u8]> {
        let (front, rest) = self.0.split_at_checked(n).ok_or(Error::Authentication)?;
        self.0 = rest;
        Ok(front)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.slice(N)?.try_into().map_err(|_| Error::Authentication)
    }
    fn ids(&mut self, n: usize) -> Result<Vec<Id>> {
        if n > LIMIT {
            return Err(Error::TooLarge);
        }
        let raw = self.slice(n.checked_mul(16).ok_or(Error::TooLarge)?)?;
        let mut ids = Vec::with_capacity(n);
        for id in raw.chunks_exact(16) {
            ids.push(id.try_into().map_err(|_| Error::Authentication)?);
        }
        Ok(ids)
    }
}

// Reject semantically equivalent noncanonical JSON aliases without allocating
// a second full plaintext buffer. Only exact typed data serialization accepted.
struct ExactWriter<'a>(&'a [u8]);
impl io::Write for ExactWriter<'_> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        if !self.0.starts_with(b) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.0 = &self.0[b.len()..];
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
struct HashWriter(Sha256);
impl io::Write for HashWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
fn record_digest(record: &Record) -> Result<[u8; 32]> {
    let mut writer = HashWriter(Sha256::new());
    writer.0.update(b"MyPass/private revision record v1\0");
    serde_json::to_writer(&mut writer, record).map_err(|_| Error::Invalid)?;
    Ok(writer.0.finalize().into())
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Applied {
    Changed,
    Replayed,
}

impl RevisionOperation {
    pub(crate) fn request_id(&self) -> Id {
        self.request
    }
    /// Extract an already authenticated, exact committed source revision.
    /// No Change::apply, timestamp invention, or full vault serialization.
    pub(crate) fn from_history(history: &History, reference: ItemRef) -> Result<Self> {
        let pos = history
            .revisions
            .iter()
            .position(|r| r.reference() == reference)
            .ok_or(Error::Missing)?;
        let revision = &history.revisions[pos];
        let row = &revision.record;
        let prior = revision
            .parent
            .map(|id| {
                history.find(ItemRef {
                    id: row.id,
                    revision: id,
                })
            })
            .transpose()?;
        let mut dependencies = Vec::new();
        // Existing v3 History conflict validation records whether earlier
        // siblings branched. Preserve all exact prior same-item prerequisites
        // only for this rare observed-conflict case; ordinary ops stay small.
        if revision.conflict {
            dependencies.extend(
                history.revisions[..pos]
                    .iter()
                    .filter(|r| r.record.id == row.id)
                    .map(|r| r.revision),
            );
        }
        let hidden_parent = match &row.item {
            Item::Attachment { parent, .. } => Some((*parent, true)),
            Item::Archive { parent, .. } => Some((*parent, false)),
            _ => None,
        };
        if let Some((parent, is_attachment)) = hidden_parent {
            let root = history.revisions[..pos]
                .iter()
                .find(|r| {
                    r.record.id == parent
                        && if is_attachment {
                            attachments::is_note(&r.record.item)
                        } else {
                            !r.record.item.hidden()
                        }
                })
                .ok_or(Error::Missing)?;
            dependencies.push(root.revision);
        }
        Self::from_row(revision, prior, dependencies)
    }
    fn from_row(
        revision: &Revision,
        prior: Option<&Revision>,
        mut dependencies: Vec<Id>,
    ) -> Result<Self> {
        let row = &revision.record;
        if prior.map(|r| r.revision) != revision.parent
            || prior.is_some_and(|r| r.record.id != row.id)
        {
            return Err(Error::Authentication);
        }
        let before = prior.map(|r| record_digest(&r.record)).transpose()?;
        let data = match prior {
            Some(prior) if prior.record.item == row.item => Data::Keep,
            Some(prior) => match LoginPatch::between(&prior.record.item, &row.item) {
                Some(patch) => Data::Login(patch),
                None => match PortablePatch::between(&prior.record.item, &row.item)? {
                    Some(patch) => Data::Portable(patch),
                    None => Data::Full {
                        item: row.item.clone(),
                    },
                },
            },
            None => Data::Full {
                item: row.item.clone(),
            },
        };
        dependencies.retain(|id| Some(*id) != revision.parent && !revision.also.contains(id));
        dependencies.sort_unstable();
        dependencies.dedup();
        let operation = Self {
            version: 1,
            request: revision.request,
            revision: revision.revision,
            item: row.id,
            parent: revision.parent,
            also: revision.also.clone(),
            dependencies,
            conflict: revision.conflict,
            deleted: row.deleted,
            before,
            after: record_digest(row)?,
            data,
        };
        operation.check()?;
        Ok(operation)
    }
    fn check(&self) -> Result<()> {
        if self.version != 1
            || self.request == ZERO
            || self.revision == ZERO
            || self.item == ZERO
            || self.after == [0; 32]
            || self.parent == Some(ZERO)
            || self.parent == Some(self.revision)
            || self.also.len() > LIMIT
            || self.dependencies.len() > LIMIT
            || self.also.windows(2).any(|w| w[0] >= w[1])
            || self.dependencies.windows(2).any(|w| w[0] >= w[1])
            || self
                .also
                .iter()
                .chain(&self.dependencies)
                .any(|id| *id == ZERO || *id == self.revision || Some(*id) == self.parent)
            || self
                .dependencies
                .iter()
                .any(|id| self.also.binary_search(id).is_ok())
            || self.parent.is_some() != self.before.is_some()
            || self.before == Some([0; 32])
        {
            return Err(Error::Authentication);
        }
        if self.parent.is_none()
            && (!self.also.is_empty()
                || self.deleted.is_some()
                || self.conflict
                || !matches!(&self.data, Data::Full { .. }))
        {
            return Err(Error::Authentication);
        }
        Ok(())
    }
    pub(crate) fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.check()?;
        let data_size = serialized_size(&self.data)?;
        let size = OP_BASE
            .checked_add(if self.parent.is_some() { 48 } else { 0 })
            .and_then(|v| v.checked_add(if self.deleted.is_some() { 8 } else { 0 }))
            .and_then(|v| v.checked_add(16 * (self.also.len() + self.dependencies.len())))
            .and_then(|v| v.checked_add(data_size))
            .ok_or(Error::TooLarge)?;
        if size > MAX_BODY {
            return Err(Error::TooLarge);
        }
        let mut buf = Zeroizing::new(Vec::new());
        buf.try_reserve_exact(size).map_err(|_| Error::Resource)?;
        buf.extend_from_slice(OP_MAGIC);
        buf.push(self.version);
        buf.push(
            u8::from(self.parent.is_some())
                | (u8::from(self.deleted.is_some()) << 1)
                | (u8::from(self.conflict) << 2),
        );
        buf.extend_from_slice(&self.request);
        buf.extend_from_slice(&self.revision);
        buf.extend_from_slice(&self.item);
        if let (Some(parent), Some(before)) = (self.parent, self.before) {
            buf.extend_from_slice(&parent);
            buf.extend_from_slice(&before);
        }
        if let Some(deleted) = self.deleted {
            buf.extend_from_slice(&deleted.to_be_bytes());
        }
        buf.extend_from_slice(&self.after);
        buf.extend_from_slice(
            &u16::try_from(self.also.len())
                .map_err(|_| Error::TooLarge)?
                .to_be_bytes(),
        );
        buf.extend_from_slice(
            &u16::try_from(self.dependencies.len())
                .map_err(|_| Error::TooLarge)?
                .to_be_bytes(),
        );
        buf.extend_from_slice(
            &u32::try_from(data_size)
                .map_err(|_| Error::TooLarge)?
                .to_be_bytes(),
        );
        for id in self.also.iter().chain(&self.dependencies) {
            buf.extend_from_slice(id);
        }
        serde_json::to_writer(&mut *buf, &self.data).map_err(|_| Error::Invalid)?;
        if buf.len() != size {
            return Err(Error::Authentication);
        }
        Ok(buf)
    }
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self> {
        if !(OP_BASE + 1..=MAX_BODY).contains(&bytes.len()) {
            return Err(Error::TooLarge);
        }
        let mut d = Decoder(bytes);
        if d.slice(4)? != OP_MAGIC {
            return Err(Error::Authentication);
        }
        let [version, flags] = d.array::<2>()?;
        if version != 1 || flags & !7 != 0 {
            return Err(Error::Authentication);
        }
        let request = d.array()?;
        let revision = d.array()?;
        let item = d.array()?;
        let (parent, before) = if flags & 1 != 0 {
            (Some(d.array()?), Some(d.array()?))
        } else {
            (None, None)
        };
        let deleted = if flags & 2 != 0 {
            Some(u64::from_be_bytes(d.array()?))
        } else {
            None
        };
        let after = d.array()?;
        let also_count = u16::from_be_bytes(d.array()?) as usize;
        let dependency_count = u16::from_be_bytes(d.array()?) as usize;
        let data_size = u32::from_be_bytes(d.array()?) as usize;
        let also = d.ids(also_count)?;
        let dependencies = d.ids(dependency_count)?;
        if data_size != d.0.len() || data_size == 0 {
            return Err(Error::Authentication);
        }
        let raw = d.slice(data_size)?;
        let data = serde_json::from_slice(raw).map_err(|_| Error::Authentication)?;
        let mut exact = ExactWriter(raw);
        serde_json::to_writer(&mut exact, &data).map_err(|_| Error::Authentication)?;
        if !exact.0.is_empty() {
            return Err(Error::Authentication);
        }
        let op = Self {
            version,
            request,
            revision,
            item,
            parent,
            also,
            dependencies,
            conflict: flags & 4 != 0,
            deleted,
            before,
            after,
            data,
        };
        op.check()?;
        Ok(op)
    }
    fn reconstruct(&self, history: &History) -> Result<Revision> {
        self.reconstruct_indexed(|id| history.revisions.iter().find(|r| r.revision == id))
    }
    fn reconstruct_indexed<'a>(
        &self,
        known: impl Fn(Id) -> Option<&'a Revision>,
    ) -> Result<Revision> {
        self.check()?;
        // Cross-writer dependencies are requested from the authenticated
        // app-owned catalog. Missing prerequisites are pending, not lost.
        for id in self.also.iter().chain(&self.dependencies) {
            if known(*id).is_none() {
                return Err(Error::Missing);
            }
        }
        let prior = self
            .parent
            .map(|id| {
                known(id)
                    .filter(|r| r.record.id == self.item)
                    .ok_or(Error::Missing)
            })
            .transpose()?;
        if prior.map(|r| record_digest(&r.record)).transpose()? != self.before {
            return Err(Error::Authentication);
        }
        let item = match &self.data {
            Data::Full { item } => item.clone(),
            Data::Login(patch) => patch.apply(&prior.ok_or(Error::Authentication)?.record.item)?,
            Data::Portable(patch) => {
                let Item::Portable { entry } = &prior.ok_or(Error::Authentication)?.record.item
                else {
                    return Err(Error::Authentication);
                };
                patch.apply(entry)?
            }
            Data::Keep => prior.ok_or(Error::Authentication)?.record.item.clone(),
        };
        item.validate()?;
        let record = Record {
            id: self.item,
            deleted: self.deleted,
            item,
        };
        if record_digest(&record)? != self.after {
            return Err(Error::Authentication);
        }
        Ok(Revision {
            request: self.request,
            revision: self.revision,
            parent: self.parent,
            also: self.also.clone(),
            conflict: self.conflict,
            record,
        })
    }
    /// Exact idempotent authenticated op application. No fresh IDs, no
    /// wall-clock replay, no whole-vault clone. Current validation is retained
    /// for correctness; incremental indexes/reserve budgets need separate
    /// measured proof before replacing its whole-history validation scan.
    pub(crate) fn apply(&self, history: &mut History) -> Result<Applied> {
        let revision = self.reconstruct(history)?;
        if let Some(old) = history
            .revisions
            .iter()
            .find(|r| r.revision == self.revision)
        {
            return if old.same(&revision) {
                Ok(Applied::Replayed)
            } else {
                Err(Error::Conflict)
            };
        }
        if history.revisions.iter().any(|r| r.request == self.request) {
            return Err(Error::Conflict);
        }
        if history.revisions.len() >= LIMIT {
            return Err(Error::TooLarge);
        }
        history.revisions.push(revision);
        if let Err(error) = history.validate() {
            history.revisions.pop();
            return Err(error);
        }
        Ok(Applied::Changed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::token;
    fn login(password: &str) -> Item {
        Item::Login {
            title: "synthetic".into(),
            origin: "https://example.test".into(),
            username: "fixture".into(),
            password: password.into(),
            notes: None,
            totp: None,
        }
    }
    #[test]
    fn exact_login_patch_delete_restore_and_replay() {
        let mut source = History::new();
        let root = source
            .apply(token().unwrap(), Change::Insert(login("first")))
            .unwrap()
            .item;
        let mut peer = source.clone();
        let changed = source
            .apply(token().unwrap(), Change::Replace(root, login("second")))
            .unwrap()
            .item;
        for reference in [
            changed,
            source
                .apply(token().unwrap(), Change::Delete(changed))
                .unwrap()
                .item,
        ] {
            let op = RevisionOperation::from_history(&source, reference).unwrap();
            let bytes = op.encode().unwrap();
            let decoded = RevisionOperation::decode(&bytes).unwrap();
            assert_eq!(&*decoded.encode().unwrap(), &*bytes);
            assert!(bytes.len() < 700);
            for end in 0..bytes.len() {
                assert!(RevisionOperation::decode(&bytes[..end]).is_err());
            }
            let mut trailing = bytes.to_vec();
            trailing.push(0);
            assert!(RevisionOperation::decode(&trailing).is_err());
            // Reframe a whitespace-only alias with updated length; decoding
            // must reject since exact canonical Data bytes are authority.
            let mut alias = bytes.to_vec();
            let len_pos = 4
                + 1
                + 1
                + 16 * 3
                + 48
                + (if decoded.deleted.is_some() { 8 } else { 0 })
                + 32
                + 2
                + 2;
            let size = u32::from_be_bytes(alias[len_pos..len_pos + 4].try_into().unwrap());
            alias[len_pos..len_pos + 4].copy_from_slice(&(size + 1).to_be_bytes());
            alias.push(b' ');
            assert!(RevisionOperation::decode(&alias).is_err());
            let mut flags = bytes.to_vec();
            flags[5] |= 0x80;
            assert!(RevisionOperation::decode(&flags).is_err());
            assert_eq!(decoded.apply(&mut peer), Ok(Applied::Changed));
            assert_eq!(decoded.apply(&mut peer), Ok(Applied::Replayed));
        }
        let trash = source.summaries(View::Trash)[0].item;
        let restored = source
            .apply(token().unwrap(), Change::Restore(trash))
            .unwrap()
            .item;
        let op = RevisionOperation::from_history(&source, restored).unwrap();
        assert_eq!(op.apply(&mut peer), Ok(Applied::Changed));
        assert!(peer.identical(&source));
        assert_eq!(peer.count(), 4);
        let mut invalid = RevisionOperation::from_history(&source, changed).unwrap();
        invalid.after[0] ^= 1;
        assert_eq!(invalid.apply(&mut peer), Err(Error::Authentication));
        assert!(peer.identical(&source));
    }
    #[test]
    fn observed_sibling_conflict_requires_missing_basis_and_preserves_unique_history() {
        let mut source = History::new();
        let root = source
            .apply(token().unwrap(), Change::Insert(login("root")))
            .unwrap()
            .item;
        let mut peer = source.clone();
        let first = source
            .apply(
                token().unwrap(),
                Change::Replace(root, login("first branch")),
            )
            .unwrap()
            .item;
        let second = source
            .apply(
                token().unwrap(),
                Change::Replace(root, login("second branch")),
            )
            .unwrap()
            .item;
        let branch = RevisionOperation::from_history(&source, second).unwrap();
        assert_eq!(branch.apply(&mut peer), Err(Error::Missing));
        assert_eq!(peer.count(), 1);
        assert_eq!(
            RevisionOperation::from_history(&source, first)
                .unwrap()
                .apply(&mut peer),
            Ok(Applied::Changed)
        );
        assert_eq!(branch.apply(&mut peer), Ok(Applied::Changed));
        assert!(peer.identical(&source));
    }
}

#[cfg(all(test, feature = "centeral"))]
mod benchmark;

pub(crate) mod indexed;

pub(crate) mod checkpoint;

#[cfg(all(test, feature = "centeral"))]
mod pipeline_fixture;

pub(crate) mod progress;

pub(crate) mod batch;

pub(crate) mod migration;
