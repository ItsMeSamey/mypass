//! Derived in-memory operation admission index. One initial complete validation,
//! then exact native history semantic checks and escaped-size/Trash reserve
//! accounting for only the changed revision + superseded heads. No provider
//! catalogue or persistent per-revision index; rebuild from app checkpoint.
use super::*;
use std::collections::{HashMap, HashSet};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Reserve {
    slots: usize,
    bytes: usize,
}
impl Reserve {
    fn for_head(row: &Revision, parent_deleted: bool) -> Result<Self> {
        if row.record.item.hidden() {
            return Ok(Self::default());
        }
        let slots = if row.record.deleted.is_some() {
            1
        } else if parent_deleted {
            0
        } else {
            2
        };
        let bytes = if slots == 0 {
            0
        } else {
            slots * (serialized_size(&row.record)? + TRANSITION) + if slots == 2 { 16 } else { 0 }
        };
        Ok(Self { slots, bytes })
    }
}
#[derive(Clone, Default)]
struct Index {
    by_rev: HashMap<Id, usize>,
    requests: HashMap<Id, usize>,
    roots: HashSet<Id>,
    parents: HashSet<Id>,
    branched: HashSet<Id>,
    notes: HashSet<Id>,
    visible: HashSet<Id>,
    archive_sequence: HashMap<Id, u64>,
    passkeys: HashSet<(String, Vec<u8>)>,
    reserves: HashMap<Id, Reserve>,
    heads: HashMap<Id, usize>,
    serialized: usize,
    reserve: Reserve,
}
struct Pending {
    keys: Vec<(String, Vec<u8>)>,
    branch: bool,
    reserve: Reserve,
    total_reserve: Reserve,
    heads: usize,
    serialized: usize,
}
impl Index {
    fn lookup<'a>(&self, history: &'a History, id: Id) -> Option<&'a Revision> {
        self.by_rev
            .get(&id)
            .and_then(|&pos| history.revisions.get(pos))
    }
    fn lookup_combined<'a>(
        &self,
        history: &'a History,
        pending: &'a [Revision],
        id: Id,
    ) -> Option<&'a Revision> {
        let p = *self.by_rev.get(&id)?;
        if p < history.revisions.len() {
            history.revisions.get(p)
        } else {
            pending.get(p - history.revisions.len())
        }
    }
    fn prepare(
        &mut self,
        history: &History,
        pending: &[Revision],
        row: &Revision,
        enforce_budget: bool,
    ) -> Result<Pending> {
        let item = &row.record.item;
        let id = row.record.id;
        if id == ZERO
            || row.request == ZERO
            || row.revision == ZERO
            || self.by_rev.contains_key(&row.revision)
            || self.requests.contains_key(&row.request)
            || item.validate().is_err()
        {
            return Err(Error::Authentication);
        }
        if let Item::Archive {
            parent, sequence, ..
        } = item
        {
            if row.parent.is_some() || !self.visible.contains(parent) || *sequence > LIMIT as u64 {
                return Err(Error::Authentication);
            }
        }
        if let Item::Attachment { parent, .. } = item {
            if row.parent.is_some() || !self.notes.contains(parent) {
                return Err(Error::Authentication);
            }
        }
        if !row.also.is_empty() {
            if row.parent.is_none() || row.also.windows(2).any(|w| w[0] >= w[1]) {
                return Err(Error::Authentication);
            }
            for extra in &row.also {
                if Some(*extra) == row.parent
                    || self
                        .lookup_combined(history, pending, *extra)
                        .is_none_or(|p| p.record.id != id)
                {
                    return Err(Error::Authentication);
                }
            }
        }
        let mut keys = Vec::new();
        let mut parent_deleted = false;
        let mut branch = false;
        match row.parent {
            None => {
                if row.record.deleted.is_some() || self.roots.contains(&id) {
                    return Err(Error::Authentication);
                }
                if let Item::Portable { entry } = item {
                    if entry.folder_id.is_some() && entry.folder_name.is_none() {
                        return Err(Error::Authentication);
                    }
                    if entry.source_default_match.is_none()
                        && entry.login.as_ref().is_some_and(|l| {
                            l.urls
                                .iter()
                                .any(|u| u.uri.is_some() && u.match_mode.is_none())
                        })
                    {
                        return Err(Error::Authentication);
                    }
                    if id != portable_identity(entry, b"item")
                        || row.revision != portable_identity(entry, b"root")
                        || row.request != portable_identity(entry, b"request")
                    {
                        return Err(Error::Authentication);
                    }
                    if let Some(login) = &entry.login {
                        for key in &login.passkeys {
                            let k = (key.rp_id.clone(), key.credential_id.clone());
                            if self.passkeys.contains(&k) || keys.contains(&k) {
                                return Err(Error::Authentication);
                            }
                            keys.push(k);
                        }
                    }
                }
            }
            Some(parent) => {
                let prior = self
                    .lookup_combined(history, pending, parent)
                    .ok_or(Error::Authentication)?;
                let p = &prior.record;
                if p.id != id
                    || (p.deleted.is_some()
                        && row.record.deleted.is_some()
                        && (row.also.is_empty() || p.deleted != row.record.deleted))
                    || ((p.deleted.is_some() || row.record.deleted.is_some()) && p.item != *item)
                {
                    return Err(Error::Authentication);
                }
                match (&p.item, item) {
                    (Item::Attachment { .. } | Item::Archive { .. }, _) => {
                        return Err(Error::Authentication)
                    }
                    (Item::Portable { entry: a }, Item::Portable { entry: b })
                        if crate::portable_edit::same_lineage(a, b) => {}
                    (Item::Portable { .. }, _) | (_, Item::Portable { .. }) => {
                        return Err(Error::Authentication)
                    }
                    _ => {}
                }
                parent_deleted = p.deleted.is_some();
                branch = self.parents.contains(&parent);
            }
        }
        if row.conflict && !branch && !self.branched.contains(&id) {
            return Err(Error::Authentication);
        }
        let mut total = self.reserve;
        let mut heads = self
            .heads
            .get(&id)
            .copied()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(Error::TooLarge)?;
        for parent in row.parents() {
            if !self.parents.contains(&parent) {
                heads = heads.checked_sub(1).ok_or(Error::Authentication)?;
            }
            if let Some(r) = self.reserves.get(&parent) {
                total.bytes = total
                    .bytes
                    .checked_sub(r.bytes)
                    .ok_or(Error::Authentication)?;
                total.slots = total
                    .slots
                    .checked_sub(r.slots)
                    .ok_or(Error::Authentication)?;
            }
        }
        let reserve = Reserve::for_head(row, parent_deleted)?;
        total.bytes = total
            .bytes
            .checked_add(reserve.bytes)
            .ok_or(Error::TooLarge)?;
        total.slots = total
            .slots
            .checked_add(reserve.slots)
            .ok_or(Error::TooLarge)?;
        let serialized = self
            .serialized
            .checked_add(serialized_size(row)?)
            .and_then(|v| v.checked_add(usize::from(!self.by_rev.is_empty())))
            .ok_or(Error::TooLarge)?;
        if enforce_budget
            && (self.by_rev.len() + 1 + total.slots > LIMIT
                || serialized
                    .checked_add(total.bytes)
                    .is_none_or(|v| v > MAX_BODY - ENVELOPE))
        {
            return Err(Error::TooLarge);
        }
        // Reserve all mutating index storage before durable commit callback;
        // no allocation required to publish the staged row afterward.
        self.by_rev.try_reserve(1).map_err(|_| Error::Resource)?;
        self.requests.try_reserve(1).map_err(|_| Error::Resource)?;
        self.roots
            .try_reserve(usize::from(row.parent.is_none()))
            .map_err(|_| Error::Resource)?;
        self.parents
            .try_reserve(row.also.len() + usize::from(row.parent.is_some()))
            .map_err(|_| Error::Resource)?;
        self.branched
            .try_reserve(usize::from(branch))
            .map_err(|_| Error::Resource)?;
        self.notes
            .try_reserve(usize::from(attachments::is_note(item)))
            .map_err(|_| Error::Resource)?;
        self.visible
            .try_reserve(usize::from(!item.hidden()))
            .map_err(|_| Error::Resource)?;
        if matches!(item, Item::Archive { .. }) {
            self.archive_sequence
                .try_reserve(1)
                .map_err(|_| Error::Resource)?;
        }
        self.passkeys
            .try_reserve(keys.len())
            .map_err(|_| Error::Resource)?;
        self.heads.try_reserve(1).map_err(|_| Error::Resource)?;
        self.reserves
            .try_reserve(usize::from(reserve.slots > 0))
            .map_err(|_| Error::Resource)?;
        Ok(Pending {
            keys,
            branch,
            reserve,
            total_reserve: total,
            heads,
            serialized,
        })
    }
    fn commit(&mut self, pos: usize, row: &Revision, p: &Pending) {
        let id = row.record.id;
        if let Item::Archive {
            parent, sequence, ..
        } = &row.record.item
        {
            let seen = self.archive_sequence.entry(*parent).or_default();
            *seen = (*seen).max(*sequence);
        }
        for parent in row.parents() {
            self.parents.insert(parent);
            self.reserves.remove(&parent);
        }
        if row.parent.is_none() {
            self.roots.insert(id);
        }
        if p.branch {
            self.branched.insert(id);
        }
        if attachments::is_note(&row.record.item) {
            self.notes.insert(id);
        }
        if !row.record.item.hidden() {
            self.visible.insert(id);
        }
        if p.reserve.slots > 0 {
            self.reserves.insert(row.revision, p.reserve);
        }
        self.heads.insert(id, p.heads);
        self.by_rev.insert(row.revision, pos);
        self.requests.insert(row.request, pos);
        self.reserve = p.total_reserve;
        self.serialized = p.serialized;
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LocalMutation {
    Unchanged(ItemRef),
    Updated(Receipt),
    Replayed(Receipt),
}
pub(crate) struct IndexedHistory {
    history: History,
    index: Index,
}
impl IndexedHistory {
    /// Native locked-inbox retirement verifies original immutable root
    /// insertion semantic, not latest live edited value or receipt ID
    /// alone. Exact same normalization as ordinary native Login insert.
    pub(crate) fn matches_deposit_insert(&self, receipt: Receipt, item: &Item) -> bool {
        let Some(&pos) = self.index.requests.get(&receipt.request) else {
            return false;
        };
        let row = &self.history.revisions[pos];
        if row.receipt() != receipt
            || row.parent.is_some()
            || !row.also.is_empty()
            || row.record.deleted.is_some()
            || row.conflict
        {
            return false;
        }
        if let Item::Login { notes, totp, .. } = item {
            if notes.as_deref() == Some("") || totp.as_deref() == Some("") {
                let mut normalized = item.clone();
                if let Item::Login { notes, totp, .. } = &mut normalized {
                    if notes.as_deref() == Some("") {
                        *notes = None;
                    }
                    if totp.as_deref() == Some("") {
                        *totp = None;
                    }
                }
                return row.record.item == normalized;
            }
            return &row.record.item == item;
        }
        false
    }
    pub(crate) fn new(history: History) -> Result<Self> {
        history.validate()?;
        let mut index = Index {
            serialized: serialized_size(&History::new())?,
            ..Index::default()
        };
        // This retains exact checkpoint validation. Build against the full
        // authenticated History but known indexes admit only preceding revisions.
        for (pos, row) in history.revisions.iter().enumerate() {
            // A valid final merged History may have a transient prefix
            // exceeding reserve credits before a convergence removes heads.
            // Full initial History::validate already checks the FINAL budget.
            let mut pending = index.prepare(&history, &[], row, false)?;
            index.commit(pos, row, &pending);
            index.passkeys.extend(pending.keys.drain(..));
        }
        if index
            .serialized
            .checked_add(index.reserve.bytes)
            .is_none_or(|v| v > MAX_BODY - ENVELOPE)
            || index.by_rev.len() + index.reserve.slots > LIMIT
        {
            return Err(Error::Authentication);
        }
        Ok(Self { history, index })
    }
    // Only for one fully authenticated compact checkpoint staging replay.
    // A valid merged final snapshot may temporarily exceed head reserve
    // credits before later exact convergence resolves the branch.
    pub(super) fn checkpoint_row(&mut self, op: &RevisionOperation) -> Result<()> {
        let row = op.reconstruct_indexed(|id| self.index.lookup(&self.history, id))?;
        if self.index.by_rev.contains_key(&row.revision)
            || self.index.requests.contains_key(&row.request)
        {
            return Err(Error::Authentication);
        }
        let mut pending = self.index.prepare(&self.history, &[], &row, false)?;
        self.history
            .revisions
            .try_reserve(1)
            .map_err(|_| Error::Resource)?;
        let pos = self.history.revisions.len();
        self.index.commit(pos, &row, &pending);
        self.index.passkeys.extend(pending.keys.drain(..));
        self.history.revisions.push(row);
        Ok(())
    }
    pub(super) fn finish_checkpoint(self) -> Result<Self> {
        self.history.validate()?;
        if self.index.serialized != serialized_size(&self.history)?
            || self
                .index
                .serialized
                .checked_add(self.index.reserve.bytes)
                .is_none_or(|n| n > MAX_BODY - ENVELOPE)
            || self.history.count() + self.index.reserve.slots > LIMIT
        {
            return Err(Error::Authentication);
        }
        Ok(self)
    }
    pub(crate) fn history(&self) -> &History {
        &self.history
    }
    pub(crate) fn apply(
        &mut self,
        op: &RevisionOperation,
        durable: impl FnOnce() -> Result<()>,
    ) -> Result<Applied> {
        self.apply_inner(op, durable, false)
    }
    /// Incoming new authenticated writer sequence may carry a semantic
    /// revision already learned through another writer. Its exact receipt
    /// still requires a local durable journal cursor advance.
    pub(crate) fn apply_progress(
        &mut self,
        op: &RevisionOperation,
        durable: impl FnOnce() -> Result<()>,
    ) -> Result<Applied> {
        self.apply_inner(op, durable, true)
    }
    fn apply_inner(
        &mut self,
        op: &RevisionOperation,
        durable: impl FnOnce() -> Result<()>,
        durable_replay: bool,
    ) -> Result<Applied> {
        let row = op.reconstruct_indexed(|id| self.index.lookup(&self.history, id))?;
        if let Some(old) = self.index.lookup(&self.history, row.revision) {
            if !old.same(&row) {
                return Err(Error::Conflict);
            }
            if durable_replay {
                durable()?;
            }
            return Ok(Applied::Replayed);
        }
        if self.index.requests.contains_key(&row.request) {
            return Err(Error::Conflict);
        }
        self.commit_row(row, durable)?;
        Ok(Applied::Changed)
    }

    pub(crate) fn apply_batch(
        &mut self,
        ops: &[RevisionOperation],
        confirm_existing: impl FnOnce() -> Result<()>,
        durable: impl FnOnce() -> Result<()>,
    ) -> Result<usize> {
        self.apply_batch_inner(ops, confirm_existing, durable, false)
    }
    pub(crate) fn apply_batch_progress(
        &mut self,
        ops: &[RevisionOperation],
        durable: impl FnOnce() -> Result<()>,
    ) -> Result<usize> {
        self.apply_batch_inner(ops, || Ok(()), durable, true)
    }
    fn apply_batch_inner(
        &mut self,
        ops: &[RevisionOperation],
        confirm_existing: impl FnOnce() -> Result<()>,
        durable: impl FnOnce() -> Result<()>,
        durable_replay: bool,
    ) -> Result<usize> {
        if ops.is_empty() || ops.len() > LIMIT {
            return Err(Error::TooLarge);
        }
        // Common duplicate batch does not clone even derived metadata.
        let mut all_replayed = true;
        for op in ops {
            let Some(old) = self.index.lookup(&self.history, op.revision) else {
                all_replayed = false;
                break;
            };
            let row = op.reconstruct_indexed(|id| self.index.lookup(&self.history, id))?;
            if !old.same(&row) {
                return Err(Error::Conflict);
            }
        }
        if all_replayed {
            if durable_replay {
                durable()?;
            } else {
                confirm_existing()?;
            }
            return Ok(0);
        }
        let mut index = self.index.clone();
        let mut pending = Vec::<Revision>::new();
        pending
            .try_reserve(ops.len())
            .map_err(|_| Error::Resource)?;
        for op in ops {
            let row =
                op.reconstruct_indexed(|id| index.lookup_combined(&self.history, &pending, id))?;
            if let Some(old) = index.lookup_combined(&self.history, &pending, row.revision) {
                if !old.same(&row) {
                    return Err(Error::Conflict);
                }
                continue;
            }
            if index.requests.contains_key(&row.request) {
                return Err(Error::Conflict);
            }
            // Whole native transaction validates final reserve budget only;
            // intermediate states never visible and can temporarily exceed
            // reserved Trash credits before subsequent batch rows resolve.
            let mut staged = index.prepare(&self.history, &pending, &row, false)?;
            let pos = self.history.revisions.len() + pending.len();
            index.commit(pos, &row, &staged);
            index.passkeys.extend(staged.keys.drain(..));
            pending.push(row);
        }
        if pending.is_empty() {
            if durable_replay {
                durable()?;
            } else {
                confirm_existing()?;
            }
            return Ok(0);
        }
        if index.by_rev.len() + index.reserve.slots > LIMIT
            || index
                .serialized
                .checked_add(index.reserve.bytes)
                .is_none_or(|v| v > MAX_BODY - ENVELOPE)
        {
            return Err(Error::TooLarge);
        }
        self.history
            .revisions
            .try_reserve(pending.len())
            .map_err(|_| Error::Resource)?;
        durable()?;
        let count = pending.len();
        self.history.revisions.extend(pending);
        self.index = index;
        Ok(count)
    }
    pub(crate) fn attachment(
        &mut self,
        request: Id,
        parent: ItemRef,
        name: String,
        content: String,
        durable: impl FnOnce(&RevisionOperation) -> Result<()>,
    ) -> Result<Receipt> {
        if !self.exact_current(parent) {
            return Err(Error::StaleItem);
        }
        let old = self.selected(parent).map_err(|_| Error::StaleItem)?;
        if old.record.deleted.is_some() {
            return Err(Error::StaleItem);
        }
        if !attachments::is_note(&old.record.item) {
            return Err(Error::Unavailable);
        }
        self.add_hidden(
            request,
            parent,
            Item::Attachment {
                parent: parent.id,
                name,
                content,
            },
            durable,
        )
    }
    pub(crate) fn archive(
        &mut self,
        request: Id,
        parent: ItemRef,
        archived: bool,
        durable: impl FnOnce(&RevisionOperation) -> Result<()>,
    ) -> Result<Receipt> {
        if !self.exact_current(parent) {
            return Err(Error::StaleItem);
        }
        let old = self.selected(parent).map_err(|_| Error::StaleItem)?;
        if old.record.deleted.is_some() {
            return Err(Error::StaleItem);
        }
        if old.record.item.hidden() {
            return Err(Error::Unavailable);
        }
        let sequence = self
            .index
            .archive_sequence
            .get(&parent.id)
            .copied()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(Error::TooLarge)?;
        if sequence > LIMIT as u64 {
            return Err(Error::TooLarge);
        }
        self.add_hidden(
            request,
            parent,
            Item::Archive {
                parent: parent.id,
                archived,
                sequence,
            },
            durable,
        )
    }
    fn add_hidden(
        &mut self,
        request: Id,
        parent: ItemRef,
        item: Item,
        durable: impl FnOnce(&RevisionOperation) -> Result<()>,
    ) -> Result<Receipt> {
        if request == ZERO || self.index.requests.contains_key(&request) {
            return Err(Error::Conflict);
        }
        item.validate()?;
        let id = fresh()?;
        let revision = fresh()?;
        if self.index.roots.contains(&id) || self.index.by_rev.contains_key(&revision) {
            return Err(Error::Random);
        }
        let row = Revision {
            request,
            revision,
            parent: None,
            also: vec![],
            conflict: false,
            record: Record {
                id,
                deleted: None,
                item,
            },
        };
        let operation = RevisionOperation::from_row(&row, None, vec![parent.revision])?;
        self.commit_row(row, || durable(&operation))
    }
    /// One authenticated old opaque snapshot raw union. Only previously
    /// missing exact immutable revisions are materialized into native
    /// affected batch, existing duplicate snapshots indexed O(n) exact
    /// identity. No synthesized convergence or old provider deletion.
    /// Durable callback always runs, including no-new-row pages, because
    /// exact historical migration cursor coverage must advance once.
    pub(crate) fn merge_legacy_raw(
        &mut self,
        incoming: &History,
        reserved: &[Id],
        durable: impl FnOnce(&[RevisionOperation]) -> Result<()>,
    ) -> Result<usize> {
        incoming.validate()?;
        let mut known = HashMap::<Id, &Revision>::new();
        let mut visible = HashMap::<Id, Id>::new();
        let mut notes = HashMap::<Id, Id>::new();
        let mut by_item = HashMap::<Id, Vec<Id>>::new();
        let conflict_items: HashSet<Id> = incoming
            .revisions
            .iter()
            .filter(|r| r.conflict)
            .map(|r| r.record.id)
            .collect();
        let mut ops = Vec::new();
        for row in &incoming.revisions {
            let id = row.record.id;
            if let Some(old) = self.index.lookup(&self.history, row.revision) {
                if !old.same(row) {
                    return Err(Error::Conflict);
                }
            } else {
                if reserved.contains(&row.request) || self.index.requests.contains_key(&row.request)
                {
                    return Err(Error::Conflict);
                }
                let prior = row
                    .parent
                    .map(|id| known.get(&id).copied().ok_or(Error::Authentication))
                    .transpose()?;
                let mut dependencies = if row.conflict {
                    by_item.get(&id).cloned().unwrap_or_default()
                } else {
                    Vec::new()
                };
                match &row.record.item {
                    Item::Attachment { parent, .. } => {
                        dependencies.push(*notes.get(parent).ok_or(Error::Authentication)?)
                    }
                    Item::Archive { parent, .. } => {
                        dependencies.push(*visible.get(parent).ok_or(Error::Authentication)?)
                    }
                    _ => {}
                }
                ops.try_reserve(1).map_err(|_| Error::Resource)?;
                ops.push(RevisionOperation::from_row(row, prior, dependencies)?);
            }
            known.insert(row.revision, row);
            if conflict_items.contains(&id) {
                by_item.entry(id).or_default().push(row.revision);
            }
            if !row.record.item.hidden() {
                visible.entry(id).or_insert(row.revision);
            }
            if attachments::is_note(&row.record.item) {
                notes.entry(id).or_insert(row.revision);
            }
        }
        if ops.is_empty() {
            durable(&[])?;
            return Ok(0);
        }
        self.apply_batch(&ops, || Err(Error::Conflict), || durable(&ops))
    }
    /// Exact normal deterministic convergence after complete all-replica
    /// historical source coverage, one native affected batch. Caller must
    /// prove complete frozen fence set before invoking this.
    pub(crate) fn converge_legacy_once(
        &mut self,
        reserved: &[Id],
        durable: impl FnOnce(&[RevisionOperation]) -> Result<()>,
    ) -> Result<usize> {
        let additions = self.history.convergence_rows()?;
        let mut ops = Vec::new();
        ops.try_reserve_exact(additions.len())
            .map_err(|_| Error::Resource)?;
        for row in &additions {
            if reserved.contains(&row.request) {
                return Err(Error::Conflict);
            }
            let prior = row
                .parent
                .map(|id| {
                    self.index
                        .lookup(&self.history, id)
                        .ok_or(Error::Authentication)
                })
                .transpose()?;
            ops.push(RevisionOperation::from_row(row, prior, Vec::new())?);
        }
        if ops.is_empty() {
            durable(&[])?;
            return Ok(0);
        }
        self.apply_batch(&ops, || Err(Error::Conflict), || durable(&ops))
    }
    /// Reviewed portable import preserves exact original stable roots and
    /// optional imported deletion revision. Only newly accepted source
    /// entries are encoded. Existing later edits/tombstones never restore
    /// or overwrite. Final batch index checks original passkey uniqueness
    /// and native size/reservation rules before one app-owned durable write.
    pub(crate) fn import_portable_batch(
        &mut self,
        plan: &crate::portable_import::Plan,
        reserved: &[Id],
        confirm_existing: impl FnOnce() -> Result<()>,
        durable: impl FnOnce(&[RevisionOperation]) -> Result<()>,
    ) -> Result<usize> {
        if !plan.ready_to_commit() {
            return Err(Error::Invalid);
        }
        let mut roots = HashSet::new();
        let mut requests = HashSet::new();
        let mut revisions = HashSet::new();
        let mut ops = Vec::new();
        let mut inserted = 0;
        for entry in &plan.entries {
            entry.validate()?;
            if entry.folder_id.is_some() && entry.folder_name.is_none() {
                return Err(Error::Invalid);
            }
            let id = portable_identity(entry, b"item");
            let root = portable_identity(entry, b"root");
            let request = portable_identity(entry, b"request");
            let deleted = entry.deleted_at()?;
            let item = Item::Portable {
                entry: entry.clone(),
            };
            if self.index.roots.contains(&id) {
                let prior = self
                    .index
                    .lookup(&self.history, root)
                    .ok_or(Error::Conflict)?;
                if prior.record.id != id
                    || prior.parent.is_some()
                    || prior.record.item != item
                    || prior.request != request
                {
                    return Err(Error::Conflict);
                }
                continue;
            }
            if [id, root, request].contains(&ZERO)
                || !roots.insert(id)
                || !requests.insert(request)
                || !revisions.insert(root)
                || self.index.requests.contains_key(&request)
                || self.index.by_rev.contains_key(&root)
                || reserved.contains(&request)
            {
                return Err(Error::Conflict);
            }
            let row = Revision {
                also: vec![],
                request,
                revision: root,
                parent: None,
                conflict: false,
                record: Record {
                    id,
                    deleted: None,
                    item,
                },
            };
            ops.try_reserve(1 + usize::from(deleted.is_some()))
                .map_err(|_| Error::Resource)?;
            ops.push(RevisionOperation::from_row(&row, None, Vec::new())?);
            if let Some(at) = deleted {
                let revision = portable_identity(entry, b"deleted revision");
                let request = portable_identity(entry, b"deleted request");
                if [revision, request].contains(&ZERO)
                    || !requests.insert(request)
                    || !revisions.insert(revision)
                    || self.index.requests.contains_key(&request)
                    || self.index.by_rev.contains_key(&revision)
                    || reserved.contains(&request)
                {
                    return Err(Error::Conflict);
                }
                let mut record = row.record.clone();
                record.deleted = Some(at);
                let tomb = Revision {
                    also: vec![],
                    request,
                    revision,
                    parent: Some(root),
                    conflict: false,
                    record,
                };
                ops.push(RevisionOperation::from_row(&tomb, Some(&row), Vec::new())?);
            }
            inserted += 1;
            if self
                .history
                .count()
                .checked_add(ops.len())
                .is_none_or(|n| n > LIMIT)
            {
                return Err(Error::TooLarge);
            }
        }
        if ops.is_empty() {
            confirm_existing()?;
            return Ok(0);
        }
        let count = self.apply_batch(&ops, || Err(Error::Conflict), || durable(&ops))?;
        if count != ops.len() {
            return Err(Error::Uncertain);
        }
        Ok(inserted)
    }
    /// Original deterministic native batch identity and one atomic affected
    /// revision transaction. No full History clone or unbounded per-item
    /// scan; exact unique current heads come from the same persistent index.
    pub(crate) fn move_batch(
        &mut self,
        request: Id,
        items: &[ItemRef],
        trash_count: usize,
        created: Id,
        migrated: Option<Id>,
        confirm_existing: impl FnOnce() -> Result<()>,
        durable: impl FnOnce(&[RevisionOperation]) -> Result<()>,
    ) -> Result<Receipt> {
        use std::time::{SystemTime, UNIX_EPOCH};
        let (first, _) = super::super::trash::batch_identity(request, items, trash_count)?;
        if request == created || Some(request) == migrated {
            return Err(Error::Conflict);
        }
        if let Some(pos) = self.index.requests.get(&request) {
            let old = &self.history.revisions[*pos];
            if old.revision != first
                || old.record.id != items[0].id
                || old.parent != Some(items[0].revision)
                || old.record.deleted.is_some() != (trash_count != 0)
            {
                return Err(Error::Conflict);
            }
            confirm_existing()?;
            return Ok(old.receipt());
        }
        if self
            .history
            .revisions
            .len()
            .checked_add(items.len())
            .is_none_or(|n| n > LIMIT)
        {
            return Err(Error::TooLarge);
        }
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Clock)?
            .as_secs();
        let mut ops = Vec::new();
        ops.try_reserve_exact(items.len())
            .map_err(|_| Error::Resource)?;
        let mut requests = HashSet::from([created, migrated.unwrap_or(ZERO)]);
        let mut revisions = HashSet::new();
        let mut receipt = None;
        for (n, item) in items.iter().enumerate() {
            if !self.exact_current(*item) {
                return Err(Error::StaleItem);
            }
            let old = self.selected(*item).map_err(|_| Error::StaleItem)?;
            if old.record.deleted.is_some() != (n >= trash_count) {
                return Err(Error::StaleItem);
            }
            if old.record.item.hidden() {
                return Err(Error::Unavailable);
            }
            let operation = if n == 0 { request } else { fresh()? };
            let revision = if n == 0 { first } else { fresh()? };
            if revision == ZERO
                || self.index.by_rev.contains_key(&revision)
                || !revisions.insert(revision)
                || self.index.requests.contains_key(&operation)
                || !requests.insert(operation)
            {
                return Err(Error::Random);
            }
            let mut record = old.record.clone();
            record.deleted = (n < trash_count).then_some(time);
            let row = Revision {
                request: operation,
                revision,
                parent: Some(item.revision),
                also: vec![],
                conflict: false,
                record,
            };
            if receipt.is_none() {
                receipt = Some(row.receipt());
            }
            ops.push(RevisionOperation::from_row(&row, Some(old), Vec::new())?);
        }
        let count = self.apply_batch(&ops, || Err(Error::Conflict), || durable(&ops))?;
        if count != items.len() {
            return Err(Error::Uncertain);
        }
        receipt.ok_or(Error::Uncertain)
    }
    fn commit_row(
        &mut self,
        row: Revision,
        durable: impl FnOnce() -> Result<()>,
    ) -> Result<Receipt> {
        let mut pending = self.index.prepare(&self.history, &[], &row, true)?;
        self.history
            .revisions
            .try_reserve(1)
            .map_err(|_| Error::Resource)?;
        // No in-memory mutation before the actual Journal+anchor durable
        // callback; caller retains exact actor/checkpoint owner throughout.
        durable()?;
        let receipt = row.receipt();
        let pos = self.history.revisions.len();
        self.index.commit(pos, &row, &pending);
        self.index.passkeys.extend(pending.keys.drain(..));
        self.history.revisions.push(row);
        Ok(receipt)
    }
    fn selected(&self, base: ItemRef) -> Result<&Revision> {
        self.index
            .lookup(&self.history, base.revision)
            .filter(|r| r.record.id == base.id)
            .ok_or(Error::Missing)
    }
    fn exact_current(&self, base: ItemRef) -> bool {
        !self.index.parents.contains(&base.revision) && self.index.heads.get(&base.id) == Some(&1)
    }
    /// Generic and dedicated TOTP plans preserve exact original native
    /// validation rules. A separate typed entrypoint admits TOTP seed input;
    /// caller retains generation/known-request checks and durable receipt
    /// semantics. No-op has no new durable request receipt.
    pub(crate) fn change_local(
        &mut self,
        request: Id,
        change: Change,
        confirm_existing: impl FnOnce() -> Result<()>,
        durable: impl FnOnce(&RevisionOperation) -> Result<()>,
    ) -> Result<LocalMutation> {
        self.change_local_inner(request, change, false, confirm_existing, durable)
    }
    pub(crate) fn change_totp(
        &mut self,
        request: Id,
        change: Change,
        confirm_existing: impl FnOnce() -> Result<()>,
        durable: impl FnOnce(&RevisionOperation) -> Result<()>,
    ) -> Result<LocalMutation> {
        match &change {
            Change::Insert(item @ Item::Totp { .. })
            | Change::Replace(_, item @ Item::Totp { .. }) => item.validate()?,
            _ => return Err(Error::Unavailable),
        }
        self.change_local_inner(request, change, true, confirm_existing, durable)
    }
    fn change_local_inner(
        &mut self,
        request: Id,
        mut change: Change,
        typed: bool,
        confirm_existing: impl FnOnce() -> Result<()>,
        durable: impl FnOnce(&RevisionOperation) -> Result<()>,
    ) -> Result<LocalMutation> {
        if request == ZERO {
            return Err(Error::Invalid);
        }
        if let Change::Insert(item) | Change::Replace(_, item) = &change {
            if !typed {
                require_local_access(item)?;
            }
        }
        let base = match &change {
            Change::Insert(_) => None,
            Change::Replace(r, _) | Change::Delete(r) | Change::Restore(r) => Some(*r),
        };
        let replay = self
            .index
            .requests
            .get(&request)
            .map(|&pos| &self.history.revisions[pos]);
        let supplied_seed = matches!(&change,Change::Replace(_,Item::Login{totp:Some(seed),..}) if !seed.is_empty());
        if let Change::Replace(_, Item::Login { notes, totp, .. })
        | Change::Insert(Item::Login { notes, totp, .. }) = &mut change
        {
            if let Some(base) = base {
                if let Item::Login {
                    notes: old,
                    totp: seed,
                    ..
                } = &self.selected(base)?.record.item
                {
                    if notes.is_none() {
                        notes.clone_from(old);
                    }
                    if totp.is_none() {
                        totp.clone_from(seed);
                    }
                }
            }
            if replay.is_some()
                && (totp.is_some()
                    || matches!(
                        replay.map(|r| &r.record.item),
                        Some(Item::Login { totp: Some(_), .. })
                    ))
            {
                return Err(Error::Conflict);
            }
            if notes.as_deref() == Some("") {
                *notes = None;
            }
            if totp.as_deref() == Some("") {
                *totp = None;
            }
        }
        if let Some(r) = replay {
            if typed || !r.matches(&change) {
                return Err(Error::Conflict);
            }
        }
        let prior = if let Some(base) = base {
            let r = self.selected(base)?;
            if r.record.item.hidden() {
                return Err(Error::Unavailable);
            }
            if matches!(&change, Change::Replace(_, _)) {
                if typed {
                    if !matches!(&r.record.item, Item::Totp { .. }) {
                        return Err(Error::Unavailable);
                    }
                    if replay.is_none() {
                        if r.record.deleted.is_some() || self.index.parents.contains(&base.revision)
                        {
                            return Err(Error::Missing);
                        }
                        if self.index.heads.get(&base.id) != Some(&1) {
                            return Err(Error::Conflict);
                        }
                    }
                } else {
                    require_local_access(&r.record.item)?;
                }
            }
            if r.record.deleted.is_some() != matches!(&change, Change::Restore(_)) {
                return Err(if replay.is_some() {
                    Error::Conflict
                } else {
                    Error::Missing
                });
            }
            Some(r)
        } else {
            None
        };
        if let Some(r) = replay {
            let receipt = r.receipt();
            confirm_existing()?;
            return Ok(LocalMutation::Replayed(receipt));
        }
        // Only exact unique current ordinary login/note replace can be a
        // no-op. Never compare a submitted setup secret or create fake request.
        if !typed && !supplied_seed {
            if let (Change::Replace(base, proposed), Some(old)) = (&change, prior) {
                if self.exact_current(*base) {
                    let same = match (&old.record.item, proposed) {
                        (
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
                        ) => {
                            proposed.validate()?;
                            a == x
                                && b == y
                                && c == z
                                && d == w
                                && e == v
                                && f.is_some() == u.is_some()
                        }
                        (Item::SecureNote { .. }, Item::SecureNote { .. }) => {
                            proposed.validate()?;
                            old.record.item == *proposed
                        }
                        _ => false,
                    };
                    if same {
                        confirm_existing()?;
                        return Ok(LocalMutation::Unchanged(*base));
                    }
                }
            }
        }
        let id = if let Some(base) = base {
            base.id
        } else {
            let id = fresh()?;
            if self.index.roots.contains(&id) {
                return Err(Error::Random);
            }
            id
        };
        let revision = fresh()?;
        if self.index.by_rev.contains_key(&revision) {
            return Err(Error::Random);
        }
        let (item, deleted) = match change {
            Change::Insert(item) | Change::Replace(_, item) => {
                item.validate()?;
                (item, None)
            }
            Change::Delete(_) => {
                let stamp = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|_| Error::Clock)?
                    .as_secs();
                (
                    prior.ok_or(Error::Missing)?.record.item.clone(),
                    Some(stamp),
                )
            }
            Change::Restore(_) => (prior.ok_or(Error::Missing)?.record.item.clone(), None),
        };
        let count = self.index.heads.get(&id).copied().unwrap_or(0);
        let base_head = base.is_some_and(|b| !self.index.parents.contains(&b.revision));
        let conflict = count > usize::from(base_head);
        let row = Revision {
            request,
            revision,
            parent: base.map(|b| b.revision),
            also: vec![],
            conflict,
            record: Record { id, deleted, item },
        };
        let deps = if conflict {
            self.history
                .revisions
                .iter()
                .filter(|r| r.record.id == id)
                .map(|r| r.revision)
                .collect()
        } else {
            Vec::new()
        };
        let op = RevisionOperation::from_row(&row, prior, deps)?;
        self.commit_row(row, || durable(&op))
            .map(LocalMutation::Updated)
    }
    fn selected_portable(&self, base: ItemRef) -> Result<&PortableEntry> {
        let row = self
            .index
            .lookup(&self.history, base.revision)
            .ok_or(Error::StaleItem)?;
        if row.record.id != base.id
            || row.record.deleted.is_some()
            || self.index.parents.contains(&base.revision)
            || self.index.heads.get(&base.id) != Some(&1)
        {
            return Err(Error::StaleItem);
        }
        let Item::Portable { entry } = &row.record.item else {
            return Err(Error::StaleItem);
        };
        Ok(entry)
    }
    /// Current native typed edit semantics, but no cloning whole Document,
    /// scanning all rows, resealing or writing full checkpoint. Only selected
    /// item private fields, exact one new revision and durable app operation.
    /// Caller retains Engine known_request (created_by etc), disclosure and
    /// generation fences; no-op uses current checkpoint/journal confirmation,
    /// never returns a fabricated new request receipt.
    pub(crate) fn edit_portable(
        &mut self,
        request: Id,
        base: ItemRef,
        edit: &crate::portable_edit::Edit,
        confirm_existing: impl FnOnce() -> Result<()>,
        durable: impl FnOnce(&RevisionOperation) -> Result<()>,
    ) -> Result<Option<Receipt>> {
        if request == ZERO || self.index.requests.contains_key(&request) {
            return Err(Error::Conflict);
        }
        let prior = self.selected_portable(base)?;
        let mut next = prior.clone();
        crate::portable_edit::apply(&mut next, edit)?;
        let selected = if &next == prior { None } else { Some(next) };
        self.commit_portable(request, base, selected, confirm_existing, durable)
    }
    pub(crate) fn edit_portable_form(
        &mut self,
        request: Id,
        base: ItemRef,
        edits: &[crate::portable_edit::Edit],
        confirm_existing: impl FnOnce() -> Result<()>,
        durable: impl FnOnce(&RevisionOperation) -> Result<()>,
    ) -> Result<Option<Receipt>> {
        if request == ZERO || self.index.requests.contains_key(&request) {
            return Err(Error::Conflict);
        }
        let selected = crate::portable_edit::batch(self.selected_portable(base)?, edits)?;
        self.commit_portable(request, base, selected, confirm_existing, durable)
    }
    pub(crate) fn undo_portable(
        &mut self,
        request: Id,
        base: ItemRef,
        confirm_existing: impl FnOnce() -> Result<()>,
        durable: impl FnOnce(&RevisionOperation) -> Result<()>,
    ) -> Result<Option<Receipt>> {
        if request == ZERO || self.index.requests.contains_key(&request) {
            return Err(Error::Conflict);
        }
        let current = self.selected_portable(base)?;
        let selected = self.selected(base)?;
        let parent = selected.parent.ok_or(Error::Unavailable)?;
        let prior = self.selected(ItemRef {
            id: base.id,
            revision: parent,
        })?;
        if prior.record.deleted.is_some() {
            return Err(Error::Unavailable);
        }
        let Item::Portable { entry: previous } = &prior.record.item else {
            return Err(Error::Authentication);
        };
        let next = crate::portable_edit::undo(current, previous)?;
        let selected = if &next == current { None } else { Some(next) };
        self.commit_portable(request, base, selected, confirm_existing, durable)
    }
    fn commit_portable(
        &mut self,
        request: Id,
        base: ItemRef,
        selected: Option<PortableEntry>,
        confirm_existing: impl FnOnce() -> Result<()>,
        durable: impl FnOnce(&RevisionOperation) -> Result<()>,
    ) -> Result<Option<Receipt>> {
        let Some(next) = selected else {
            confirm_existing()?;
            return Ok(None);
        };
        if !crate::portable_edit::same_lineage(self.selected_portable(base)?, &next) {
            return Err(Error::Authentication);
        }
        let revision = fresh()?;
        if self.index.by_rev.contains_key(&revision) {
            return Err(Error::Random);
        }
        let row = Revision {
            request,
            revision,
            parent: Some(base.revision),
            also: vec![],
            conflict: false,
            record: Record {
                id: base.id,
                deleted: None,
                item: Item::Portable { entry: next },
            },
        };
        let previous = self
            .index
            .lookup(&self.history, base.revision)
            .ok_or(Error::StaleItem)?;
        let operation = RevisionOperation::from_row(&row, Some(previous), Vec::new())?;
        self.commit_row(row, || durable(&operation)).map(Some)
    }
    /// Exact one trusted native passkey-registration/local portable insert.
    /// Existing registration has already validated platform UV, RP and
    /// selected generation. No arbitrary Plan from caller, duplicate keys,
    /// implicit restore, or fallback full snapshot. Bulk imported tombstones
    /// are a separate atomic multi-operation transaction, not this method.
    pub(crate) fn insert_portable_single(
        &mut self,
        plan: &crate::portable_import::Plan,
        reserved_requests: &[Id],
        durable: impl FnOnce(&RevisionOperation) -> Result<()>,
    ) -> Result<Receipt> {
        if !plan.ready_to_commit() || plan.entries.len() != 1 {
            return Err(Error::Invalid);
        }
        let entry = &plan.entries[0];
        entry.validate()?;
        if entry.deleted_at()?.is_some() || entry.folder_id.is_some() && entry.folder_name.is_none()
        {
            return Err(Error::Invalid);
        }
        let id = portable_identity(entry, b"item");
        let revision = portable_identity(entry, b"root");
        let request = portable_identity(entry, b"request");
        if [id, revision, request].contains(&ZERO)
            || self.index.roots.contains(&id)
            || self.index.by_rev.contains_key(&revision)
            || self.index.requests.contains_key(&request)
            || reserved_requests.contains(&request)
        {
            return Err(Error::Conflict);
        }
        if let Some(login) = &entry.login {
            let mut new_keys = HashSet::new();
            for key in &login.passkeys {
                let k = (key.rp_id.clone(), key.credential_id.clone());
                if self.index.passkeys.contains(&k) || !new_keys.insert(k) {
                    return Err(Error::Conflict);
                }
            }
        }
        let row = Revision {
            request,
            revision,
            parent: None,
            also: vec![],
            conflict: false,
            record: Record {
                id,
                deleted: None,
                item: Item::Portable {
                    entry: entry.clone(),
                },
            },
        };
        let operation = RevisionOperation::from_row(&row, None, Vec::new())?;
        self.commit_row(row, || durable(&operation))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::token;
    fn login(value: &str) -> Item {
        Item::Login {
            title: "fixture".into(),
            origin: "https://example.invalid".into(),
            username: "synthetic".into(),
            password: value.into(),
            notes: None,
            totp: None,
        }
    }
    fn exact_budget(indexed: &IndexedHistory) {
        indexed.history.validate().unwrap();
        assert_eq!(
            indexed.index.serialized,
            serialized_size(&indexed.history).unwrap()
        );
        let mut expected = Reserve::default();
        let parents: HashSet<_> = indexed
            .history
            .revisions
            .iter()
            .flat_map(Revision::parents)
            .collect();
        for row in indexed
            .history
            .revisions
            .iter()
            .filter(|r| !parents.contains(&r.revision))
        {
            let deleted = row
                .parent
                .and_then(|id| indexed.history.revisions.iter().find(|r| r.revision == id))
                .is_some_and(|r| r.record.deleted.is_some());
            let reserve = Reserve::for_head(row, deleted).unwrap();
            expected.bytes += reserve.bytes;
            expected.slots += reserve.slots;
        }
        assert_eq!(indexed.index.reserve, expected);
        let mut heads = HashMap::<Id, usize>::new();
        for row in indexed
            .history
            .revisions
            .iter()
            .filter(|r| !parents.contains(&r.revision))
        {
            *heads.entry(row.record.id).or_default() += 1;
        }
        assert_eq!(indexed.index.heads, heads);
    }
    #[test]
    fn exact_index_vs_reference_and_cancelled_transaction() {
        let mut source = History::new();
        let mut heads = Vec::new();
        for i in 0..40 {
            heads.push(
                source
                    .apply(token().unwrap(), Change::Insert(login(&i.to_string())))
                    .unwrap()
                    .item,
            );
        }
        let mut reference = source.clone();
        let mut indexed = IndexedHistory::new(source.clone()).unwrap();
        exact_budget(&indexed);
        for i in 0..120 {
            let slot = i % heads.len();
            let base = heads[slot];
            let edit = source
                .apply(
                    token().unwrap(),
                    Change::Replace(base, login(&format!("value {i}"))),
                )
                .unwrap()
                .item;
            let op = RevisionOperation::from_history(&source, edit).unwrap();
            if i % 10 == 0 {
                assert_eq!(
                    indexed.apply(&op, || Err(Error::Canceled)),
                    Err(Error::Canceled)
                );
                assert!(indexed.history().identical(&reference));
                exact_budget(&indexed);
            }
            assert_eq!(op.apply(&mut reference), Ok(Applied::Changed));
            assert_eq!(indexed.apply(&op, || Ok(())), Ok(Applied::Changed));
            assert_eq!(
                indexed.apply(&op, || panic!("replay must not write")),
                Ok(Applied::Replayed)
            );
            heads[slot] = edit;
            assert!(indexed.history().identical(&reference));
            exact_budget(&indexed);
        }
        let deleted = source
            .apply(token().unwrap(), Change::Delete(heads[0]))
            .unwrap()
            .item;
        let restored = source
            .apply(token().unwrap(), Change::Restore(deleted))
            .unwrap()
            .item;
        for id in [deleted, restored] {
            let op = RevisionOperation::from_history(&source, id).unwrap();
            assert_eq!(op.apply(&mut reference), Ok(Applied::Changed));
            assert_eq!(indexed.apply(&op, || Ok(())), Ok(Applied::Changed));
            exact_budget(&indexed);
        }
        assert!(indexed.history().identical(&source));
        assert!(reference.identical(&source));
        let reloaded = IndexedHistory::new(source).unwrap();
        exact_budget(&reloaded);
        assert!(reloaded.history().identical(indexed.history()));
    }
    #[test]
    fn missing_conflict_basis_and_exact_fork_admission() {
        let mut source = History::new();
        let root = source
            .apply(token().unwrap(), Change::Insert(login("root")))
            .unwrap()
            .item;
        let mut idx = IndexedHistory::new(source.clone()).unwrap();
        let first = source
            .apply(token().unwrap(), Change::Replace(root, login("a")))
            .unwrap()
            .item;
        let second = source
            .apply(token().unwrap(), Change::Replace(root, login("b")))
            .unwrap()
            .item;
        let op = RevisionOperation::from_history(&source, second).unwrap();
        assert_eq!(
            idx.apply(&op, || panic!("missing dependency")),
            Err(Error::Missing)
        );
        idx.apply(
            &RevisionOperation::from_history(&source, first).unwrap(),
            || Ok(()),
        )
        .unwrap();
        idx.apply(&op, || Ok(())).unwrap();
        assert!(idx.history().identical(&source));
        exact_budget(&idx);
    }
}

#[cfg(test)]
mod local_tests {
    use super::*;
    use crate::{portable_edit::Edit, portable_import::prepare_cli, token};
    use serde_json::json;
    #[test]
    fn local_portable_commit_only_exact_delta_and_noop_confirm() {
        let item = json!({"object":"item","id":"00112233-4455-6677-8899-aabbccddeeff","type":1,
            "name":"synthetic","favorite":false,"login":{"username":"fixture","password":"old",
            "uris":[{"uri":"https://example.invalid","match":3}]}});
        let plan = prepare_cli(&serde_json::to_vec(&vec![item]).unwrap(), [7; 32]).unwrap();
        let mut peer = History::new();
        peer.import_portable(&plan).unwrap();
        let mut source = IndexedHistory::new(peer.clone()).unwrap();
        let base = peer.summaries(View::Live)[0].item;
        let same = Edit::Field {
            kind: 3,
            index: 0,
            value: Some("old".into()),
        };
        let mut confirmed = false;
        assert!(source
            .edit_portable(
                token().unwrap(),
                base,
                &same,
                || {
                    confirmed = true;
                    Ok(())
                },
                |_| panic!("unchanged cannot write")
            )
            .unwrap()
            .is_none());
        assert!(confirmed && source.history().identical(&peer));
        let changed = Edit::Field {
            kind: 3,
            index: 0,
            value: Some("new".into()),
        };
        assert_eq!(
            source.edit_portable(
                token().unwrap(),
                base,
                &changed,
                || panic!("changed"),
                |_| Err(Error::Canceled)
            ),
            Err(Error::Canceled)
        );
        assert!(source.history().identical(&peer));
        let request = token().unwrap();
        let receipt = source
            .edit_portable(
                request,
                base,
                &changed,
                || panic!("changed"),
                |op| {
                    let encoded = op.encode()?;
                    assert!(encoded.len() < 512);
                    assert!(matches!(&op.data, Data::Portable(_)));
                    assert_eq!(
                        RevisionOperation::decode(&encoded)?.apply(&mut peer)?,
                        Applied::Changed
                    );
                    Ok(())
                },
            )
            .unwrap()
            .unwrap();
        assert_eq!(receipt.request, request);
        assert_eq!(receipt.item.id, base.id);
        assert!(source.history().identical(&peer));
        assert_eq!(
            source.edit_portable(
                token().unwrap(),
                base,
                &changed,
                || Ok(()),
                |_| panic!("stale")
            ),
            Err(Error::StaleItem)
        );
    }
}

#[cfg(test)]
mod generic_tests {
    use super::*;
    use crate::token;
    fn login(p: &str) -> Item {
        Item::Login {
            title: "fixture".into(),
            origin: "https://example.invalid".into(),
            username: "synthetic".into(),
            password: p.into(),
            notes: None,
            totp: None,
        }
    }
    #[test]
    fn local_generic_exact_insert_edit_replay_trash_restore_and_conflict() {
        let mut source = IndexedHistory::new(History::new()).unwrap();
        let mut peer = History::new();
        let mut send = |op: &RevisionOperation| {
            assert_eq!(
                RevisionOperation::decode(&op.encode()?)?.apply(&mut peer)?,
                Applied::Changed
            );
            Ok(())
        };
        let request = token().unwrap();
        let LocalMutation::Updated(inserted) = source
            .change_local(
                request,
                Change::Insert(login("first")),
                || panic!("new"),
                &mut send,
            )
            .unwrap()
        else {
            panic!("insert")
        };
        assert_eq!(
            source
                .change_local(
                    token().unwrap(),
                    Change::Replace(inserted.item, login("first")),
                    || Ok(()),
                    |_| panic!("noop")
                )
                .unwrap(),
            LocalMutation::Unchanged(inserted.item)
        );
        assert_eq!(
            source
                .change_local(
                    request,
                    Change::Insert(login("first")),
                    || Ok(()),
                    |_| panic!("replay")
                )
                .unwrap(),
            LocalMutation::Replayed(inserted)
        );
        let LocalMutation::Updated(changed) = source
            .change_local(
                token().unwrap(),
                Change::Replace(inserted.item, login("changed")),
                || panic!("new"),
                &mut send,
            )
            .unwrap()
        else {
            panic!("edit")
        };
        let LocalMutation::Updated(deleted) = source
            .change_local(
                token().unwrap(),
                Change::Delete(changed.item),
                || panic!("new"),
                &mut send,
            )
            .unwrap()
        else {
            panic!("delete")
        };
        let LocalMutation::Updated(restored) = source
            .change_local(
                token().unwrap(),
                Change::Restore(deleted.item),
                || panic!("new"),
                &mut send,
            )
            .unwrap()
        else {
            panic!("restore")
        };
        let LocalMutation::Updated(branch) = source
            .change_local(
                token().unwrap(),
                Change::Replace(changed.item, login("stale fork")),
                || panic!("new"),
                &mut send,
            )
            .unwrap()
        else {
            panic!("branch")
        };
        assert!(branch.conflict);
        assert_eq!(source.index.heads.get(&restored.item.id), Some(&2));
        assert!(source.history().identical(&peer));
        source.history().validate().unwrap();
    }
    fn totp(seed: &str) -> Item {
        Item::Totp {
            title: "fixture".into(),
            issuer: "synthetic".into(),
            account: "synthetic".into(),
            secret_base32: seed.into(),
            algorithm: "SHA1".into(),
            digits: 6,
            period: 30,
        }
    }
    #[test]
    fn typed_totp_never_generic_or_secret_replay() {
        let mut source = IndexedHistory::new(History::new()).unwrap();
        let mut peer = History::new();
        let mut send = |op: &RevisionOperation| {
            RevisionOperation::decode(&op.encode()?)?.apply(&mut peer)?;
            Ok(())
        };
        assert_eq!(
            source.change_local(
                token().unwrap(),
                Change::Insert(totp("JBSWY3DPEHPK3PXP")),
                || Ok(()),
                |_| panic!("generic seed")
            ),
            Err(Error::Unavailable)
        );
        let req = token().unwrap();
        let LocalMutation::Updated(first) = source
            .change_totp(
                req,
                Change::Insert(totp("JBSWY3DPEHPK3PXP")),
                || panic!("new"),
                &mut send,
            )
            .unwrap()
        else {
            panic!("typed")
        };
        assert_eq!(
            source.change_totp(
                req,
                Change::Insert(totp("JBSWY3DPEHPK3PXP")),
                || panic!("replay"),
                |_| panic!("replay")
            ),
            Err(Error::Conflict)
        );
        let LocalMutation::Updated(second) = source
            .change_totp(
                token().unwrap(),
                Change::Replace(first.item, totp("JBSWY3DPEHPK3PXQ")),
                || panic!("new"),
                &mut send,
            )
            .unwrap()
        else {
            panic!("typed replace")
        };
        assert_eq!(
            source.change_totp(
                token().unwrap(),
                Change::Replace(first.item, totp("JBSWY3DPEHPK3PXP")),
                || Ok(()),
                |_| panic!("stale")
            ),
            Err(Error::Missing)
        );
        assert!(source.history().identical(&peer));
        assert!(source.history().totp_item(second.item).is_ok());
    }
}

#[cfg(test)]
mod single_portable_tests {
    use super::*;
    use crate::{portable_edit::Edit, portable_import::prepare_cli, token};
    use serde_json::json;
    #[test]
    fn single_native_registration_plan_and_undo_exact_semantic_rows() {
        let plan=prepare_cli(&serde_json::to_vec(&vec![json!({"object":"item",
            "id":"00112233-4455-6677-8899-aabbccddeeff","type":1,"name":"fixture","favorite":false,
            "login":{"username":"synthetic","password":"old","uris":[{"uri":"https://example.invalid","match":3}]}})]).unwrap(),[7;32]).unwrap();
        let mut source = IndexedHistory::new(History::new()).unwrap();
        let mut peer = History::new();
        let mut send = |op: &RevisionOperation| {
            assert_eq!(
                RevisionOperation::decode(&op.encode()?)?.apply(&mut peer)?,
                Applied::Changed
            );
            Ok(())
        };
        let root = source
            .insert_portable_single(&plan, &[], &mut send)
            .unwrap();
        assert_eq!(
            source.insert_portable_single(&plan, &[], |_| panic!("duplicate registration")),
            Err(Error::Conflict)
        );
        let edits = [
            Edit::Title {
                value: "edited".into(),
            },
            Edit::Field {
                kind: 3,
                index: 0,
                value: Some("new".into()),
            },
        ];
        let edited = source
            .edit_portable_form(
                token().unwrap(),
                root.item,
                &edits,
                || panic!("changed"),
                &mut send,
            )
            .unwrap()
            .unwrap();
        let undone = source
            .undo_portable(
                token().unwrap(),
                edited.item,
                || panic!("changed"),
                &mut send,
            )
            .unwrap()
            .unwrap();
        assert!(source.history().identical(&peer));
        let Some(Item::Portable { entry }) = source.history().current_head(undone.item, View::Live)
        else {
            panic!("missing");
        };
        assert_eq!(entry.title, "fixture");
        assert_eq!(
            entry.login.as_ref().unwrap().password.as_deref(),
            Some("old")
        );
        assert_eq!(
            entry
                .password_history
                .iter()
                .map(|p| p.password.as_str())
                .collect::<Vec<_>>(),
            ["old", "new"]
        );
    }
}

#[cfg(test)]
mod raw_migration_tests {
    use super::*;
    use crate::token;
    fn note(body: &str) -> Item {
        Item::SecureNote {
            title: "synthetic".into(),
            body: body.into(),
        }
    }
    #[test]
    fn exact_raw_all_pages_then_one_convergence_no_lost_forks() {
        let mut base = History::new();
        let root = base
            .apply(token().unwrap(), Change::Insert(note("root")))
            .unwrap()
            .item;
        let mut left = base.clone();
        let mut right = base.clone();
        left.apply(token().unwrap(), Change::Replace(root, note("left")))
            .unwrap();
        let edited = right
            .apply(token().unwrap(), Change::Replace(root, note("right")))
            .unwrap()
            .item;
        right
            .apply(token().unwrap(), Change::Delete(edited))
            .unwrap();
        let mut reference = base.clone();
        reference.merge(&left).unwrap();
        reference.merge(&right).unwrap();
        let mut actual = IndexedHistory::new(base).unwrap();
        assert_eq!(
            actual.merge_legacy_raw(&left, &[], |ops| {
                assert_eq!(ops.len(), 1);
                Err(Error::Canceled)
            }),
            Err(Error::Canceled)
        );
        assert_eq!(actual.history().count(), 1);
        assert_eq!(
            actual
                .merge_legacy_raw(&left, &[], |ops| {
                    assert_eq!(ops.len(), 1);
                    Ok(())
                })
                .unwrap(),
            1
        );
        assert_eq!(
            actual
                .merge_legacy_raw(&right, &[], |ops| {
                    assert_eq!(ops.len(), 2);
                    Ok(())
                })
                .unwrap(),
            2
        );
        assert!(actual.history().identical(&reference));
        // Metadata-only exact physical replay must still call the durable
        // migration receipt callback, never hide missing coverage.
        assert_eq!(
            actual
                .merge_legacy_raw(&left, &[], |ops| {
                    assert!(ops.is_empty());
                    Ok(())
                })
                .unwrap(),
            0
        );
        let prior = reference.count();
        reference.converge().unwrap();
        assert_eq!(
            actual
                .converge_legacy_once(&[], |ops| {
                    assert_eq!(ops.len(), reference.count() - prior);
                    Ok(())
                })
                .unwrap(),
            reference.count() - prior
        );
        assert!(actual.history().identical(&reference));
        assert_eq!(
            actual
                .converge_legacy_once(&[], |ops| {
                    assert!(ops.is_empty());
                    Ok(())
                })
                .unwrap(),
            0
        );
        assert!(actual.history().identical(&reference));
    }
}
