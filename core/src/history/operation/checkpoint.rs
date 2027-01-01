//! App-owned compact history checkpoint. One-time bootstrap or measured
//! rotation only; ordinary operations append the already authenticated
//! semantic delta. Preserves exact revision order, IDs, ancestry, tombstones,
//! offline conflicts and private portable lineage, not a flat latest view.
use super::*;
use super::{indexed::IndexedHistory, progress::Frontier};
use crate::crypto::{operation::OperationCipher, Session};
const PLAIN: &[u8; 8] = b"MPCP\x02\0\0\0";
const LOCAL: &[u8; 8] = b"MPCL\x01\0\0\0";
const LOCAL_HEADER: usize = 8 + 16 + 32;
const LOCAL_ACTIVATED: &[u8; 8] = b"MPCS\x01\0\0\0";
const LOCAL_BOUND: &[u8; 8] = b"MPCB\x01\0\0\0";
use super::progress::Writer;
pub(crate) const ACTIVATION_SIZE: usize = 240;
/// App-local encrypted evidence of one-time shadow cutover. Current
/// compact checkpoint's digest/epoch and pointer authenticate this
/// marker together with complete semantic history. Never included in
/// account checkpoints or exposed to MySync as credential data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Activation {
    pub account: [u8; 32],
    pub incarnation: [u8; 32],
    pub writer: [u8; 32],
    pub coverage: [u8; 32],
    pub active_digest: [u8; 32],
    pub shadow_pointer: [u8; 32],
    pub shadow_chain: [u8; 32],
    pub shadow_next: u64,
    pub shadow_offset: u64,
}
impl Activation {
    pub(crate) fn encode(self) -> Result<[u8; ACTIVATION_SIZE]> {
        let fields = [
            self.account,
            self.incarnation,
            self.writer,
            self.coverage,
            self.active_digest,
            self.shadow_pointer,
            self.shadow_chain,
        ];
        if fields.contains(&[0; 32]) || self.shadow_next <= 1 || self.shadow_offset == 0 {
            return Err(Error::Authentication);
        }
        let mut raw = [0u8; ACTIVATION_SIZE];
        for (i, field) in fields.iter().enumerate() {
            raw[i * 32..(i + 1) * 32].copy_from_slice(field);
        }
        raw[224..232].copy_from_slice(&self.shadow_next.to_be_bytes());
        raw[232..240].copy_from_slice(&self.shadow_offset.to_be_bytes());
        Ok(raw)
    }
    pub(crate) fn decode(raw: &[u8]) -> Result<Self> {
        if raw.len() != ACTIVATION_SIZE {
            return Err(Error::Authentication);
        }
        let field = |i: usize| raw[i * 32..(i + 1) * 32].try_into().unwrap();
        let result = Self {
            account: field(0),
            incarnation: field(1),
            writer: field(2),
            coverage: field(3),
            active_digest: field(4),
            shadow_pointer: field(5),
            shadow_chain: field(6),
            shadow_next: u64::from_be_bytes(raw[224..232].try_into().unwrap()),
            shadow_offset: u64::from_be_bytes(raw[232..240].try_into().unwrap()),
        };
        result.encode()?;
        Ok(result)
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Identity {
    pub vault: Id,
    pub created_by: Id,
    pub migrated_by: Option<Id>,
}
impl Identity {
    fn validate(self, history: &History) -> Result<()> {
        if self.vault == ZERO
            || self.created_by == ZERO
            || history.receipt(self.created_by).is_some()
            || self.migrated_by.is_some_and(|id| {
                id == ZERO || id == self.created_by || history.receipt(id).is_some()
            })
        {
            return Err(Error::Authentication);
        }
        Ok(())
    }
}
fn append(out: &mut Zeroizing<Vec<u8>>, bytes: &[u8]) -> Result<()> {
    let needed = out.len().checked_add(bytes.len()).ok_or(Error::TooLarge)?;
    if needed > MAX_BODY {
        return Err(Error::TooLarge);
    }
    // A growing cleartext buffer must wipe the old allocation before it is
    // freed. Ordinary Vec growth may leave the old secret bytes in the heap.
    if needed > out.capacity() {
        let capacity = needed
            .max(out.capacity().saturating_mul(2))
            .max(256)
            .min(MAX_BODY);
        let mut next = Zeroizing::new(Vec::new());
        next.try_reserve_exact(capacity)
            .map_err(|_| Error::Resource)?;
        next.extend_from_slice(out);
        let old = std::mem::replace(out, next);
        drop(old);
    }
    out.extend_from_slice(bytes);
    Ok(())
}
/// One app-side linear scan of already validated history. Only rare observed
/// conflict rows enumerate preceding same-item revisions as required by native
/// old merge semantics; ordinary operation dependency lookup is indexed.
fn encode_with_progress(
    identity: Identity,
    history: &History,
    progress: &Frontier,
) -> Result<Zeroizing<Vec<u8>>> {
    history.validate()?;
    identity.validate(history)?;
    let mut bytes = Zeroizing::new(Vec::new());
    append(&mut bytes, PLAIN)?;
    append(&mut bytes, &identity.vault)?;
    append(&mut bytes, &identity.created_by)?;
    append(&mut bytes, &[u8::from(identity.migrated_by.is_some())])?;
    if let Some(id) = identity.migrated_by {
        append(&mut bytes, &id)?;
    }
    append(&mut bytes, &(history.count() as u32).to_be_bytes())?;
    let mut known = HashMap::<Id, &Revision>::new();
    let mut visible = HashMap::<Id, Id>::new();
    let mut notes = HashMap::<Id, Id>::new();
    let mut by_item = HashMap::<Id, Vec<Id>>::new();
    let conflict_items: HashSet<Id> = history
        .revisions
        .iter()
        .filter(|r| r.conflict)
        .map(|r| r.record.id)
        .collect();
    for row in &history.revisions {
        let prior = row
            .parent
            .map(|id| known.get(&id).copied().ok_or(Error::Authentication))
            .transpose()?;
        let id = row.record.id;
        let mut deps = if row.conflict {
            by_item.get(&id).cloned().unwrap_or_default()
        } else {
            Vec::new()
        };
        match &row.record.item {
            Item::Attachment { parent, .. } => {
                deps.push(*notes.get(parent).ok_or(Error::Authentication)?)
            }
            Item::Archive { parent, .. } => {
                deps.push(*visible.get(parent).ok_or(Error::Authentication)?)
            }
            _ => {}
        }
        let op = RevisionOperation::from_row(row, prior, deps)?;
        let encoded = op.encode()?;
        append(
            &mut bytes,
            &u32::try_from(encoded.len())
                .map_err(|_| Error::TooLarge)?
                .to_be_bytes(),
        )?;
        append(&mut bytes, &encoded)?;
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
    append(&mut bytes, &progress.encode()?)?;
    Ok(bytes)
}
fn encode(identity: Identity, history: &History) -> Result<Zeroizing<Vec<u8>>> {
    encode_with_progress(identity, history, &Frontier::default())
}
fn decode(bytes: &[u8], expected: Option<Id>) -> Result<(Identity, IndexedHistory)> {
    let (id, h, frontier) = decode_with_progress(bytes, expected)?;
    // An ordinary history-only consumer is never allowed to silently drop
    // a real app-local authenticated progress table.
    if !frontier.is_empty() {
        return Err(Error::Authentication);
    }
    Ok((id, h))
}
fn decode_with_progress(
    bytes: &[u8],
    expected: Option<Id>,
) -> Result<(Identity, IndexedHistory, Frontier)> {
    if bytes.len() > MAX_BODY {
        return Err(Error::TooLarge);
    }
    let mut d = Decoder(bytes);
    if d.slice(8)? != PLAIN {
        return Err(Error::Authentication);
    }
    let vault = d.array()?;
    let created_by = d.array()?;
    let migrated_by = match d.array::<1>()?[0] {
        0 => None,
        1 => Some(d.array()?),
        _ => return Err(Error::Authentication),
    };
    if expected.is_some_and(|id| id != vault) {
        return Err(Error::Authentication);
    }
    let count = u32::from_be_bytes(d.array()?) as usize;
    if count > LIMIT {
        return Err(Error::TooLarge);
    }
    let identity = Identity {
        vault,
        created_by,
        migrated_by,
    };
    let mut indexed = IndexedHistory::new(History::new())?;
    for _ in 0..count {
        let len = u32::from_be_bytes(d.array()?) as usize;
        let op = RevisionOperation::decode(d.slice(len)?)?;
        indexed.checkpoint_row(&op)?;
    }
    let progress = Frontier::decode(d.0)?;
    let indexed = indexed.finish_checkpoint()?;
    identity.validate(indexed.history())?;
    Ok((identity, indexed, progress))
}
pub(crate) fn seal_local(
    session: &Session,
    epoch: [u8; 32],
    identity: Identity,
    history: &History,
) -> Result<Vec<u8>> {
    seal_local_progress(session, epoch, identity, history, &Frontier::default())
}
pub(crate) fn seal_local_progress(
    session: &Session,
    epoch: [u8; 32],
    identity: Identity,
    history: &History,
    progress: &Frontier,
) -> Result<Vec<u8>> {
    seal_local_state(session, epoch, identity, history, progress, None)
}
pub(crate) fn seal_local_state(
    session: &Session,
    epoch: [u8; 32],
    identity: Identity,
    history: &History,
    progress: &Frontier,
    activation: Option<Activation>,
) -> Result<Vec<u8>> {
    let binding = activation.map(|m| Writer {
        account: m.account,
        incarnation: m.incarnation,
        writer: m.writer,
    });
    if activation.is_some() && !progress.matches_binding(binding) {
        return Err(Error::Authentication);
    }
    seal_local_wrapped(
        session, epoch, identity, history, progress, activation, None,
    )
}
/// Rare native compaction stores exact independently authenticated local
/// binding and all-writer frontier. Activation already contains binding,
/// never duplicate its 96-byte fields. Account checkpoint/ordinary export
/// never receives this private local writer table.
pub(crate) fn seal_native_state(
    session: &Session,
    epoch: [u8; 32],
    identity: Identity,
    history: &History,
    progress: &Frontier,
    activation: Option<Activation>,
    binding: Option<Writer>,
) -> Result<Vec<u8>> {
    if !progress.matches_binding(binding)
        || activation.is_some_and(|m| {
            binding
                != Some(Writer {
                    account: m.account,
                    incarnation: m.incarnation,
                    writer: m.writer,
                })
        })
    {
        return Err(Error::Authentication);
    }
    seal_local_wrapped(
        session,
        epoch,
        identity,
        history,
        progress,
        activation,
        binding.filter(|_| activation.is_none()),
    )
}
fn seal_local_wrapped(
    session: &Session,
    epoch: [u8; 32],
    identity: Identity,
    history: &History,
    progress: &Frontier,
    activation: Option<Activation>,
    explicit_binding: Option<Writer>,
) -> Result<Vec<u8>> {
    let history_body = encode_with_progress(identity, history, progress)?;
    let mut plain = if let Some(marker) = activation {
        let mut wrapped = Zeroizing::new(Vec::new());
        append(&mut wrapped, LOCAL_ACTIVATED)?;
        append(&mut wrapped, &marker.encode()?)?;
        append(&mut wrapped, &history_body)?;
        wrapped
    } else if let Some(binding) = explicit_binding {
        let mut wrapped = Zeroizing::new(Vec::new());
        append(&mut wrapped, LOCAL_BOUND)?;
        append(&mut wrapped, &binding.account)?;
        append(&mut wrapped, &binding.incarnation)?;
        append(&mut wrapped, &binding.writer)?;
        append(&mut wrapped, &history_body)?;
        wrapped
    } else {
        history_body
    };
    let body = OperationCipher::local_checkpoint(session, epoch)?.seal(&mut plain)?;
    let mut out = Vec::with_capacity(LOCAL_HEADER + body.len());
    out.extend_from_slice(LOCAL);
    out.extend_from_slice(&session.checkpoint_salt());
    out.extend_from_slice(&epoch);
    out.extend_from_slice(&body);
    Ok(out)
}
pub(crate) fn open_local(
    password: &[u8],
    bytes: &[u8],
    expected: Option<Id>,
) -> Result<(Session, [u8; 32], Identity, IndexedHistory)> {
    if bytes.len() <= LOCAL_HEADER
        || bytes.len() > LOCAL_HEADER + MAX_BODY + 64
        || !bytes.starts_with(LOCAL)
    {
        return Err(Error::Authentication);
    }
    let salt = bytes[8..24].try_into().unwrap();
    let epoch = bytes[24..56].try_into().unwrap();
    let session = Session::derive(password, salt)?;
    let (identity, indexed) = open_local_session(&session, epoch, bytes, expected)?;
    Ok((session, epoch, identity, indexed))
}
pub(crate) fn open_local_session(
    session: &Session,
    epoch: [u8; 32],
    bytes: &[u8],
    expected: Option<Id>,
) -> Result<(Identity, IndexedHistory)> {
    let (id, h, progress) = open_local_progress(session, epoch, bytes, expected)?;
    if !progress.is_empty() {
        return Err(Error::Authentication);
    }
    Ok((id, h))
}
pub(crate) fn open_local_progress(
    session: &Session,
    epoch: [u8; 32],
    bytes: &[u8],
    expected: Option<Id>,
) -> Result<(Identity, IndexedHistory, Frontier)> {
    let (identity, indexed, progress, activation) =
        open_local_state(session, epoch, bytes, expected)?;
    if activation.is_some() {
        return Err(Error::Authentication);
    }
    Ok((identity, indexed, progress))
}
pub(crate) fn open_local_state(
    session: &Session,
    epoch: [u8; 32],
    bytes: &[u8],
    expected: Option<Id>,
) -> Result<(Identity, IndexedHistory, Frontier, Option<Activation>)> {
    let (identity, indexed, progress, activation, binding) =
        open_native_wrapped(session, epoch, bytes, expected)?;
    // Activation already carries exact writer binding, ordinary history
    // callers must not silently drop a separate native bound state.
    if binding.is_some() && activation.is_none() {
        return Err(Error::Authentication);
    }
    Ok((identity, indexed, progress, activation))
}
pub(crate) fn open_native_state(
    session: &Session,
    epoch: [u8; 32],
    bytes: &[u8],
    expected: Option<Id>,
) -> Result<(
    Identity,
    IndexedHistory,
    Frontier,
    Option<Activation>,
    Option<Writer>,
)> {
    let result = open_native_wrapped(session, epoch, bytes, expected)?;
    if !result.2.matches_binding(result.4) {
        return Err(Error::Authentication);
    }
    Ok(result)
}
pub(crate) fn open_native_wrapped(
    session: &Session,
    epoch: [u8; 32],
    bytes: &[u8],
    expected: Option<Id>,
) -> Result<(
    Identity,
    IndexedHistory,
    Frontier,
    Option<Activation>,
    Option<Writer>,
)> {
    if bytes.len() <= LOCAL_HEADER
        || bytes.len() > LOCAL_HEADER + MAX_BODY + 64
        || !bytes.starts_with(LOCAL)
        || bytes[8..24] != session.checkpoint_salt()
        || bytes[24..56] != epoch
    {
        return Err(Error::Authentication);
    }
    let plain = OperationCipher::local_checkpoint(session, epoch)?.open(&bytes[LOCAL_HEADER..])?;
    if plain.starts_with(LOCAL_ACTIVATED) {
        let mut decoder = Decoder(&plain[8..]);
        let activation = Activation::decode(decoder.slice(ACTIVATION_SIZE)?)?;
        let (identity, indexed, progress) = decode_with_progress(decoder.0, expected)?;
        let binding = Writer {
            account: activation.account,
            incarnation: activation.incarnation,
            writer: activation.writer,
        };
        if !progress.matches_binding(Some(binding)) {
            return Err(Error::Authentication);
        }
        return Ok((identity, indexed, progress, Some(activation), Some(binding)));
    }
    if plain.starts_with(LOCAL_BOUND) {
        let mut decoder = Decoder(&plain[8..]);
        let binding = Writer {
            account: decoder.array()?,
            incarnation: decoder.array()?,
            writer: decoder.array()?,
        };
        let (identity, indexed, progress) = decode_with_progress(decoder.0, expected)?;
        if !progress.matches_binding(Some(binding)) {
            return Err(Error::Authentication);
        }
        return Ok((identity, indexed, progress, None, Some(binding)));
    }
    let (identity, indexed, progress) = decode_with_progress(&plain, expected)?;
    Ok((identity, indexed, progress, None, None))
}
pub(crate) fn seal_account(
    session: &Session,
    account: [u8; 32],
    incarnation: [u8; 32],
    writer: [u8; 32],
    identity: Identity,
    history: &History,
) -> Result<Vec<u8>> {
    OperationCipher::account_checkpoint(session, account, incarnation, writer)?
        .seal(&mut encode(identity, history)?)
}
pub(crate) fn open_account(
    session: &Session,
    account: [u8; 32],
    incarnation: [u8; 32],
    writer: [u8; 32],
    bytes: &[u8],
) -> Result<(Identity, IndexedHistory)> {
    let plain =
        OperationCipher::account_checkpoint(session, account, incarnation, writer)?.open(bytes)?;
    decode(&plain, None)
}
/// Explicit account checkpoint bootstrap/rare compaction. Native app
/// encrypts own writer cursor and only exact authenticated recipient
/// ancestry proofs. Provider sees opaque body/length/digest only. No
/// provider per-operation catalog or other writers' cursor authority.
const ACCOUNT_OWNED: &[u8; 8] = b"MPCO\x01\0\0\0";
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PeerPrior {
    pub recipient: [u8; 32],
    pub cursor: super::progress::Cursor,
}
fn valid_prior(prior: PeerPrior, current: Option<super::progress::Cursor>) -> bool {
    prior.recipient != [0; 32]
        && prior.cursor.sequence > 0
        && prior.cursor.chain != [0; 32]
        && prior.cursor.payload_digest != [0; 32]
        && current.is_some_and(|c| prior.cursor.sequence < c.sequence || prior.cursor == c)
}
pub(crate) fn seal_account_owned(
    session: &Session,
    writer: super::progress::Writer,
    identity: Identity,
    history: &History,
    cursor: Option<super::progress::Cursor>,
    prior: &[PeerPrior],
) -> Result<Vec<u8>> {
    let table = Frontier::single(writer, cursor)?;
    let body = encode_with_progress(identity, history, &table)?;
    let mut sorted = Vec::new();
    sorted
        .try_reserve_exact(prior.len())
        .map_err(|_| Error::Resource)?;
    sorted.extend_from_slice(prior);
    sorted.sort_unstable_by_key(|p| p.recipient);
    if sorted.iter().any(|p| !valid_prior(*p, cursor))
        || sorted.windows(2).any(|w| w[0].recipient >= w[1].recipient)
    {
        return Err(Error::Authentication);
    }
    let mut plain = Zeroizing::new(Vec::new());
    append(&mut plain, ACCOUNT_OWNED)?;
    append(
        &mut plain,
        &u32::try_from(body.len())
            .map_err(|_| Error::TooLarge)?
            .to_be_bytes(),
    )?;
    append(&mut plain, &body)?;
    append(
        &mut plain,
        &u32::try_from(sorted.len())
            .map_err(|_| Error::TooLarge)?
            .to_be_bytes(),
    )?;
    for p in sorted {
        append(&mut plain, &p.recipient)?;
        append(&mut plain, &p.cursor.sequence.to_be_bytes())?;
        append(&mut plain, &p.cursor.chain)?;
        append(&mut plain, &p.cursor.payload_digest)?;
    }
    OperationCipher::account_checkpoint(session, writer.account, writer.incarnation, writer.writer)?
        .seal(&mut plain)
}
pub(crate) fn open_account_owned(
    session: &Session,
    writer: super::progress::Writer,
    bytes: &[u8],
) -> Result<(
    Identity,
    IndexedHistory,
    Option<super::progress::Cursor>,
    Vec<PeerPrior>,
)> {
    let plain = OperationCipher::account_checkpoint(
        session,
        writer.account,
        writer.incarnation,
        writer.writer,
    )?
    .open(bytes)?;
    let mut d = Decoder(&plain);
    if d.slice(8)? != ACCOUNT_OWNED {
        return Err(Error::Authentication);
    }
    let len = u32::from_be_bytes(d.array()?) as usize;
    let (identity, history, table) = decode_with_progress(d.slice(len)?, None)?;
    let cursor = table.only(writer)?;
    let count = u32::from_be_bytes(d.array()?) as usize;
    if count.checked_mul(104) != Some(d.0.len()) {
        return Err(Error::Authentication);
    }
    let mut prior = Vec::new();
    prior
        .try_reserve_exact(count)
        .map_err(|_| Error::Resource)?;
    for _ in 0..count {
        let p = PeerPrior {
            recipient: d.array()?,
            cursor: super::progress::Cursor {
                sequence: u64::from_be_bytes(d.array()?),
                chain: d.array()?,
                payload_digest: d.array()?,
            },
        };
        if !valid_prior(p, cursor)
            || prior
                .last()
                .is_some_and(|last: &PeerPrior| last.recipient >= p.recipient)
        {
            return Err(Error::Authentication);
        }
        prior.push(p);
    }
    Ok((identity, history, cursor, prior))
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::token;
    fn login(p: &str) -> Item {
        Item::Login {
            title: "fixture".into(),
            origin: "https://example.invalid".into(),
            username: "synthetic".into(),
            password: p.into(),
            notes: Some("x".repeat(600)),
            totp: None,
        }
    }
    #[test]
    fn compact_exact_checkpoint_preserves_history_and_independent_scopes() {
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
        for i in 0..120 {
            let slot = i % heads.len();
            heads[slot] = source
                .apply(
                    token().unwrap(),
                    Change::Replace(heads[slot], login(&format!("changed-{i}"))),
                )
                .unwrap()
                .item;
        }
        let old = heads[0];
        let first = source
            .apply(token().unwrap(), Change::Replace(old, login("a")))
            .unwrap()
            .item;
        source
            .apply(token().unwrap(), Change::Replace(old, login("b")))
            .unwrap();
        source
            .apply(token().unwrap(), Change::Delete(first))
            .unwrap();
        source.validate().unwrap();
        let identity = Identity {
            vault: token().unwrap(),
            created_by: token().unwrap(),
            migrated_by: Some(token().unwrap()),
        };
        let session = Session::derive(b"synthetic checkpoint", [1; 16]).unwrap();
        let local = seal_local(&session, [2; 32], identity, &source).unwrap();
        let (_, epoch, actual, idx) =
            open_local(b"synthetic checkpoint", &local, Some(identity.vault)).unwrap();
        assert_eq!(epoch, [2; 32]);
        assert_eq!(actual, identity);
        assert!(idx.history().identical(&source));
        assert!(local.len() < serialized_size(&source).unwrap());
        let account = seal_account(&session, [3; 32], [4; 32], [5; 32], identity, &source).unwrap();
        let (actual, idx) = open_account(&session, [3; 32], [4; 32], [5; 32], &account).unwrap();
        assert_eq!(actual, identity);
        assert!(idx.history().identical(&source));
        assert!(open_account(&session, [3; 32], [9; 32], [5; 32], &account).is_err());
        assert!(
            OperationCipher::account(&session, [3; 32], [4; 32], [5; 32])
                .unwrap()
                .open(&account)
                .is_err()
        );
        let mut corrupt = local.clone();
        corrupt[24] ^= 1;
        assert!(open_local(b"synthetic checkpoint", &corrupt, Some(identity.vault)).is_err());
    }
}

#[cfg(test)]
mod activation_tests {
    use super::*;
    #[test]
    fn compact_native_binding_survives_checkpoint_no_silent_history_wrapper() {
        use super::super::progress::Cursor;
        let session = Session::derive(b"synthetic native bound", [13; 16]).unwrap();
        let epoch = [14; 32];
        let id = Identity {
            vault: [15; 16],
            created_by: [16; 16],
            migrated_by: None,
        };
        let writer = Writer {
            account: [17; 32],
            incarnation: [18; 32],
            writer: [19; 32],
        };
        let remote = Writer {
            writer: [20; 32],
            ..writer
        };
        let cursor = Cursor {
            sequence: 1,
            chain: [21; 32],
            payload_digest: [22; 32],
        };
        let progress = Frontier::single(remote, Some(cursor)).unwrap();
        let h = History::new();
        let bytes =
            seal_native_state(&session, epoch, id, &h, &progress, None, Some(writer)).unwrap();
        let (actual, history, table, activation, binding) =
            open_native_state(&session, epoch, &bytes, Some(id.vault)).unwrap();
        assert_eq!(actual, id);
        assert!(history.history().identical(&h));
        assert_eq!(table.current(remote), Some(cursor));
        assert!(activation.is_none());
        assert_eq!(binding, Some(writer));
        assert!(open_local_state(&session, epoch, &bytes, Some(id.vault)).is_err());
        assert!(open_local_progress(&session, epoch, &bytes, Some(id.vault)).is_err());
        assert!(seal_native_state(&session, epoch, id, &h, &progress, None, None).is_err());
        assert!(seal_native_state(
            &session,
            epoch,
            id,
            &h,
            &progress,
            None,
            Some(Writer {
                incarnation: [23; 32],
                ..writer
            })
        )
        .is_err());
    }

    #[test]
    fn private_activation_marker_bound_to_local_checkpoint_and_never_dropped() {
        let session = Session::derive(b"synthetic activation", [11; 16]).unwrap();
        let epoch = [3; 32];
        let identity = Identity {
            vault: [1; 16],
            created_by: [2; 16],
            migrated_by: None,
        };
        let mut h = History::new();
        h.apply(
            [3; 16],
            crate::history::Change::Insert(Item::SecureNote {
                title: "fixture".into(),
                body: "synthetic".into(),
            }),
        )
        .unwrap();
        let marker = Activation {
            account: [1; 32],
            incarnation: [2; 32],
            writer: [3; 32],
            coverage: [4; 32],
            active_digest: [5; 32],
            shadow_pointer: [6; 32],
            shadow_chain: [7; 32],
            shadow_next: 3,
            shadow_offset: 4096,
        };
        let bytes = seal_local_state(
            &session,
            epoch,
            identity,
            &h,
            &Frontier::default(),
            Some(marker),
        )
        .unwrap();
        let (actual, history, frontier, activation) =
            open_local_state(&session, epoch, &bytes, Some(identity.vault)).unwrap();
        assert_eq!(actual, identity);
        assert!(history.history().identical(&h));
        assert!(frontier.is_empty());
        assert_eq!(activation, Some(marker));
        assert!(open_local_progress(&session, epoch, &bytes, Some(identity.vault)).is_err());
        assert!(open_local_session(&session, epoch, &bytes, Some(identity.vault)).is_err());
        assert!(open_local_state(&session, [12; 32], &bytes, Some(identity.vault)).is_err());
        let mut damaged = bytes.clone();
        let n = damaged.len();
        damaged[n - 1] ^= 1;
        assert!(open_local_state(&session, epoch, &damaged, Some(identity.vault)).is_err());
        let mut invalid = marker;
        invalid.shadow_next = 1;
        assert!(seal_local_state(
            &session,
            epoch,
            identity,
            &h,
            &Frontier::default(),
            Some(invalid)
        )
        .is_err());
        let ordinary = seal_local(&session, epoch, identity, &h).unwrap();
        assert!(
            open_local_state(&session, epoch, &ordinary, Some(identity.vault))
                .unwrap()
                .3
                .is_none()
        );
    }
}
