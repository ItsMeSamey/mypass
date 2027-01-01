//! App-local causal frontier for ordinary authenticated operation streams.
//! The shared MySync SDK authenticates/parses OperationHeader/Feed *inside
//! MyPass encryption*, and supplies exact scope/sequence/chain and payload
//! digest here. No provider parser duplication or secret exposure. This
//! module never creates authority from arbitrary remote metadata.
//! A journal body containing the exact authenticated header+operation is
//! durably appended before the frontier advances, even when another writer
//! already delivered the same semantic revision. A checkpoint stores
//! this compact table together with all exact revision history.
use super::{indexed::IndexedHistory, Applied, RevisionOperation, *};
use std::collections::HashMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct Writer {
    pub account: [u8; 32],
    pub incarnation: [u8; 32],
    pub writer: [u8; 32],
}
impl Writer {
    fn valid(self) -> bool {
        ![self.account, self.incarnation, self.writer].contains(&[0; 32])
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Cursor {
    pub sequence: u64,
    pub chain: [u8; 32],
    pub payload_digest: [u8; 32],
}
impl Cursor {
    fn valid(self) -> bool {
        self.sequence > 0 && self.chain != [0; 32] && self.payload_digest != [0; 32]
    }
}
/// Construct only from shared codec result, exact current typed peer
/// authority, matching outer ciphertext identity, and app AEAD-authenticated
/// decrypted semantic payload. Body digest is semantic bytes excluding
/// header (which itself is inside the authenticated encrypted envelope).
#[derive(Clone, Copy)]
pub(crate) struct Authenticated {
    pub writer: Writer,
    pub genesis: [u8; 32],
    pub previous_chain: [u8; 32],
    pub current: Cursor,
    pub body_length: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Acceptance {
    Committed(Applied),
    /// Exact latest cursor already durable; caller still confirms owner,
    /// current generation and original journal/checkpoint anchor.
    Confirmed,
}
#[derive(Default)]
pub(crate) struct Frontier(HashMap<Writer, Cursor>);
/// Pre-reserved app-only origin cursor. Its commit is infallible after
/// the exact corresponding Journal+anchor durable append. If canceled or
/// storage uncertain, dropping leaves old frontier untouched.
pub(crate) struct PreparedOrigin<'a> {
    table: &'a mut Frontier,
    meta: Authenticated,
}
impl PreparedOrigin<'_> {
    pub(crate) fn commit(self) {
        self.table.0.insert(self.meta.writer, self.meta.current);
    }
}
pub(crate) struct PreparedCheckpoint<'a> {
    table: &'a mut Frontier,
    writer: Writer,
    next: Cursor,
}
impl PreparedCheckpoint<'_> {
    pub(crate) fn commit(self) {
        self.table.0.insert(self.writer, self.next);
    }
}
impl Frontier {
    pub(crate) fn matches_binding(&self, binding: Option<Writer>) -> bool {
        match binding {
            Some(local) if local.valid() => self.0.keys().all(|w| {
                w.account == local.account && w.incarnation == local.incarnation && w.valid()
            }),
            None => self.0.is_empty(),
            _ => false,
        }
    }
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub(crate) fn current(&self, writer: Writer) -> Option<Cursor> {
        self.0.get(&writer).copied()
    }
    /// Only for local origin after one exact semantic operation has been
    /// encoded and local account AEAD/shared canonical header prepared.
    /// No semantic row mutation or receipt yet. Existing sequence cannot
    /// be re-used; ensure before acquiring journal write visibility.
    pub(crate) fn prepare_origin(
        &mut self,
        meta: Authenticated,
        plaintext: &[u8],
    ) -> Result<PreparedOrigin<'_>> {
        if !meta.writer.valid()
            || !meta.current.valid()
            || meta.genesis == [0; 32]
            || meta.previous_chain == [0; 32]
            || plaintext.len() as u64 != meta.body_length
            || <[u8; 32]>::from(Sha256::digest(plaintext)) != meta.current.payload_digest
        {
            return Err(Error::Authentication);
        }
        if let Some(old) = self.current(meta.writer) {
            if old.sequence.checked_add(1) != Some(meta.current.sequence)
                || meta.previous_chain != old.chain
            {
                return Err(Error::Conflict);
            }
        } else {
            if meta.current.sequence != 1 || meta.previous_chain != meta.genesis {
                return Err(Error::Conflict);
            }
            self.0.try_reserve(1).map_err(|_| Error::Resource)?;
        }
        Ok(PreparedOrigin { table: self, meta })
    }
    pub(crate) fn single(writer: Writer, cursor: Option<Cursor>) -> Result<Self> {
        if !writer.valid() {
            return Err(Error::Authentication);
        }
        let mut table = Self::default();
        if let Some(cursor) = cursor {
            if !cursor.valid() {
                return Err(Error::Authentication);
            }
            table.0.try_reserve(1).map_err(|_| Error::Resource)?;
            table.0.insert(writer, cursor);
        }
        Ok(table)
    }
    pub(crate) fn only(&self, writer: Writer) -> Result<Option<Cursor>> {
        if self.0.len() > usize::from(self.0.contains_key(&writer)) {
            return Err(Error::Authentication);
        }
        Ok(self.current(writer))
    }
    /// Full authenticated account checkpoint may bootstrap a new writer.
    /// Existing writer cannot jump forward unless app-owned authenticated
    /// ancestry receipt binds this exact recipient's durable old cursor.
    /// The caller durably applies unique checkpoint history before commit.
    pub(crate) fn prepare_checkpoint(
        &mut self,
        writer: Writer,
        successor: Option<Cursor>,
        prior_proof: Option<Cursor>,
    ) -> Result<Option<PreparedCheckpoint<'_>>> {
        if !writer.valid()
            || successor.is_some_and(|c| !c.valid())
            || prior_proof.is_some_and(|c| !c.valid())
        {
            return Err(Error::Authentication);
        }
        match (self.current(writer), successor) {
            (None, None) => Ok(None),
            (None, Some(next)) => {
                self.0.try_reserve(1).map_err(|_| Error::Resource)?;
                Ok(Some(PreparedCheckpoint {
                    table: self,
                    writer,
                    next,
                }))
            }
            (Some(old), Some(next)) if old == next => Ok(None),
            (Some(old), Some(next)) if old.sequence < next.sequence && prior_proof == Some(old) => {
                Ok(Some(PreparedCheckpoint {
                    table: self,
                    writer,
                    next,
                }))
            }
            _ => Err(Error::Conflict),
        }
    }
    /// New sequence binds the exact already authenticated semantic operation
    /// and durable progress record. Durable callback runs exactly once on
    /// new cursor, including semantic replay; no ACK on gap or fork.
    pub(crate) fn accept(
        &mut self,
        history: &mut IndexedHistory,
        meta: Authenticated,
        plaintext: &[u8],
        durable: impl FnOnce() -> Result<()>,
        confirm_existing: impl FnOnce() -> Result<()>,
    ) -> Result<Acceptance> {
        self.accept_checked(
            history,
            meta,
            plaintext,
            |_| Ok(()),
            durable,
            confirm_existing,
        )
    }
    pub(crate) fn accept_checked(
        &mut self,
        history: &mut IndexedHistory,
        meta: Authenticated,
        plaintext: &[u8],
        validate: impl FnMut(&RevisionOperation) -> Result<()>,
        durable: impl FnOnce() -> Result<()>,
        confirm_existing: impl FnOnce() -> Result<()>,
    ) -> Result<Acceptance> {
        if !meta.writer.valid()
            || !meta.current.valid()
            || meta.genesis == [0; 32]
            || meta.previous_chain == [0; 32]
        {
            return Err(Error::Authentication);
        }
        if plaintext.len() as u64 != meta.body_length {
            return Err(Error::Authentication);
        }
        let payload_digest: [u8; 32] = Sha256::digest(plaintext).into();
        if payload_digest != meta.current.payload_digest {
            return Err(Error::Authentication);
        }
        // Raw semantic body was already authenticated and is decoded once;
        // no extra cleartext serialization or alternate wire representation.
        let op = super::batch::Semantic::decode(plaintext)?;
        op.validate(validate)?;
        let prior = self.current(meta.writer);
        if let Some(old) = prior {
            if meta.current.sequence == old.sequence {
                // The shared authenticated current chain commits previous
                // chain and payload metadata too. Same sequence/different
                // exact body is a fork, never receipt.
                if meta.current != old {
                    return Err(Error::Conflict);
                }
                if op.apply(history, || Err(Error::Authentication), || Ok(()), false)?
                    != Applied::Replayed
                {
                    return Err(Error::Authentication);
                }
                confirm_existing()?;
                return Ok(Acceptance::Confirmed);
            }
            if old.sequence.checked_add(1) != Some(meta.current.sequence)
                || meta.previous_chain != old.chain
            {
                return Err(Error::Conflict);
            }
        } else {
            if meta.current.sequence != 1 || meta.previous_chain != meta.genesis {
                return Err(Error::Conflict);
            }
            self.0.try_reserve(1).map_err(|_| Error::Resource)?;
        }
        let applied = op.apply(history, durable, || Ok(()), true)?;
        self.0.insert(meta.writer, meta.current);
        Ok(Acceptance::Committed(applied))
    }
    /// Canonical fixed-size per-writer highwater only, stored inside the
    /// encrypted app checkpoint alongside complete authenticated History.
    /// Never provider data and no per-operation cursor catalog.
    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        let count = u32::try_from(self.0.len()).map_err(|_| Error::TooLarge)?;
        let size = self
            .0
            .len()
            .checked_mul(168)
            .and_then(|n| n.checked_add(4))
            .ok_or(Error::TooLarge)?;
        if size > crate::crypto::MAX_BODY {
            return Err(Error::TooLarge);
        }
        let mut rows = Vec::new();
        rows.try_reserve_exact(self.0.len())
            .map_err(|_| Error::Resource)?;
        rows.extend(self.0.iter());
        rows.sort_unstable_by_key(|(writer, _)| **writer);
        let mut out = Vec::new();
        out.try_reserve_exact(size).map_err(|_| Error::Resource)?;
        out.extend_from_slice(&count.to_be_bytes());
        for (writer, cursor) in rows {
            out.extend_from_slice(&writer.account);
            out.extend_from_slice(&writer.incarnation);
            out.extend_from_slice(&writer.writer);
            out.extend_from_slice(&cursor.sequence.to_be_bytes());
            out.extend_from_slice(&cursor.chain);
            out.extend_from_slice(&cursor.payload_digest);
        }
        Ok(out)
    }
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self> {
        let mut d = Decoder(bytes);
        let count = u32::from_be_bytes(d.array()?) as usize;
        if count.checked_mul(168) != Some(d.0.len()) || bytes.len() > crate::crypto::MAX_BODY {
            return Err(Error::Authentication);
        }
        let mut rows = HashMap::new();
        rows.try_reserve(count).map_err(|_| Error::Resource)?;
        let mut prior = None;
        for _ in 0..count {
            let writer = Writer {
                account: d.array()?,
                incarnation: d.array()?,
                writer: d.array()?,
            };
            let cursor = Cursor {
                sequence: u64::from_be_bytes(d.array()?),
                chain: d.array()?,
                payload_digest: d.array()?,
            };
            if !writer.valid() || !cursor.valid() || prior.is_some_and(|p| p >= writer) {
                return Err(Error::Authentication);
            }
            rows.insert(writer, cursor);
            prior = Some(writer);
        }
        Ok(Self(rows))
    }
}
const CHECKPOINT_ADVANCE: &[u8; 8] = b"MPCA\x01\0\0\0";
/// App-local encrypted journal metadata for an authenticated account
/// checkpoint. Only exact new semantic rows, writer cursor and its prior
/// proof are durable; never mirror the full received ciphertext.
pub(crate) fn is_checkpoint_record(bytes: &[u8]) -> bool {
    bytes.starts_with(CHECKPOINT_ADVANCE)
}
fn add_cursor(out: &mut Zeroizing<Vec<u8>>, cursor: Option<Cursor>) {
    out.push(u8::from(cursor.is_some()));
    if let Some(c) = cursor {
        out.extend_from_slice(&c.sequence.to_be_bytes());
        out.extend_from_slice(&c.chain);
        out.extend_from_slice(&c.payload_digest);
    }
}
fn read_cursor(d: &mut Decoder<'_>) -> Result<Option<Cursor>> {
    match d.array::<1>()?[0] {
        0 => Ok(None),
        1 => {
            let c = Cursor {
                sequence: u64::from_be_bytes(d.array()?),
                chain: d.array()?,
                payload_digest: d.array()?,
            };
            if !c.valid() {
                return Err(Error::Authentication);
            }
            Ok(Some(c))
        }
        _ => Err(Error::Authentication),
    }
}
pub(crate) fn encode_checkpoint_record(
    writer: Writer,
    successor: Option<Cursor>,
    prior: Option<Cursor>,
    ops: &[RevisionOperation],
) -> Result<Zeroizing<Vec<u8>>> {
    if !writer.valid() || successor.is_some_and(|c| !c.valid()) || prior.is_some_and(|c| !c.valid())
    {
        return Err(Error::Authentication);
    }
    let payload = if ops.is_empty() {
        Zeroizing::new(Vec::new())
    } else {
        super::batch::encode(ops)?
    };
    let size = 8usize
        + 96
        + 2
        + 72 * (usize::from(successor.is_some()) + usize::from(prior.is_some()))
        + 4
        + payload.len();
    if size > MAX_BODY {
        return Err(Error::TooLarge);
    }
    let mut out = Zeroizing::new(Vec::new());
    out.try_reserve_exact(size).map_err(|_| Error::Resource)?;
    out.extend_from_slice(CHECKPOINT_ADVANCE);
    out.extend_from_slice(&writer.account);
    out.extend_from_slice(&writer.incarnation);
    out.extend_from_slice(&writer.writer);
    add_cursor(&mut out, successor);
    add_cursor(&mut out, prior);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(&payload);
    Ok(out)
}
pub(crate) fn decode_checkpoint_record(
    bytes: &[u8],
) -> Result<(
    Writer,
    Option<Cursor>,
    Option<Cursor>,
    Vec<RevisionOperation>,
)> {
    if bytes.len() > MAX_BODY {
        return Err(Error::TooLarge);
    }
    let mut d = Decoder(bytes);
    if d.slice(8)? != CHECKPOINT_ADVANCE {
        return Err(Error::Authentication);
    }
    let writer = Writer {
        account: d.array()?,
        incarnation: d.array()?,
        writer: d.array()?,
    };
    if !writer.valid() {
        return Err(Error::Authentication);
    }
    let successor = read_cursor(&mut d)?;
    let prior = read_cursor(&mut d)?;
    let n = u32::from_be_bytes(d.array()?) as usize;
    let payload = d.slice(n)?;
    if !d.0.is_empty() {
        return Err(Error::Authentication);
    }
    let ops = if n == 0 {
        Vec::new()
    } else {
        super::batch::decode(payload)?
    };
    Ok((writer, successor, prior, ops))
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{token, Item};
    fn authenticated(
        writer: Writer,
        seq: u64,
        prior: [u8; 32],
        chain: [u8; 32],
        op: &RevisionOperation,
    ) -> Authenticated {
        // Synthetic provider-independent app native fixture. Real chain is
        // obtained only from exact shared authenticated codec.
        Authenticated {
            writer,
            genesis: [1; 32],
            previous_chain: prior,
            body_length: op.encode().unwrap().len() as u64,
            current: Cursor {
                sequence: seq,
                chain,
                payload_digest: Sha256::digest(&*op.encode().unwrap()).into(),
            },
        }
    }
    #[test]
    fn exact_writer_progress_even_semantic_replay_cancel_gap_reopen() {
        let mut src = History::new();
        let receipt = src
            .apply(
                token().unwrap(),
                Change::Insert(Item::SecureNote {
                    title: "fixture".into(),
                    body: "synthetic".into(),
                }),
            )
            .unwrap();
        let op = RevisionOperation::from_history(&src, receipt.item).unwrap();
        let raw = op.encode().unwrap();
        let a = Writer {
            account: [2; 32],
            incarnation: [3; 32],
            writer: [4; 32],
        };
        let b = Writer {
            writer: [5; 32],
            ..a
        };
        let mut h = IndexedHistory::new(History::new()).unwrap();
        let mut front = Frontier::default();
        let first = authenticated(a, 1, [1; 32], [6; 32], &op);
        let wrong_length = Authenticated {
            body_length: first.body_length + 1,
            ..first
        };
        assert_eq!(
            front.accept(&mut h, wrong_length, &raw, || panic!(), || panic!()),
            Err(Error::Authentication)
        );
        let mut wrong = raw.to_vec();
        wrong[0] ^= 1;
        assert_eq!(
            front.accept(&mut h, first, &wrong, || panic!(), || panic!()),
            Err(Error::Authentication)
        );

        assert_eq!(
            front.accept(&mut h, first, &raw, || Err(Error::Canceled), || panic!()),
            Err(Error::Canceled)
        );
        assert!(front.current(a).is_none());
        assert_eq!(h.history().count(), 0);
        assert_eq!(
            front.accept(&mut h, first, &raw, || Ok(()), || panic!()),
            Ok(Acceptance::Committed(Applied::Changed))
        );
        let second = authenticated(b, 1, [1; 32], [7; 32], &op);
        assert_eq!(
            front.accept(&mut h, second, &raw, || Err(Error::Uncertain), || panic!()),
            Err(Error::Uncertain)
        );
        assert!(front.current(b).is_none());
        assert_eq!(h.history().count(), 1);
        assert_eq!(
            front.accept(&mut h, second, &raw, || Ok(()), || panic!()),
            Ok(Acceptance::Committed(Applied::Replayed))
        );
        let bytes = front.encode().unwrap();
        assert_eq!(bytes.len(), 340);
        let mut front = Frontier::decode(&bytes).unwrap();
        assert_eq!(front.encode().unwrap(), bytes);
        assert_eq!(
            front.accept(&mut h, second, &raw, || panic!(), || Ok(())),
            Ok(Acceptance::Confirmed)
        );
        let fork = authenticated(b, 1, [1; 32], [8; 32], &op);
        assert_eq!(
            front.accept(&mut h, fork, &raw, || panic!(), || panic!()),
            Err(Error::Conflict)
        );
        let gap = authenticated(a, 3, [6; 32], [9; 32], &op);
        assert_eq!(
            front.accept(&mut h, gap, &raw, || panic!(), || panic!()),
            Err(Error::Conflict)
        );
        let mut corrupt = bytes.clone();
        corrupt[4 + 168..4 + 168 + 96].copy_from_slice(&bytes[4..4 + 96]);
        assert!(Frontier::decode(&corrupt).is_err());
        assert!(h.history().identical(&src));
        let identity = crate::history::operation::checkpoint::Identity {
            vault: token().unwrap(),
            created_by: token().unwrap(),
            migrated_by: None,
        };
        let session =
            crate::crypto::Session::derive(b"synthetic cursor checkpoint", [10; 16]).unwrap();
        let epoch = [11; 32];
        let sealed = crate::history::operation::checkpoint::seal_local_progress(
            &session,
            epoch,
            identity,
            h.history(),
            &front,
        )
        .unwrap();
        let (id, restored, reopened) = crate::history::operation::checkpoint::open_local_progress(
            &session,
            epoch,
            &sealed,
            Some(identity.vault),
        )
        .unwrap();
        assert_eq!(id, identity);
        assert!(restored.history().identical(&src));
        assert_eq!(reopened.encode().unwrap(), bytes);
        assert!(matches!(
            crate::history::operation::checkpoint::open_local_session(
                &session,
                epoch,
                &sealed,
                Some(identity.vault)
            ),
            Err(Error::Authentication)
        ));
        use crate::storage::generation::{self, current::Base, Previous};
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().join("vault");
        assert!(matches!(
            generation::publish_generation_with_frontier(
                &vault,
                &session,
                epoch,
                identity,
                h.history(),
                &Frontier::default(),
                &sealed,
                Previous::Fresh,
                || Ok(()),
                |_| Ok(())
            ),
            Err(Error::Authentication)
        ));
        let (_, raw, _) = generation::publish_generation_with_frontier(
            &vault,
            &session,
            epoch,
            identity,
            h.history(),
            &front,
            &sealed,
            Previous::Fresh,
            || Ok(()),
            |_| Ok(()),
        )
        .unwrap();
        let (_, id, h2, progress) = Base::open_progress(&vault, &session, &raw).unwrap();
        assert_eq!(id, identity);
        assert!(h2.history().identical(&src));
        assert_eq!(progress.encode().unwrap(), bytes);
        assert!(matches!(
            Base::open(&vault, &session, &raw),
            Err(Error::Authentication)
        ));
    }
}
