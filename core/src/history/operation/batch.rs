//! One app-owned encrypted semantic transaction for actual bulk import/Trash
//! operations. Not a vault snapshot, contains only the exact affected new
//! immutable revisions, all accepted or none. Existing ordinary single edit
//! continues the single-record hot path.
use super::*;
const MAGIC: &[u8; 8] = b"MPBT\x01\0\0\0";
/// An encrypted body has exactly one native semantic transaction.
/// No fallback from malformed batch to single operation.
pub(crate) enum Semantic {
    Single(RevisionOperation),
    Batch(Vec<RevisionOperation>),
}
impl Semantic {
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.starts_with(MAGIC) {
            Ok(Self::Batch(decode(bytes)?))
        } else {
            Ok(Self::Single(RevisionOperation::decode(bytes)?))
        }
    }
    pub(crate) fn validate(
        &self,
        mut validate: impl FnMut(&RevisionOperation) -> Result<()>,
    ) -> Result<()> {
        match self {
            Self::Single(op) => validate(op),
            Self::Batch(ops) => {
                for op in ops {
                    validate(op)?;
                }
                Ok(())
            }
        }
    }
    pub(crate) fn apply(
        &self,
        h: &mut super::indexed::IndexedHistory,
        durable: impl FnOnce() -> Result<()>,
        replayed: impl FnOnce() -> Result<()>,
        progress: bool,
    ) -> Result<Applied> {
        match self {
            Self::Single(op) => {
                if progress {
                    h.apply_progress(op, durable)
                } else {
                    let status = h.apply(op, durable)?;
                    if status == Applied::Replayed {
                        replayed()?;
                    }
                    Ok(status)
                }
            }
            Self::Batch(ops) => {
                let count = if progress {
                    h.apply_batch_progress(ops, durable)?
                } else {
                    h.apply_batch(ops, replayed, durable)?
                };
                Ok(if count == 0 {
                    Applied::Replayed
                } else {
                    Applied::Changed
                })
            }
        }
    }
}

fn extend(out: &mut Zeroizing<Vec<u8>>, bytes: &[u8]) -> Result<()> {
    let needed = out.len().checked_add(bytes.len()).ok_or(Error::TooLarge)?;
    if needed > MAX_BODY {
        return Err(Error::TooLarge);
    }
    if needed > out.capacity() {
        let capacity = needed
            .max(out.capacity().saturating_mul(2))
            .max(256)
            .min(MAX_BODY);
        let mut next = Zeroizing::new(Vec::new());
        next.try_reserve_exact(capacity)
            .map_err(|_| Error::Resource)?;
        next.extend_from_slice(out);
        drop(std::mem::replace(out, next));
    }
    out.extend_from_slice(bytes);
    Ok(())
}
pub(crate) fn encode(ops: &[RevisionOperation]) -> Result<Zeroizing<Vec<u8>>> {
    if ops.is_empty() || ops.len() > LIMIT {
        return Err(Error::TooLarge);
    }
    let mut out = Zeroizing::new(Vec::new());
    extend(&mut out, MAGIC)?;
    extend(&mut out, &(ops.len() as u32).to_be_bytes())?;
    for op in ops {
        let encoded = op.encode()?;
        extend(
            &mut out,
            &u32::try_from(encoded.len())
                .map_err(|_| Error::TooLarge)?
                .to_be_bytes(),
        )?;
        extend(&mut out, &encoded)?;
    }
    Ok(out)
}
pub(crate) fn decode(bytes: &[u8]) -> Result<Vec<RevisionOperation>> {
    if bytes.len() > MAX_BODY {
        return Err(Error::TooLarge);
    }
    let mut d = Decoder(bytes);
    if d.slice(8)? != MAGIC {
        return Err(Error::Authentication);
    }
    let count = u32::from_be_bytes(d.array()?) as usize;
    if count == 0 || count > LIMIT {
        return Err(Error::TooLarge);
    }
    let mut ops = Vec::new();
    ops.try_reserve_exact(count).map_err(|_| Error::Resource)?;
    for _ in 0..count {
        let n = u32::from_be_bytes(d.array()?) as usize;
        ops.push(RevisionOperation::decode(d.slice(n)?)?);
    }
    if !d.0.is_empty() {
        return Err(Error::Authentication);
    }
    Ok(ops)
}
#[cfg(test)]
mod tests {
    use super::super::indexed::IndexedHistory;
    use super::*;
    use crate::token;
    #[test]
    fn exact_bulk_dependency_order_cancel_and_atomic_replay() {
        let mut source = History::new();
        let mut ops = Vec::new();
        for n in 0..12 {
            let row = source
                .apply(
                    token().unwrap(),
                    Change::Insert(Item::SecureNote {
                        title: format!("fixture {n}"),
                        body: "synthetic".into(),
                    }),
                )
                .unwrap()
                .item;
            ops.push(RevisionOperation::from_history(&source, row).unwrap());
            let deleted = source
                .apply(token().unwrap(), Change::Delete(row))
                .unwrap()
                .item;
            ops.push(RevisionOperation::from_history(&source, deleted).unwrap());
        }
        let encoded = encode(&ops).unwrap();
        let decoded = decode(&encoded).unwrap();
        assert_eq!(&*encode(&decoded).unwrap(), &*encoded);
        let mut peer = IndexedHistory::new(History::new()).unwrap();
        assert_eq!(
            peer.apply_batch(&decoded, || panic!("not replay"), || Err(Error::Canceled)),
            Err(Error::Canceled)
        );
        assert_eq!(peer.history().count(), 0);
        let mut bad = decode(&encoded).unwrap();
        bad.swap(0, 1);
        assert!(peer
            .apply_batch(&bad, || panic!("not replay"), || panic!("bad dependency"))
            .is_err());
        assert_eq!(peer.history().count(), 0);
        let mut writes = 0;
        assert_eq!(
            peer.apply_batch(
                &decoded,
                || panic!("not replay"),
                || {
                    writes += 1;
                    Ok(())
                }
            ),
            Ok(24)
        );
        assert_eq!(writes, 1);
        assert!(peer.history().identical(&source));
        let mut confirmed = 0;
        assert_eq!(
            peer.apply_batch(
                &decoded,
                || {
                    confirmed += 1;
                    Ok(())
                },
                || panic!("duplicate must not write")
            ),
            Ok(0)
        );
        assert_eq!(confirmed, 1);
        assert!(peer.history().identical(&source));
        let mut trailing = encoded.to_vec();
        trailing.push(0);
        assert!(decode(&trailing).is_err());
    }
}
