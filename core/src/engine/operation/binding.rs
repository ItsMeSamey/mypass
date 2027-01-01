//! Compact app-local account binding, authenticated/encrypted in local
//! journal or activation checkpoint. Never a provider roster grant: exact
//! current provider epoch/owner still required for offer/serve. Offline
//! local writes only require this durable reviewed binding plus actual app
//! session/current native writer, no network or daemon query.
use super::*;
use crate::history::operation::progress::Writer;
const MAGIC: &[u8; 8] = b"MPAB\x01\0\0\0";
const SIZE: usize = 104;
pub(super) fn is_record(bytes: &[u8]) -> bool {
    bytes.starts_with(MAGIC)
}
pub(super) fn valid(writer: Writer) -> bool {
    ![writer.account, writer.incarnation, writer.writer].contains(&[0; 32])
}
pub(super) fn same_scope(local: Writer, foreign: Writer) -> bool {
    valid(local)
        && valid(foreign)
        && local.account == foreign.account
        && local.incarnation == foreign.incarnation
}
pub(super) fn encode(writer: Writer) -> Result<Zeroizing<Vec<u8>>> {
    if !valid(writer) {
        return Err(Error::Authentication);
    }
    let mut raw = Zeroizing::new(Vec::with_capacity(SIZE));
    raw.extend_from_slice(MAGIC);
    raw.extend_from_slice(&writer.account);
    raw.extend_from_slice(&writer.incarnation);
    raw.extend_from_slice(&writer.writer);
    Ok(raw)
}
pub(super) fn decode(raw: &[u8]) -> Result<Writer> {
    if raw.len() != SIZE || !raw.starts_with(MAGIC) {
        return Err(Error::Authentication);
    }
    let writer = Writer {
        account: raw[8..40].try_into().unwrap(),
        incarnation: raw[40..72].try_into().unwrap(),
        writer: raw[72..104].try_into().unwrap(),
    };
    if !valid(writer) {
        return Err(Error::Authentication);
    }
    Ok(writer)
}
