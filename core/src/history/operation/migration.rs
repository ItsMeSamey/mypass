//! Temporary app-only raw historical coverage journal. All identities,
//! freeze/generation, raw physical mutation row commitment and chain are
//! supplied by the exact shared MySync historical codec AFTER existing
//! reviewed MyPass authority. No provider parser reimplementation or
//! credential plaintext outside this app. Provider copies are not retired
//! by this primitive.
use super::*;
use std::collections::HashMap;
const MAGIC: &[u8; 8] = b"MPLG\x01\0\0\0";
const BEGIN: &[u8; 8] = b"MPLB\x01\0\0\0";
const FINAL: &[u8; 8] = b"MPLF\x01\0\0\0";
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, PartialOrd, Ord)]
pub(crate) struct Source {
    pub account: [u8; 32],
    pub incarnation: [u8; 32],
    pub replica: [u8; 32],
    pub core: [u8; 32],
    pub generation: [u8; 32],
}
impl Source {
    fn valid(self) -> bool {
        ![
            self.account,
            self.incarnation,
            self.replica,
            self.core,
            self.generation,
        ]
        .contains(&[0; 32])
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Fence {
    pub source: Source,
    pub upper_exclusive: u64,
    pub genesis: [u8; 32],
    pub expected_chain: [u8; 32],
    pub canonical_digest: [u8; 32],
}
impl Fence {
    fn valid(self) -> bool {
        self.source.valid()
            && ![self.genesis, self.expected_chain, self.canonical_digest].contains(&[0; 32])
            && (self.upper_exclusive != 0 || self.genesis == self.expected_chain)
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Page {
    pub fence: Fence,
    pub index: u64,
    pub row_digest: [u8; 32],
    pub previous_chain: [u8; 32],
    pub next_chain: [u8; 32],
    pub durable_receipt: [u8; 32],
    pub present: bool,
}
impl Page {
    fn valid(self) -> bool {
        self.fence.valid()
            && self.index < self.fence.upper_exclusive
            && ![
                self.row_digest,
                self.previous_chain,
                self.next_chain,
                self.durable_receipt,
            ]
            .contains(&[0; 32])
            && ((self.index + 1 == self.fence.upper_exclusive)
                == (self.next_chain == self.fence.expected_chain))
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Cursor {
    fence: Fence,
    next: u64,
    chain: [u8; 32],
    last: Option<Page>,
}
#[derive(Default)]
pub(crate) struct Progress(HashMap<Source, Cursor>, Option<[u8; 32]>, Option<Freeze>);
#[derive(Debug, Eq, PartialEq)]
struct Freeze {
    required: Vec<Fence>,
    coverage: [u8; 32],
    recipient: [u8; 32],
}
impl Freeze {
    fn new(required: &[Fence], coverage: [u8; 32], recipient: [u8; 32]) -> Result<Self> {
        if required.is_empty() || coverage == [0; 32] || recipient == [0; 32] {
            return Err(Error::Authentication);
        }
        let mut sorted = Vec::new();
        sorted
            .try_reserve_exact(required.len())
            .map_err(|_| Error::Resource)?;
        sorted.extend_from_slice(required);
        sorted.sort_unstable_by_key(|f| f.source);
        let scope = (sorted[0].source.account, sorted[0].source.incarnation);
        let mut physical = HashSet::new();
        physical
            .try_reserve(sorted.len())
            .map_err(|_| Error::Resource)?;
        if sorted.iter().any(|f| {
            !f.valid()
                || (f.source.account, f.source.incarnation) != scope
                || !physical.insert((f.source.replica, f.source.core))
        }) {
            return Err(Error::Authentication);
        }
        Ok(Self {
            required: sorted,
            coverage,
            recipient,
        })
    }
}
pub(crate) enum BeginAdmission<'a> {
    New(BeginPrepared<'a>),
    Replay,
}
pub(crate) struct BeginPrepared<'a> {
    progress: &'a mut Progress,
    freeze: Freeze,
}
impl BeginPrepared<'_> {
    pub(crate) fn commit(self) {
        self.progress.2 = Some(self.freeze);
    }
}
impl Progress {
    /// Durable complete typed freeze before the first page; no inferred
    /// subset from discovered replicas. A canceled begin never freezes.
    pub(crate) fn begin(
        &mut self,
        required: &[Fence],
        coverage: [u8; 32],
        recipient: [u8; 32],
    ) -> Result<BeginAdmission<'_>> {
        let freeze = Freeze::new(required, coverage, recipient)?;
        if let Some(old) = &self.2 {
            return if *old == freeze {
                Ok(BeginAdmission::Replay)
            } else {
                Err(Error::Conflict)
            };
        }
        if self.started() {
            return Err(Error::Conflict);
        }
        Ok(BeginAdmission::New(BeginPrepared {
            progress: self,
            freeze,
        }))
    }
    /// Reusable read-only proof for preparing a shadow successor without
    /// prematurely creating a converged revision in the raw shadow.
    pub(crate) fn verify_complete(&self, required: &[Fence], coverage: [u8; 32]) -> Result<()> {
        let recipient = self.2.as_ref().ok_or(Error::Authentication)?.recipient;
        if !self.pending() || self.2.as_ref() != Some(&Freeze::new(required, coverage, recipient)?)
        {
            return Err(Error::Conflict);
        }
        self.complete(required)
    }
    pub(crate) fn completed_frozen_scope(
        &self,
    ) -> Result<([u8; 32], [u8; 32], [u8; 32], [u8; 32])> {
        if !self.pending() {
            return Err(Error::Conflict);
        }
        let freeze = self.2.as_ref().ok_or(Error::Authentication)?;
        self.complete(&freeze.required)?;
        let source = freeze.required[0].source;
        Ok((
            source.account,
            source.incarnation,
            freeze.recipient,
            freeze.coverage,
        ))
    }
    pub(crate) fn pending(&self) -> bool {
        self.started() && self.converged().is_none()
    }
}
pub(crate) enum Admission<'a> {
    New(Prepared<'a>),
    Replay,
}
pub(crate) struct Prepared<'a> {
    progress: &'a mut Progress,
    cursor: Cursor,
}
impl Prepared<'_> {
    /// Infallible after exact native journal+anchor durability.
    pub(crate) fn commit(self) {
        self.progress
            .0
            .insert(self.cursor.fence.source, self.cursor);
    }
}
impl Progress {
    pub(crate) fn prepare(&mut self, page: Page) -> Result<Admission<'_>> {
        if !page.valid() {
            return Err(Error::Authentication);
        }
        let freeze = self.2.as_ref().ok_or(Error::Authentication)?;
        if freeze
            .required
            .binary_search_by_key(&page.fence.source, |f| f.source)
            .ok()
            .is_none_or(|i| freeze.required[i] != page.fence)
        {
            return Err(Error::Authentication);
        }
        let source = page.fence.source;
        if self.0.keys().any(|old| {
            (old.account, old.incarnation) != (source.account, source.incarnation)
                || (old.replica, old.core) == (source.replica, source.core) && *old != source
        }) {
            return Err(Error::Conflict);
        }

        if let Some(old) = self.0.get(&page.fence.source).copied() {
            if old.fence != page.fence {
                return Err(Error::Conflict);
            }
            if page.index.checked_add(1) == Some(old.next) {
                return if old.last == Some(page) {
                    Ok(Admission::Replay)
                } else {
                    Err(Error::Conflict)
                };
            }
            if self.1.is_some() {
                return Err(Error::Conflict);
            }
            if page.index != old.next || page.previous_chain != old.chain {
                return Err(Error::Conflict);
            }
        } else {
            if self.1.is_some() {
                return Err(Error::Conflict);
            }
            if page.index != 0 || page.previous_chain != page.fence.genesis {
                return Err(Error::Conflict);
            }
            self.0.try_reserve(1).map_err(|_| Error::Resource)?;
        }
        Ok(Admission::New(Prepared {
            progress: self,
            cursor: Cursor {
                fence: page.fence,
                next: page.index + 1,
                chain: page.next_chain,
                last: Some(page),
            },
        }))
    }
    /// Must be exact complete authoritative frozen source set from typed
    /// provider, including offline replicas; cannot infer coverage from
    /// locally discovered available writers. Empty source fence needs exact
    /// external proof but no physical row.
    pub(crate) fn complete(&self, required: &[Fence]) -> Result<()> {
        if required.is_empty() {
            return Err(Error::Authentication);
        }
        let mut sources = HashSet::new();
        let mut physical = HashSet::new();
        let scope = (required[0].source.account, required[0].source.incarnation);
        let mut nonempty = 0usize;
        for fence in required {
            if !fence.valid()
                || !sources.insert(fence.source)
                || !physical.insert((fence.source.replica, fence.source.core))
                || (fence.source.account, fence.source.incarnation) != scope
            {
                return Err(Error::Authentication);
            }
            if fence.upper_exclusive == 0 {
                if self.0.contains_key(&fence.source) {
                    return Err(Error::Conflict);
                }
                continue;
            }
            nonempty += 1;
            let state = self.0.get(&fence.source).ok_or(Error::Missing)?;
            if state.fence != *fence
                || state.next != fence.upper_exclusive
                || state.chain != fence.expected_chain
            {
                return Err(Error::Conflict);
            }
        }
        if self.0.len() != nonempty {
            return Err(Error::Conflict);
        }
        Ok(())
    }
}
pub(crate) enum FinalAdmission<'a> {
    New(FinalPrepared<'a>),
    Replay,
}
pub(crate) struct FinalPrepared<'a> {
    progress: &'a mut Progress,
    coverage: [u8; 32],
}
impl FinalPrepared<'_> {
    pub(crate) fn commit(self) {
        self.progress.1 = Some(self.coverage);
    }
}
impl Progress {
    pub(crate) fn started(&self) -> bool {
        self.2.is_some() || !self.0.is_empty() || self.1.is_some()
    }
    pub(crate) fn converged(&self) -> Option<[u8; 32]> {
        self.1
    }
    /// Actual shared frozen-required-fence coverage digest is validated by
    /// typed caller. This marker binds only complete local raw coverage
    /// and one deterministic local convergence; NOT provider retirement.
    pub(crate) fn finish(
        &mut self,
        required: &[Fence],
        coverage: [u8; 32],
    ) -> Result<FinalAdmission<'_>> {
        if coverage == [0; 32] {
            return Err(Error::Authentication);
        }
        let recipient = self.2.as_ref().ok_or(Error::Authentication)?.recipient;
        if self.2.as_ref() != Some(&Freeze::new(required, coverage, recipient)?) {
            return Err(Error::Conflict);
        }
        self.complete(required)?;
        if let Some(old) = self.1 {
            return if old == coverage {
                Ok(FinalAdmission::Replay)
            } else {
                Err(Error::Conflict)
            };
        }
        Ok(FinalAdmission::New(FinalPrepared {
            progress: self,
            coverage,
        }))
    }
}
fn append_fence(out: &mut Zeroizing<Vec<u8>>, fence: Fence) {
    for id in [
        fence.source.account,
        fence.source.incarnation,
        fence.source.replica,
        fence.source.core,
        fence.source.generation,
    ] {
        out.extend_from_slice(&id);
    }
    out.extend_from_slice(&fence.upper_exclusive.to_be_bytes());
    out.extend_from_slice(&fence.genesis);
    out.extend_from_slice(&fence.expected_chain);
    out.extend_from_slice(&fence.canonical_digest);
}
fn decode_fence(d: &mut Decoder<'_>) -> Result<Fence> {
    let source = Source {
        account: d.array()?,
        incarnation: d.array()?,
        replica: d.array()?,
        core: d.array()?,
        generation: d.array()?,
    };
    let fence = Fence {
        source,
        upper_exclusive: u64::from_be_bytes(d.array()?),
        genesis: d.array()?,
        expected_chain: d.array()?,
        canonical_digest: d.array()?,
    };
    if !fence.valid() {
        return Err(Error::Authentication);
    }
    Ok(fence)
}
pub(crate) fn is_final(bytes: &[u8]) -> bool {
    bytes.starts_with(FINAL)
}
pub(crate) fn is_begin(bytes: &[u8]) -> bool {
    bytes.starts_with(BEGIN)
}
pub(crate) fn encode_begin(
    required: &[Fence],
    coverage: [u8; 32],
    recipient: [u8; 32],
) -> Result<Zeroizing<Vec<u8>>> {
    let freeze = Freeze::new(required, coverage, recipient)?;
    let mut body = encode_marker(BEGIN, &freeze.required, coverage, &[])?;
    if body.len().checked_add(32).is_none_or(|n| n > MAX_BODY) {
        return Err(Error::TooLarge);
    }
    body.try_reserve_exact(32).map_err(|_| Error::Resource)?;
    body.extend_from_slice(&recipient);
    Ok(body)
}
pub(crate) fn decode_begin(bytes: &[u8]) -> Result<(Vec<Fence>, [u8; 32], [u8; 32])> {
    if bytes.len() < 32 || bytes.len() > MAX_BODY {
        return Err(Error::Authentication);
    }
    let end = bytes.len() - 32;
    let recipient = bytes[end..].try_into().unwrap();
    let (required, coverage, ops) = decode_marker(BEGIN, &bytes[..end])?;
    if !ops.is_empty() {
        return Err(Error::Authentication);
    }
    Freeze::new(&required, coverage, recipient)?;
    Ok((required, coverage, recipient))
}
pub(crate) fn encode_final(
    required: &[Fence],
    coverage: [u8; 32],
    ops: &[RevisionOperation],
) -> Result<Zeroizing<Vec<u8>>> {
    encode_marker(FINAL, required, coverage, ops)
}
fn encode_marker(
    magic: &[u8; 8],
    required: &[Fence],
    coverage: [u8; 32],
    ops: &[RevisionOperation],
) -> Result<Zeroizing<Vec<u8>>> {
    if required.is_empty() || coverage == [0; 32] {
        return Err(Error::Authentication);
    }
    let count = u32::try_from(required.len()).map_err(|_| Error::TooLarge)?;
    let mut sorted = Vec::new();
    sorted
        .try_reserve_exact(required.len())
        .map_err(|_| Error::Resource)?;
    sorted.extend_from_slice(required);
    sorted.sort_unstable_by_key(|f| f.source);
    if sorted.iter().any(|f| !f.valid()) || sorted.windows(2).any(|w| w[0].source >= w[1].source) {
        return Err(Error::Authentication);
    }
    let semantic = if ops.is_empty() {
        Zeroizing::new(Vec::new())
    } else {
        super::batch::encode(ops)?
    };
    let size = required
        .len()
        .checked_mul(264)
        .and_then(|n| n.checked_add(48))
        .and_then(|n| n.checked_add(semantic.len()))
        .ok_or(Error::TooLarge)?;
    if size > MAX_BODY {
        return Err(Error::TooLarge);
    }
    let mut out = Zeroizing::new(Vec::new());
    out.try_reserve_exact(size).map_err(|_| Error::Resource)?;
    out.extend_from_slice(magic);
    out.extend_from_slice(&coverage);
    out.extend_from_slice(&count.to_be_bytes());
    for fence in sorted {
        append_fence(&mut out, fence);
    }
    out.extend_from_slice(&(semantic.len() as u32).to_be_bytes());
    out.extend_from_slice(&semantic);
    Ok(out)
}
pub(crate) fn decode_final(bytes: &[u8]) -> Result<(Vec<Fence>, [u8; 32], Vec<RevisionOperation>)> {
    decode_marker(FINAL, bytes)
}
fn decode_marker(
    magic: &[u8; 8],
    bytes: &[u8],
) -> Result<(Vec<Fence>, [u8; 32], Vec<RevisionOperation>)> {
    if bytes.len() > MAX_BODY {
        return Err(Error::TooLarge);
    }
    let mut d = Decoder(bytes);
    if d.slice(8)? != magic {
        return Err(Error::Authentication);
    }
    let coverage: [u8; 32] = d.array()?;
    let count = u32::from_be_bytes(d.array()?) as usize;
    if coverage == [0; 32] || count == 0 || count.checked_mul(264).is_none_or(|n| n > d.0.len()) {
        return Err(Error::Authentication);
    }
    let mut required = Vec::new();
    required
        .try_reserve_exact(count)
        .map_err(|_| Error::Resource)?;
    for _ in 0..count {
        let fence = decode_fence(&mut d)?;
        if required
            .last()
            .is_some_and(|prior: &Fence| prior.source >= fence.source)
        {
            return Err(Error::Authentication);
        }
        required.push(fence);
    }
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
    Ok((required, coverage, ops))
}
/// Private app journal plaintext, encrypted using native local operation
/// key. This is not shared provider canonical encoding: it records exact
/// authenticated fence/row/chain/durable proof fields already verified by
/// shared codec and only unique affected semantic revisions. A zero-row
/// physical page is explicit metadata, never a semantic delete.
pub(crate) fn is_record(bytes: &[u8]) -> bool {
    bytes.starts_with(MAGIC)
}
pub(crate) fn encode(page: Page, ops: &[RevisionOperation]) -> Result<Zeroizing<Vec<u8>>> {
    if !page.valid() || (!page.present && !ops.is_empty()) {
        return Err(Error::Authentication);
    }
    let semantic = if ops.is_empty() {
        Zeroizing::new(Vec::new())
    } else {
        super::batch::encode(ops)?
    };
    let size = 8usize + 264 + 137 + 4 + semantic.len();
    if size > MAX_BODY {
        return Err(Error::TooLarge);
    }
    let mut out = Zeroizing::new(Vec::new());
    out.try_reserve_exact(size).map_err(|_| Error::Resource)?;
    out.extend_from_slice(MAGIC);
    append_fence(&mut out, page.fence);
    out.extend_from_slice(&page.index.to_be_bytes());
    out.extend_from_slice(&page.row_digest);
    out.extend_from_slice(&page.previous_chain);
    out.extend_from_slice(&page.next_chain);
    out.extend_from_slice(&page.durable_receipt);
    out.push(u8::from(page.present));
    out.extend_from_slice(&(semantic.len() as u32).to_be_bytes());
    out.extend_from_slice(&semantic);
    debug_assert_eq!(out.len(), size);
    Ok(out)
}
pub(crate) fn decode(bytes: &[u8]) -> Result<(Page, Vec<RevisionOperation>)> {
    if bytes.len() > MAX_BODY {
        return Err(Error::TooLarge);
    }
    let mut d = Decoder(bytes);
    if d.slice(8)? != MAGIC {
        return Err(Error::Authentication);
    }
    let fence = decode_fence(&mut d)?;
    let page = Page {
        fence,
        index: u64::from_be_bytes(d.array()?),
        row_digest: d.array()?,
        previous_chain: d.array()?,
        next_chain: d.array()?,
        durable_receipt: d.array()?,
        present: match d.array::<1>()?[0] {
            0 => false,
            1 => true,
            _ => return Err(Error::Authentication),
        },
    };
    let n = u32::from_be_bytes(d.array()?) as usize;
    let payload = d.slice(n)?;
    if !page.valid() || !d.0.is_empty() || (!page.present && n != 0) {
        return Err(Error::Authentication);
    }
    let ops = if n == 0 {
        Vec::new()
    } else {
        super::batch::decode(payload)?
    };
    Ok((page, ops))
}
#[cfg(test)]
mod tests {
    use super::*;
    fn fence(replica: u8, upper: u64) -> Fence {
        Fence {
            source: Source {
                account: [2; 32],
                incarnation: [3; 32],
                replica: [replica; 32],
                core: [4; 32],
                generation: [5; 32],
            },
            upper_exclusive: upper,
            genesis: [6; 32],
            expected_chain: if upper == 0 { [6; 32] } else { [7; 32] },
            canonical_digest: [8; 32],
        }
    }
    fn page(fence: Fence, index: u64, previous_chain: [u8; 32], next_chain: [u8; 32]) -> Page {
        Page {
            fence,
            index,
            row_digest: [9; 32],
            previous_chain,
            next_chain,
            durable_receipt: [10; 32],
            present: false,
        }
    }
    #[test]
    fn exact_contiguous_metadata_no_skip_replay_and_required_offline_fence() {
        let a = fence(11, 2);
        let b = fence(12, 1);
        let empty = fence(13, 0);
        let first = page(a, 0, [6; 32], [14; 32]);
        let second = page(a, 1, [14; 32], [7; 32]);
        let coverage = [16; 32];
        let recipient = [17; 32];
        let mut progress = Progress::default();
        // Exact typed freeze is now mandatory before even row zero. A
        // canceled prepare never admits a page or creates local authority.
        assert!(matches!(progress.prepare(first), Err(Error::Authentication)));
        assert!(matches!(progress.prepare(second), Err(Error::Authentication)));
        let BeginAdmission::New(canceled) = progress.begin(&[a,b,empty],coverage,recipient).unwrap() else {panic!()};
        drop(canceled);
        assert!(matches!(progress.prepare(first), Err(Error::Authentication)));
        let body=encode_begin(&[empty,b,a],coverage,recipient).unwrap();
        let (frozen,decoded_coverage,decoded_recipient)=decode_begin(&body).unwrap();
        assert_eq!(frozen,vec![a,b,empty]);
        assert_eq!(decoded_coverage,coverage);assert_eq!(decoded_recipient,recipient);
        let BeginAdmission::New(prepared)=progress.begin(&frozen,decoded_coverage,decoded_recipient).unwrap() else {panic!()};
        prepared.commit();
        assert!(matches!(progress.begin(&[a,b,empty],coverage,recipient),Ok(BeginAdmission::Replay)));
        assert!(matches!(progress.begin(&[a,empty],coverage,recipient),Err(Error::Conflict)));
        assert!(matches!(progress.begin(&[a,b,empty],coverage,[18;32]),Err(Error::Conflict)));
        assert!(matches!(progress.prepare(page(fence(19,1),0,[6;32],[7;32])),Err(Error::Authentication)));
        assert!(matches!(progress.prepare(second),Err(Error::Conflict)));
        let Admission::New(prepared) = progress.prepare(first).unwrap() else {
            panic!()
        };
        drop(prepared);
        assert!(progress.prepare(second).is_err());
        let bytes = encode(first, &[]).unwrap();
        let (decoded, ops) = decode(&bytes).unwrap();
        assert_eq!(decoded, first);
        assert!(ops.is_empty());
        let Admission::New(prepared) = progress.prepare(decoded).unwrap() else {
            panic!()
        };
        prepared.commit();
        assert!(matches!(progress.prepare(first), Ok(Admission::Replay)));
        assert!(progress
            .prepare(Page {
                durable_receipt: [15; 32],
                ..first
            })
            .is_err());
        let Admission::New(prepared) = progress.prepare(second).unwrap() else {
            panic!()
        };
        prepared.commit();
        assert!(progress.complete(&[a, b, empty]).is_err());
        let Admission::New(prepared) = progress.prepare(page(b, 0, [6; 32], [7; 32])).unwrap()
        else {
            panic!()
        };
        prepared.commit();
        progress.complete(&[a, b, empty]).unwrap();
        let final_body = encode_final(&[a, b, empty], coverage, &[]).unwrap();
        let (required, decoded, ops) = decode_final(&final_body).unwrap();
        assert_eq!(decoded, coverage);
        assert!(ops.is_empty());
        let FinalAdmission::New(prepared) = progress.finish(&required, coverage).unwrap() else {
            panic!()
        };
        prepared.commit();
        assert!(matches!(
            progress.finish(&required, coverage),
            Ok(FinalAdmission::Replay)
        ));
        assert!(progress.prepare(first).is_err());

        assert!(progress.complete(&[a, empty]).is_err());
        assert!(progress.complete(&[a, b, b]).is_err());
    }
}
