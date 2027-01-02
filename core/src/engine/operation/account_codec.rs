//! MyPass-only account AEAD for shared canonical operation headers.
//! Depends solely on the exact small MySync operation-codec crate (not
//! the SDK transport). No semantic digest or clear header leaves this
//! app. Source held until independently actual shared crate publication.
use super::*;
use crate::{
    crypto::MAX_BODY,
    history::operation::progress::{Cursor, Writer},
};
use mysync_operation_codec::{
    operation_genesis, BodyHead, BodyObjectRef, BodyScope, ChildSelector, OperationFeed,
    OperationHeader,
};
use zeroize::Zeroize;
// Exact account scope/writer are already authenticated by key/AAD and
// typed descriptor; plaintext payload gives digest and length. Only
// causal sequence/prior need serialization. Reconstruct the exact shared
// canonical header locally (including absent optional commitments).
const HEADER: usize = 40;
fn scope(writer: Writer) -> BodyScope {
    BodyScope {
        account: writer.account,
        resource_incarnation: writer.incarnation,
    }
}
fn meta(header: OperationHeader) -> Result<Authenticated> {
    // Native RevisionOperation already authenticates before/after and
    // causal dependencies in exact semantic payload; do not duplicate
    // optional commitments or silently ignore unknown supplied ones.
    if [
        header.before_hash,
        header.after_hash,
        header.dependencies_digest,
    ]
    .into_iter()
    .any(|h| h.is_some())
    {
        return Err(Error::Authentication);
    }
    Ok(Authenticated {
        writer: Writer {
            account: header.scope.account,
            incarnation: header.scope.resource_incarnation,
            writer: header.writer,
        },
        genesis: operation_genesis(header.scope, header.writer),
        previous_chain: header.previous_chain,
        current: Cursor {
            sequence: header.sequence,
            chain: header.next_chain().map_err(|_| Error::Authentication)?,
            payload_digest: header.body_digest,
        },
        body_length: header.body_length,
    })
}
/// Local actor captured Writer and prior durable cursor. Pure local AEAD,
/// no remote request, no journal or provider write here. Native append
/// validates same writer/current owner before durable frontier advance.
pub(crate) fn seal(
    session: &Session,
    writer: Writer,
    prior: Option<Cursor>,
    payload: &[u8],
) -> Result<SealedOrigin> {
    let n = HEADER.checked_add(payload.len()).ok_or(Error::TooLarge)?;
    if payload.is_empty() || n > MAX_BODY {
        return Err(Error::TooLarge);
    }
    let scope = scope(writer);
    let genesis = operation_genesis(scope, writer.writer);
    let (sequence, previous_chain) = match prior {
        None => (1, genesis),
        Some(p) if p.sequence > 0 && p.chain != [0; 32] && p.payload_digest != [0; 32] => {
            (p.sequence.checked_add(1).ok_or(Error::TooLarge)?, p.chain)
        }
        _ => return Err(Error::Authentication),
    };
    let header = OperationHeader {
        scope,
        writer: writer.writer,
        sequence,
        previous_chain,
        body_digest: sha2::Sha256::digest(payload).into(),
        body_length: payload.len() as u64,
        before_hash: None,
        after_hash: None,
        dependencies_digest: None,
    };
    let authenticated = meta(header)?;
    let mut plain = Zeroizing::new(Vec::new());
    plain.try_reserve_exact(n).map_err(|_| Error::Resource)?;
    plain.extend_from_slice(&sequence.to_be_bytes());
    plain.extend_from_slice(&previous_chain);
    plain.extend_from_slice(payload);
    let ciphertext =
        OperationCipher::account(session, writer.account, writer.incarnation, writer.writer)?
            .seal(&mut plain)?;
    Ok(SealedOrigin {
        meta: authenticated,
        ciphertext,
    })
}
/// Internal app verified journal (Record::decode already validated exact
/// descriptor ciphertext digest/length under current local journal MAC) or
/// exact reviewed source peer object. No extra full ciphertext hash here.
fn open_verified(session: &Session, writer: Writer, ciphertext: &[u8]) -> Result<Incoming> {
    let mut plain =
        OperationCipher::account(session, writer.account, writer.incarnation, writer.writer)?
            .open(ciphertext)?;
    if plain.len() <= HEADER {
        return Err(Error::Authentication);
    }
    let header = OperationHeader {
        scope: scope(writer),
        writer: writer.writer,
        sequence: u64::from_be_bytes(plain[..8].try_into().unwrap()),
        previous_chain: plain[8..40].try_into().unwrap(),
        body_digest: sha2::Sha256::digest(&plain[HEADER..]).into(),
        body_length: (plain.len() - HEADER) as u64,
        before_hash: None,
        after_hash: None,
        dependencies_digest: None,
    };
    let authenticated = meta(header)?;

    // Keep one mutable zeroized plaintext buffer instead of cloning
    // semantic payload; wipe old trailing copies before truncating.
    let len = plain.len() - HEADER;
    let end = plain.len();
    plain.copy_within(HEADER..end, 0);
    plain[len..].zeroize();
    plain.truncate(len);
    Ok(Incoming {
        meta: authenticated,
        payload: plain,
    })
}
/// Only call from NativeVault::open_parts/accept_account after the exact
/// locally authenticated Record::decode boundary. App account session
/// authority must already match the original reviewed account/incarnation.
pub(crate) fn open_journal(
    session: &Session,
    reviewed_scope: BodyScope,
    record: AccountRef,
    ciphertext: &[u8],
) -> Result<Incoming> {
    if !reviewed_scope.valid()
        || record.account != reviewed_scope.account
        || record.incarnation != reviewed_scope.resource_incarnation
        || record.len != ciphertext.len() as u64
    {
        return Err(Error::Authentication);
    }
    open_verified(
        session,
        Writer {
            account: record.account,
            incarnation: record.incarnation,
            writer: record.writer,
        },
        ciphertext,
    )
}
/// App-local unlocked account key from exact durable local binding. Never
/// stored or queried from provider, no daemon/network dependency for local
/// editing or unlock. Actual provider account/roster generation checked
/// independently when publishing/serving, never authorizes local fallback.
pub(crate) struct AccountSession {
    writer: Writer,
    session: Session,
}
impl AccountSession {
    pub(crate) fn writer(&self) -> Writer {
        self.writer
    }
    pub(crate) fn session(&self) -> &Session {
        &self.session
    }
    pub(crate) fn seal(
        &self,
        expected: Writer,
        prior: Option<Cursor>,
        payload: &[u8],
    ) -> Result<SealedOrigin> {
        if expected != self.writer {
            return Err(Error::Authentication);
        }
        seal(&self.session, self.writer, prior, payload)
    }
    pub(crate) fn open_journal(&self, record: AccountRef, ciphertext: &[u8]) -> Result<Incoming> {
        open_journal(&self.session, scope(self.writer), record, ciphertext)
    }
}
pub(crate) struct OpenedNative {
    pub vault: NativeVault,
    pub account: Option<AccountSession>,
}
pub(crate) fn unlock_bound<G>(
    path: &std::path::Path,
    password: &[u8],
    vault: Option<Id>,
    expected_account: Option<[u8; 32]>,
    live: impl FnOnce() -> Result<G>,
) -> Result<OpenedNative> {
    let mut derived: Option<(BodyScope, Session)> = None;
    let vault = NativeVault::unlock_selected_account(
        path,
        password,
        vault,
        expected_account,
        |descriptor, ciphertext| {
            // Native journal replay authenticates binding/descriptor against
            // local pointer/anchor before calling this app-private closure.
            let current = BodyScope {
                account: descriptor.account,
                resource_incarnation: descriptor.incarnation,
            };
            if expected_account.is_some_and(|account| account != current.account) {
                return Err(Error::Authentication);
            }
            if derived.is_none() {
                let key =
                    crate::sync::key(&data_encoding::HEXLOWER.encode(&current.account), password)?;
                derived = Some((current, key));
            }
            let (bound, key) = derived.as_ref().ok_or(Error::Authentication)?;
            if *bound != current {
                return Err(Error::Authentication);
            }
            open_journal(key, current, descriptor, ciphertext)
        },
        live,
    )?;
    let account = match vault.binding() {
        None => {
            if derived.is_some() || expected_account.is_some() {
                return Err(Error::Authentication);
            }
            None
        }
        Some(writer) => {
            if expected_account.is_some_and(|account| account != writer.account) {
                return Err(Error::Authentication);
            }
            let session = match derived {
                Some((bound, key)) if bound == scope(writer) => key,
                Some(_) => return Err(Error::Authentication),
                None => {
                    crate::sync::key(&data_encoding::HEXLOWER.encode(&writer.account), password)?
                }
            };
            Some(AccountSession { writer, session })
        }
    };
    Ok(OpenedNative { vault, account })
}
/// Opaque current catalog exact ciphertext/opened app-only feed. Private
/// constructor binds outer reviewed identity, repeated authenticated index
/// commitment and exact source tail range. Provider never sees inner feed.
pub(crate) struct VerifiedFeed {
    head: BodyHead,
    feed: OperationFeed,
    prefix: crate::storage::journal::prefix_index::Prefix,
}
impl VerifiedFeed {
    pub(crate) fn open(
        session: &Session,
        reviewed: Writer,
        head: BodyHead,
        bytes: &[u8],
    ) -> Result<Self> {
        if head.scope != scope(reviewed) || head.writer != reviewed.writer || !head.valid() {
            return Err(Error::Authentication);
        }
        let local = crate::storage::journal::locked_catalog::Head {
            scope: crate::storage::journal::locked_catalog::Scope {
                account: reviewed.account,
                incarnation: reviewed.incarnation,
                writer: reviewed.writer,
            },
            revision: head.revision,
            digest: head.digest,
            len: head.length,
        };
        let (prefix, clear) =
            crate::storage::journal::prefix_catalog::open_feed(session, local, bytes)?;
        let feed = OperationFeed::decode(&clear).map_err(|_| Error::Authentication)?;
        let through = feed.checkpoint.map_or(0, |c| c.through);
        if let Some(c) = feed.checkpoint {
            let member = crate::storage::journal::checkpoint_source::Member::new(
                local.scope,
                c.digest,
                c.length,
            )?;
            if member.child_key != c.child_key {
                return Err(Error::Authentication);
            }
        }
        if !feed.matches_outer_identity(head)
            || through.checked_add(1) != Some(prefix.base)
            || prefix
                .base
                .checked_add(prefix.count)
                .and_then(|n| n.checked_sub(1))
                != Some(feed.upper)
        {
            return Err(Error::Authentication);
        }
        Ok(Self { head, feed, prefix })
    }
    pub(crate) fn value(&self) -> OperationFeed {
        self.feed
    }
    pub(crate) fn head(&self) -> BodyHead {
        self.head
    }
    pub(crate) fn prefix(&self) -> crate::storage::journal::prefix_index::Prefix {
        self.prefix
    }
    /// Actual resolved immutable checkpoint object must match the exact
    /// authenticated app-only catalog checkpoint descriptor; no guessed
    /// provider path/sequence or plaintext hash.
    pub(crate) fn checkpoint_object(
        &self,
        selector: ChildSelector,
        object: BodyObjectRef,
    ) -> Result<mysync_operation_codec::OperationCheckpoint> {
        let checkpoint = self.feed.checkpoint.ok_or(Error::Missing)?;
        if selector.catalog != self.head
            || selector.child_key != checkpoint.child_key
            || !selector.matches(object)
            || object.digest != checkpoint.digest
            || object.length != checkpoint.length
        {
            return Err(Error::Authentication);
        }
        Ok(checkpoint)
    }
}
/// Actual typed current reviewed source is an external mandatory gate.
/// The exact requested catalog and child selector cannot be substituted;
/// provider sees outer random ciphertext digest/len only. BodyFeed final
/// authenticated chain/frontier verified by native recipient separately.
pub(crate) fn open_peer(
    session: &Session,
    reviewed: Writer,
    verified: &VerifiedFeed,
    sequence: u64,
    selector: ChildSelector,
    object: BodyObjectRef,
    ciphertext: &[u8],
) -> Result<Incoming> {
    let current = verified.head;
    let feed = verified.feed;
    let through = feed.checkpoint.map_or(0, |c| c.through);
    if sequence <= through || sequence > feed.upper {
        return Err(Error::Authentication);
    }
    let expected_key = crate::storage::journal::prefix_index::child_key(
        crate::storage::journal::locked_catalog::Scope {
            account: reviewed.account,
            incarnation: reviewed.incarnation,
            writer: reviewed.writer,
        },
        sequence,
    );
    if sequence == 0
        || current.scope != scope(reviewed)
        || current.writer != reviewed.writer
        || selector.catalog != current
        || selector.child_key != expected_key
        || !selector.matches(object)
        || object.length != ciphertext.len() as u64
        || object.digest != <[u8; 32]>::from(sha2::Sha256::digest(ciphertext))
    {
        return Err(Error::Authentication);
    }
    let incoming = open_verified(session, reviewed, ciphertext)?;
    if incoming.meta.current.sequence != sequence
        || (sequence == feed.upper && incoming.meta.current.chain != feed.chain)
    {
        return Err(Error::Authentication);
    }
    Ok(incoming)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn actual_app_account_key_offline_unlock_bound_compact_delta_and_restart() {
        use crate::history::operation::indexed::LocalMutation;
        use crate::{history::Change, Item};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault");
        let password = b"synthetic offline actual account";
        let writer = Writer {
            account: [31; 32],
            incarnation: [32; 32],
            writer: [33; 32],
        };
        let mut original =
            NativeVault::create(&path, password, token().unwrap(), || Ok(())).unwrap();
        original
            .bind_account(writer, || -> Result<()> { panic!() }, || Ok(()))
            .unwrap();
        let id = original.id();
        drop(original);
        let OpenedNative { mut vault, account } =
            unlock_bound(&path, password, Some(id), Some(writer.account), || Ok(())).unwrap();
        let account = account.unwrap();
        assert_eq!(account.writer(), writer);
        let mut offered = false;
        let request = token().unwrap();
        let item = Item::SecureNote {
            title: "synthetic".into(),
            body: "offline".into(),
        };
        assert!(matches!(
            vault.change_account(
                request,
                Change::Insert(item),
                false,
                writer,
                |prior, payload| account.seal(writer, prior, payload),
                || -> Result<()> { panic!() },
                || Ok(()),
                |_| {
                    offered = true;
                }
            ),
            Ok(LocalMutation::Updated(_))
        ));
        assert!(offered);
        let history = vault.history().clone();
        let cursor = vault.cursor(writer).unwrap();
        drop(vault);
        drop(account);
        let OpenedNative { vault, account } =
            unlock_bound(&path, password, Some(id), None, || Ok(())).unwrap();
        assert_eq!(account.unwrap().writer(), writer);
        assert!(vault.history().identical(&history));
        assert_eq!(vault.cursor(writer), Some(cursor));
        assert!(unlock_bound(&path, password, Some(id), Some([34; 32]), || Ok(())).is_err());
        assert!(unlock_bound(&path, b"wrong", Some(id), None, || Ok(())).is_err());
    }
    #[test]
    fn wrong_selected_account_never_repairs_complete_unacknowledged_binding() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault");
        let password = b"synthetic selected account crash fence";
        let writer = Writer { account: [51;32], incarnation: [52;32], writer: [53;32] };
        let mut vault = NativeVault::create(&path, password, token().unwrap(), || Ok(())).unwrap();
        let id = vault.id();
        let (_, _, _, paths) = crate::storage::generation::read_pointer(&path, password).unwrap();
        let before = std::fs::read(&paths.anchor).unwrap();
        vault.bind_account(writer, || -> Result<()> { panic!() }, || Ok(())).unwrap();
        let after = std::fs::read(&paths.anchor).unwrap();
        assert_ne!(before, after);
        let journal = std::fs::read(&paths.journal).unwrap();
        drop(vault);
        // Synthetic actual complete, authenticated local binding frame is
        // visible while anchor still points to its earlier committed prefix.
        std::fs::write(&paths.anchor, &before).unwrap();
        assert!(unlock_bound(&path, password, Some(id), Some([54;32]),
                             || -> Result<()> { panic!("wrong account must not reach repair fence") }).is_err());
        assert_eq!(std::fs::read(&paths.anchor).unwrap(), before);
        assert_eq!(std::fs::read(&paths.journal).unwrap(), journal);
        let OpenedNative { vault, account } =
            unlock_bound(&path, password, Some(id), Some(writer.account), || Ok(())).unwrap();
        assert_eq!(vault.binding(), Some(writer));
        assert_eq!(account.unwrap().writer(), writer);
        assert_eq!(std::fs::read(&paths.anchor).unwrap(), after);
    }
    #[test]
    fn shared_header_inside_real_app_aead_exact_selector_and_cursor() {
        let session = Session::derive(b"synthetic operation codec", [1; 16]).unwrap();
        let writer = Writer {
            account: [2; 32],
            incarnation: [3; 32],
            writer: [4; 32],
        };
        let payload = b"synthetic semantic payload";
        let first = seal(&session, writer, None, payload).unwrap();
        let again = seal(&session, writer, None, payload).unwrap();
        let canonical = OperationHeader {
            scope: scope(writer),
            writer: writer.writer,
            sequence: 1,
            previous_chain: operation_genesis(scope(writer), writer.writer),
            body_digest: sha2::Sha256::digest(payload).into(),
            body_length: payload.len() as u64,
            before_hash: None,
            after_hash: None,
            dependencies_digest: None,
        };
        let strict = OperationHeader::decode(&canonical.canonical()).unwrap();
        assert_eq!(strict.next_chain().unwrap(), first.meta.current.chain);
        assert_eq!(first.ciphertext.len(), payload.len() + HEADER + 48);
        let packed =
            OperationCipher::account(&session, writer.account, writer.incarnation, writer.writer)
                .unwrap()
                .open(&first.ciphertext)
                .unwrap();
        assert_eq!(packed.len(), HEADER + payload.len());
        assert_eq!(&packed[..8], &1u64.to_be_bytes());
        assert_eq!(&packed[8..40], &canonical.previous_chain);
        assert_eq!(&packed[40..], payload);
        assert_eq!(first.meta.current, again.meta.current);
        assert_ne!(first.ciphertext, again.ciphertext);
        let second = seal(
            &session,
            writer,
            Some(first.meta.current),
            b"second payload",
        )
        .unwrap();
        assert_eq!(second.meta.previous_chain, first.meta.current.chain);
        let feed = OperationFeed {
            scope: scope(writer),
            writer: writer.writer,
            checkpoint: None,
            upper: 1,
            chain: first.meta.current.chain,
        };
        let local_scope = crate::storage::journal::locked_catalog::Scope {
            account: writer.account,
            incarnation: writer.incarnation,
            writer: writer.writer,
        };
        let staged = crate::storage::journal::prefix_catalog::stage(
            &session,
            local_scope,
            9,
            crate::storage::journal::prefix_index::Prefix {
                generation: [5; 32],
                base: 1,
                count: 1,
                chain: [6; 32],
            },
            &feed.canonical(),
        )
        .unwrap();
        let catalog = BodyHead {
            scope: scope(writer),
            writer: writer.writer,
            revision: staged.head.revision,
            digest: staged.head.digest,
            length: staged.head.len,
        };
        let verified = VerifiedFeed::open(&session, writer, catalog, &staged.bytes).unwrap();
        assert_eq!(verified.value(), feed);
        let mut wrong_feed = feed;
        wrong_feed.upper = 2;
        let bad = crate::storage::journal::prefix_catalog::stage(
            &session,
            local_scope,
            9,
            staged.prefix,
            &wrong_feed.canonical(),
        )
        .unwrap();
        let wrong = BodyHead {
            digest: bad.head.digest,
            length: bad.head.len,
            ..catalog
        };
        assert!(VerifiedFeed::open(&session, writer, wrong, &bad.bytes).is_err());
        let child_key = crate::storage::journal::prefix_index::child_key(
            crate::storage::journal::locked_catalog::Scope {
                account: writer.account,
                incarnation: writer.incarnation,
                writer: writer.writer,
            },
            1,
        );
        let selector = ChildSelector { catalog, child_key };
        let object = BodyObjectRef {
            catalog,
            child_key,
            digest: sha2::Sha256::digest(&first.ciphertext).into(),
            length: first.ciphertext.len() as u64,
        };
        let incoming = open_peer(
            &session,
            writer,
            &verified,
            1,
            selector,
            object,
            &first.ciphertext,
        )
        .unwrap();
        assert_eq!(&*incoming.payload, payload);
        assert_eq!(incoming.meta.current, first.meta.current);
        assert!(!first
            .ciphertext
            .windows(payload.len())
            .any(|x| x == payload));
        assert!(open_peer(
            &session,
            writer,
            &verified,
            2,
            selector,
            object,
            &first.ciphertext
        )
        .is_err());
        assert!(open_peer(
            &session,
            Writer {
                writer: [8; 32],
                ..writer
            },
            &verified,
            1,
            selector,
            object,
            &first.ciphertext
        )
        .is_err());
        let wrong = BodyObjectRef {
            digest: [9; 32],
            ..object
        };
        assert!(open_peer(
            &session,
            writer,
            &verified,
            1,
            selector,
            wrong,
            &first.ciphertext
        )
        .is_err());
        let (descriptor, record) = Record::account(
            writer.account,
            writer.incarnation,
            writer.writer,
            first.ciphertext,
        )
        .unwrap();
        let Record::Account(actual, body) = Record::decode(&record).unwrap() else {
            panic!()
        };
        assert_eq!(actual, descriptor);
        assert_eq!(
            &*open_journal(&session, scope(writer), actual, body)
                .unwrap()
                .payload,
            payload
        );
        assert!(open_journal(
            &session,
            BodyScope {
                account: [9; 32],
                ..scope(writer)
            },
            actual,
            body
        )
        .is_err());
    }
}
