pub(crate) mod inbox;
use crate::{
    crypto::{Session, MAX_FILE}, history::{History, Change, Receipt, ItemRef},
    storage, Error, Id, Result, token,
};
use serde::{Deserialize, Serialize};
use std::{io::Cursor, path::Path};
use zeroize::Zeroizing;
use std::sync::Arc;
#[cfg(test)]
use crate::crypto::LEGACY_FILE;

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Document {
    schema: u8,
    vault: Id,
    created_by: Id,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    migrated_by: Option<Id>,
    history: History,
}

impl Document {
    fn decode(plain: &[u8], bound: Option<Id>) -> Result<Self> {
        let document: Document = serde_json::from_slice(plain)
            .map_err(|_| Error::Authentication)?;
        if !matches!(document.schema, 3 | 4) ||
            (document.schema == 3 && document.history.has_portable()) || document.vault == [0;16] ||
            document.created_by == [0;16] || bound.is_some_and(|id| id != document.vault)
            || document.history.receipt(document.created_by).is_some()
            || document.migrated_by.is_some_and(|id| id == [0;16] ||
                id == document.created_by || document.history.receipt(id).is_some()) {
            return Err(Error::Authentication);
        }
        Ok(document)
    }

    fn encrypt(&self, session: &Session) -> Result<Vec<u8>> {
        let len = crate::history::serialized_size(self)?;
        let mut buf = Zeroizing::new(Vec::new());
        buf.try_reserve_exact(len).map_err(|_| Error::Resource)?;
        buf.resize(len, 0u8);
        let mut cursor = Cursor::new(&mut buf[..]);
        serde_json::to_writer(&mut cursor, self).map_err(|_| Error::TooLarge)?;
        let n = cursor.position() as usize;
        session.seal_fields(&mut buf[..n])
    }
}

pub(crate) struct Engine {
    session: Session,
    document: Document,
    committed: Arc<Vec<u8>>,
}

#[cfg(test)]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct V1 {
    schema: u8,
    #[serde(deserialize_with = "legacy_rows")]
    records: Vec<crate::model::Record>,
}

#[cfg(test)]
fn legacy_rows<'de, D: serde::Deserializer<'de>>(decoder: D)
    -> std::result::Result<Vec<crate::model::Record>,D::Error> {
    struct Rows;
    impl<'de> serde::de::Visitor<'de> for Rows {
        type Value = Vec<crate::model::Record>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("bounded legacy rows")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(self,mut seq:A)
            -> std::result::Result<Self::Value,A::Error> {
            let mut rows = Vec::new();
            while let Some(row) = seq.next_element::<crate::model::Record>()? {
                if rows.len() >= 4096 { return Err(serde::de::Error::custom("row limit")); }
                rows.push(row);
            }
            Ok(rows)
        }
    }
    decoder.deserialize_seq(Rows)
}

#[cfg(test)]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct V2 {
    schema: u8,
    vault: Id,
    created_by: Id,
    history: History,
}

impl Engine {
    #[cfg(target_os="linux")]
    pub(crate) fn import_key(&self) -> zeroize::Zeroizing<[u8;32]> { self.session.import_key(self.id()) }
    pub fn id(&self) -> Id { self.document.vault }
    pub fn history(&self) -> &History { &self.document.history }
    pub fn create(path: &Path, pass: &[u8], request: Id,
                  fence: impl FnOnce() -> Result<()>) -> Result<Self> {
        if request == [0;16] { return Err(Error::Invalid); }
        let session = Session::derive(pass, token()?)?;
        let document = Document {
            schema: 3, vault: token()?, created_by: request, migrated_by: None, history: History::new(),
        };
        let committed = document.encrypt(&session)?;
        storage::write_guarded(path, None, &committed, fence)?;
        Ok(Self { session, document, committed: Arc::new(committed) })
    }
    pub fn unlock(path: &Path, pass: &[u8], bound: Option<Id>) -> Result<Self> {
        let committed = storage::read(path, MAX_FILE)?;
        let (session, plain) = Session::open(pass, &committed)?;
        let document = Document::decode(&plain, bound)?;
        Ok(Self { session, document, committed: Arc::new(committed) })
    }

    #[cfg(target_os="linux")]
    pub(crate) fn boot_material(&self) -> Zeroizing<[u8;48]> {
        self.session.boot_material()
    }

    // A kernel-held capability can avoid Argon2 only with the authenticated
    // original creation identity. A matching ciphertext salt alone is
    // insufficient: decrypt and decode the actual current vault, including
    // its authenticated immutable creation receipt.
    #[cfg(target_os="linux")]
    pub(crate) fn unlock_boot(path:&Path, material:&[u8], creation:Id,
                              bound:Option<Id>) -> Result<Self> {
        if creation==[0;16] {return Err(Error::Authentication);}
        let committed=storage::read(path,MAX_FILE)?;
        let session=Session::from_boot_material(material)?;
        let plain=session.decrypt(&committed)?;
        let document=Document::decode(&plain,bound)?;
        if document.created_by!=creation {return Err(Error::Authentication);}
        Ok(Self{session,document,committed:Arc::new(committed)})
    }

    // Historical fixture constructor only. Keep testing authenticated
    // schema-3 snapshots that carry migration provenance.
    #[cfg(test)]
    pub fn migrate(source: &Path, dest: &Path, pass: &[u8], request: Id,
                   fence: impl FnOnce() -> Result<()>) -> Result<()> {
        if request == [0;16] || source == dest { return Err(Error::Invalid); }
        let original = storage::read(source, LEGACY_FILE)?;
        let (version, plain) = Session::legacy(pass, &original)?;
        let doc = match version {
            1 => {
                let old: V1 = serde_json::from_slice(&plain).map_err(|_| Error::Authentication)?;
                if old.schema != 1 { return Err(Error::Authentication); }
                Document {
                    schema: 3, vault: token()?, created_by: request, migrated_by: None,
                    history: History::import_v1(old.records)?,
                }
            }
            2 => {
                let old: V2 = serde_json::from_slice(&plain).map_err(|_| Error::Authentication)?;
                if old.schema != 2 || old.history.count() > 4096 || old.vault == [0;16] ||
                    old.created_by == [0;16] || old.history.receipt(old.created_by).is_some() {
                    return Err(Error::Authentication);
                }
                if old.created_by == request { return Err(Error::Conflict); }
                Document {
                    schema: 3, vault: old.vault, created_by: old.created_by,
                    migrated_by: Some(request), history: old.history,
                }
            }
            _ => return Err(Error::Authentication),
        };
        drop(plain);
        if doc.history.receipt(request).is_some() { return Err(Error::Conflict); }
        let session = Session::derive(pass,token()?)?;
        let bytes = doc.encrypt(&session)?;
        let check = session.decrypt(&bytes)?;
        let decoded: Document = serde_json::from_slice(&check).map_err(|_| Error::Authentication)?;
        if decoded.vault != doc.vault || decoded.schema != 3 ||
            decoded.created_by != doc.created_by || decoded.migrated_by != doc.migrated_by ||
            !decoded.history.identical(&doc.history) {
            return Err(Error::Authentication);
        }
        drop(check);
        drop(decoded);
        storage::publish_snapshot(source,&original,dest,&bytes,fence)
    }

    fn publish(&mut self, path: &Path, next: Document,
               fence: impl FnOnce() -> Result<()>) -> Result<()> {
        let bytes = next.encrypt(&self.session)?;
        self.publish_bytes(path,next,bytes,fence)
    }

    fn publish_bytes(&mut self,path:&Path,next:Document,bytes:Vec<u8>,fence:impl FnOnce()->Result<()>)->Result<()> {
        storage::write_guarded(path, Some(self.committed.as_slice()), &bytes, fence)?;
        self.document = next;
        self.committed = Arc::new(bytes);
        Ok(())
    }

    pub(crate) fn attach(&mut self,path:&Path,request:Id,parent:ItemRef,name:String,content:String,
        fence:impl FnOnce()->Result<()>)->Result<Receipt>{
        let item=crate::Item::Attachment{parent:parent.id,name,content};
        self.history().require_note(parent)?;
        self.add_hidden(path,request,item,fence)
    }

    pub(crate) fn archive(&mut self,path:&Path,request:Id,parent:ItemRef,archived:bool,
        fence:impl FnOnce()->Result<()>)->Result<Receipt>{
        let item=self.history().archive_marker(parent,archived)?;
        self.add_hidden(path,request,item,fence)
    }

    fn add_hidden(&mut self,path:&Path,request:Id,item:crate::Item,
        fence:impl FnOnce()->Result<()>)->Result<Receipt>{
        if self.known_request(request){return Err(Error::Conflict);}
        item.validate()?;
        let mut next=self.document.clone();
        let receipt=next.history.append_hidden(request,item)?;
        let bytes=next.encrypt(&self.session)?;
        // The field framing and history are identical on the wire. The v3
        // outer JSON replaces local creation IDs with two 64-byte hex IDs.
        // Reserve the full sync envelope, even for currently unlinked vaults.
        if bytes.len()>crate::SYNC_LIMIT-256{return Err(Error::TooLarge);}
        self.publish_bytes(path,next,bytes,fence)?;
        Ok(receipt)
    }

    pub(crate) fn cleanup_duplicates(&mut self, path: &Path, request: Id,
        fence: impl FnOnce() -> Result<()>) -> Result<(usize, usize, usize, usize)> {
        if request == [0; 16] { return Err(Error::Invalid); }
        let mut plan: crate::history::CleanupPlan = self.history().cleanup_plan();
        let counts = (plan.trash.len(), plan.restore.len(), plan.ambiguous, plan.groups);
        if plan.trash.is_empty() && plan.restore.is_empty() {
            fence()?;
            storage::confirm(path, self.committed.as_slice())?;
            return Ok(counts);
        }
        if self.known_request(request) { return Err(Error::Conflict); }
        plan.trash.append(&mut plan.restore);
        let mut next = self.document.clone();
        next.history.move_batch(request, &plan.trash, counts.0, next.created_by, next.migrated_by)?;
        self.publish_batch(path, next, fence)?;
        Ok(counts)
    }

    fn publish_batch(&mut self, path: &Path, next: Document,
        fence: impl FnOnce() -> Result<()>) -> Result<()> {
        let bytes = next.encrypt(&self.session)?;
        if bytes.len() > crate::SYNC_LIMIT - 256 { return Err(Error::TooLarge); }
        self.publish_bytes(path, next, bytes, fence)
    }

    pub(crate) fn trash_batch(&mut self,path:&Path,request:Id,items:Vec<ItemRef>,
        fence:impl FnOnce()->Result<()>)->Result<Receipt>{
        self.move_batch(path, request, items, false, fence)
    }

    pub(crate) fn restore_batch(&mut self, path: &Path, request: Id, items: Vec<ItemRef>,
        fence: impl FnOnce() -> Result<()>) -> Result<Receipt> {
        self.move_batch(path, request, items, true, fence)
    }

    fn move_batch(&mut self, path: &Path, request: Id, items: Vec<ItemRef>, restore: bool,
        fence: impl FnOnce() -> Result<()>) -> Result<Receipt> {
        let mut next = self.document.clone();
        let receipt = if restore {
            next.history.move_batch(request, &items, 0, next.created_by, next.migrated_by)?
        } else {
            next.history.trash_batch(request, &items, next.created_by, next.migrated_by)?
        };
        if next.history.count()==self.history().count(){
            fence()?;
            storage::confirm(path,self.committed.as_slice())?;
        } else {
            self.publish_batch(path, next, fence)?;
        }
        Ok(receipt)
    }

    /// Read-only exact ordinary Save preflight, BEFORE a durable request is
    /// issued. No clone/reseal/new revision or fabricated commit receipt.
    pub(crate) fn unchanged_local_replace(&self,path:&Path,change:&Change,live:impl Fn()->Result<()>)->Result<bool>{
        if !self.history().unchanged_local_replace(change)?{return Ok(false);}
        live()?;
        storage::confirm(path,&self.committed)?;
        live()?;
        Ok(true)
    }

    pub fn change(&mut self, path: &Path, request: Id, change: Change,
                  fence: impl FnOnce() -> Result<()>) -> Result<Receipt> {
        self.change_inner(path,request,change,false,fence)
    }

    pub fn change_totp(&mut self, path: &Path, request: Id, change: Change,
                       fence: impl FnOnce() -> Result<()>) -> Result<Receipt> {
        self.change_inner(path,request,change,true,fence)
    }

    fn change_inner(&mut self, path: &Path, request: Id, change: Change, totp: bool,
                    fence: impl FnOnce() -> Result<()>) -> Result<Receipt> {
        if request == self.document.created_by || Some(request) == self.document.migrated_by { return Err(Error::Conflict); }
        let mut next = self.document.clone();
        let duplicate = next.history.receipt(request).is_some();
        let receipt = if totp { next.history.apply_totp(request,change)? } else { next.history.apply(request,change)? };
        if duplicate {
            fence()?;
            storage::confirm(path, self.committed.as_slice())?;
        } else {
            self.publish(path, next, fence)?;
        }
        Ok(receipt)
    }

    pub(crate) fn edit_portable(&mut self,path:&Path,request:Id,base:ItemRef,edit:&crate::portable_edit::Edit,
        linked:Option<&str>,fence:impl FnOnce()->Result<()>)->Result<Option<Receipt>>{
        let selected=self.history().edit_portable(base,edit)?;
        self.portable_mutation(path,request,base,selected,linked,fence)
    }
    pub(crate) fn edit_form(&mut self,path:&Path,request:Id,base:ItemRef,edits:&[crate::portable_edit::Edit],
        linked:Option<&str>,fence:impl FnOnce()->Result<()>)->Result<Option<Receipt>>{
        let Some(crate::Item::Portable{entry})=self.history().current_head(base,crate::history::View::Live)
            else{return Err(Error::StaleItem);};
        let selected=crate::portable_edit::batch(entry,edits)?;
        self.portable_mutation(path,request,base,selected,linked,fence)
    }
    pub(crate) fn undo_portable(&mut self,path:&Path,request:Id,base:ItemRef,
        linked:Option<&str>,fence:impl FnOnce()->Result<()>)->Result<Option<Receipt>>{
        let selected=self.history().undo_portable(base)?;
        self.portable_mutation(path,request,base,selected,linked,fence)
    }
    fn portable_mutation(&mut self,path:&Path,request:Id,base:ItemRef,
        selected:Option<crate::portable_import::PortableEntry>,linked:Option<&str>,
        fence:impl FnOnce()->Result<()>)->Result<Option<Receipt>>{
        if request==[0;16]||self.known_request(request){return Err(Error::Conflict);}
        // Exact no-op never clones the complete vault, generates ciphertext,
        // consumes a history slot, changes inode, or fsyncs a new document.
        let Some(selected)=selected else{storage::confirm(path,&self.committed)?;return Ok(None);};
        let mut next=self.document.clone();
        let receipt=next.history.append_portable(request,base,selected)?;
        #[cfg(feature="centeral")]
        if let Some(account)=linked{
            // The real owner is always 64 canonical ASCII hex; placeholder
            // has identical serialized size, not used as a peer identity.
            const OWNER_LENGTH:&str="0000000000000000000000000000000000000000000000000000000000000000";
            crate::sync::portable::check_size(account,OWNER_LENGTH,self.id(),&next.history.portable_records()?)?;
        }
        #[cfg(not(feature="centeral"))]
        if linked.is_some(){return Err(Error::Unavailable);}
        self.publish(path,next,fence)?;Ok(Some(receipt))
    }

    // Known replay/collision is adjudicated by the original mutation path,
    // even if the base is now stale. Never mask a durable ID conflict.
    pub(crate) fn known_request(&self, request: Id) -> bool {
        request == self.document.created_by || Some(request) == self.document.migrated_by ||
            self.history().receipt(request).is_some()
    }

    pub fn receipt(&self, path: &Path, request: Id) -> Result<Option<Receipt>> {
        storage::confirm(path, self.committed.as_slice())?;
        if request == self.document.created_by || Some(request) == self.document.migrated_by { return Ok(None); }
        self.history().receipt(request).map(Some).ok_or(Error::Missing)
    }

    // Private storage primitive. No transport or externally callable sync route.
    #[allow(dead_code)]
    fn commit_history(&mut self, path: &Path, incoming: &Self,
                      fence: impl FnOnce() -> Result<()>) -> Result<()> {
        // The migration receipt is part of the durable identity. Independently
        // migrated snapshots can have the same vault/creation IDs but different
        // migration operations. Do not silently discard either receipt.
        if self.id() != incoming.id() ||
            self.document.created_by != incoming.document.created_by ||
            self.document.migrated_by != incoming.document.migrated_by {
            return Err(Error::Conflict);
        }
        let mut next = self.document.clone();
        next.history.merge(incoming.history())?;
        if next.history.has_portable() { next.schema=4; }
        if next.migrated_by.is_some_and(|id| next.history.receipt(id).is_some()) {
            return Err(Error::Conflict);
        }
        // A replay (including a strict subset) must not rewrite the encrypted
        // document. Retain the existing exact generation, and still require
        // the caller's fence and durable confirmation before acknowledging it.
        if next.history.identical(self.history()) {
            fence()?;
            return storage::confirm(path, self.committed.as_slice());
        }
        self.publish(path, next, fence)
    }

    /// Private migration boundary. Existing schema-3 vaults upgrade only on
    /// a complete successful import; no new file, no partial write, no reset.
    pub(crate) fn import_portable(&mut self, path: &Path,
        plan: &crate::portable_import::Plan, fence: impl FnOnce() -> Result<()>) -> Result<usize> {
        self.import_portable_checked(path,plan,|_|Ok(()),fence)
    }
    pub(crate) fn import_portable_checked(&mut self,path:&Path,plan:&crate::portable_import::Plan,
        check:impl FnOnce(&History)->Result<()>,fence:impl FnOnce()->Result<()>)->Result<usize>{
        let mut next = self.document.clone();
        let inserted = next.history.import_portable(plan).map_err(|e|if e==Error::Conflict{Error::ImportConflict}else{e})?;
        if next.history.receipt(next.created_by).is_some() ||
           next.migrated_by.is_some_and(|id| next.history.receipt(id).is_some()) {
            return Err(Error::ImportConflict)
        }
        check(&next.history)?;
        if inserted == 0 {
            fence()?;
            storage::confirm(path, self.committed.as_slice())?;
        } else {
            next.schema = 4;
            self.publish(path,next,fence)?;
        }
        Ok(inserted)
    }

    /// Reauthenticate the exact current encrypted vault for one deliberate
    /// local field operation. No retained proof, no source credentials.
    pub(crate) fn verify_local_password(&self,path:&Path,pass:&[u8])->Result<()> {
        {let _guard=storage::current(path,&self.committed)?;}
        let (_session,plain)=Session::open(pass,&self.committed)?;
        drop(plain);
        let _guard=storage::current(path,&self.committed)?;
        Ok(())
    }

    pub fn snapshot(&self) -> Arc<Vec<u8>> { self.committed.clone() }

    pub fn backup(&self, source: &Path, destination: &Path, fence: impl FnOnce() -> Result<()>) -> Result<()> {
        storage::backup(source, self.committed.as_slice(), destination, fence)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{history::View,Item};
    const PASS: &[u8] = b"synthetic test phrase";
    fn note(text: &str) -> Item {
        Item::SecureNote { title: "fixture".into(), body: text.into() }
    }
    fn allow() -> Result<()> { Ok(()) }

    #[cfg(feature = "centeral")]
    #[test]
    fn mobile_refresh_admits_an_append_and_rejects_rollback_or_divergence() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("vault");
        let mut main = Engine::create(&path, PASS, [1;16], allow).unwrap();
        let mut writer = Engine::unlock(&path, PASS, Some(main.id())).unwrap();
        let original = main.snapshot();
        writer.change(&path, [2;16], Change::Insert(note("first")), allow).unwrap();
        main.refresh_committed(&path).unwrap();
        assert!(writer.history().identical(main.history()));
        let saved = main.snapshot();
        main.refresh_committed(&path).unwrap();
        assert!(Arc::ptr_eq(&saved, &main.snapshot()));
        std::fs::write(&path, &*original).unwrap();
        assert_eq!(main.refresh_committed(&path), Err(Error::Conflict));
        let mut other = Engine::unlock(&path, PASS, Some(main.id())).unwrap();
        other.change(&path, [3;16], Change::Insert(note("other")), allow).unwrap();
        assert_eq!(main.refresh_committed(&path), Err(Error::Conflict));
        assert!(Arc::ptr_eq(&saved, &main.snapshot()));
    }

    #[test]
    fn zero_creation_request_never_publishes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault");
        assert!(matches!(Engine::create(&path, b"test", [0;16], allow), Err(Error::Invalid)));
        assert!(!path.exists());
    }

    #[test]
    fn atomic_branch_union_and_recovery() {
        let d = tempfile::tempdir().unwrap();
        let a = d.path().join("a");
        let b = d.path().join("b");
        let mut left = Engine::create(&a,PASS,[1;16],allow).unwrap();
        let root = left.change(&a,[2;16],Change::Insert(note("synthetic")),allow).unwrap().item;
        left.backup(&a,&b,allow).unwrap();
        let mut right = Engine::unlock(&b,PASS,Some(left.id())).unwrap();
        let deleted = left.change(&a,[3;16],Change::Delete(root),allow).unwrap();
        let edited = right.change(&b,[4;16],Change::Replace(root,note("remote")),allow).unwrap();
        let before = std::fs::read(&a).unwrap();
        assert_eq!(left.commit_history(&a,&right,|| Err(Error::Canceled)),Err(Error::Canceled));
        assert!(std::fs::read(&a).unwrap() == before);
        assert_eq!(left.receipt(&a,[4;16]),Err(Error::Missing));
        left.commit_history(&a,&right,allow).unwrap();
        let mut reopened = Engine::unlock(&a,PASS,Some(left.id())).unwrap();
        assert_eq!(reopened.receipt(&a,[1;16]),Ok(None));
        assert_eq!(reopened.receipt(&a,[3;16]),Ok(Some(deleted)));
        assert_eq!(reopened.receipt(&a,[4;16]),Ok(Some(edited)));
        assert!(reopened.history().summaries(View::Trash)[0].conflict);
        assert!(reopened.history().summaries(View::Live)[0].conflict);
        let restored = reopened.change(&a,[5;16],Change::Restore(deleted.item),allow).unwrap();
        assert!(reopened.history().reveal(restored.item).unwrap() == &note("synthetic"));
        assert_eq!(left.receipt(&a,[4;16]),Err(Error::Conflict));
    }

    #[test]
    fn duplicate_and_subset_merge_confirm_without_rewriting_or_resurrecting() {
        use std::os::unix::fs::MetadataExt;
        let d = tempfile::tempdir().unwrap();
        let a = d.path().join("a");
        let b = d.path().join("b");
        let mut left = Engine::create(&a,PASS,[1;16],allow).unwrap();
        let root = left.change(&a,[2;16],Change::Insert(note("synthetic")),allow).unwrap().item;
        left.backup(&a,&b,allow).unwrap();
        let right = Engine::unlock(&b,PASS,Some(left.id())).unwrap();
        let tomb = left.change(&a,[3;16],Change::Delete(root),allow).unwrap();
        let snapshot = left.snapshot();
        let before = std::fs::metadata(&a).unwrap();
        let identity = |m: &std::fs::Metadata| (m.dev(),m.ino(),m.size(),m.mtime(),
                                                m.mtime_nsec(),m.ctime(),m.ctime_nsec());
        let mut calls = 0;
        left.commit_history(&a,&right,|| { calls += 1; Ok(()) }).unwrap();
        assert_eq!(calls,1);
        assert!(Arc::ptr_eq(&left.snapshot(),&snapshot));
        assert!(std::fs::read(&a).unwrap().as_slice() == snapshot.as_slice());
        assert_eq!(identity(&std::fs::metadata(&a).unwrap()),identity(&before));
        assert!(left.history().summaries(View::Live).is_empty());
        assert_eq!(left.history().summaries(View::Trash)[0].item,tomb.item);
        assert_eq!(left.receipt(&a,[3;16]),Ok(Some(tomb)));

        let same = Engine::unlock(&a,PASS,Some(left.id())).unwrap();
        left.commit_history(&a,&same,allow).unwrap();
        assert!(Arc::ptr_eq(&left.snapshot(),&snapshot));
        assert_eq!(identity(&std::fs::metadata(&a).unwrap()),identity(&before));
        assert_eq!(left.commit_history(&a,&right,|| Err(Error::Canceled)),Err(Error::Canceled));
        assert!(Arc::ptr_eq(&left.snapshot(),&snapshot));
        assert_eq!(identity(&std::fs::metadata(&a).unwrap()),identity(&before));

        // A replay is not authority to acknowledge a path which another
        // engine has legitimately advanced since our original generation.
        let mut newer = same;
        let restored = newer.change(&a,[4;16],Change::Restore(tomb.item),allow).unwrap();
        let current = std::fs::read(&a).unwrap();
        assert_eq!(left.commit_history(&a,&right,allow),Err(Error::Conflict));
        assert!(std::fs::read(&a).unwrap() == current);
        assert!(Arc::ptr_eq(&left.snapshot(),&snapshot));
        let reopened = Engine::unlock(&a,PASS,Some(left.id())).unwrap();
        assert_eq!(reopened.receipt(&a,[4;16]),Ok(Some(restored)));
        assert_eq!(reopened.receipt(&a,[3;16]),Ok(Some(tomb)));
    }

    #[cfg(feature = "centeral")]
    #[test]
    fn login_replay_requires_owner_fence_without_rewriting() {
        use std::os::unix::fs::MetadataExt;
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("owned-login-vault");
        let mut engine = Engine::create(&path, PASS, [1;16], allow).unwrap();
        let item = Item::Login {notes:None,totp:None, title: "fixture".into(), origin: "example.test".into(),
                                 username: "fixture".into(), password: "synthetic".into() };
        let root = engine.change(&path,[2;16],Change::Insert(item),allow).unwrap().item;
        let subset = engine.history().logins().unwrap();
        let tomb = engine.change(&path,[3;16],Change::Delete(root),allow).unwrap();
        let exact = engine.history().logins().unwrap();
        let snapshot = engine.snapshot();
        let identity = |m: &std::fs::Metadata| (m.dev(),m.ino(),m.size(),m.mtime(),
                                                m.mtime_nsec(),m.ctime(),m.ctime_nsec());
        let original = identity(&std::fs::metadata(&path).unwrap());
        for incoming in [&exact,&subset] {
            let mut calls = 0;
            assert_eq!(engine.accept_logins(&path,incoming,|| { calls += 1; Err(Error::Canceled) }),
                       Err(Error::Canceled));
            assert_eq!(calls,1);
            assert!(Arc::ptr_eq(&engine.snapshot(),&snapshot));
            assert_eq!(std::fs::read(&path).unwrap().as_slice(),snapshot.as_slice());
            assert_eq!(identity(&std::fs::metadata(&path).unwrap()),original);
            calls = 0;
            engine.accept_logins(&path,incoming,|| { calls += 1; Ok(()) }).unwrap();
            assert_eq!(calls,1);
            assert!(Arc::ptr_eq(&engine.snapshot(),&snapshot));
            assert_eq!(identity(&std::fs::metadata(&path).unwrap()),original);
            assert!(engine.history().summaries(View::Live).is_empty());
            assert_eq!(engine.history().summaries(View::Trash)[0].item,tomb.item);
        }
        let mut newer = Engine::unlock(&path,PASS,Some(engine.id())).unwrap();
        let restored = newer.change(&path,[4;16],Change::Restore(tomb.item),allow).unwrap();
        let current = newer.snapshot();
        assert_eq!(engine.accept_logins(&path,&exact,allow),Err(Error::Conflict));
        assert!(Arc::ptr_eq(&engine.snapshot(),&snapshot));
        assert_eq!(std::fs::read(&path).unwrap().as_slice(),current.as_slice());
        assert_eq!(newer.receipt(&path,[4;16]),Ok(Some(restored)));
        assert_eq!(newer.receipt(&path,[3;16]),Ok(Some(tomb)));
    }

    #[test]
    fn reauth_binding_and_corruption() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a");
        let e = Engine::create(&p,PASS,[1;16],allow).unwrap();
        let mut wrong = e.id();
        wrong[0] ^= 128;
        for (pass,bound) in [(PASS,Some(wrong)),(b"wrong".as_slice(),None)] {
            assert!(matches!(Engine::unlock(&p,pass,bound),Err(Error::Authentication)));
        }
        let mut bytes = std::fs::read(&p).unwrap();
        bytes[48] ^= 1;
        std::fs::write(&p,&bytes).unwrap();
        assert!(matches!(Engine::unlock(&p,PASS,None),Err(Error::Authentication)));
        bytes[6] = 1;
        std::fs::write(&p,&bytes).unwrap();
        assert!(matches!(Engine::unlock(&p,PASS,None),Err(Error::Authentication)));
    }
}

#[cfg(test)]
mod migration_tests {
    use super::*;
    use crate::{model::Record, history::View, Item};
    const PASS: &[u8] = b"synthetic migration fixture";
    fn note() -> Item {
        Item::SecureNote { title:"fixture".into(), body:"synthetic".into() }
    }
    fn legacy<T: Serialize>(source: &Path, version: u8, old: &T) -> Vec<u8> {
        let mut bytes = Zeroizing::new(serde_json::to_vec(old).unwrap());
        let key = Session::derive(PASS,[9;16]).unwrap();
        let file = key.seal_version(&mut bytes,version).unwrap();
        storage::write(source,None,&file).unwrap();
        file
    }

    #[test]
    fn deleted_v1_remains_deleted_and_can_be_restored() {
        #[derive(Serialize)]
        struct Old { schema:u8, records:Vec<Record> }
        let d = tempfile::tempdir().unwrap();
        let src = d.path().join("one");
        let dest = d.path().join("three");
        let old = Old { schema:1, records:vec![
            Record { id:[1;16], deleted:Some(123), item:note() },
            Record { id:[2;16], deleted:None, item:note() },
        ] };
        let before = legacy(&src,1,&old);
        assert!(matches!(Engine::unlock(&src,PASS,None),Err(Error::Authentication)));
        assert_eq!(Engine::migrate(&src,&dest,b"wrong",[3;16],|| Ok(())),Err(Error::Authentication));
        assert!(!dest.exists());
        Engine::migrate(&src,&dest,PASS,[3;16],|| {
            assert_eq!(storage::write(&src,Some(&before),b"changed"),Err(Error::Busy));
            assert_eq!(storage::write(&dest,None,b"other"),Err(Error::Busy));
            Ok(())
        }).unwrap();
        assert!(std::fs::read(&src).unwrap() == before);
        let mut e = Engine::unlock(&dest,PASS,None).unwrap();
        assert_eq!(e.receipt(&dest,[3;16]),Ok(None));
        let tomb = e.history().summaries(View::Trash)[0];
        assert_eq!(tomb.item.id,[1;16]);
        assert_eq!(tomb.deleted,Some(123));
        assert_eq!(e.history().summaries(View::Live).len(),1);
        let revived = e.change(&dest,[4;16],Change::Restore(tomb.item),|| Ok(())).unwrap();
        assert!(e.history().reveal(revived.item).unwrap() == &note());
    }

    #[test]
    fn competing_migration_receipts_refuse_merge_without_discarding_either() {
        #[derive(Serialize)]
        struct Old { schema:u8, vault:Id, created_by:Id, history:History }
        let d = tempfile::tempdir().unwrap();
        let source = d.path().join("legacy");
        let a = d.path().join("one");
        let b = d.path().join("two");
        let mut history = History::new();
        let root = history.apply([2;16],Change::Insert(note())).unwrap();
        let tomb = history.apply([3;16],Change::Delete(root.item)).unwrap();
        let original = legacy(&source,2,&Old {
            schema:2, vault:[8;16], created_by:[1;16], history,
        });
        Engine::migrate(&source,&a,PASS,[5;16],|| Ok(())).unwrap();
        Engine::migrate(&source,&b,PASS,[6;16],|| Ok(())).unwrap();
        let mut left = Engine::unlock(&a,PASS,Some([8;16])).unwrap();
        let mut right = Engine::unlock(&b,PASS,Some([8;16])).unwrap();
        let left_bytes = left.snapshot();
        let right_bytes = right.snapshot();
        assert_eq!(left.commit_history(&a,&right,|| panic!("wrong migration reached fence")),Err(Error::Conflict));
        assert_eq!(right.commit_history(&b,&left,|| panic!("wrong migration reached fence")),Err(Error::Conflict));
        assert!(std::fs::read(&a).unwrap().as_slice() == left_bytes.as_slice());
        assert!(std::fs::read(&b).unwrap().as_slice() == right_bytes.as_slice());
        assert!(std::fs::read(&source).unwrap() == original);
        assert!(Arc::ptr_eq(&left.snapshot(),&left_bytes));
        assert!(Arc::ptr_eq(&right.snapshot(),&right_bytes));
        let left = Engine::unlock(&a,PASS,Some([8;16])).unwrap();
        let right = Engine::unlock(&b,PASS,Some([8;16])).unwrap();
        assert_eq!(left.receipt(&a,[5;16]),Ok(None));
        assert_eq!(right.receipt(&b,[6;16]),Ok(None));
        assert_eq!(left.receipt(&a,[6;16]),Err(Error::Missing));
        assert_eq!(right.receipt(&b,[5;16]),Err(Error::Missing));
        assert_eq!(left.receipt(&a,[3;16]),Ok(Some(tomb)));
        assert_eq!(right.receipt(&b,[3;16]),Ok(Some(tomb)));
        assert_eq!(left.history().summaries(View::Trash)[0].item,tomb.item);
        assert_eq!(right.history().summaries(View::Trash)[0].item,tomb.item);
    }

    #[test]
    fn v2_receipts_branches_no_clobber_and_precommit_cancel() {
        #[derive(Serialize)]
        struct Old { schema:u8, vault:Id, created_by:Id, history:History }
        let d = tempfile::tempdir().unwrap();
        let src = d.path().join("two");
        let other = tempfile::tempdir().unwrap();
        let dest = other.path().join("three");
        let mut history = History::new();
        let root = history.apply([2;16],Change::Insert(note())).unwrap();
        history.apply([3;16],Change::Delete(root.item)).unwrap();
        history.apply([4;16],Change::Replace(root.item,note())).unwrap();
        let old = Old { schema:2, vault:[8;16], created_by:[1;16], history };
        let before = legacy(&src,2,&old);
        assert_eq!(Engine::migrate(&src,&dest,PASS,[5;16],|| Err(Error::Canceled)),Err(Error::Canceled));
        assert!(!dest.exists());
        Engine::migrate(&src,&dest,PASS,[5;16],|| {
            assert_eq!(storage::write(&src,Some(&before),b"changed"),Err(Error::Busy));
            assert_eq!(storage::write(&dest,None,b"other"),Err(Error::Busy));
            Ok(())
        }).unwrap();
        let saved = std::fs::read(&dest).unwrap();
        assert_eq!(saved[6],3);
        assert!(saved[8..24] != before[8..24]);
        assert_eq!(Engine::migrate(&src,&dest,PASS,[6;16],|| Ok(())),Err(Error::Conflict));
        assert!(std::fs::read(&dest).unwrap() == saved);
        assert!(std::fs::read(&src).unwrap() == before);
        let e = Engine::unlock(&dest,PASS,Some(old.vault)).unwrap();
        assert!(e.history().identical(&old.history));
        assert_eq!(e.receipt(&dest,[5;16]),Ok(None));
        assert_eq!(e.receipt(&dest,[2;16]),Ok(Some(root)));
    }
}

#[cfg(feature = "centeral")]
impl Engine {
    /// A credential provider may append a passkey while the UI is paused.
    /// Require an authenticated continuation of this exact vault and history.
    pub(crate) fn refresh_committed(&mut self, path: &Path) -> Result<()> {
        let committed = storage::read(path, MAX_FILE)?;
        if committed == *self.committed { return Ok(()); }
        let plain = self.session.decrypt(&committed)?;
        let next = Document::decode(&plain, Some(self.id()))?;
        if next.created_by != self.document.created_by ||
           next.migrated_by != self.document.migrated_by ||
           next.schema < self.document.schema ||
           !next.history.contains_snapshot(self.history()) {
            return Err(Error::Conflict);
        }
        let _guard = storage::current(path, &committed)?;
        self.document = next;
        self.committed = Arc::new(committed);
        Ok(())
    }

    pub(crate) fn creation(&self) -> Id { self.document.created_by }

    pub(crate) fn accept_vault(&mut self,path:&Path,incoming:&History,fence:impl FnOnce()->Result<()>)->Result<()> {
        // The prepared union normally contains exactly the current, validated
        // revisions. Keep the receipt, publication and on-disk durability checks.
        if incoming.identical(self.history()) {
            if incoming.receipt(self.document.created_by).is_some() ||
               self.document.migrated_by.is_some_and(|id|incoming.receipt(id).is_some()){return Err(Error::Conflict);}
            fence()?;
            return storage::confirm(path,&self.committed);
        }
        let mut next=self.document.clone();
        next.history.merge(incoming)?;
        if next.history.receipt(next.created_by).is_some() ||
           next.migrated_by.is_some_and(|id|next.history.receipt(id).is_some()){return Err(Error::Conflict);}
        if next.history.identical(self.history()){
            fence()?;
            return storage::confirm(path,&self.committed);
        }
        if next.history.has_portable(){next.schema=4;}
        self.publish(path,next,fence)
    }
    pub(crate) fn accept_portable(&mut self,path:&Path,incoming:&History,fence:impl FnOnce()->Result<()>)->Result<()> {
        if !incoming.portable_only(){return Err(Error::Authentication);}
        self.accept_vault(path,incoming,fence)
    }
    pub(crate) fn accept_logins(&mut self, path: &Path, incoming: &History, fence: impl FnOnce() -> Result<()>) -> Result<()> {
        let mut next = self.document.clone();
        next.history.merge(incoming)?;
        if next.history.receipt(next.created_by).is_some()
            || next.migrated_by.is_some_and(|id| next.history.receipt(id).is_some()) {
            return Err(Error::Conflict);
        }
        if next.history.identical(self.history()) {
            fence()?;
            return storage::confirm(path, &self.committed);
        }
        self.publish(path, next, fence)
    }
}

/// Compact current-generation authority shared by native credential reads,
/// edit grants, passkey ceremonies, SSH and actor response leases. Existing
/// whole proof is only for the staged unconverted backend; never fall back
/// from a failed operation proof.
#[derive(Clone)]
pub(crate) enum CurrentProof{
    Whole(Arc<Vec<u8>>),
    Operations(Arc<storage::generation::current::Snapshot>),
}
impl CurrentProof{
    pub(crate) fn current(&self,path:&Path)->Result<std::fs::File>{
        match self{
            Self::Whole(bytes)=>storage::current(path,bytes.as_slice()),
            Self::Operations(snapshot)=>snapshot.current(path),
        }
    }
    pub(crate) fn same(&self,other:&Self)->bool{
        match (self,other){
            (Self::Whole(a),Self::Whole(b))=>Arc::ptr_eq(a,b),
            (Self::Operations(a),Self::Operations(b))=>Arc::ptr_eq(a,b),
            _=>false,
        }
    }
}
pub(crate) trait VaultRead{
    fn history(&self)->&History;
    fn verify_local_password(&self,path:&Path,pass:&[u8])->Result<()>;
    fn current_proof(&self)->CurrentProof;
}
impl VaultRead for Engine{
    fn history(&self)->&History{Engine::history(self)}
    fn verify_local_password(&self,path:&Path,pass:&[u8])->Result<()>{Engine::verify_local_password(self,path,pass)}
    fn current_proof(&self)->CurrentProof{CurrentProof::Whole(self.snapshot())}
}
pub(crate) mod operation;

#[cfg(test)]
mod unchanged_save_tests {
    use super::*;
    use crate::{history::Change,Item,token};
    use std::os::unix::fs::MetadataExt;
    fn login(notes:Option<&str>,totp:Option<&str>)->Item{
        Item::Login{title:"synthetic".into(),origin:"https://example.test".into(),username:"fixture".into(),password:"synthetic-only".into(),
            notes:notes.map(str::to_owned),totp:totp.map(str::to_owned)}
    }
    fn disk(path:&Path)->(u64,u64,u64,i64,i64,i64,i64){
        let m=std::fs::metadata(path).unwrap();(m.dev(),m.ino(),m.len(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec())
    }
    #[test]
    fn ordinary_unchanged_save_exact_current_no_revision_or_new_file(){
        let dir=tempfile::tempdir().unwrap();let path=dir.path().join("synthetic");let pass=b"synthetic unchanged fixture";
        let mut e=Engine::create(&path,pass,token().unwrap(),||Ok(())).unwrap();
        let item=e.change(&path,token().unwrap(),Change::Insert(login(Some("note"),Some("JBSWY3DPEHPK3PXP"))),||Ok(())).unwrap().item;
        let before=e.snapshot();let meta=disk(&path);let count=e.history().count();
        assert!(e.unchanged_local_replace(&path,&Change::Replace(item,login(None,None)),||Ok(())).unwrap());
        assert!(e.unchanged_local_replace(&path,&Change::Replace(item,login(Some("note"),None)),||Ok(())).unwrap());
        assert_eq!(e.unchanged_local_replace(&path,&Change::Replace(item,login(None,None)),||Err(Error::Canceled)),Err(Error::Canceled));
        assert!(std::sync::Arc::ptr_eq(&before,&e.snapshot()));assert_eq!(disk(&path),meta);assert_eq!(e.history().count(),count);
        assert!(!e.unchanged_local_replace(&path,&Change::Replace(item,login(Some(""),None)),||Ok(())).unwrap());
        assert!(!e.unchanged_local_replace(&path,&Change::Replace(item,login(None,Some("JBSWY3DPEHPK3PXP"))),||Ok(())).unwrap());
        let updated=e.change(&path,token().unwrap(),Change::Replace(item,login(Some(""),None)),||Ok(())).unwrap().item;
        assert!(!e.unchanged_local_replace(&path,&Change::Replace(item,login(None,None)),||Ok(())).unwrap());
        assert!(e.unchanged_local_replace(&path,&Change::Replace(updated,login(Some(""),None)),||Ok(())).unwrap());
        let note=Item::SecureNote{title:"note".into(),body:"synthetic".into()};
        let id=e.change(&path,token().unwrap(),Change::Insert(note.clone()),||Ok(())).unwrap().item;
        assert!(e.unchanged_local_replace(&path,&Change::Replace(id,note.clone()),||Ok(())).unwrap());
        let mut other=Engine::unlock(&path,pass,None).unwrap();
        other.change(&path,token().unwrap(),Change::Delete(id),||Ok(())).unwrap();
        assert!(e.unchanged_local_replace(&path,&Change::Replace(id,note),||Ok(())).is_err());
    }

    #[cfg(target_os="linux")]
    #[test]
    fn clean_profile_create_reopen_and_unchanged_actual_process_writes(){
        #[derive(Clone,Copy)]struct Io{logical:u64,syscalls:u64,physical:u64}
        fn counters()->Io{
            let raw=std::fs::read_to_string("/proc/self/io").unwrap();
            let get=|name:&str|raw.lines().find_map(|line|{
                let (k,v)=line.split_once(':')?;
                (k==name).then(||v.trim().parse::<u64>().unwrap())
            }).unwrap();
            Io{logical:get("wchar"),syscalls:get("syscw"),physical:get("write_bytes")}
        }
        fn delta(before:Io,after:Io)->Io{Io{logical:after.logical-before.logical,syscalls:after.syscalls-before.syscalls,physical:after.physical-before.physical}}
        let dir=tempfile::tempdir().unwrap();let path=dir.path().join("synthetic");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(),0);
        let before=counters();let mut engine=Engine::create(&path,b"synthetic clean profile",token().unwrap(),||Ok(())).unwrap();
        let created=delta(before,counters());
        let empty=std::fs::metadata(&path).unwrap();let empty_size=empty.len();let empty_allocated=empty.blocks()*512;
        drop(engine);
        let before=counters();engine=Engine::unlock(&path,b"synthetic clean profile",None).unwrap();
        let reopen=delta(before,counters());
        assert_eq!((reopen.logical,reopen.syscalls,reopen.physical),(0,0,0));
        let before=counters();
        let item=engine.change(&path,token().unwrap(),Change::Insert(login(Some("synthetic note"),None)),||Ok(())).unwrap().item;
        let inserted=delta(before,counters());
        let prior=disk(&path);let prior_count=engine.history().count();let snapshot=engine.snapshot();
        let before=counters();
        assert!(engine.unchanged_local_replace(&path,&Change::Replace(item,login(None,None)),||Ok(())).unwrap());
        let noop=delta(before,counters());
        assert_eq!((noop.logical,noop.syscalls,noop.physical),(0,0,0));
        assert_eq!(disk(&path),prior);assert_eq!(engine.history().count(),prior_count);
        assert!(std::sync::Arc::ptr_eq(&snapshot,&engine.snapshot()));
        let m=std::fs::metadata(&path).unwrap();assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(),1);
        assert!(created.logical>0&&created.syscalls>0&&inserted.logical>0&&inserted.syscalls>0);
        eprintln!("mypass_clean_storage empty_apparent={} empty_allocated={} create_logical={} create_syscalls={} create_write_bytes={} reopen_logical={} reopen_syscalls={} reopen_write_bytes={} edit_apparent={} edit_allocated={} edit_logical={} edit_syscalls={} edit_write_bytes={} unchanged_logical={} unchanged_syscalls={} unchanged_write_bytes={} regular_files=1",
            empty_size,empty_allocated,created.logical,created.syscalls,created.physical,
            reopen.logical,reopen.syscalls,reopen.physical,m.len(),m.blocks()*512,
            inserted.logical,inserted.syscalls,inserted.physical,noop.logical,noop.syscalls,noop.physical);
    }
}


#[cfg(all(test,target_os="linux"))]
mod boot_resume_fixture {
    use super::*;
    #[test]
    fn derived_boot_key_authenticates_actual_vault_and_creation_without_password() {
        let dir=tempfile::tempdir().unwrap();
        let path=dir.path().join("vault");
        let other=dir.path().join("other");
        let password=b"synthetic fixture password, never cached";
        let original=Engine::create(&path,password,[71;16],||Ok(())).unwrap();
        let material=original.boot_material();
        let vault=original.id();
        let bytes=std::fs::read(&path).unwrap();
        let second=Engine::create(&other,password,[72;16],||Ok(())).unwrap();
        drop(original);
        let reopened=Engine::unlock_boot(&path,&*material,[71;16],Some(vault)).unwrap();
        assert_eq!(reopened.id(),vault);
        assert_eq!(reopened.creation(),[71;16]);
        assert_eq!(&*reopened.boot_material(),&*material);
        assert_eq!(std::fs::read(&path).unwrap(),bytes);
        assert!(Engine::unlock_boot(&path,&*material,[72;16],None).is_err());
        assert!(Engine::unlock_boot(&path,&*material,[0;16],None).is_err());
        assert!(Engine::unlock_boot(&path,&*material,[71;16],Some(second.id())).is_err());
        assert!(Engine::unlock_boot(&other,&*material,[72;16],None).is_err());
        assert!(Engine::unlock_boot(&path,&material[..47],[71;16],None).is_err());
        let mut changed=material.clone();changed[47]^=1;
        assert!(Engine::unlock_boot(&path,&*changed,[71;16],None).is_err());
        let mut corrupt=bytes;let n=corrupt.len();corrupt[n-1]^=1;
        std::fs::write(&path,corrupt).unwrap();
        assert!(Engine::unlock_boot(&path,&*material,[71;16],None).is_err());
    }
}
