// Concurrent edits keep the last change to each field. Ordering is causal
// depth then revision ID, independent of wall clocks and arrival order.
use super::*;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

impl History {
    pub(crate) fn converge(&mut self) -> Result<()> {
        let additions = self.convergence_rows()?;
        if additions.is_empty() {
            return Ok(());
        }
        let old = self.revisions.len();
        self.revisions.extend(additions);
        if let Err(error) = self.validate() {
            self.revisions.truncate(old);
            return Err(error);
        }
        Ok(())
    }
    /// Exact deterministic additions only. Native historical migration
    /// must perform this once after all source fences are durably accepted,
    /// never converge an intermediate partial snapshot.
    pub(super) fn convergence_rows(&self) -> Result<Vec<Revision>> {
        self.validate()?;
        let parents: HashSet<_> = self.revisions.iter().flat_map(Revision::parents).collect();
        let mut depths = HashMap::new();
        let mut items: BTreeMap<Id, Vec<&Revision>> = BTreeMap::new();
        for row in &self.revisions {
            let depth = row.parents().map(|p| depths[&p]).max().unwrap_or(0usize) + 1;
            depths.insert(row.revision, depth);
            items.entry(row.record.id).or_default().push(row);
        }
        let mut additions = Vec::new();
        for (id, mut rows) in items {
            let mut heads: Vec<_> = rows
                .iter()
                .copied()
                .filter(|r| !parents.contains(&r.revision))
                .collect();
            if heads.len() < 2 {
                continue;
            }
            heads.sort_by_key(|r| (r.record.deleted.is_some(), depths[&r.revision], r.revision));
            let base = heads.pop().unwrap();
            let mut also: Vec<_> = heads.iter().map(|r| r.revision).collect();
            also.sort();
            let mut record = base.record.clone();
            // A concurrent deletion stays in Trash until an explicit restore.
            if record.deleted.is_none() {
                rows.sort_by_key(|r| (depths[&r.revision], r.revision));
                let mut prior = HashMap::new();
                for row in rows {
                    prior.insert(row.revision, &row.record.item);
                    if let Some(parent) = row.parent {
                        if row.record.deleted.is_none() && row.also.is_empty() {
                            apply_changes(&mut record.item, prior[&parent], &row.record.item)?;
                        }
                    }
                }
            }
            let make = |label: &[u8]| -> Id {
                let mut hash = Sha256::new();
                hash.update(b"MyPass/resolve/1");
                hash.update(label);
                hash.update(id);
                hash.update(base.revision);
                for branch in &also {
                    hash.update(branch);
                }
                hash.finalize()[..16].try_into().unwrap()
            };
            additions.push(Revision {
                request: make(b"request"),
                revision: make(b"revision"),
                parent: Some(base.revision),
                also,
                conflict: false,
                record,
            });
        }
        Ok(additions)
    }
}

fn apply_changes(out: &mut Item, old: &Item, new: &Item) -> Result<()> {
    // Field assignments operate on typed data. Never turn secret values
    // into debug strings or copy them to a generic JSON tree.
    macro_rules! apply {
        ($variant:ident,$($field:ident),+) => {
            if let Item::$variant{..}=new {
                $(
                    if let (Item::$variant{$field:dest,..},Item::$variant{$field:a,..},Item::$variant{$field:b,..})=( &mut *out,old,new) {
                        if a!=b {dest.clone_from(b);}
                    } else {return Err(Error::Conflict);}
                )+
                return Ok(());
            }
        }
    }
    apply!(Login, title, username, password, origin, notes, totp);
    apply!(SecureNote, title, body);
    apply!(Identity, title, name, email, phone, address);
    apply!(Card, title, holder, number, expiry_month, expiry_year, cvv);
    apply!(
        Totp,
        title,
        issuer,
        account,
        secret_base32,
        algorithm,
        digits,
        period
    );
    if let (Item::Portable { entry: d }, Item::Portable { entry: a }, Item::Portable { entry: b }) =
        (out, old, new)
    {
        macro_rules! fields {
            ($d:ident,$a:ident,$b:ident,$($f:ident),+) => {
                $(if $a.$f!=$b.$f {$d.$f.clone_from(&$b.$f);})+
            }
        }
        fields!(
            d,
            a,
            b,
            title,
            notes,
            favorite,
            fields,
            supplement,
            password_history
        );
        if let (Some(d), Some(a), Some(b)) = (&mut d.login, &a.login, &b.login) {
            fields!(d, a, b, username, password, totp, urls);
        }
        return Ok(());
    }
    Err(Error::Conflict)
}
