use super::{History, Item, ItemRef, View};
use crate::portable_web_login::{list_identity, stored_url};
use data_encoding::HEXLOWER;
use std::collections::BTreeMap;

// Use the visible primary site, but compare the original credentials exactly.
// Borrow both secret fields. Never serialize or hash the comparison keys.
fn key(item: &Item) -> Option<(String, &str, &str)> {
    let (mut host, username, password) = match item {
        Item::Login {
            origin,
            username,
            password,
            ..
        } => {
            let (url, _) = stored_url(origin.trim())?;
            (
                url.host_str()?.to_owned(),
                username.as_str(),
                password.as_str(),
            )
        }
        Item::Portable { entry } if !entry.reprompt => {
            let login = entry.login.as_ref()?;
            (
                list_identity(entry).1,
                login.username.as_deref().unwrap_or(""),
                login.password.as_deref()?,
            )
        }
        _ => return None,
    };
    host.make_ascii_lowercase();
    if host.ends_with('.') {
        host.pop();
    }
    if host.starts_with("www.") {
        host.drain(..4);
    }
    if host.is_empty() || password.is_empty() {
        return None;
    }
    Some((host, username, password))
}

impl History {
    pub(crate) fn duplicate_groups(&self) -> Vec<Vec<String>> {
        let archived = self.archived_ids();
        let mut groups = BTreeMap::<_, Vec<ItemRef>>::new();
        for (row, item) in self.preview_heads(View::Live) {
            if row.conflict || archived.contains(&row.item.id) {
                continue;
            }
            if let Some(k) = key(item) {
                groups.entry(k).or_default().push(row.item);
            }
        }
        // preview_heads is already ordered by item and revision. Do not return
        // groups in comparison order, which would reveal secret ordering.
        let mut result: Vec<Vec<String>> = groups
            .into_values()
            .filter(|group| group.len() > 1)
            .map(|group| {
                group
                    .into_iter()
                    .map(|r| HEXLOWER.encode(&[r.id, r.revision].concat()))
                    .collect()
            })
            .collect();
        result.sort_unstable();
        result
    }
}

use crate::portable_import::{Field, PortablePasskey, PreviousPassword, Uri};
use std::collections::HashSet;

#[derive(Default)]
pub(crate) struct CleanupPlan {
    pub trash: Vec<ItemRef>,
    pub restore: Vec<ItemRef>,
    pub ambiguous: usize,
    pub groups: usize,
}

#[derive(PartialEq)]
enum Rule<'a> {
    Base(Option<u16>),
    Host(String, Option<u16>),
    Literal(u8, &'a str),
}

#[derive(Default)]
struct Details<'a> {
    title: Option<&'a str>,
    notes: Option<&'a str>,
    folder: Option<(&'a str, &'a str)>,
    favorite: bool,
    totp: Option<&'a str>,
    http_auth: Option<bool>,
    fields: &'a [Field],
    history: &'a [PreviousPassword],
    passkeys: &'a [PortablePasskey],
    other_urls: Vec<(&'a Uri, Option<u8>)>,
}

fn includes<T: PartialEq>(more: &[T], less: &[T]) -> bool {
    if less.is_empty() || more == less {
        return true;
    }
    if more.len() < less.len() {
        return false;
    }
    // Multiplicity matters, e.g. two distinct custom fields with the same label.
    let mut used = vec![false; more.len()];
    for value in less {
        let Some(i) = (0..more.len()).find(|&i| !used[i] && &more[i] == value) else {
            return false;
        };
        used[i] = true;
    }
    true
}

impl Details<'_> {
    fn covers(&self, other: &Self) -> bool {
        (other.title.is_none() || self.title == other.title)
            && (other.notes.is_none() || self.notes == other.notes)
            && (other.folder.is_none() || self.folder == other.folder)
            && (!other.favorite || self.favorite)
            && (other.totp.is_none() || self.totp == other.totp)
            && (other.http_auth.is_none() || self.http_auth == other.http_auth)
            && includes(self.fields, other.fields)
            && includes(self.history, other.history)
            && includes(self.passkeys, other.passkeys)
            && includes(&self.other_urls, &other.other_urls)
    }
}

struct Candidate<'a> {
    reference: ItemRef,
    trashed: bool,
    rule: Rule<'a>,
    can_fill: bool,
    specificity: (bool, bool, usize, usize),
    details: Details<'a>,
}

impl<'a> Candidate<'a> {
    fn new(reference: ItemRef, trashed: bool, item: &'a Item, host: &str) -> Option<Self> {
        let mut details = Details::default();
        let (title, raw, mode, url, port) = match item {
            Item::Login {
                title,
                origin,
                notes,
                totp,
                ..
            } => {
                details.notes = notes.as_deref();
                details.totp = totp.as_deref();
                let (url, port) = stored_url(origin.trim())?;
                (title.as_str(), origin.trim(), 0, url, port)
            }
            Item::Portable { entry } if !entry.reprompt => {
                let login = entry.login.as_ref()?;
                let (index, raw, mode, url, port) =
                    login.urls.iter().enumerate().find_map(|(i, u)| {
                        let mode = u.match_mode.or(entry.source_default_match)?;
                        if mode == 4 {
                            return None;
                        }
                        let raw = u.uri.as_deref()?;
                        let (url, port) = stored_url(raw)?;
                        Some((i, raw, mode, url, port))
                    })?;
                details.notes = entry.notes.as_deref().filter(|s| !s.is_empty());
                if entry.folder_id.is_some() || entry.folder_name.is_some() {
                    details.folder = Some((
                        entry.folder_id.as_deref().unwrap_or(""),
                        entry.folder_name.as_deref().unwrap_or(""),
                    ));
                }
                details.favorite = entry.favorite;
                details.totp = login.totp.as_deref().filter(|s| !s.is_empty());
                details.http_auth = login.http_authentication_enabled;
                details.fields = &entry.fields;
                details.history = &entry.password_history;
                details.passkeys = &login.passkeys;
                details.other_urls = login
                    .urls
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| *i != index)
                    .map(|(_, u)| (u, u.match_mode.or(entry.source_default_match)))
                    .collect();
                (entry.title.as_str(), raw, mode, url, port)
            }
            _ => return None,
        };
        let actual = url.host_str()?.trim_end_matches('.');
        let www = actual.starts_with("www.");
        if actual.strip_prefix("www.").unwrap_or(actual) != host {
            return None;
        }
        // Only automatic hostname/URL labels are interchangeable. Human titles
        // remain data even if two logins use the same credentials.
        let label = title.trim();
        if !label.eq_ignore_ascii_case(host) && !label.eq_ignore_ascii_case(actual) && label != raw
        {
            details.title = Some(title);
        }
        let rule = match mode {
            0 => Rule::Base(url.port()),
            1 => Rule::Host(actual.to_owned(), port),
            _ => Rule::Literal(mode, raw),
        };
        // A bare name or an HTTP URL in a native login cannot fill a web
        // form. A shorter label alone must not displace a usable HTTPS login.
        let can_fill = match item {
            Item::Login { origin, .. } => {
                url.scheme() == "https" && origin == raw && !raw.contains('\\')
            }
            _ => mode != 5,
        };
        let path = url.path().trim_matches('/');
        let suffix =
            url.query().map_or(0, |s| s.len() + 1) + url.fragment().map_or(0, |s| s.len() + 1);
        let specificity = (
            www,
            !path.is_empty(),
            path.split('/').count(),
            path.len() + suffix,
        );
        Some(Self {
            reference,
            trashed,
            rule,
            can_fill,
            specificity,
            details,
        })
    }

    fn preferred(&self, other: &Self) -> bool {
        self.rule == other.rule
            && (self.can_fill || !other.can_fill)
            && self.details.covers(&other.details)
            && (self.can_fill != other.can_fill
                || !other.details.covers(&self.details)
                || (self.specificity, self.trashed, self.reference.id)
                    < (other.specificity, other.trashed, other.reference.id))
    }
}

impl History {
    pub(crate) fn cleanup_plan(&self) -> super::CleanupPlan {
        let archived = self.archived_ids();
        let mut groups = BTreeMap::<_, Vec<Candidate<'_>>>::new();
        for view in [View::Live, View::Trash] {
            for (row, item) in self.preview_heads(view) {
                if row.conflict || archived.contains(&row.item.id) {
                    continue;
                }
                let Some(k) = key(item) else { continue };
                if let Some(c) = Candidate::new(row.item, view == View::Trash, item, &k.0) {
                    groups.entry(k).or_default().push(c);
                }
            }
        }
        let mut plan = CleanupPlan::default();
        for group in groups.into_values() {
            if group.len() < 2 || group.iter().all(|c| c.trashed) {
                continue;
            }
            plan.groups += 1;
            // Keep every maximal set of data. A smaller copy can only go to
            // Trash if a single survivor covers it, never a union of fragments.
            let mut best: Vec<&Candidate<'_>> = Vec::new();
            for c in &group {
                if best.iter().any(|b| b.preferred(c)) {
                    continue;
                }
                best.retain(|b| !c.preferred(b));
                best.push(c);
            }
            if best.len() > 1 {
                plan.ambiguous += 1;
            }
            let keep: HashSet<_> = best.iter().map(|b| b.reference.id).collect();
            for c in group {
                match (c.trashed, keep.contains(&c.reference.id)) {
                    (true, true) => plan.restore.push(c.reference),
                    (false, false) => plan.trash.push(c.reference),
                    _ => {}
                }
            }
        }
        plan.trash.sort_unstable();
        plan.restore.sort_unstable();
        plan
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::history::Change;
    use serde_json::json;

    fn login(origin: &str, username: &str, password: &str) -> Item {
        Item::Login {
            notes: None,
            totp: None,
            title: "fixture".into(),
            origin: origin.into(),
            username: username.into(),
            password: password.into(),
        }
    }

    #[test]
    fn groups_only_exact_credentials_across_native_and_imported_sites() {
        let mut h = History::new();
        let imported = |n, password: &str, reprompt| {
            json!({
                "id":format!("{n:08x}-4455-6677-8899-aabbccddeeff"),"type":1,
                "name":"fixture","favorite":false,"reprompt":reprompt,
                "login":{"username":"Alice","password":password,
                    "uris":[{"uri":"https://SHOP.example.test:444/login?x=1","match":3}]}
            })
        };
        let rows = [
            imported(1, "fixture", 0),
            imported(2, "fixture", 1),
            imported(3, "", 0),
            imported(4, "", 0),
        ];
        let plan =
            crate::portable_import::prepare_cli(&serde_json::to_vec(&rows).unwrap(), [1; 32])
                .unwrap();
        assert_eq!(h.import_portable(&plan).unwrap(), 4);
        assert!(h.duplicate_groups().is_empty());
        let add = |h: &mut History, n, site, user, password| {
            h.apply([n; 16], Change::Insert(login(site, user, password)))
                .unwrap()
                .item
        };
        let native = add(&mut h, 1, "shop.example.test./other", "Alice", "fixture");
        add(&mut h, 2, "shop.example.test", "alice", "fixture");
        add(&mut h, 3, "shop.example.test", "Alice", "fixture ");
        add(&mut h, 4, "example.test", "Alice", "fixture");
        add(&mut h, 5, "other.example.test", "Alice", "fixture");
        add(&mut h, 6, "", "Alice", "fixture");
        add(&mut h, 7, "", "Alice", "fixture");
        let groups = h.duplicate_groups();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].len(), 2);
        assert!(groups[0].contains(&HEXLOWER.encode(&[native.id, native.revision].concat())));
        for id in &groups[0] {
            assert_eq!(HEXLOWER.decode(id.as_bytes()).unwrap().len(), 32);
        }
        add(&mut h, 8, "https://example.test/path", "Alice", "fixture");
        let groups = h.duplicate_groups();
        assert_eq!(groups.len(), 2);
        assert!(groups[0] < groups[1]);
        assert_eq!(groups, h.duplicate_groups());
    }

    #[test]
    fn skips_archive_trash_and_conflicting_heads() {
        let mut h = History::new();
        let item = || login("example.test", "", "fixture");
        let first = h.apply([1; 16], Change::Insert(item())).unwrap().item;
        let second = h.apply([2; 16], Change::Insert(item())).unwrap().item;
        assert_eq!(h.duplicate_groups().len(), 1);
        h.append_hidden([3; 16], h.archive_marker(first, true).unwrap())
            .unwrap();
        assert!(h.duplicate_groups().is_empty());
        h.append_hidden([4; 16], h.archive_marker(first, false).unwrap())
            .unwrap();
        let trash = h.apply([5; 16], Change::Delete(first)).unwrap().item;
        assert!(h.duplicate_groups().is_empty());
        h.apply([6; 16], Change::Restore(trash)).unwrap();
        assert_eq!(h.duplicate_groups().len(), 1);
        h.apply([7; 16], Change::Replace(second, item())).unwrap();
        h.apply([8; 16], Change::Replace(second, item())).unwrap();
        assert!(h.duplicate_groups().is_empty());
    }
}

#[cfg(test)]
mod cleanup_tests {
    use super::*;
    use crate::history::Change;
    use serde_json::json;

    fn native(h: &mut History, n: u8, origin: &str) -> ItemRef {
        h.apply(
            [n; 16],
            Change::Insert(Item::Login {
                notes: None,
                totp: None,
                title: "example.test".into(),
                origin: origin.into(),
                username: "u".into(),
                password: "fixture".into(),
            }),
        )
        .unwrap()
        .item
    }

    fn import(h: &mut History, rows: serde_json::Value) {
        let plan =
            crate::portable_import::prepare_cli(&serde_json::to_vec(&rows).unwrap(), [2; 32])
                .unwrap();
        assert!(plan.complete());
        h.import_portable(&plan).unwrap();
    }

    fn row(n: u8, mode: u8, url: &str, trash: bool) -> serde_json::Value {
        json!({"id":format!("{n:08x}-4455-6677-8899-aabbccddeeff"),
            "type":1,"name":"example.test","favorite":false,
            "deletedDate":trash.then_some("2025-01-01T00:00:00Z"),
            "login":{"username":"u","password":"fixture","uris":[{"uri":url,"match":mode}]}})
    }

    #[test]
    fn cleanup_prefers_plain_host_and_live_ties_only() {
        let mut h = History::new();
        let path = native(&mut h, 1, "https://www.EXAMPLE.test/login?p=1");
        let base = native(&mut h, 2, "https://example.test");
        let other = native(&mut h, 3, "example.test");
        native(&mut h, 4, "https://app.example.test");
        h.apply([5; 16], Change::Delete(other)).unwrap();
        let p = h.cleanup_plan();
        assert_eq!(p.groups, 1);
        assert_eq!(p.trash, vec![path]);
        assert!(p.restore.is_empty());
        h.apply([6; 16], Change::Delete(path)).unwrap();
        let p = h.cleanup_plan();
        assert!(p.trash.is_empty() && p.restore.is_empty());
        h.apply([7; 16], Change::Delete(base)).unwrap();
        assert_eq!(h.cleanup_plan().groups, 0);
    }

    #[test]
    fn cleanup_does_not_trade_working_https_fill_for_a_bare_label() {
        let mut h = History::new();
        let bare = native(&mut h, 1, "example.test");
        let insecure = native(&mut h, 2, "http://example.test");
        native(&mut h, 3, "https://example.test/login");
        let mut ids = vec![bare, insecure];
        ids.sort_unstable();
        assert_eq!(h.cleanup_plan().trash, ids);
    }

    #[test]
    fn cleanup_restores_richer_copy_once_and_preserves_distinct_content() {
        let mut h = History::new();
        let plain = native(&mut h, 1, "https://example.test");
        let mut rich = row(1, 0, "https://www.example.test/path", true);
        rich["notes"] = json!("keep this note");
        rich["login"]["totp"] = json!("synthetic");
        rich["login"]["uris"]
            .as_array_mut()
            .unwrap()
            .push(json!({"uri":"https://other.test","match":3}));
        rich["favorite"] = json!(true);
        rich["fields"] = json!([{"name":"label","type":0,"value":"fixture"}]);
        rich["passwordHistory"] = json!([{"password":"old"}]);
        let mut unique = row(2, 0, "https://example.test", true);
        unique["notes"] = json!("different note");
        let mut protected = row(3, 0, "https://example.test", true);
        protected["reprompt"] = json!(1);
        import(&mut h, json!([rich, unique, protected]));
        let p = h.cleanup_plan();
        assert_eq!(p.groups, 1);
        assert_eq!(p.ambiguous, 1);
        assert_eq!(p.trash, vec![plain]);
        assert_eq!(p.restore.len(), 2);
        for (i, r) in p.restore.into_iter().enumerate() {
            h.apply([i as u8 + 10; 16], Change::Restore(r)).unwrap();
        }
        h.apply([12; 16], Change::Delete(plain)).unwrap();
        let again = h.cleanup_plan();
        assert!(again.trash.is_empty() && again.restore.is_empty());
        assert_eq!(again.ambiguous, 1);
    }

    #[test]
    fn cleanup_preserves_explicit_rules_and_custom_titles() {
        let mut h = History::new();
        let mut a = row(1, 0, "https://example.test", false);
        let mut b = row(2, 0, "https://example.test", false);
        a["name"] = json!("Work account");
        b["name"] = json!("Personal account");
        let exact = row(3, 3, "https://example.test/login", false);
        let other = row(4, 3, "https://example.test/signin", false);
        let unrelated = row(5, 0, "https://accounts.example.test", true);
        import(&mut h, json!([a, b, exact, other, unrelated]));
        let p = h.cleanup_plan();
        assert_eq!(p.ambiguous, 1);
        assert!(p.trash.is_empty() && p.restore.is_empty());
    }
}
