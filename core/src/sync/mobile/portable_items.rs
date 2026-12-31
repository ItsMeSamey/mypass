//! Native Android vault list, field access and atomic selected-entry editing. Provider-only
//! sessions cannot enter this command family. No full record/key/seed leaves it.
use super::local_items::{self, PageGate, PAGE_ROWS};
use super::*;
use crate::history::{History, LIMIT};
use crate::portable_import::PortableEntry;
use crate::portable_local::{self, FieldId};

#[derive(Deserialize, Zeroize)]
#[serde(transparent)]
pub(super) struct Request(Action);
#[derive(Deserialize, Zeroize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Action {
    List {
        offset: u32,
        #[serde(default, deserialize_with = "local_items::parse_cursor")]
        cursor: Option<String>,
    },
    Preview {
        id: String,
        trash: bool,
    },
    Field {
        id: String,
        kind: u8,
        index: u16,
        #[serde(default, deserialize_with = "local_items::parse_cursor")]
        proof: Option<String>,
    },
    Totp {
        id: String,
        #[serde(default, deserialize_with = "local_items::parse_cursor")]
        proof: Option<String>,
    },
    EditForm {
        id: String,
        #[serde(default,deserialize_with="local_items::parse_cursor")]
        proof: Option<String>,
    },
    EditBatch {
        id: String,
        grant: String,
        edits: Vec<crate::portable_edit::Edit>,
    },
    EditPrepare {
        id:String,
        #[zeroize(skip)]
        selector:crate::portable_edit::Selector,
        #[serde(default,deserialize_with="local_items::parse_cursor")]
        proof:Option<String>,
    },
    EditCommit {
        id:String,
        grant:String,
        edit:crate::portable_edit::Edit,
    },
    Undo {
        id:String,
        #[serde(default,deserialize_with="local_items::parse_cursor")]
        proof:Option<String>,
    },
    Trash {
        id: String,
    },
    Restore {
        id: String,
    },
}
#[derive(Serialize)]
struct Row<'a> {
    #[serde(rename="hasFiles")]
    has_files: bool,
    #[serde(rename="hasTotp")]
    has_totp: bool,
    id: String,
    category: &'static str,
    title: &'a str,
    user: &'a str,
    origin: String,
    deleted: bool,
    conflict: bool,
}
#[derive(Serialize)]
struct Page<'a> {
    offset: u32,
    total: u32,
    cursor: String,
    rows: Vec<Row<'a>>,
}
pub(super) type Pages = PageGate<()>;
fn page(history: &History, offset: u32, cursor: String) -> Result<Page<'_>> {
    if offset as usize > LIMIT {
        return Err(Error::Invalid);
    }
    let files=history.attachment_parents();
    let mut total = 0usize;
    let mut rows = Vec::with_capacity(PAGE_ROWS);
    for view in [View::Live, View::Trash] {
        for (summary, item) in history.preview_heads(view) {
            let Item::Portable { entry } = item else {
                continue;
            };
            if total >= offset as usize && rows.len() < PAGE_ROWS {
                let (user,origin)=crate::portable_web_login::list_identity(entry);
                // The 128-row JSON page also accommodates worst-case escaped titles.
                let user=if user.len()<=200{user}else{""};
                rows.push(Row {
                    has_files: files.contains(&summary.item.id),
                    has_totp: entry.login.as_ref().is_some_and(|l|l.totp.as_ref().is_some_and(|s|!s.is_empty())),
                    user,origin,
                    id: HEXLOWER.encode(&[summary.item.id, summary.item.revision].concat()),
                    category: portable_local::category(entry),
                    title: &entry.title,
                    deleted: summary.deleted.is_some(),
                    conflict: summary.conflict,
                });
            }
            total += 1;
        }
    }
    if total > LIMIT || offset as usize > total {
        return Err(Error::Invalid);
    }
    Ok(Page {
        offset,
        total: total as u32,
        cursor,
        rows,
    })
}
fn list(
    engine: &Engine,
    path: &std::path::Path,
    pages: &mut Pages,
    offset: u32,
    cursor: Option<&str>,
    out: &mut impl Write,
) -> Result<()> {
    let snapshot = engine.snapshot();
    let guard = storage::current(path, &snapshot)?;
    let Some(token) = pages.admit((), offset, cursor, &snapshot)? else {
        let frame = local_items::encode(&[json!({"error":"stale_portable_page"})])?;
        drop(guard);
        return local_items::output(out, frame);
    };
    let page = page(engine.history(), offset, HEXLOWER.encode(&token))?;
    let frame = local_items::encode(&[&page])?;
    pages.advance(
        token,
        (),
        offset + page.rows.len() as u32,
        page.total,
        snapshot,
    );
    drop(guard);
    local_items::output(out, frame)
}
fn selected(engine: &Engine, id: ItemRef, view: View) -> Option<&PortableEntry> {
    match engine.history().current_head(id, view)? {
        Item::Portable { entry } => Some(entry),
        _ => None,
    }
}
fn marker(
    engine: &Engine,
    path: &std::path::Path,
    out: &mut impl Write,
    error: &str,
) -> Result<()> {
    local_items::protected_send(engine, path, out, &[json!({"error":error})])
}
fn field_error(e: Error) -> Option<&'static str> {
    match e {
        Error::Authentication => Some("authentication"),
        Error::Unavailable | Error::Missing => Some("unavailable"),
        Error::Invalid => Some("invalid"),
        Error::TooLarge => Some("too_large"),
        Error::Clock | Error::TooLate => Some("clock"),
        _ => None,
    }
}
fn refused(engine: &Engine, path: &std::path::Path, out: &mut impl Write, e: Error) -> Result<()> {
    if let Some(error) = field_error(e) {
        marker(engine, path, out, error)
    } else {
        Err(e)
    }
}
fn reauthenticate(
    engine: &Engine,
    path: &std::path::Path,
    entry: &PortableEntry,
    proof: Option<&str>,
) -> Result<bool> {
    if !entry.reprompt {
        return if proof.is_none() {
            Ok(false)
        } else {
            Err(Error::Invalid)
        };
    }
    let password = proof.ok_or(Error::Authentication)?;
    if !(1..=1024).contains(&password.len()) {
        return Err(Error::Authentication);
    }
    engine.verify_local_password(path, password.as_bytes())?;
    Ok(true)
}
pub(super) fn execute(
    request: &mut Request,
    pages: &mut Pages,
    grant: &mut Option<crate::portable_edit::Grant>,
    engine: &mut Engine,
    path: &std::path::Path,
    linked:Option<&str>,
    out: &mut impl Write,
) -> Result<()> {
    if !matches!(&request.0,Action::EditCommit{..}|Action::EditBatch{..}){*grant=None;}
    if let Action::List { offset, cursor } = &request.0 {
        return list(engine, path, pages, *offset, cursor.as_deref(), out);
    }
    pages.retire();
    // External durable changes remain fatal, not recoverable row refusals.
    {
        let _guard = storage::current(path, &engine.snapshot())?;
    }
    match &request.0 {
        Action::List { .. } => unreachable!(),
        Action::Preview { id, trash } => {
            let snapshot = engine.snapshot();
            let guard = storage::current(path, &snapshot)?;
            let Some(entry) = selected(
                engine,
                nonzero_reference(id)?,
                if *trash { View::Trash } else { View::Live },
            ) else {
                drop(guard);
                return marker(engine, path, out, "stale_portable");
            };
            let data = match portable_local::preview(entry,!*trash) {
                Ok(value) => value,
                Err(e) => {
                    drop(guard);
                    return refused(engine, path, out, e);
                }
            };
            // The selected detail excludes hidden and protected values. Keep the
            // storage guard through serialization, not through blocking pipe IO.
            if data.len() > crate::wire::MAX_REQUEST - 2 {
                drop(guard);
                return refused(engine, path, out, Error::TooLarge);
            }
            drop(guard);
            portable_reply(out, &data, true)
        }
        Action::Field {
            id,
            kind,
            index,
            proof,
        } => {
            let id = nonzero_reference(id)?;
            let Some(entry) = selected(engine, id, View::Live) else {
                return marker(engine, path, out, "stale_portable");
            };
            let verified = match reauthenticate(engine, path, entry, proof.as_deref()) {
                Ok(value) => value,
                Err(e) => return refused(engine, path, out, e),
            };
            let snapshot = engine.snapshot();
            let guard = storage::current(path, &snapshot)?;
            let data = match portable_local::field(
                entry,
                FieldId {
                    kind: *kind,
                    index: *index,
                },
                verified,
            ) {
                Ok(value) => value,
                Err(e) => {
                    drop(guard);
                    return refused(engine, path, out, e);
                }
            };
            let text = std::str::from_utf8(&data).map_err(|_| Error::Invalid)?;
            #[derive(Serialize)]
            struct FieldReply<'a> {
                kind: u8,
                index: u16,
                value: &'a str,
            }
            let frame = match local_items::encode(&[FieldReply {
                kind: *kind,
                index: *index,
                value: text,
            }]) {
                Ok(value) => value,
                Err(e) => {
                    drop(guard);
                    return refused(engine, path, out, e);
                }
            };
            drop(guard);
            local_items::output(out, frame)
        }
        Action::Totp { id, proof } => {
            let id = nonzero_reference(id)?;
            let Some(entry) = selected(engine, id, View::Live) else {
                return marker(engine, path, out, "stale_portable");
            };
            let verified = match reauthenticate(engine, path, entry, proof.as_deref()) {
                Ok(value) => value,
                Err(e) => return refused(engine, path, out, e),
            };
            let snapshot = engine.snapshot();
            let guard = storage::current(path, &snapshot)?;
            let (code, window) = match portable_local::totp(entry, verified) {
                Ok(value) => value,
                Err(e) => {
                    drop(guard);
                    return refused(engine, path, out, e);
                }
            };
            let now = match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
                Ok(value) => value.as_secs(),
                Err(_) => {
                    drop(guard);
                    return refused(engine, path, out, Error::Clock);
                }
            };
            if now < window.start || now >= window.end {
                drop(guard);
                return refused(engine, path, out, Error::TooLate);
            }
            #[derive(Serialize)]
            struct Code<'a> {
                code: &'a str,
                start: u64,
                end: u64,
                remaining: u64,
            }
            let text = std::str::from_utf8(&code[17..]).map_err(|_| Error::Invalid)?;
            let frame = local_items::encode(&[Code {
                code: text,
                start: window.start,
                end: window.end,
                remaining: window.end - now,
            }])?;
            drop(guard);
            local_items::output(out, frame)
        }
        Action::EditForm{id,proof}=>{
            let item=nonzero_reference(id)?;
            match crate::portable_edit::Grant::prepare_form(engine,path,item,proof.as_deref().map(str::as_bytes)){
                Ok((authorized,data)) if data.len()<=crate::wire::MAX_REQUEST-2=>{
                    *grant=Some(authorized);
                    portable_reply(out,&data,true)
                }
                Ok(_)=>refused(engine,path,out,Error::TooLarge),
                Err(Error::StaleItem)=>marker(engine,path,out,"stale_portable"),
                Err(e)=>refused(engine,path,out,e),
            }
        }
        Action::EditBatch{id,grant:token_value,edits}=>{
            let item=nonzero_reference(id)?;
            let Some(authorized)=grant.take()else{return marker(engine,path,out,"stale_portable");};
            let id:Id=portable_id(token_value,16,16)?.try_into().map_err(|_|Error::Invalid)?;
            if authorized.admit_form(engine,item,id).is_err(){return marker(engine,path,out,"stale_portable");}
            match engine.edit_form(path,token()?,item,edits,linked,||Ok(())){
                Ok(receipt)=>local_items::protected_send(engine,path,out,&[json!({"changed":receipt.is_some()})]),
                Err(Error::StaleItem)=>marker(engine,path,out,"stale_portable"),
                Err(e)=>refused(engine,path,out,e),
            }
        }
        Action::EditPrepare{id,selector,proof}=>{
            let item=nonzero_reference(id)?;
            if proof.as_ref().is_some_and(|p|!(1..=1024).contains(&p.len())){return marker(engine,path,out,"authentication");}
            match crate::portable_edit::Grant::prepare(engine,path,item,selector.clone(),proof.as_deref().map(str::as_bytes)){
                Ok((authorized,data))=>{*grant=Some(authorized);portable_reply(out,&data,true)}
                Err(Error::StaleItem)=>marker(engine,path,out,"stale_portable"),
                Err(e)=>refused(engine,path,out,e),
            }
        }
        Action::EditCommit{id,grant:token_value,edit}=>{
            let item=nonzero_reference(id)?;
            let Some(authorized)=grant.take()else{return marker(engine,path,out,"stale_portable");};
            let id:Id=portable_id(token_value,16,16)?.try_into().map_err(|_|Error::Invalid)?;
            if let Err(e)=authorized.admit(engine,item,id,&edit.selector()){
                return if e==Error::StaleItem{marker(engine,path,out,"stale_portable")}else{refused(engine,path,out,e)};
            }
            match engine.edit_portable(path,token()?,item,edit,linked,||Ok(())){
                Ok(receipt)=>local_items::protected_send(engine,path,out,&[json!({"changed":receipt.is_some()})]),
                Err(Error::StaleItem)=>marker(engine,path,out,"stale_portable"),
                Err(e)=>refused(engine,path,out,e),
            }
        }
        Action::Undo{id,proof}=>{
            let item=nonzero_reference(id)?;
            let Some(entry)=selected(engine,item,View::Live)else{return marker(engine,path,out,"stale_portable");};
            if let Err(e)=reauthenticate(engine,path,entry,proof.as_deref()){return refused(engine,path,out,e);}
            match engine.undo_portable(path,token()?,item,linked,||Ok(())){
                Ok(receipt)=>local_items::protected_send(engine,path,out,&[json!({"changed":receipt.is_some()})]),
                Err(Error::StaleItem)=>marker(engine,path,out,"stale_portable"),
                Err(e)=>refused(engine,path,out,e),
            }
        }
        Action::Trash { id } | Action::Restore { id } => {
            let item = nonzero_reference(id)?;
            let restore = matches!(&request.0, Action::Restore { .. });
            if selected(engine, item, if restore { View::Trash } else { View::Live }).is_none() {
                return marker(engine, path, out, "stale_portable");
            }
            match engine.change(
                path,
                token()?,
                if restore {
                    Change::Restore(item)
                } else {
                    Change::Delete(item)
                },
                || Ok(()),
            ) {
                Ok(_) => (),
                Err(Error::TooLarge) => return marker(engine, path, out, "vault_full"),
                Err(Error::Clock) => return marker(engine, path, out, "clock"),
                Err(e) => return Err(e),
            }
            local_items::protected_send(engine, path, out, &[json!({"changed":true})])
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn command(value: serde_json::Value) -> Result<Command> {
        let mut bytes = serde_json::to_vec(&value).unwrap();
        bytes.push(b'\n');
        super::super::read_command(&mut std::io::Cursor::new(bytes))
    }
    fn payload(action: serde_json::Value) -> serde_json::Value {
        json!({"op":"portable_local","portableLocal":action})
    }
    #[test]
    fn strict_portable_local_wire_is_separate() {
        let valid = json!({"field":{"id":"fixture","kind":3,"index":0,"proof":"dummy"}});
        assert!(command(payload(valid.clone())).is_ok());
        assert!(command(payload(json!({"list":{"offset":0}}))).is_ok());
        assert!(command(payload(json!({"preview":{"id":"x","trash":true}}))).is_ok());
        assert!(command(payload(json!({"trash":{"id":"x"}}))).is_ok());
        assert!(command(payload(json!({"restore":{"id":"x"}}))).is_ok());
        for bad in [
            json!({"op":"portable_local"}),
            json!({"op":"portable_local","portableLocal":null}),
            json!({"op":"portable_local","password":"dummy","portableLocal":valid.clone()}),
            json!({"op":"portable_unlock","password":"dummy","portableLocal":valid.clone()}),
            json!({"op":"local","portableLocal":valid.clone(),"local":{"list":{"kind":"card","offset":0}}}),
            payload(json!({"field":{"id":"x","kind":3,"index":0,"proof":null}})),
            payload(json!({"field":{"id":"x","kind":3,"index":0,"uv":true}})),
            payload(json!({"list":{"offset":0,"cursor":null}})),
            payload(json!({"read":{"id":"x"}})),
        ] {
            assert!(command(bad).is_err());
        }
    }
    fn call(
        engine: &mut Engine,
        path: &std::path::Path,
        pages: &mut Pages,
        action: serde_json::Value,
    ) -> serde_json::Value {
        let mut cmd = command(payload(action)).unwrap();
        let mut out = Vec::new();
        execute(
            cmd.portable_local.as_mut().unwrap(),
            pages,
            &mut None,
            engine,
            path,
            None,
            &mut out,
        )
        .unwrap();
        serde_json::from_slice(&out).unwrap()
    }
    fn entry(n: u16, reprompt: u8) -> serde_json::Value {
        json!({"object":"item","id":format!("00112233-4455-6677-8899-aabbccdd{n:04x}"),
            "type":1,"name":format!("fixture {n}"),"favorite":false,"reprompt":reprompt,
            "notes":"PRIVATE_NOTE_MARKER","login":{"username":"synthetic-user","password":"PRIVATE_PASSWORD_MARKER","totp":"JBSWY3DPEHPK3PXP"}})
    }
    fn marker(reason: &str) -> serde_json::Value {
        json!([{"error":reason}])
    }
    #[test]
    fn edit_form_is_atomic_revision_bound_and_preserves_hidden_values() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("edit");
        let password = b"synthetic target password";
        let mut engine = Engine::create(&path, password, token().unwrap(), || Ok(())).unwrap();
        let mut source = entry(1, 1);
        source["fields"] = json!([{"type":1,"name":"Hidden","value":"hidden-marker"}]);
        source["login"]["uris"] = json!([
            {"uri":"https://one.invalid","match":3},
            {"uri":"https://two.invalid","match":3},
            {"uri":"https://three.invalid","match":3}
        ]);
        let plan = crate::portable_import::prepare_cli(&serde_json::to_vec(&[source]).unwrap(), [7;32]).unwrap();
        engine.import_portable(&path, &plan, || Ok(())).unwrap();
        let mut pages = Pages::default();
        let list = call(&mut engine, &path, &mut pages, json!({"list":{"offset":0}}));
        let id = &list[0]["rows"][0]["id"];
        let original = engine.snapshot();
        let mut grant = None;
        let mut invoke = |engine:&mut Engine, action:serde_json::Value| {
            let mut cmd = command(payload(action)).unwrap();
            let mut out = Vec::new();
            execute(cmd.portable_local.as_mut().unwrap(), &mut pages, &mut grant, engine, &path, None, &mut out).unwrap();
            serde_json::from_slice::<serde_json::Value>(&out).unwrap()
        };
        let form = json!({"edit_form":{"id":id,"proof":"synthetic target password"}});
        assert_eq!(invoke(&mut engine, json!({"edit_form":{"id":id}})), marker("authentication"));
        let prepared = invoke(&mut engine, form.clone());
        let text = prepared.to_string();
        for private in ["PRIVATE_PASSWORD_MARKER","JBSWY","hidden-marker"] {
            assert!(!text.contains(private));
        }
        assert!(text.contains("PRIVATE_NOTE_MARKER"));
        let token = &prepared[0]["grant"];
        assert!(token.is_string());
        let rejected = json!({"edit_batch":{"id":id,"grant":token,"edits":[
            {"type":"title","value":"should never be saved"},
            {"type":"totp","value":"bad-code"}
        ]}});
        assert_eq!(invoke(&mut engine, rejected.clone()), marker("invalid"));
        assert_eq!(invoke(&mut engine, rejected), marker("stale_portable"));
        assert!(std::sync::Arc::ptr_eq(&original,&engine.snapshot()));
        let prepared = invoke(&mut engine, form.clone());
        let token = &prepared[0]["grant"];
        assert!(token.is_string());
        let duplicate = json!({"edit_batch":{"id":id,"grant":token,"edits":[
            {"type":"title","value":"A"},{"type":"title","value":"B"}
        ]}});
        assert_eq!(invoke(&mut engine, duplicate), marker("invalid"));
        assert!(std::sync::Arc::ptr_eq(&original,&engine.snapshot()));
        let prepared = invoke(&mut engine, form.clone());
        let token = &prepared[0]["grant"];
        assert!(token.is_string());
        let valid = json!({"edit_batch":{"id":id,"grant":token,"edits":[
            {"type":"field","kind":2,"index":0,"value":"new user"},
            {"type":"website","index":0,"uri":null,"match_mode":null},
            {"type":"website","index":1,"uri":null,"match_mode":null},
            {"type":"website","index":2,"uri":"https://updated.invalid","match_mode":3},
            {"type":"website","index":3,"uri":"https://new.invalid","match_mode":1},
            {"type":"totp","value":"otpauth://totp/Fixture?secret=JBSWY3DPEHPK3PXP"}
        ]}});
        assert_eq!(invoke(&mut engine, valid), json!([{"changed":true}]));
        assert_eq!(invoke(&mut engine, form), marker("stale_portable"));
        let reopened = Engine::unlock(&path, password, None).unwrap();
        assert_eq!(reopened.history().count(), 2);
        let items = reopened.history().preview_heads(View::Live);
        let Item::Portable{entry}=items[0].1 else{panic!()};
        let login=entry.login.as_ref().unwrap();
        assert_eq!(login.username.as_deref(), Some("new user"));
        assert_eq!(login.urls.len(), 2);
        assert_eq!(login.urls[0].uri.as_deref(), Some("https://updated.invalid"));
        assert_eq!(login.urls[1].uri.as_deref(), Some("https://new.invalid"));
        assert_eq!(login.password.as_deref(), Some("PRIVATE_PASSWORD_MARKER"));
        assert_eq!(entry.notes.as_deref(), Some("PRIVATE_NOTE_MARKER"));
        assert_eq!(entry.fields[0].value.as_deref(), Some("hidden-marker"));
        let reply = portable_local::totp(entry, true).unwrap().0;
        assert_eq!(reply.len(), 17 + 6);
        assert_eq!(reply[16], 6);
        assert!(reply[17..].iter().all(u8::is_ascii_digit));
    }

    #[test]
    fn imported_list_selected_field_reprompt_and_trash_receipts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("synthetic-vault");
        let pass = b"synthetic target password";
        let mut engine = Engine::create(&path, pass, token().unwrap(), || Ok(())).unwrap();
        engine
            .change(
                &path,
                token().unwrap(),
                Change::Insert(Item::SecureNote {
                    title: "legacy fixture".into(),
                    body: "legacy body".into(),
                }),
                || Ok(()),
            )
            .unwrap();
        let plan = crate::portable_import::prepare_cli(
            &serde_json::to_vec(&vec![entry(1, 1), entry(2, 0)]).unwrap(),
            [7; 32],
        )
        .unwrap();
        engine.import_portable(&path, &plan, || Ok(())).unwrap();
        let current = engine.snapshot();
        let mut pages = Pages::default();
        let list = call(&mut engine, &path, &mut pages, json!({"list":{"offset":0}}));
        let rows = list[0]["rows"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows.iter().find(|r|r["title"]=="fixture 1").unwrap()["user"],"");
        assert_eq!(rows.iter().find(|r|r["title"]=="fixture 2").unwrap()["user"],"synthetic-user");
        assert!(!list.to_string().contains("PRIVATE_"));
        assert!(!list.to_string().contains("legacy fixture"));
        let id = rows.iter().find(|r| r["title"] == "fixture 1").unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let no_prompt = rows.iter().find(|r| r["title"] == "fixture 2").unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let preview = call(
            &mut engine,
            &path,
            &mut pages,
            json!({"preview":{"id":id,"trash":false}}),
        );
        assert_eq!(preview[0]["reprompt"], true);
        assert_eq!(preview[0]["totp"], true);
        assert!(!preview.to_string().contains("PRIVATE_"));
        assert!(!preview.to_string().contains("JBSWY"));
        assert_eq!(
            call(
                &mut engine,
                &path,
                &mut pages,
                json!({"field":{"id":id,"kind":3,"index":0}})
            ),
            marker("authentication")
        );
        assert_eq!(
            call(
                &mut engine,
                &path,
                &mut pages,
                json!({"field":{"id":id,"kind":3,"index":0,"proof":"wrong"}})
            ),
            marker("authentication")
        );
        let revealed = call(
            &mut engine,
            &path,
            &mut pages,
            json!({"field":{"id":id,"kind":3,"index":0,"proof":"synthetic target password"}}),
        );
        assert_eq!(
            revealed,
            json!([{"kind":3,"index":0,"value":"PRIVATE_PASSWORD_MARKER"}])
        );
        assert_eq!(
            call(
                &mut engine,
                &path,
                &mut pages,
                json!({"field":{"id":id,"kind":3,"index":0}})
            ),
            marker("authentication")
        );
        assert_eq!(
            call(
                &mut engine,
                &path,
                &mut pages,
                json!({"field":{"id":no_prompt,"kind":3,"index":0,"proof":"synthetic target password"}})
            ),
            marker("invalid")
        );
        assert_eq!(
            call(
                &mut engine,
                &path,
                &mut pages,
                json!({"field":{"id":no_prompt,"kind":3,"index":0}})
            ),
            revealed
        );
        let code = call(
            &mut engine,
            &path,
            &mut pages,
            json!({"totp":{"id":id,"proof":"synthetic target password"}}),
        );
        assert!(code[0]["code"]
            .as_str()
            .unwrap()
            .bytes()
            .all(|b| b.is_ascii_digit()));
        assert!(!code.to_string().contains("JBSWY"));
        assert_eq!(
            call(&mut engine, &path, &mut pages, json!({"totp":{"id":id}})),
            marker("authentication")
        );
        assert!(std::sync::Arc::ptr_eq(&current, &engine.snapshot()));
        assert_eq!(
            call(&mut engine, &path, &mut pages, json!({"trash":{"id":id}})),
            json!([{"changed":true}])
        );
        assert_eq!(
            call(
                &mut engine,
                &path,
                &mut pages,
                json!({"field":{"id":id,"kind":3,"index":0,"proof":"synthetic target password"}})
            ),
            marker("stale_portable")
        );
        let list = call(&mut engine, &path, &mut pages, json!({"list":{"offset":0}}));
        let deleted = list[0]["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["deleted"] == true)
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_ne!(deleted, id);
        assert!(
            call(
                &mut engine,
                &path,
                &mut pages,
                json!({"preview":{"id":deleted,"trash":true}})
            )[0]["reprompt"]
                == true
        );
        assert_eq!(
            call(
                &mut engine,
                &path,
                &mut pages,
                json!({"field":{"id":deleted,"kind":3,"index":0,"proof":"synthetic target password"}})
            ),
            marker("stale_portable")
        );
        assert_eq!(
            call(
                &mut engine,
                &path,
                &mut pages,
                json!({"restore":{"id":deleted}})
            ),
            json!([{"changed":true}])
        );
        let list = call(&mut engine, &path, &mut pages, json!({"list":{"offset":0}}));
        assert!(list[0]["rows"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["deleted"] == false));
    }
    #[test]
    fn imported_pages_reject_stale_generation_and_replay() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("synthetic-pages");
        let pass = b"synthetic target password";
        let mut engine = Engine::create(&path, pass, token().unwrap(), || Ok(())).unwrap();
        let plan = crate::portable_import::prepare_cli(
            &serde_json::to_vec(&(1..=130).map(|n| entry(n, 0)).collect::<Vec<_>>()).unwrap(),
            [9; 32],
        )
        .unwrap();
        engine.import_portable(&path, &plan, || Ok(())).unwrap();
        let mut pages = Pages::default();
        let first = call(&mut engine, &path, &mut pages, json!({"list":{"offset":0}}));
        assert_eq!(first[0]["total"], 130);
        assert_eq!(first[0]["rows"].as_array().unwrap().len(), PAGE_ROWS);
        let cursor = first[0]["cursor"].as_str().unwrap().to_owned();
        let second = call(
            &mut engine,
            &path,
            &mut pages,
            json!({"list":{"offset":128,"cursor":cursor}}),
        );
        assert_eq!(second[0]["rows"].as_array().unwrap().len(), 2);
        assert_eq!(
            call(
                &mut engine,
                &path,
                &mut pages,
                json!({"list":{"offset":128,"cursor":cursor}})
            ),
            marker("stale_portable_page")
        );
        let first = call(&mut engine, &path, &mut pages, json!({"list":{"offset":0}}));
        let cursor = first[0]["cursor"].as_str().unwrap().to_owned();
        engine
            .change(
                &path,
                token().unwrap(),
                Change::Insert(Item::SecureNote {
                    title: "other fixture".into(),
                    body: "other".into(),
                }),
                || Ok(()),
            )
            .unwrap();
        assert_eq!(
            call(
                &mut engine,
                &path,
                &mut pages,
                json!({"list":{"offset":128,"cursor":cursor}})
            ),
            marker("stale_portable_page")
        );
    }
}
