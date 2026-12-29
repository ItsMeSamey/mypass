//! One app-private subprocess per unlocked session.
use super::*;
use crate::history::{Change, ItemRef, View};
use crate::{storage, token, Item};
use data_encoding::HEXLOWER;
use serde_json::json;
use std::io::BufRead;

mod local_items;
mod portable_items;

#[derive(Deserialize, Default, Zeroize)]
#[serde(deny_unknown_fields)]
#[zeroize(drop)]
struct Command {
    op: String,
    #[serde(default)]
    id: String,
    #[serde(default)]
    title: String,
    #[serde(default)]
    user: String,
    #[serde(default)]
    origin: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    account: String,
    #[serde(default)]
    issuer: String,
    #[serde(default)]
    seed: String,
    #[serde(default = "default_algorithm")]
    algorithm: String,
    #[serde(default = "default_digits")]
    digits: u8,
    #[serde(default = "default_period")]
    period: u32,
    #[serde(default, deserialize_with = "parse_local")]
    local: Option<local_items::Request>,
    #[serde(default, rename="portableLocal", deserialize_with="parse_portable_local")]
    portable_local: Option<portable_items::Request>,
    #[serde(default,rename="portableRequest")]
    portable_request:String,
    #[serde(default,rename="portableItem")]
    portable_item:String,
    #[serde(default,rename="portableRevision")]
    portable_revision:String,
    #[serde(default,rename="portableCredential")]
    portable_credential:String,
    #[serde(default,rename="portablePassword")]
    portable_password:Option<String>,
}

fn parse_local<'de,D: serde::Deserializer<'de>>(d:D) -> std::result::Result<Option<local_items::Request>,D::Error> {
    local_items::Request::deserialize(d).map(Some)
}

fn parse_portable_local<'de,D:serde::Deserializer<'de>>(d:D)->std::result::Result<Option<portable_items::Request>,D::Error>{
    portable_items::Request::deserialize(d).map(Some)
}

fn default_algorithm() -> String { "SHA1".into() }
fn default_digits() -> u8 { 6 }
fn default_period() -> u32 { 30 }

fn take_totp_item(cmd: &mut Command) -> Item {
    Item::Totp {
        title: std::mem::take(&mut cmd.title),
        issuer: std::mem::take(&mut cmd.issuer),
        account: std::mem::take(&mut cmd.user),
        secret_base32: std::mem::take(&mut cmd.seed),
        algorithm: std::mem::take(&mut cmd.algorithm),
        digits: cmd.digits,
        period: cmd.period,
    }
}

fn reference(key: &str) -> Result<ItemRef> {
    let raw = HEXLOWER
        .decode(key.as_bytes())
        .map_err(|_| Error::Invalid)?;
    if raw.len() != 32 {
        return Err(Error::Invalid);
    }
    Ok(ItemRef {
        id: raw[..16].try_into().unwrap(),
        revision: raw[16..].try_into().unwrap(),
    })
}
fn send(output: &mut impl Write, value: &impl Serialize) -> Result<()> {
    serde_json::to_writer(&mut *output, value).map_err(|_| Error::Io)?;
    output
        .write_all(b"\n")
        .and_then(|_| output.flush())
        .map_err(|_| Error::Io)
}
fn send_code(
    out: &mut impl Write,
    code: &str,
    window: crate::totp::Window,
    now: u64,
) -> Result<()> {
    if now < window.start || now >= window.end {
        return Err(Error::TooLate);
    }
    #[derive(Serialize)]
    struct Code<'a> {
        code: &'a str,
        remaining: u64,
        start: u64,
        end: u64,
    }
    send(out, &[Code {
        code,
        remaining: window.end - now,
        start: window.start,
        end: window.end,
    }])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enrollment_settings_preserve_defaults_and_support_exact_model_domain() {
        let base = json!({"op":"enroll","title":"Fixture","issuer":"Fixture","user":"synthetic",
            "seed":"AAAAAAAAAAAAAAAA"});
        let mut command: Command = serde_json::from_value(base.clone()).unwrap();
        let default = take_totp_item(&mut command);
        assert!(default.validate().is_ok());
        assert!(matches!(default, Item::Totp { ref algorithm, digits:6, period:30, .. } if algorithm == "SHA1"));
        assert!(command.seed.is_empty());
        for algorithm in ["SHA1", "SHA256", "SHA512"] {
            for digits in [6,8] {
                for period in [1,45,300] {
                    let mut value = base.clone();
                    value["algorithm"] = json!(algorithm);
                    value["digits"] = json!(digits);
                    value["period"] = json!(period);
                    let mut command: Command = serde_json::from_value(value).unwrap();
                    let item = take_totp_item(&mut command);
                    assert!(item.validate().is_ok());
                    assert!(matches!(item, Item::Totp { algorithm:ref a, digits:d, period:p, .. }
                        if a == algorithm && d == digits && p == period));
                    assert!(command.seed.is_empty());
                }
            }
        }
        for (key, value) in [
            ("algorithm",json!("SHA3")), ("algorithm",json!("sha1")), ("digits",json!(7)),
            ("period",json!(0)), ("period",json!(301)),
        ] {
            let mut raw = base.clone();
            raw[key] = value;
            let mut command: Command = serde_json::from_value(raw).unwrap();
            assert!(take_totp_item(&mut command).validate().is_err());
        }
        for (key, value) in [
            ("algorithm",json!(null)), ("algorithm",json!(1)), ("digits",json!(null)),
            ("digits",json!("8")), ("digits",json!(256)), ("period",json!(null)),
            ("period",json!("30")), ("period",json!(-1)), ("period",json!(30.5)), ("unexpected",json!(1)),
        ] {
            let mut raw = base.clone();
            raw[key] = value;
            assert!(serde_json::from_value::<Command>(raw).is_err());
        }
    }

    #[test]
    fn code_response_preserves_old_remaining_and_exact_absolute_window() {
        let window = crate::totp::Window { start: 30, end: 60 };
        let mut out = Vec::new();
        send_code(&mut out, "000000", window, 59).unwrap();
        assert_eq!(out.last(), Some(&b'\n'));
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&out).unwrap(),
            json!([{"code":"000000","remaining":1,"start":30,"end":60}]));
        out.clear();
        send_code(&mut out, "00000000", window, 30).unwrap();
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&out).unwrap(),
            json!([{"code":"00000000","remaining":30,"start":30,"end":60}]));
        for invalid_now in [29,60,61] {
            out.clear();
            assert!(matches!(send_code(&mut out, "000000", window, invalid_now), Err(Error::TooLate)));
            assert!(out.is_empty());
        }
    }
    #[test]
    fn portable_wire_requires_separate_discovery_and_exact_assertion_shape() {
        let cmd=|value:serde_json::Value|{
            let mut line=serde_json::to_vec(&value).unwrap();line.push(b'\n');
            read_command(&mut line.as_slice()).is_ok()
        };
        let query="{\"origin\":\"https://example.com\"}";
        assert!(cmd(json!({"op":"portable_unlock","password":"synthetic"})));
        assert!(!cmd(json!({"op":"portable_unlock","password":"synthetic","account":"x"})));
        assert!(cmd(json!({"op":"portable_discover","portableRequest":query})));
        assert!(cmd(json!({"op":"portable_assert","portableRequest":query,"portableItem":"one","portableRevision":"two","portableCredential":"three"})));
        assert!(!cmd(json!({"op":"portable_assert","portableRequest":query,"portableItem":"one","portableRevision":"two","portableCredential":"three","uv":true})));
        assert!(!cmd(json!({"op":"portable_assert","portableRequest":query,"portableItem":"one"})));
        assert!(!cmd(json!({"op":"portable_discover","portableRequest":query,"portablePassword":"synthetic"})));
        assert!(!cmd(json!({"op":"save","portableRequest":query})));
        assert!(cmd(json!({"op":"portable_web_discover","portableRequest":query})));
        assert!(cmd(json!({"op":"portable_web_reveal","portableRequest":query,"portableItem":"one","portableRevision":"two"})));
        assert!(!cmd(json!({"op":"portable_web_reveal","portableRequest":query,"portableItem":"one","portableRevision":"two","portableCredential":"three"})));
    }

}

fn read_command(input: &mut impl BufRead) -> Result<Command> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(65536));
    input
        .take(65536)
        .read_until(b'\n', &mut bytes)
        .map_err(|_| Error::Io)?;
    if bytes.last() != Some(&b'\n') {
        return Err(Error::Closed);
    }
    let command: Command = serde_json::from_slice(&bytes).map_err(|_| Error::Invalid)?;
    // Dedicated local-only command family; never silently accept its typed
    // payload on a login, authenticator, account or provider operation.
    if command.op == "local" {
        if command.local.is_none() || !command.id.is_empty() || !command.title.is_empty() ||
            !command.user.is_empty() || !command.origin.is_empty() || !command.password.is_empty() ||
            !command.account.is_empty() || !command.issuer.is_empty() || !command.seed.is_empty() ||
            command.algorithm != "SHA1" || command.digits != default_digits() ||
            command.period != default_period() { return Err(Error::Invalid); }
    } else if command.local.is_some() { return Err(Error::Invalid); }
    if command.op=="portable_local" {
        if command.portable_local.is_none()||!command.id.is_empty()||!command.title.is_empty()||
            !command.user.is_empty()||!command.origin.is_empty()||!command.password.is_empty()||
            !command.account.is_empty()||!command.issuer.is_empty()||!command.seed.is_empty()||
            command.algorithm!="SHA1"||command.digits!=default_digits()||command.period!=default_period(){return Err(Error::Invalid);}
    }else if command.portable_local.is_some(){return Err(Error::Invalid);}
    if command.op=="portable_unlock" && (command.password.is_empty()||!command.id.is_empty()||!command.title.is_empty()||
        !command.user.is_empty()||!command.origin.is_empty()||!command.account.is_empty()||!command.issuer.is_empty()||!command.seed.is_empty()||
        command.algorithm!="SHA1"||command.digits!=default_digits()||command.period!=default_period()){return Err(Error::Invalid);}
    let portable=matches!(command.op.as_str(),"portable_discover"|"portable_assert"|"portable_web_discover"|"portable_web_reveal");
    if portable {
        if command.portable_request.is_empty() || !command.id.is_empty() || !command.title.is_empty() ||
            !command.user.is_empty() || !command.origin.is_empty() || !command.password.is_empty() ||
            !command.account.is_empty() || !command.issuer.is_empty() || !command.seed.is_empty() ||
            command.algorithm!="SHA1"||command.digits!=default_digits()||command.period!=default_period(){return Err(Error::Invalid);}
        let asserted=matches!(command.op.as_str(),"portable_assert"|"portable_web_reveal");
        if asserted {
            if command.portable_item.is_empty()||command.portable_revision.is_empty()||
                (command.op=="portable_assert")!=!command.portable_credential.is_empty(){return Err(Error::Invalid);}
        }else if !command.portable_item.is_empty()||!command.portable_revision.is_empty()||!command.portable_credential.is_empty()||command.portable_password.is_some(){return Err(Error::Invalid);}
    } else if !command.portable_request.is_empty()||!command.portable_item.is_empty()||!command.portable_revision.is_empty()||
        !command.portable_credential.is_empty()||command.portable_password.is_some(){return Err(Error::Invalid);}
    Ok(command)
}
// Only the app-private mobile actor owns this discovery generation. No
// external boolean, raw key or generic signing command is accepted.
struct PortableDiscovery {request:Zeroizing<String>,snapshot:std::sync::Arc<Vec<u8>>}
fn portable_id(raw:&str,min:usize,max:usize)->Result<Vec<u8>> {
    use data_encoding::BASE64URL_NOPAD;
    if raw.len()>max.saturating_mul(2){return Err(Error::Invalid);}
    let bytes=BASE64URL_NOPAD.decode(raw.as_bytes()).map_err(|_|Error::Invalid)?;
    if !(min..=max).contains(&bytes.len())||BASE64URL_NOPAD.encode(&bytes)!=raw{return Err(Error::Invalid);}
    Ok(bytes)
}
fn portable_reply(out:&mut impl Write,bytes:&[u8],object:bool)->Result<()> {
    // Same private bounded line protocol as local typed metadata. The
    // returned JSON is strictly descriptors or assertion; no DER/key bytes.
    if bytes.len()>crate::wire::MAX_REQUEST{return Err(Error::TooLarge);}
    if object {out.write_all(b"[").map_err(|_|Error::Io)?;}
    out.write_all(bytes).map_err(|_|Error::Io)?;
    if object {out.write_all(b"]").map_err(|_|Error::Io)?;}
    out.write_all(b"\n").and_then(|_|out.flush()).map_err(|_|Error::Io)
}
fn authenticators(engine: &Engine, out: &mut impl Write) -> Result<()> {
    let mut rows = Vec::new();
    for view in [View::Live, View::Trash] {
        for (s, item) in engine.history().preview_heads(view) {
            if let Item::Totp {
                title,
                issuer,
                account,
                ..
            } = item
            {
                let id = HEXLOWER.encode(&[s.item.id, s.item.revision].concat());
                rows.push(
                    json!({"id":id,"title":title,"issuer":issuer,"account":account,
                    "deleted":s.deleted.is_some(),"conflict":s.conflict}),
                );
            }
        }
    }
    send(out, &rows)
}

/// Normal Android operations address only an exact current, unconflicted
/// login head of the requested view. Generic history still permits deliberate
/// offline sibling branches; a stale UI reference is not such an edit.
fn current_login(engine: &Engine, reference: ItemRef, view: View) -> Option<&Item> {
    engine.history().current_head(reference, view).filter(|item| matches!(item, Item::Login { .. }))
}

fn stale_login(engine: &Engine, path: &std::path::Path, out: &mut impl Write) -> Result<()> {
    // A different process advancing the file is still an authority failure,
    // not a recoverable UI selection. Only our current authenticated engine
    // can ask the caller to refresh; send no item or secret here.
    storage::confirm(path,&engine.snapshot())?;
    send(out,&[json!({"error":"stale_login"})])
}

// Code rows are also exact references, not historical seed access.
fn nonzero_reference(key: &str) -> Result<ItemRef> {
    let item = reference(key)?;
    if item.id == [0;16] || item.revision == [0;16] { return Err(Error::Invalid); }
    Ok(item)
}

fn current_code(engine: &Engine, reference: ItemRef, view: View) -> Option<&Item> {
    engine.history().current_head(reference, view).filter(|item| matches!(item, Item::Totp { .. }))
}

fn stale_code(engine: &Engine, path: &std::path::Path, out: &mut impl Write) -> Result<()> {
    // Storage/engine advancement is not a recoverable row change. Re-admit
    // the exact current snapshot before emitting this metadata-only receipt.
    storage::confirm(path,&engine.snapshot())?;
    send(out,&[json!({"error":"stale_code"})])
}

fn session() -> Result<()> {
    let mut input = io::stdin().lock();
    let mut out = io::stdout().lock();
    let path = std::env::current_dir()
        .map_err(|_| Error::Io)?
        .join("personal.mypass");
    let mut cmd = read_command(&mut input)?;
    let portable_only=cmd.op=="portable_unlock";
    let mut engine = match cmd.op.as_str() {
        "create" => Engine::create(&path, cmd.password.as_bytes(), token()?, || Ok(()))?,
        "unlock" | "sync" | "portable_unlock" => Engine::unlock(&path, cmd.password.as_bytes(), None)?,
        _ => return Err(Error::Invalid),
    };
    if cmd.op == "sync" {
        if cmd.account.len() != 64 || !cmd.account.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::Invalid);
        }
        let args = Input {
            path,
            password: std::mem::take(&mut cmd.password),
            account: std::mem::take(&mut cmd.account),
            origin: HEXLOWER.encode(&engine.creation()),
        };
        let bytes = exchange(&args, &mut engine, &mut input)?;
        out.write_all(&(bytes.len() as u32).to_be_bytes())
            .and_then(|_| out.write_all(&bytes))
            .and_then(|_| out.flush())
            .map_err(|_| Error::Io)?;
        return Ok(());
    }
    // Bind once at unlock. Only the derived account key lives until lock.
    let sync = if cmd.op == "unlock" && !cmd.account.is_empty() {
        if cmd.account.len() != 64 || !cmd.account.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::Invalid);
        }
        let session = key(&cmd.account, cmd.password.as_bytes())?;
        let typed = portable::key(&cmd.account, cmd.password.as_bytes())?;
        Some((std::mem::take(&mut cmd.account), session, typed))
    } else {
        None
    };
    drop(cmd);
    let mut local_pages=local_items::Pages::default();
    let mut portable_pages=portable_items::Pages::default();
    let mut portable_edit_grant:Option<crate::portable_edit::Grant>=None;
    let mut portable_discovery:Option<PortableDiscovery>=None;
    let mut web_discovery:Option<PortableDiscovery>=None;
    loop {
        if portable_only {
            // Dedicated credential actor does not reveal the unrelated ordinary
            // login list or accept normal item operations.
            drop(storage::current(&path,&engine.snapshot())?);
            send(&mut out,&Vec::<serde_json::Value>::new())?;
        }else{
        storage::confirm(&path, &engine.snapshot())?;
        let mut rows = Vec::new();
        for view in [View::Live, View::Trash] {
            for (summary, item) in engine.history().preview_heads(view) {
                if let Item::Login {
                    title,
                    origin,
                    username,
                    ..
                } = item
                {
                    let key = HEXLOWER.encode(&[summary.item.id, summary.item.revision].concat());
                    rows.push(json!({"id":key,"title":title,"origin":origin,"user":username,"deleted":summary.deleted.is_some(),"conflict":summary.conflict}));
                }
            }
        }
        send(&mut out, &rows)?;
        }
        loop {
            let mut cmd = read_command(&mut input)?;
            if portable_only!=matches!(cmd.op.as_str(),"portable_discover"|"portable_assert"){return Err(Error::Invalid);}
            if cmd.op != "local" {local_pages.retire();}
            if cmd.op != "portable_local" {portable_pages.retire();portable_edit_grant=None;}
            if cmd.op!="portable_assert" {portable_discovery=None;}
            if cmd.op!="portable_web_reveal" {web_discovery=None;}
            let change = match cmd.op.as_str() {
                "portable_discover" => {
                    let request=crate::portable_ceremony::NativeRequest::parse_verified_origin(cmd.portable_request.as_bytes())?;
                    let snapshot=engine.snapshot();
                    let guard=storage::current(&path,&snapshot)?;
                    let result=crate::portable_ceremony::native_discover(&engine,&request)?;
                    drop(guard);
                    portable_discovery=Some(PortableDiscovery{request:Zeroizing::new(std::mem::take(&mut cmd.portable_request)),snapshot});
                    portable_reply(&mut out,&result,false)?;
                    continue;
                }
                "portable_assert" => {
                    let owned=portable_discovery.take().ok_or(Error::Invalid)?;
                    if *owned.request!=cmd.portable_request||!std::sync::Arc::ptr_eq(&owned.snapshot,&engine.snapshot()) {return Err(Error::Conflict);}
                    let request=crate::portable_ceremony::NativeRequest::parse_verified_origin(cmd.portable_request.as_bytes())?;
                    let item=ItemRef{id:portable_id(&cmd.portable_item,16,16)?.try_into().map_err(|_|Error::Invalid)?,
                        revision:portable_id(&cmd.portable_revision,16,16)?.try_into().map_err(|_|Error::Invalid)?};
                    let credential=portable_id(&cmd.portable_credential,1,1023)?;
                    // The same native app calls only after real OS UV on the
                    // exact selected request. No UV bit is accepted on the wire.
                    let result=crate::portable_ceremony::native_assert_after_platform_uv(&engine,&path,&request,item,&credential,
                        cmd.portable_password.as_ref().map(|p|p.as_bytes()))?;
                    portable_reply(&mut out,&result,true)?;
                    continue;
                }
                "portable_web_discover" => {
                    let query=crate::portable_web_login::Query::parse_verified_origin(cmd.portable_request.as_bytes())?;
                    let snapshot=engine.snapshot();let guard=storage::current(&path,&snapshot)?;
                    let result=crate::portable_web_login::discover(&engine,&query)?;drop(guard);
                    web_discovery=Some(PortableDiscovery{request:Zeroizing::new(std::mem::take(&mut cmd.portable_request)),snapshot});
                    portable_reply(&mut out,&result,true)?;continue;
                }
                "portable_web_reveal" => {
                    let owned=web_discovery.take().ok_or(Error::Invalid)?;
                    if *owned.request!=cmd.portable_request||!std::sync::Arc::ptr_eq(&owned.snapshot,&engine.snapshot()){return Err(Error::Conflict);}
                    let query=crate::portable_web_login::Query::parse_verified_origin(cmd.portable_request.as_bytes())?;
                    let item=ItemRef{id:portable_id(&cmd.portable_item,16,16)?.try_into().map_err(|_|Error::Invalid)?,
                        revision:portable_id(&cmd.portable_revision,16,16)?.try_into().map_err(|_|Error::Invalid)?};
                    let result=crate::portable_web_login::reveal(&engine,&path,&query,item,cmd.portable_password.as_ref().map(|p|p.as_bytes()))?;
                    portable_reply(&mut out,&result,true)?;continue;
                }
                "logins" => break, // Read-only refresh through the checked outer list.
                "portable_local" => {
                    portable_items::execute(cmd.portable_local.as_mut().ok_or(Error::Invalid)?,&mut portable_pages,&mut portable_edit_grant,&mut engine,&path,sync.as_ref().map(|(a,_,_)|a.as_str()),&mut out)?;
                    continue;
                }
                "local" => {
                    local_items::execute(cmd.local.as_mut().ok_or(Error::Invalid)?,&mut local_pages,&mut engine,&path,&mut out)?;
                    continue;
                }
                "code" => {
                    storage::confirm(&path, &engine.snapshot())?;
                    let Some(item) = current_code(&engine,nonzero_reference(&cmd.id)?,View::Live) else {
                        stale_code(&engine,&path,&mut out)?;
                        continue;
                    };
                    let (digits, window) = crate::totp::current(item)?;
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_err(|_| Error::Clock)?
                        .as_secs();
                    window.valid_now()?;
                    send_code(
                        &mut out,
                        std::str::from_utf8(&digits[17..]).map_err(|_| Error::Invalid)?,
                        window,
                        now,
                    )?;
                    continue;
                }
                "authenticators" | "enroll" | "trashCode" | "restoreCode" => {
                    storage::confirm(&path, &engine.snapshot())?;
                    if cmd.op == "enroll" {
                        let item = take_totp_item(&mut cmd);
                        if item.validate().is_err() {
                            send(&mut out, &[json!({"error":"invalid"})])?;
                            continue;
                        }
                        engine.change_totp(&path, token()?, Change::Insert(item), || Ok(()))?;
                    } else if cmd.op != "authenticators" {
                        let id = nonzero_reference(&cmd.id)?;
                        let restore = cmd.op == "restoreCode";
                        let view = if restore { View::Trash } else { View::Live };
                        if current_code(&engine,id,view).is_none() {
                            stale_code(&engine,&path,&mut out)?;
                            continue;
                        }
                        let mutation = if restore {
                            Change::Restore(id)
                        } else {
                            Change::Delete(id)
                        };
                        engine.change(&path, token()?, mutation, || Ok(()))?;
                    }
                    authenticators(&engine, &mut out)?;
                    continue;
                }
                "exchange" => {
                    let (account, session, _) = sync.as_ref().ok_or(Error::Invalid)?;
                    if cmd.account != *account {
                        return Err(Error::Invalid);
                    }
                    storage::confirm(&path, &engine.snapshot())?;
                    let bytes = exchange_open(&path, account, session, &mut engine, &mut input)?;
                    out.write_all(&(bytes.len() as u32).to_be_bytes())
                        .and_then(|_| out.write_all(&bytes))
                        .map_err(|_| Error::Io)?;
                    break;
                }
                // Separate typed transport. The actual broker ACK is returned by
                // the still-owned Android pipe, never guessed from local merge.
                "exchange_portable" => {
                    let (account, _, typed) = sync.as_ref().ok_or(Error::Invalid)?;
                    if cmd.account != *account {return Err(Error::Invalid);}
                    storage::confirm(&path,&engine.snapshot())?;
                    let prepared=portable::prepare(account,typed,&engine,&mut input)?;
                    let committed=prepared.commit(&path,&mut engine,||Ok(()))?;
                    out.write_all(&(committed.bytes.len() as u32).to_be_bytes())
                        .and_then(|_|out.write_all(&committed.bytes)).and_then(|_|out.flush()).map_err(|_|Error::Io)?;
                    let ready=committed.acknowledge(&engine,read::<1>(&mut input)?[0])?;
                    // Readiness is descriptive only at the UI boundary. A future
                    // linked import command must consume `Ready` inside this actor;
                    // no Android-provided boolean may unlock import.
                    send(&mut out,&[json!({"typed_ready":ready.is_some()})])?;
                    continue;
                }
                "save" => {
                    let item = Item::Login {
                        title: std::mem::take(&mut cmd.title),
                        username: std::mem::take(&mut cmd.user),
                        origin: std::mem::take(&mut cmd.origin),
                        password: std::mem::take(&mut cmd.password),
                    };
                    if cmd.id.is_empty() {
                        Change::Insert(item)
                    } else {
                        let r = reference(&cmd.id)?;
                        if current_login(&engine,r,View::Live).is_none() {
                            stale_login(&engine,&path,&mut out)?;
                            continue;
                        }
                        Change::Replace(r, item)
                    }
                }
                "trash" | "restore" => {
                    let r=reference(&cmd.id)?;
                    let restore=cmd.op=="restore";
                    let view=if restore { View::Trash } else { View::Live };
                    if current_login(&engine,r,view).is_none() {
                        stale_login(&engine,&path,&mut out)?;
                        continue;
                    }
                    if restore { Change::Restore(r) } else { Change::Delete(r) }
                }
                "reveal" => {
                    let Some(Item::Login { password, .. }) = current_login(&engine,reference(&cmd.id)?,View::Live)
                    else {
                        stale_login(&engine,&path,&mut out)?;
                        continue;
                    };
                    storage::confirm(&path, &engine.snapshot())?;
                    send(&mut out, &[password])?;
                    continue;
                }
                _ => return Err(Error::Invalid),
            };
            engine.change(&path, token()?, change, || Ok(()))?;
            break;
        }
    }
}
pub fn mobile_stdio() -> bool {
    matches!(session(), Ok(()) | Err(Error::Closed))
}
