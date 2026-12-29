//! One app-private subprocess per unlocked session.
use super::*;
use crate::history::{Change, ItemRef, View};
use crate::{storage, token, Item};
use data_encoding::HEXLOWER;
use serde_json::json;
use std::io::BufRead;

mod local_items;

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
}

fn parse_local<'de,D: serde::Deserializer<'de>>(d:D) -> std::result::Result<Option<local_items::Request>,D::Error> {
    local_items::Request::deserialize(d).map(Some)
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
    Ok(command)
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
    let mut engine = match cmd.op.as_str() {
        "create" => Engine::create(&path, cmd.password.as_bytes(), token()?, || Ok(()))?,
        "unlock" | "sync" => Engine::unlock(&path, cmd.password.as_bytes(), None)?,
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
        Some((std::mem::take(&mut cmd.account), session))
    } else {
        None
    };
    drop(cmd);
    let mut local_pages=local_items::Pages::default();
    loop {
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
        loop {
            let mut cmd = read_command(&mut input)?;
            if cmd.op != "local" {local_pages.retire();}
            let change = match cmd.op.as_str() {
                "logins" => break, // Read-only refresh through the checked outer list.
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
                    let (account, session) = sync.as_ref().ok_or(Error::Invalid)?;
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
