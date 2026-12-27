//! One app-private subprocess per unlocked session.
use super::*;
use crate::history::{Change, ItemRef, View};
use crate::{storage, token, Item};
use data_encoding::HEXLOWER;
use serde_json::json;
use std::io::BufRead;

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
fn read_command(input: &mut impl BufRead) -> Result<Command> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(65536));
    input
        .take(65536)
        .read_until(b'\n', &mut bytes)
        .map_err(|_| Error::Io)?;
    if bytes.last() != Some(&b'\n') {
        return Err(Error::Closed);
    }
    serde_json::from_slice(&bytes).map_err(|_| Error::Invalid)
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
            let change = match cmd.op.as_str() {
                "code" => {
                    storage::confirm(&path, &engine.snapshot())?;
                    let (digits, window) =
                        crate::totp::current(engine.history().totp_item(reference(&cmd.id)?)?)?;
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_err(|_| Error::Clock)?
                        .as_secs();
                    window.valid_now()?;
                    #[derive(Serialize)]
                    struct Code<'a> {
                        code: &'a str,
                        remaining: u64,
                    }
                    send(
                        &mut out,
                        &[Code {
                            code: std::str::from_utf8(&digits[17..]).map_err(|_| Error::Invalid)?,
                            remaining: window.end.checked_sub(now).ok_or(Error::Clock)?,
                        }],
                    )?;
                    continue;
                }
                "authenticators" | "enroll" | "trashCode" | "restoreCode" => {
                    storage::confirm(&path, &engine.snapshot())?;
                    if cmd.op == "enroll" {
                        let item = Item::Totp {
                            title: std::mem::take(&mut cmd.title),
                            issuer: std::mem::take(&mut cmd.issuer),
                            account: std::mem::take(&mut cmd.user),
                            secret_base32: std::mem::take(&mut cmd.seed),
                            algorithm: "SHA1".into(),
                            digits: 6,
                            period: 30,
                        };
                        if item.validate().is_err() {
                            send(&mut out, &[json!({"error":"invalid"})])?;
                            continue;
                        }
                        engine.change_totp(&path, token()?, Change::Insert(item), || Ok(()))?;
                    } else if cmd.op != "authenticators" {
                        let id = reference(&cmd.id)?;
                        let restore = cmd.op == "restoreCode";
                        let view = if restore { View::Trash } else { View::Live };
                        if !engine.history().preview_heads(view).iter().any(|(s, i)| {
                            s.item == id && !s.conflict && matches!(i, Item::Totp { .. })
                        }) {
                            return Err(Error::Invalid);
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
                        if !matches!(engine.history().reveal(r)?, Item::Login { .. }) {
                            return Err(Error::Invalid);
                        }
                        Change::Replace(r, item)
                    }
                }
                "trash" => Change::Delete(reference(&cmd.id)?),
                "restore" => Change::Restore(reference(&cmd.id)?),
                "reveal" => {
                    storage::confirm(&path, &engine.snapshot())?;
                    let Item::Login { password, .. } =
                        engine.history().reveal(reference(&cmd.id)?)?
                    else {
                        return Err(Error::Invalid);
                    };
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
