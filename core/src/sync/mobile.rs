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
