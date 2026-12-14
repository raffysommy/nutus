// SPDX-License-Identifier: GPL-3.0-or-later
//! The daemon's local API: JSON lines over a Unix socket in a 0700
//! directory. Laptop-internal; not part of the phone protocol.

use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, oneshot, watch};

use nutus_core::msg::{
    FailureStatus, KeyInfo, ListKeys, Message, Purpose, TotpRequest, TotpResponse,
};

use crate::link::{Command, LinkStatus};

/// How long a TOTP request may wait: the phone may ask its user first.
pub const TOTP_LIMIT: Duration = Duration::from_secs(60);
/// How long simpler requests may take.
pub const REQUEST_LIMIT: Duration = Duration::from_secs(15);

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "kebab-case")]
pub enum Request {
    Ping,
    Status,
    /// The phone's TOTP accounts.
    TotpAccounts,
    /// A TOTP code for a site. `account` (hex id) picks one when several
    /// accounts list the origin.
    Totp {
        origin: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        account: Option<String>,
    },
}

/// A TOTP account as the phone reports it (no secret ever leaves the phone).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Account {
    pub id: String,
    pub label: String,
    pub origins: Vec<String>,
}

impl From<&KeyInfo> for Account {
    fn from(k: &KeyInfo) -> Self {
        Self {
            id: hex::encode(&k.key_id),
            label: k.label.clone(),
            origins: k.totp_origins.clone(),
        }
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Status {
    pub connected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phone: Option<String>,
    /// As reported by the phone in HelloAck.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phone_reported_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_since: Option<u64>,
    pub rekeys: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_rtt_ms: Option<u64>,
}

impl From<&LinkStatus> for Status {
    fn from(s: &LinkStatus) -> Self {
        Self {
            connected: s.connected,
            phone: s.phone_name.clone(),
            phone_reported_name: s.phone_reported_name.clone(),
            session_since: s.session_since,
            rekeys: s.rekeys,
            last_rtt_ms: s.last_rtt_ms,
        }
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Response {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<Status>,
    /// TOTP accounts (for `totp-accounts`, or when `totp` needs a choice).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accounts: Option<Vec<Account>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// Seconds the code remains valid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_for: Option<u32>,
}

impl Response {
    fn err(e: impl ToString) -> Self {
        Self {
            ok: false,
            error: Some(e.to_string()),
            ..Self::default()
        }
    }
}

/// Binds the socket, replacing a stale one.
pub fn bind(path: &Path) -> std::io::Result<UnixListener> {
    if let Some(dir) = path.parent() {
        crate::store::private_dir(dir).map_err(std::io::Error::other)?;
    }
    if path.exists() {
        if std::os::unix::net::UnixStream::connect(path).is_ok() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AddrInUse,
                format!("a daemon is already listening on {}", path.display()),
            ));
        }
        std::fs::remove_file(path)?;
    }
    let listener = UnixListener::bind(path)?;
    // Owner only, whatever the umask (the directory is private too).
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Serves the API until the listener fails.
pub async fn serve(
    listener: UnixListener,
    commands: mpsc::Sender<Command>,
    status: watch::Receiver<LinkStatus>,
) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        let commands = commands.clone();
        let status = status.clone();
        tokio::spawn(async move {
            if let Err(e) = connection(stream, commands, status).await {
                tracing::debug!("API client: {e}");
            }
        });
    }
}

async fn connection(
    stream: UnixStream,
    commands: mpsc::Sender<Command>,
    status: watch::Receiver<LinkStatus>,
) -> std::io::Result<()> {
    let (r, mut w) = stream.into_split();
    let mut lines = BufReader::new(r).lines();
    while let Some(line) = lines.next_line().await? {
        let resp = match serde_json::from_str::<Request>(&line) {
            Err(e) => Response::err(format!("bad request: {e}")),
            Ok(Request::Status) => Response {
                ok: true,
                status: Some(Status::from(&*status.borrow())),
                ..Response::default()
            },
            // TOTP is Bluetooth-only (the phone refuses it over ntfy): say so
            // here rather than spend a push message.
            Ok(Request::TotpAccounts | Request::Totp { .. }) if !status.borrow().connected => {
                Response::err(TOTP_NEEDS_BLE)
            }
            Ok(Request::TotpAccounts) => match totp_accounts(&commands).await {
                Ok(a) => Response {
                    ok: true,
                    accounts: Some(a),
                    ..Response::default()
                },
                Err(e) => Response::err(e),
            },
            Ok(Request::Totp { origin, account }) => {
                totp(&commands, &origin, account.as_deref()).await
            }
            Ok(Request::Ping) => {
                let (tx, rx) = oneshot::channel();
                if commands.send(Command::Ping { reply: tx }).await.is_err() {
                    Response::err("daemon is shutting down")
                } else {
                    match tokio::time::timeout(Duration::from_secs(15), rx).await {
                        Ok(Ok(Ok(rtt))) => Response {
                            ok: true,
                            rtt_us: Some(u64::try_from(rtt.as_micros()).unwrap_or(u64::MAX)),
                            ..Response::default()
                        },
                        Ok(Ok(Err(e))) => Response::err(e),
                        Ok(Err(_)) => Response::err("request dropped"),
                        Err(_) => Response::err("timed out"),
                    }
                }
            }
        };
        let mut out = serde_json::to_vec(&resp).map_err(std::io::Error::other)?;
        out.push(b'\n');
        w.write_all(&out).await?;
    }
    Ok(())
}

/// Sends a message to the phone and waits for its response.
pub(crate) async fn ask(
    commands: &mpsc::Sender<Command>,
    msg: Message,
    limit: Duration,
) -> Result<Message, String> {
    let (tx, rx) = oneshot::channel();
    commands
        .send(Command::Request {
            msg,
            limit,
            reply: tx,
        })
        .await
        .map_err(|_| "daemon is shutting down".to_owned())?;
    match tokio::time::timeout(limit + Duration::from_secs(1), rx).await {
        Ok(Ok(r)) => r,
        Ok(Err(_)) => Err("request dropped".into()),
        Err(_) => Err("timed out".into()),
    }
}

/// The error for TOTP requests while the phone is not connected over BLE.
pub const TOTP_NEEDS_BLE: &str =
    "TOTP codes need the phone nearby: they are sent over Bluetooth only, never over ntfy";

async fn totp_accounts(commands: &mpsc::Sender<Command>) -> Result<Vec<Account>, String> {
    let list = ListKeys {
        purpose: Some(Purpose::Totp),
    };
    match ask(commands, Message::ListKeys(list), REQUEST_LIMIT).await? {
        Message::Keys(k) => Ok(k
            .keys
            .iter()
            .filter(|k| k.purpose == Purpose::Totp)
            .map(Account::from)
            .collect()),
        other => Err(format!("unexpected response type {}", other.type_id())),
    }
}

/// Picks the account for `origin` and asks the phone for a code. The phone
/// checks the origin against the account's allow-list again.
async fn totp(commands: &mpsc::Sender<Command>, origin: &str, account: Option<&str>) -> Response {
    let origin = match nutus_core::totp::normalize_origin(origin) {
        Ok(o) => o,
        Err(e) => return Response::err(e),
    };
    let accounts = match totp_accounts(commands).await {
        Ok(a) => a,
        Err(e) => return Response::err(e),
    };
    let mut matching: Vec<Account> = accounts
        .into_iter()
        .filter(|a| a.origins.contains(&origin))
        .collect();
    if let Some(id) = account {
        matching.retain(|a| a.id.eq_ignore_ascii_case(id));
    }
    let chosen = match matching.len() {
        0 => return Response::err(format!("no TOTP account on the phone allows {origin}")),
        1 => matching.remove(0),
        _ => {
            return Response {
                error: Some("several accounts allow this site; choose one".into()),
                accounts: Some(matching),
                ..Response::default()
            };
        }
    };
    let Ok(account_id) = hex::decode(&chosen.id) else {
        return Response::err("bad account id");
    };
    let req = Message::TotpRequest(TotpRequest { account_id, origin });
    match ask(commands, req, TOTP_LIMIT).await {
        Ok(Message::TotpResponse(TotpResponse::Code { code, valid_for })) => Response {
            ok: true,
            code: Some(code),
            valid_for: Some(valid_for),
            ..Response::default()
        },
        Ok(Message::TotpResponse(TotpResponse::Failure(f))) => {
            let what = match f.status {
                FailureStatus::Denied => "the phone refused",
                FailureStatus::Timeout => "not approved on the phone in time",
                _ => "the phone could not answer",
            };
            Response::err(match f.reason {
                Some(r) => format!("{what}: {r}"),
                None => what.to_owned(),
            })
        }
        Ok(other) => Response::err(format!("unexpected response type {}", other.type_id())),
        Err(e) => Response::err(e),
    }
}

/// Sends one request to the daemon.
pub async fn call(path: &Path, req: &Request) -> std::io::Result<Response> {
    let stream = UnixStream::connect(path).await.map_err(|e| {
        std::io::Error::new(
            e.kind(),
            format!(
                "cannot reach the daemon at {} ({e}); is `nutus daemon` running?",
                path.display()
            ),
        )
    })?;
    let (r, mut w) = stream.into_split();
    let mut line = serde_json::to_vec(req).map_err(std::io::Error::other)?;
    line.push(b'\n');
    w.write_all(&line).await?;
    let mut lines = BufReader::new(r).lines();
    let resp = lines
        .next_line()
        .await?
        .ok_or_else(|| std::io::Error::other("daemon closed the connection"))?;
    serde_json::from_str(&resp).map_err(std::io::Error::other)
}
