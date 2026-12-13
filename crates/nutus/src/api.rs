// SPDX-License-Identifier: GPL-3.0-or-later
//! The daemon's local API: JSON lines over a Unix socket in a 0700
//! directory. Laptop-internal; not part of the phone protocol.

use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, oneshot, watch};

use crate::link::{Command, LinkStatus};

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "lowercase")]
pub enum Request {
    Ping,
    Status,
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
    UnixListener::bind(path)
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
