// SPDX-License-Identifier: GPL-3.0-or-later
//! The module's side of the daemon's local API: one JSON line out, one in
//! (`crates/nutus/src/api.rs`, request `pkcs11-sign`). Blocking: PKCS#11
//! calls are synchronous, and the module must not start a runtime inside
//! the application that loaded it.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Longer than the daemon's own limit for a signature, which includes the
/// time the phone's owner takes to approve.
const TIMEOUT: Duration = Duration::from_secs(150);

/// Where the daemon keeps its files: the same rules as `nutus::store::Paths`
/// (`NUTUS_CONFIG_DIR` and `NUTUS_RUNTIME_DIR` override them).
#[derive(Clone, Debug)]
pub struct Paths {
    pub config: PathBuf,
    pub socket: PathBuf,
}

impl Paths {
    pub fn discover() -> Option<Self> {
        let dirs = directories::ProjectDirs::from("", "", "nutus")?;
        let config = std::env::var_os("NUTUS_CONFIG_DIR")
            .map_or_else(|| dirs.config_dir().to_owned(), PathBuf::from);
        let runtime = std::env::var_os("NUTUS_RUNTIME_DIR")
            .map(PathBuf::from)
            .or_else(|| dirs.runtime_dir().map(std::path::Path::to_owned))
            .unwrap_or_else(|| config.clone());
        Some(Self {
            config,
            socket: runtime.join("api.sock"),
        })
    }
}

#[derive(Serialize)]
#[serde(tag = "cmd", rename = "pkcs11-sign")]
struct SignRequest<'a> {
    key: &'a str,
    digest: String,
    hash: &'a str,
    context: Vec<(String, String)>,
}

#[derive(Deserialize)]
struct Response {
    ok: bool,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    signature: Option<String>,
}

/// Why a signature did not come back.
#[derive(Debug, PartialEq, Eq)]
pub enum SignError {
    /// The phone's owner declined, or the phone refused the request.
    Refused(String),
    /// The daemon is not running, or the phone could not be reached.
    Unavailable(String),
}

/// Asks the phone, through the daemon, to sign `digest` with key `key_hex`.
pub fn sign(
    socket: &std::path::Path,
    key_hex: &str,
    hash: &str,
    digest: &[u8],
    context: Vec<(String, String)>,
) -> Result<Vec<u8>, SignError> {
    let unavailable = |e: std::io::Error| SignError::Unavailable(e.to_string());
    let mut stream = UnixStream::connect(socket).map_err(|e| {
        SignError::Unavailable(format!(
            "cannot reach the nutus daemon at {}: {e}",
            socket.display()
        ))
    })?;
    stream
        .set_read_timeout(Some(TIMEOUT))
        .map_err(unavailable)?;
    stream
        .set_write_timeout(Some(TIMEOUT))
        .map_err(unavailable)?;
    let mut line = serde_json::to_vec(&SignRequest {
        key: key_hex,
        digest: hex::encode(digest),
        hash,
        context,
    })
    .map_err(|e| SignError::Unavailable(e.to_string()))?;
    line.push(b'\n');
    stream.write_all(&line).map_err(unavailable)?;
    let mut reply = String::new();
    BufReader::new(stream)
        .read_line(&mut reply)
        .map_err(unavailable)?;
    let r: Response =
        serde_json::from_str(&reply).map_err(|e| SignError::Unavailable(e.to_string()))?;
    match (r.ok, r.signature) {
        (true, Some(sig)) => hex::decode(sig).map_err(|e| SignError::Unavailable(e.to_string())),
        _ => {
            let why = r.error.unwrap_or_else(|| "no signature".into());
            // The daemon words the phone's refusals so (api::failure_text).
            if why.contains("refused by the phone") {
                Err(SignError::Refused(why))
            } else {
                Err(SignError::Unavailable(why))
            }
        }
    }
}

/// The name of the program that loaded the module, shown on the phone as
/// reported by the laptop.
pub fn program() -> String {
    std::fs::read_to_string("/proc/self/comm")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::env::current_exe()
                .ok()?
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
        })
        .unwrap_or_else(|| "unknown".into())
}
