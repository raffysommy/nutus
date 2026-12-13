// SPDX-License-Identifier: GPL-3.0-or-later
//! `nutus-native-host`: the browser extension's native messaging host. The
//! browser starts it and exchanges messages over stdio (a 32-bit length in
//! native byte order, then UTF-8 JSON); each message is relayed to the
//! daemon's local API. Only the TOTP commands and `status` pass; the format
//! is `protocol/local-api.md`.

use std::io::{Read, Write};
use std::path::Path;

use crate::api::{self, Request, Response};

/// Name the browsers know the host by.
pub const HOST_NAME: &str = "dev.nutus.native_host";
/// Largest message accepted from the browser (requests are tiny).
pub const MAX_IN: usize = 64 * 1024;

/// Reads one message; `None` at end of input (the browser closed the port).
pub fn read_message(r: &mut impl Read) -> std::io::Result<Option<Vec<u8>>> {
    let mut len = [0u8; 4];
    match r.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_ne_bytes(len) as usize;
    if len > MAX_IN {
        return Err(std::io::Error::other(format!("message of {len} bytes")));
    }
    let mut buf = vec![0; len];
    r.read_exact(&mut buf)?;
    Ok(Some(buf))
}

/// Writes one message.
pub fn write_message(w: &mut impl Write, json: &[u8]) -> std::io::Result<()> {
    let len = u32::try_from(json.len()).map_err(std::io::Error::other)?;
    w.write_all(&len.to_ne_bytes())?;
    w.write_all(json)?;
    w.flush()
}

/// The commands the extension may send.
fn allowed(req: &Request) -> bool {
    matches!(
        req,
        Request::Status | Request::TotpAccounts | Request::Totp { .. }
    )
}

/// Answers one message from the extension.
pub async fn handle(socket: &Path, msg: &[u8]) -> Response {
    let req = match serde_json::from_slice::<Request>(msg) {
        Ok(r) if allowed(&r) => r,
        Ok(_) => return error("command not available to the browser"),
        Err(e) => return error(&format!("bad request: {e}")),
    };
    match api::call(socket, &req).await {
        Ok(r) => r,
        Err(e) => error(&e.to_string()),
    }
}

fn error(why: &str) -> Response {
    Response {
        ok: false,
        error: Some(why.to_owned()),
        ..Response::default()
    }
}

/// Serves the browser until it closes stdin.
pub async fn run(socket: &Path) -> std::io::Result<()> {
    loop {
        let msg = tokio::task::spawn_blocking(|| read_message(&mut std::io::stdin().lock()))
            .await
            .map_err(std::io::Error::other)??;
        let Some(msg) = msg else {
            return Ok(());
        };
        let resp = handle(socket, &msg).await;
        let json = serde_json::to_vec(&resp).map_err(std::io::Error::other)?;
        tokio::task::spawn_blocking(move || write_message(&mut std::io::stdout().lock(), &json))
            .await
            .map_err(std::io::Error::other)??;
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn framing_round_trip() {
        let mut buf = Vec::new();
        write_message(&mut buf, br#"{"cmd":"status"}"#).unwrap();
        assert_eq!(&buf[..4], &16u32.to_ne_bytes());
        let mut r = &buf[..];
        assert_eq!(
            read_message(&mut r).unwrap().unwrap(),
            br#"{"cmd":"status"}"#
        );
        assert_eq!(read_message(&mut r).unwrap(), None);
    }

    #[test]
    fn oversized_refused() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&u32::try_from(MAX_IN + 1).unwrap().to_ne_bytes());
        assert!(read_message(&mut &buf[..]).is_err());
    }

    #[test]
    fn only_browser_commands() {
        assert!(allowed(&Request::Status));
        assert!(allowed(&Request::TotpAccounts));
        assert!(!allowed(&Request::Ping));
    }
}
