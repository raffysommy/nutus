// SPDX-License-Identifier: GPL-3.0-or-later
//! The phone as a FIDO2 security key (Phase 10, Linux).
//!
//! While the phone is connected over Bluetooth and the feature is on
//! (`nutus fido on`), the daemon creates a virtual USB security key with
//! `/dev/uhid`. Browsers, `libfido2` and OpenSSH see an ordinary CTAP2
//! key; every CTAP2 request except getInfo is relayed to the phone
//! (`ctap-request`), which keeps the credentials and asks its user. The key
//! disappears when the phone goes away, so applications never wait on a
//! key that cannot answer. Requests never go over ntfy.

pub mod ctaphid;
#[cfg(target_os = "linux")]
pub mod uhid;

/// Elsewhere there is no `/dev/uhid`: creating the device always fails.
#[cfg(not(target_os = "linux"))]
pub mod uhid {
    use super::ctaphid::Packet;

    #[derive(Debug, PartialEq, Eq)]
    pub enum Event {
        Output(Packet),
        Other,
    }

    #[derive(Debug)]
    pub struct Device;

    impl Device {
        pub fn create(_name: &str) -> std::io::Result<Self> {
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "the virtual security key needs Linux (/dev/uhid)",
            ))
        }

        pub async fn next(&self) -> std::io::Result<Event> {
            std::future::pending().await
        }

        pub fn send(&self, _report: &Packet) -> std::io::Result<()> {
            Ok(())
        }
    }
}

use std::path::{Path, PathBuf};
use std::time::Duration;

use nutus_core::fido::{cmd, status};
use nutus_core::msg::{CtapRequest, CtapResponse, Message};
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, watch};

use crate::link::{Command, LinkStatus};

const FILE: &str = "fido.json";
/// Name of the virtual device, as `lsusb`-style tools and browsers show it.
pub const DEVICE_NAME: &str = "nutus phone security key";
/// How long a request may wait for the phone (its user may be asked).
const LIMIT: Duration = Duration::from_secs(120);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    pub enabled: bool,
}

pub fn path(config: &Path) -> PathBuf {
    config.join(FILE)
}

/// Whether the security key is on (off when the file is missing or bad).
pub fn enabled(config: &Path) -> bool {
    std::fs::read(path(config))
        .ok()
        .and_then(|b| serde_json::from_slice::<Settings>(&b).ok())
        .is_some_and(|s| s.enabled)
}

pub fn save(config: &Path, enabled: bool) -> std::io::Result<()> {
    std::fs::create_dir_all(config)?;
    let p = path(config);
    let tmp = p.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(&Settings { enabled })?)?;
    std::fs::rename(tmp, p)
}

/// Whether this process may create uhid devices, with the reason if not.
pub fn uhid_access() -> Result<(), String> {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/uhid")
        .map(drop)
        .map_err(|e| format!("cannot open /dev/uhid: {e}"))
}

/// Answers one CTAP2 request: getInfo here, the rest on the phone.
pub async fn relay(commands: mpsc::Sender<Command>, ctap: Vec<u8>) -> Vec<u8> {
    let command = ctap.first().copied().unwrap_or(0);
    if command == cmd::GET_INFO {
        return nutus_core::fido::get_info();
    }
    if let nutus_core::fido::FidoCommand::MakeCredential(m) = nutus_core::fido::parse(&ctap) {
        tracing::debug!(
            rp = m.rp_id,
            rk = m.rk,
            uv = m.uv,
            extensions = ?m.extensions,
            "makeCredential"
        );
    }
    tracing::debug!(command, "CTAP request to the phone");
    match crate::api::ask(&commands, Message::CtapRequest(CtapRequest { ctap }), LIMIT).await {
        Ok(Message::CtapResponse(CtapResponse::Ctap { ctap })) if !ctap.is_empty() => {
            tracing::debug!(command, status = ctap[0], "CTAP response");
            ctap
        }
        Ok(Message::CtapResponse(CtapResponse::Failure(f))) => {
            tracing::warn!(command, reason = ?f.reason, "the phone refused a CTAP request");
            vec![status::OPERATION_DENIED]
        }
        Ok(other) => {
            tracing::warn!(command, "unexpected response type {}", other.type_id());
            vec![status::OTHER]
        }
        Err(e) => {
            tracing::warn!(command, "CTAP request: {e}");
            vec![status::OTHER]
        }
    }
}

/// Keeps the virtual key present exactly while the phone is connected,
/// this user's session is the active one on its seat ([`crate::seat`]:
/// logind gives the device to the active seat user) and `enabled()` says
/// so. Removing the device also cuts off every open descriptor. Runs until
/// the daemon stops.
pub async fn watch(
    commands: mpsc::Sender<Command>,
    mut status: watch::Receiver<LinkStatus>,
    mut active: watch::Receiver<bool>,
    enabled: impl Fn() -> bool,
) {
    let mut warned = false;
    loop {
        let connected = status.borrow_and_update().connected;
        let mine = *active.borrow_and_update();
        if connected && mine && enabled() {
            match uhid::Device::create(DEVICE_NAME) {
                Ok(dev) => {
                    warned = false;
                    tracing::info!("FIDO security key present");
                    serve(dev, commands.clone(), &mut status, &mut active, &enabled).await;
                    tracing::info!("FIDO security key removed");
                    continue;
                }
                Err(e) if !warned => {
                    warned = true;
                    tracing::warn!(
                        "FIDO security key: cannot create the virtual device: {e} \
                         (see docs/fido.md)"
                    );
                }
                Err(_) => {}
            }
        }
        tokio::select! {
            r = status.changed() => if r.is_err() { return },
            r = active.changed() => if r.is_err() { return },
        }
    }
}

async fn serve(
    dev: uhid::Device,
    commands: mpsc::Sender<Command>,
    status: &mut watch::Receiver<LinkStatus>,
    active: &mut watch::Receiver<bool>,
    enabled: &impl Fn() -> bool,
) {
    let (in_tx, in_rx) = mpsc::channel(64);
    let (out_tx, mut out_rx) = mpsc::channel(64);
    let server = tokio::spawn(ctaphid::serve(in_rx, out_tx, move |ctap| {
        Box::pin(relay(commands.clone(), ctap))
    }));
    loop {
        tokio::select! {
            ev = dev.next() => match ev {
                Ok(uhid::Event::Output(p)) => {
                    if in_tx.send(p).await.is_err() {
                        break;
                    }
                }
                Ok(_) => {}
                Err(e) => {
                    tracing::warn!("uhid: {e}");
                    break;
                }
            },
            p = out_rx.recv() => match p {
                Some(p) => {
                    if let Err(e) = dev.send(&p) {
                        tracing::warn!("uhid: {e}");
                        break;
                    }
                }
                None => break,
            },
            r = status.changed() => {
                if r.is_err() || !status.borrow().connected || !enabled() {
                    break;
                }
            }
            r = active.changed() => {
                if r.is_err() || !*active.borrow() {
                    tracing::info!("another session is active: removing the FIDO key");
                    break;
                }
            }
        }
    }
    server.abort();
}
