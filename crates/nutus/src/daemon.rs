// SPDX-License-Identifier: GPL-3.0-or-later
//! The daemon's main loop: find a paired phone, run a session on the link,
//! and start over when the link fails, backing off from 1 s to 30 s.

use std::time::Duration;

use async_trait::async_trait;
use nutus_core::hybrid::StaticIdentity;
use nutus_core::msg::PushAddress;
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::link::{self, Command, LinkStatus, Timing};
use crate::store::Pairing;
use crate::transport::{Transport, TransportError};

/// A phone the daemon may connect to.
#[derive(Clone)]
pub struct Target {
    pub pairing: Pairing,
    /// The phone's advertising key, to recognise its advertisements.
    pub adv_key: Zeroizing<Vec<u8>>,
    /// The pairing key, from which the ntfy `resp` topic derives.
    pub pairing_key: Zeroizing<Vec<u8>>,
}

/// Serves requests while no session is up (ntfy).
pub trait Fallback: Send + Sync {
    /// Takes over `cmd`; must not block (it spawns). `status` tells it when
    /// a session comes up meanwhile.
    fn serve(&self, targets: &[Target], cmd: Command, status: watch::Receiver<LinkStatus>);
    /// The phone of `pairing` reported how to wake it in a session: its
    /// UnifiedPush endpoint, another push address, or both (`ntfy.md`).
    fn push(&self, pairing: &Pairing, endpoint: Option<&str>, address: Option<&PushAddress>);
}

impl std::fmt::Debug for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Target")
            .field("phone", &self.pairing.phone_name)
            .finish_non_exhaustive()
    }
}

/// Makes links to phones.
#[async_trait]
pub trait Connector: Send + Sync {
    /// Waits until one of `targets` is reachable and connects to it;
    /// returns its index and the link.
    async fn connect(
        &self,
        targets: &[Target],
    ) -> Result<(usize, Box<dyn Transport>), TransportError>;
}

/// Reconnection backoff.
#[derive(Clone, Debug)]
pub struct Backoff {
    pub min: Duration,
    pub max: Duration,
    /// A session that lasted this long resets the backoff.
    pub healthy_after: Duration,
}

impl Default for Backoff {
    fn default() -> Self {
        Self {
            min: Duration::from_secs(1),
            max: Duration::from_secs(30),
            healthy_after: Duration::from_secs(30),
        }
    }
}

/// How often the daemon re-reads the pairings while it waits for a phone.
const RELOAD_EVERY: Duration = Duration::from_secs(5);

/// Runs until `commands` closes. `targets` is called before each attempt
/// and every [`RELOAD_EVERY`] while waiting for a phone: a pairing made or
/// removed meanwhile restarts the search with the new list. Without a session,
/// requests go to `fallback`, or are refused when there is none.
#[allow(clippy::too_many_arguments)]
pub async fn run<F>(
    identity: &StaticIdentity,
    laptop_name: &str,
    mut targets: F,
    connector: &dyn Connector,
    commands: &mut mpsc::Receiver<Command>,
    status: &watch::Sender<LinkStatus>,
    timing: &Timing,
    backoff: &Backoff,
    fallback: Option<&dyn Fallback>,
) where
    F: FnMut() -> Vec<Target>,
{
    let mut delay = backoff.min;
    loop {
        let list = targets();
        if list.is_empty() {
            tracing::info!("no paired phone; run `nutus pair`");
        }
        // Wait for a phone, answering requests meanwhile.
        let attempt = async {
            if list.is_empty() {
                std::future::pending::<()>().await;
            }
            connector.connect(&list).await
        };
        tokio::pin!(attempt);
        let connected = loop {
            tokio::select! {
                r = &mut attempt => break Some(r),
                cmd = commands.recv() => match cmd {
                    Some(cmd) => not_connected(fallback, &list, cmd, status),
                    None => return,
                },
                // Re-read the pairings now and then; search again if they changed.
                () = tokio::time::sleep(RELOAD_EVERY) => {
                    if changed(&list, &targets()) {
                        tracing::info!("pairings changed; looking for the phones again");
                        break None;
                    }
                }
            }
        };
        let Some(connected) = connected else {
            continue;
        };
        match connected {
            Ok((i, link)) => {
                let Some(t) = list.get(i) else { continue };
                let since = Instant::now();
                let peer = match t.pairing.peer() {
                    Ok(p) => p,
                    Err(e) => {
                        tracing::error!("{e}");
                        continue;
                    }
                };
                let session = link::run(
                    identity,
                    &peer,
                    &t.pairing.phone_name,
                    laptop_name,
                    link.as_ref(),
                    commands,
                    status,
                    timing,
                );
                tokio::pin!(session);
                // Record the push endpoint the phone reports in HelloAck.
                let mut watch = status.subscribe();
                let r = loop {
                    tokio::select! {
                        r = &mut session => break r,
                        Ok(()) = watch.changed() => {
                            let (url, addr) = {
                                let s = watch.borrow_and_update();
                                (s.push_endpoint.clone(), s.push_address.clone())
                            };
                            // Neither: the phone has no address yet; keep what we have.
                            if let Some(f) = fallback
                                && (url.is_some() || addr.is_some())
                            {
                                f.push(&t.pairing, url.as_deref(), addr.as_ref());
                            }
                        }
                    }
                };
                status.send_modify(|s| s.connected = false);
                match r {
                    Ok(()) => return,
                    Err(e) => tracing::info!(phone = t.pairing.phone_name, "link ended: {e}"),
                }
                if since.elapsed() >= backoff.healthy_after {
                    delay = backoff.min;
                }
            }
            Err(e) => tracing::debug!("connect failed: {e}"),
        }
        if !idle(commands, delay, fallback, &list, status).await {
            return;
        }
        delay = (delay * 2).min(backoff.max);
    }
}

/// Waits `dur`, handing requests to the fallback meanwhile; false when
/// `commands` closed.
async fn idle(
    commands: &mut mpsc::Receiver<Command>,
    dur: Duration,
    fallback: Option<&dyn Fallback>,
    targets: &[Target],
    status: &watch::Sender<LinkStatus>,
) -> bool {
    let end = tokio::time::sleep(dur);
    tokio::pin!(end);
    loop {
        tokio::select! {
            () = &mut end => return true,
            cmd = commands.recv() => match cmd {
                Some(cmd) => not_connected(fallback, targets, cmd, status),
                None => return false,
            },
        }
    }
}

fn not_connected(
    fallback: Option<&dyn Fallback>,
    targets: &[Target],
    cmd: Command,
    status: &watch::Sender<LinkStatus>,
) {
    match fallback {
        Some(f) => f.serve(targets, cmd, status.subscribe()),
        None => cmd.refuse("no phone connected"),
    }
}

/// Whether the phones to look for differ between two lists of targets.
fn changed(old: &[Target], new: &[Target]) -> bool {
    old.len() != new.len()
        || old
            .iter()
            .zip(new)
            .any(|(a, b)| a.pairing.id != b.pairing.id || a.adv_key != b.adv_key)
}
