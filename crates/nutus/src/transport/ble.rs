// SPDX-License-Identifier: GPL-3.0-or-later
//! BLE central (`protocol/ble.md`): find a phone by its advertising tag,
//! connect, and carry frames as fragments over the `rx`/`tx`
//! characteristics. BlueZ on Linux, CoreBluetooth on macOS (via btleplug).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use btleplug::api::{
    Central, CentralEvent, Characteristic, Manager as _, Peripheral as _, ScanFilter, WriteType,
};
use btleplug::platform::{Adapter, Manager, Peripheral, PeripheralId};
use bytes::Bytes;
use futures::StreamExt;
use nutus_core::ble::{self, Fragmenter, Reassembler};
use tokio::sync::{Mutex, mpsc};
use uuid::Uuid;

use super::{MAX_FRAME_LEN, Received, Transport, TransportError, TransportKind};
use crate::daemon::{Connector, Target};

fn uuid(s: &str) -> Uuid {
    // The constants are valid UUIDs; checked by a unit test.
    Uuid::parse_str(s).unwrap_or_default()
}

fn io(e: impl std::fmt::Display) -> TransportError {
    TransportError::Io(e.to_string())
}

/// The first Bluetooth adapter.
pub async fn adapter() -> Result<Adapter, TransportError> {
    let m = Manager::new().await.map_err(io)?;
    m.adapters()
        .await
        .map_err(io)?
        .into_iter()
        .next()
        .ok_or_else(|| TransportError::Io("no Bluetooth adapter".into()))
}

/// Scans until a phone advertises service data whose tag `pick` accepts;
/// returns the peripheral and what `pick` returned. `pick` is called with
/// each advertised tag and may change over time (tags rotate).
pub async fn find<T>(
    adapter: &Adapter,
    mut pick: impl FnMut(&[u8]) -> Option<T>,
) -> Result<(Peripheral, T), TransportError> {
    let service = uuid(ble::SERVICE_UUID);
    let mut events = adapter.events().await.map_err(io)?;
    // No UUID filter: the phone advertises service data only, and not every
    // stack matches service data against a UUID filter.
    adapter
        .start_scan(ScanFilter::default())
        .await
        .map_err(io)?;
    let found = async {
        while let Some(ev) = events.next().await {
            let (id, data) = match ev {
                CentralEvent::ServiceDataAdvertisement { id, service_data } => (id, service_data),
                _ => continue,
            };
            let Some(tag) = data.get(&service) else {
                continue;
            };
            if let Some(t) = pick(tag) {
                return Ok((id, t));
            }
        }
        Err(TransportError::Closed)
    }
    .await;
    let _ = adapter.stop_scan().await;
    let (id, t) = found?;
    Ok((adapter.peripheral(&id).await.map_err(io)?, t))
}

/// A connected phone.
pub struct BleLink {
    peripheral: Peripheral,
    rx_char: Characteristic,
    fragmenter: Mutex<Fragmenter>,
    frames: Mutex<mpsc::Receiver<Result<Bytes, TransportError>>>,
    up: Arc<AtomicBool>,
    pump: tokio::task::JoinHandle<()>,
}

impl std::fmt::Debug for BleLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BleLink")
            .field("peer", &self.peripheral.id())
            .finish_non_exhaustive()
    }
}

/// Limit for connecting and discovering services.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);

impl BleLink {
    /// Connects, finds the characteristics and subscribes to `tx`. The first
    /// encrypted access bonds with the phone if it is not bonded yet (the OS
    /// shows the numeric comparison).
    pub async fn open(adapter: &Adapter, peripheral: Peripheral) -> Result<Self, TransportError> {
        let id = peripheral.id();
        tracing::debug!(?id, "connecting");
        if let Err(e) = peripheral.connect_with_timeout(CONNECT_TIMEOUT).await {
            // Cancel the attempt: BlueZ otherwise keeps it pending and refuses
            // the next one with "In Progress".
            let _ = peripheral.disconnect().await;
            return Err(io(e));
        }
        tracing::debug!("connected");
        let r = Self::setup(adapter, &peripheral, id).await;
        if r.is_err() {
            let _ = peripheral.disconnect().await;
        }
        r.map(|(rx_char, frames, up, pump, mtu)| {
            tracing::debug!(mtu, "BLE link open");
            Self {
                peripheral,
                rx_char,
                fragmenter: Mutex::new(
                    Fragmenter::new(mtu).unwrap_or_else(|_| unreachable!("MTU clamped")),
                ),
                frames: Mutex::new(frames),
                up,
                pump,
            }
        })
    }

    #[allow(clippy::type_complexity)]
    async fn setup(
        adapter: &Adapter,
        p: &Peripheral,
        id: PeripheralId,
    ) -> Result<
        (
            Characteristic,
            mpsc::Receiver<Result<Bytes, TransportError>>,
            Arc<AtomicBool>,
            tokio::task::JoinHandle<()>,
            usize,
        ),
        TransportError,
    > {
        p.discover_services_with_timeout(CONNECT_TIMEOUT)
            .await
            .map_err(io)?;
        tracing::debug!(services = p.services().len(), "services discovered");
        let chars = p.characteristics();
        let find = |u: &str| {
            let u = uuid(u);
            chars
                .iter()
                .find(|c| c.uuid == u && c.service_uuid == uuid(ble::SERVICE_UUID))
                .cloned()
                .ok_or_else(|| TransportError::Io(format!("phone has no characteristic {u}")))
        };
        let rx_char = find(ble::RX_CHAR_UUID)?;
        let tx_char = find(ble::TX_CHAR_UUID)?;
        let mut notes = p.notifications().await.map_err(io)?;
        let mut events = adapter.events().await.map_err(io)?;
        tracing::debug!("subscribing (bonds on first use)");
        p.subscribe(&tx_char).await.map_err(io)?;
        tracing::debug!("subscribed");
        let mtu = usize::from(p.mtu()).max(ble::MIN_ATT_MTU);

        let (tx, rx) = mpsc::channel(16);
        let up = Arc::new(AtomicBool::new(true));
        let up2 = Arc::clone(&up);
        let tx_uuid = tx_char.uuid;
        let pump = tokio::spawn(async move {
            let mut re = Reassembler::new();
            let end = loop {
                tokio::select! {
                    n = notes.next() => {
                        let Some(n) = n else { break TransportError::Closed };
                        if n.uuid != tx_uuid {
                            continue;
                        }
                        match re.push(&n.value) {
                            Ok(Some(frame)) => {
                                if tx.send(Ok(Bytes::from(frame))).await.is_err() {
                                    return;
                                }
                            }
                            Ok(None) => {}
                            Err(e) => break io(e),
                        }
                    }
                    ev = events.next() => match ev {
                        Some(CentralEvent::DeviceDisconnected(d)) if d == id => {
                            break TransportError::Closed;
                        }
                        Some(_) => {}
                        None => break TransportError::Closed,
                    },
                }
            };
            up2.store(false, Ordering::SeqCst);
            let _ = tx.send(Err(end)).await;
        });
        Ok((rx_char, rx, up, pump, mtu))
    }
}

impl BleLink {
    /// Disconnects and waits for it. Dropping a link also disconnects, but
    /// in the background, which a process about to exit never runs; BlueZ
    /// would then keep the connection up and the phone would keep the
    /// finished link's state.
    pub async fn close(self) {
        self.pump.abort();
        let _ = self.peripheral.disconnect().await;
    }
}

impl Drop for BleLink {
    fn drop(&mut self) {
        self.pump.abort();
        let p = self.peripheral.clone();
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                let _ = p.disconnect().await;
            });
        }
    }
}

#[async_trait]
impl Transport for BleLink {
    fn kind(&self) -> TransportKind {
        TransportKind::Ble
    }

    fn available(&self) -> bool {
        self.up.load(Ordering::SeqCst)
    }

    async fn send(&self, frame: Bytes) -> Result<(), TransportError> {
        if frame.len() > MAX_FRAME_LEN {
            return Err(TransportError::TooLarge {
                len: frame.len(),
                limit: MAX_FRAME_LEN,
            });
        }
        if !self.available() {
            return Err(TransportError::Closed);
        }
        // Hold the fragmenter for the whole frame: fragments of two frames
        // must not interleave.
        let mut f = self.fragmenter.lock().await;
        for frag in f.fragment(&frame).map_err(io)? {
            self.peripheral
                .write(&self.rx_char, &frag, WriteType::WithoutResponse)
                .await
                .map_err(io)?;
        }
        Ok(())
    }

    async fn recv(&self) -> Result<Received, TransportError> {
        match self.frames.lock().await.recv().await {
            Some(Ok(frame)) => Ok(Received {
                frame,
                via: TransportKind::Ble,
            }),
            Some(Err(e)) => Err(e),
            None => Err(TransportError::Closed),
        }
    }
}

/// The daemon's connector: scans for any paired phone's current tag.
pub struct BleConnector {
    adapter: Adapter,
}

impl std::fmt::Debug for BleConnector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BleConnector")
    }
}

impl BleConnector {
    pub async fn new() -> Result<Self, TransportError> {
        Ok(Self {
            adapter: adapter().await?,
        })
    }
}

#[async_trait]
impl Connector for BleConnector {
    async fn connect(
        &self,
        targets: &[Target],
    ) -> Result<(usize, Box<dyn Transport>), TransportError> {
        let (p, i) = find(&self.adapter, |tag| {
            let now = crate::channel::now();
            targets
                .iter()
                .position(|t| ble::adv_tag_matches(&t.adv_key, tag, now).unwrap_or(false))
        })
        .await?;
        tracing::debug!(phone = targets[i].pairing.phone_name, "found phone");
        let link = BleLink::open(&self.adapter, p).await?;
        Ok((i, Box::new(link)))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn uuids_parse() {
        for u in [
            nutus_core::ble::SERVICE_UUID,
            nutus_core::ble::RX_CHAR_UUID,
            nutus_core::ble::TX_CHAR_UUID,
        ] {
            assert!(uuid::Uuid::parse_str(u).is_ok());
        }
    }
}
