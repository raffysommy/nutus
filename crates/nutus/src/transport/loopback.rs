// SPDX-License-Identifier: GPL-3.0-or-later
//! In-process transport for tests: a pair of connected endpoints.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use bytes::Bytes;
use tokio::sync::{Mutex, mpsc};

use super::{MAX_FRAME_LEN, Received, Transport, TransportError, TransportKind};

/// Frames buffered per direction before `send` waits.
const QUEUE: usize = 64;

/// One end of a loopback link.
#[derive(Debug)]
pub struct Loopback {
    tx: mpsc::Sender<Bytes>,
    rx: Mutex<mpsc::Receiver<Bytes>>,
    up: Arc<AtomicBool>,
}

/// Creates two connected endpoints.
#[must_use]
pub fn pair() -> (Loopback, Loopback) {
    let (a_tx, b_rx) = mpsc::channel(QUEUE);
    let (b_tx, a_rx) = mpsc::channel(QUEUE);
    let up = Arc::new(AtomicBool::new(true));
    (
        Loopback {
            tx: a_tx,
            rx: Mutex::new(a_rx),
            up: Arc::clone(&up),
        },
        Loopback {
            tx: b_tx,
            rx: Mutex::new(b_rx),
            up,
        },
    )
}

impl Loopback {
    /// Simulates the link going down (or coming back) for both ends.
    pub fn set_available(&self, up: bool) {
        self.up.store(up, Ordering::SeqCst);
    }
}

#[async_trait]
impl Transport for Loopback {
    fn kind(&self) -> TransportKind {
        TransportKind::Loopback
    }

    fn available(&self) -> bool {
        self.up.load(Ordering::SeqCst) && !self.tx.is_closed()
    }

    async fn send(&self, frame: Bytes) -> Result<(), TransportError> {
        if !self.up.load(Ordering::SeqCst) {
            return Err(TransportError::Unavailable);
        }
        if frame.len() > MAX_FRAME_LEN {
            return Err(TransportError::TooLarge {
                len: frame.len(),
                limit: MAX_FRAME_LEN,
            });
        }
        self.tx
            .send(frame)
            .await
            .map_err(|_| TransportError::Closed)
    }

    async fn recv(&self) -> Result<Received, TransportError> {
        let frame = self
            .rx
            .lock()
            .await
            .recv()
            .await
            .ok_or(TransportError::Closed)?;
        Ok(Received {
            frame,
            via: TransportKind::Loopback,
        })
    }
}
