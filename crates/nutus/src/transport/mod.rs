// SPDX-License-Identifier: GPL-3.0-or-later
//! Transports carry opaque frames (see `nutus_core::hybrid::frame`); the
//! protocol above them is identical on each. The daemon tries BLE first and
//! falls back to ntfy.

#[cfg(target_os = "linux")]
pub mod agent;
pub mod ble;
#[cfg(target_os = "linux")]
pub mod discovery;
pub mod loopback;
#[cfg(target_os = "linux")]
pub mod mgmt;

use async_trait::async_trait;
use bytes::Bytes;

/// Which transport a frame used. Approval policy depends on it, so every
/// received frame carries it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TransportKind {
    Ble,
    Ntfy,
    Loopback,
}

impl TransportKind {
    /// Short name used in logs and configuration.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Ble => "ble",
            Self::Ntfy => "ntfy",
            Self::Loopback => "loopback",
        }
    }
}

/// A frame and the transport it arrived on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Received {
    pub frame: Bytes,
    pub via: TransportKind,
}

/// Transport errors.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TransportError {
    #[error("transport is not available")]
    Unavailable,
    #[error("peer closed the transport")]
    Closed,
    #[error("frame of {len} bytes exceeds the limit of {limit}")]
    TooLarge { len: usize, limit: usize },
    #[error("{0}")]
    Io(String),
}

/// One link to one peer. Cancellation is by dropping the future; deadlines
/// are applied by the caller with `tokio::time::timeout`.
#[async_trait]
pub trait Transport: Send + Sync {
    /// Which transport this is.
    fn kind(&self) -> TransportKind;
    /// Whether frames can be sent now.
    fn available(&self) -> bool;
    /// Sends one frame.
    async fn send(&self, frame: Bytes) -> Result<(), TransportError>;
    /// Receives the next frame.
    async fn recv(&self) -> Result<Received, TransportError>;
}

/// Largest frame: a type byte, an ML-KEM ciphertext and one Noise message.
pub const MAX_FRAME_LEN: usize = 1 + 1088 + 65_535;
