// SPDX-License-Identifier: GPL-3.0-or-later
//! Envelopes over an established Noise session on a transport.

use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use nutus_core::hybrid::{HybridError, TransportSession};
use nutus_core::msg::{
    CodecError, Envelope, ID_LEN, Message, PROTOCOL_VERSION, decode_envelope, encode_envelope,
};
use zeroize::Zeroizing;

use crate::transport::{Transport, TransportError};

#[derive(Debug, thiserror::Error)]
pub enum ChannelError {
    #[error(transparent)]
    Transport(#[from] TransportError),
    #[error(transparent)]
    Noise(#[from] HybridError),
    #[error(transparent)]
    Codec(#[from] CodecError),
    #[error("timed out waiting for {0}")]
    Timeout(&'static str),
    #[error("unexpected message: {0}")]
    Unexpected(String),
}

/// Seconds since the epoch.
#[must_use]
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// A fresh random request id.
pub fn new_id() -> Result<Vec<u8>, HybridError> {
    let mut id = vec![0u8; ID_LEN];
    getrandom::fill(&mut id).map_err(|_| HybridError::Random)?;
    Ok(id)
}

/// A new request envelope.
pub fn request(msg: Message) -> Result<Envelope, HybridError> {
    Ok(Envelope {
        v: PROTOCOL_VERSION,
        id: new_id()?,
        ts: now(),
        msg,
    })
}

/// A response envelope echoing `to`'s id.
#[must_use]
pub fn response(to: &Envelope, msg: Message) -> Envelope {
    Envelope {
        v: PROTOCOL_VERSION,
        id: to.id.clone(),
        ts: now(),
        msg,
    }
}

/// Encrypts and sends one envelope.
pub async fn send(
    link: &dyn Transport,
    session: &mut TransportSession,
    env: &Envelope,
) -> Result<(), ChannelError> {
    // The plaintext may hold an imported key: wipe it once encrypted.
    let frame = session.encrypt(&Zeroizing::new(encode_envelope(env)?))?;
    link.send(Bytes::from(frame)).await?;
    Ok(())
}

/// Decrypts one transport frame into an envelope.
pub fn open(session: &mut TransportSession, frame: &[u8]) -> Result<Envelope, ChannelError> {
    let plain = session.decrypt(frame)?;
    Ok(decode_envelope(&plain)?)
}

/// Receives and decrypts the next envelope.
pub async fn recv(
    link: &dyn Transport,
    session: &mut TransportSession,
) -> Result<Envelope, ChannelError> {
    let r = link.recv().await?;
    open(session, &r.frame)
}
