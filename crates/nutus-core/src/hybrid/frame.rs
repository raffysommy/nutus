// SPDX-License-Identifier: GPL-3.0-or-later
//! Outer frames: one type byte, then the type's body. A new suite (for
//! example another KEM) gets a new frame type rather than a flag.

use super::HybridError;

/// Frame types. 0 and 0x80–0xff are reserved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameType {
    /// Pairing message 1, phone → laptop: Noise IKpsk2 message 1.
    Pair1 = 0x01,
    /// Pairing message 2, laptop → phone: ML-KEM ciphertext || Noise message 2.
    Pair2 = 0x02,
    /// Session message 1, initiator → responder: Noise KKpsk2 message 1.
    Session1 = 0x03,
    /// Session message 2, responder → initiator: Noise KKpsk2 message 2.
    Session2 = 0x04,
    /// Noise transport message within a session.
    Transport = 0x05,
    /// One-way message: ML-KEM ciphertext || Noise Kpsk0 message.
    Oneway = 0x06,
}

impl FrameType {
    /// Parses a type byte.
    #[must_use]
    pub fn from_byte(b: u8) -> Option<Self> {
        Some(match b {
            0x01 => Self::Pair1,
            0x02 => Self::Pair2,
            0x03 => Self::Session1,
            0x04 => Self::Session2,
            0x05 => Self::Transport,
            0x06 => Self::Oneway,
            _ => return None,
        })
    }
}

/// Returns the type of a frame.
pub fn frame_type(frame: &[u8]) -> Result<FrameType, HybridError> {
    frame
        .first()
        .and_then(|b| FrameType::from_byte(*b))
        .ok_or_else(|| HybridError::frame("unknown frame type"))
}

pub(crate) fn build(t: FrameType, parts: &[&[u8]]) -> Vec<u8> {
    let len = 1 + parts.iter().map(|p| p.len()).sum::<usize>();
    let mut out = Vec::with_capacity(len);
    out.push(t as u8);
    for p in parts {
        out.extend_from_slice(p);
    }
    out
}

pub(crate) fn expect(frame: &[u8], t: FrameType) -> Result<&[u8], HybridError> {
    match frame.split_first() {
        Some((b, rest)) if *b == t as u8 => Ok(rest),
        _ => Err(HybridError::frame("unexpected frame type")),
    }
}

/// Splits `ML-KEM ciphertext || rest`.
pub(crate) fn split_ct(body: &[u8]) -> Result<(&[u8], &[u8]), HybridError> {
    if body.len() < super::kem::CIPHERTEXT_LEN {
        return Err(HybridError::frame(
            "frame shorter than the ML-KEM ciphertext",
        ));
    }
    Ok(body.split_at(super::kem::CIPHERTEXT_LEN))
}
