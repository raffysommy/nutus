// SPDX-License-Identifier: GPL-3.0-or-later
//! Store-and-forward messages (ntfy): `Noise_Kpsk0_25519_ChaChaPoly_BLAKE2s`.
//!
//! ```text
//! oneway  sender → receiver  0x06 || ct || K msg (psk, e, es, ss)   payload = envelope
//! psk = ML-KEM-768 shared secret, ct encapsulated to the receiver's static ML-KEM key
//! ```
//! Each request and each response is its own one-way message. Replay
//! protection is the envelope's id and timestamp, checked by the caller.

use super::frame::{self, FrameType};
use super::kem;
use super::{HybridError, PeerKeys, Rand, StaticIdentity, params, read, write};

/// Noise protocol name.
pub const PATTERN: &str = "Noise_Kpsk0_25519_ChaChaPoly_BLAKE2s";
/// Noise prologue.
pub const PROLOGUE: &[u8] = b"nutus/1/k";

/// Encrypts `payload` from `sender` to `receiver`; returns a oneway frame.
pub fn seal(
    sender: &StaticIdentity,
    receiver: &PeerKeys,
    payload: &[u8],
) -> Result<Vec<u8>, HybridError> {
    seal_with(sender, receiver, payload, Rand::os())
}

/// [`seal`] with fixed randomness, for test vectors.
#[cfg(feature = "test-vectors")]
pub fn seal_deterministic(
    sender: &StaticIdentity,
    receiver: &PeerKeys,
    payload: &[u8],
    rand: &super::TestRandomness,
) -> Result<Vec<u8>, HybridError> {
    seal_with(sender, receiver, payload, Rand::fixed(rand))
}

fn seal_with(
    sender: &StaticIdentity,
    receiver: &PeerKeys,
    payload: &[u8],
    rand: Rand<'_>,
) -> Result<Vec<u8>, HybridError> {
    let (ct, ss) = kem::encapsulate(&receiver.kem_public, rand.kem_encaps()?)?;
    let mut hs = rand
        .builder(snow::Builder::new(params(PATTERN)?))
        .local_private_key(sender.x25519_private())?
        .remote_public_key(&receiver.x25519)?
        .prologue(PROLOGUE)?
        .psk(0, &ss)?
        .build_initiator()?;
    let msg = write(&mut hs, payload)?;
    Ok(frame::build(FrameType::Oneway, &[&ct, &msg]))
}

/// Decrypts a oneway frame from `sender` (whose X25519 key is pinned).
pub fn open(
    receiver: &StaticIdentity,
    sender_x25519: &[u8; super::X25519_LEN],
    frame_bytes: &[u8],
) -> Result<zeroize::Zeroizing<Vec<u8>>, HybridError> {
    let body = frame::expect(frame_bytes, FrameType::Oneway)?;
    let (ct, msg) = frame::split_ct(body)?;
    let ss = receiver.kem().decapsulate(ct)?;
    let mut hs = snow::Builder::new(params(PATTERN)?)
        .local_private_key(receiver.x25519_private())?
        .remote_public_key(sender_x25519)?
        .prologue(PROLOGUE)?
        .psk(0, &ss)?
        .build_responder()?;
    read(&mut hs, msg)
}
