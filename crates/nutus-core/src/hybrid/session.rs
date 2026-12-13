// SPDX-License-Identifier: GPL-3.0-or-later
//! Sessions over a connection (BLE): `Noise_KKpsk2_25519_ChaChaPoly_BLAKE2s`.
//!
//! ```text
//! session-1  initiator → responder  0x03 || KK msg1 (-> e, es, ss)   payload = session-init {kem-alg, ct}
//! session-2  responder → initiator  0x04 || KK msg2 (<- e, ee, se, psk)   payload = empty
//! psk = ML-KEM-768 shared secret, ct encapsulated to the responder's static ML-KEM key
//! ```
//! Over BLE the laptop (GATT central) is the initiator.

use snow::HandshakeState;

use super::frame::{self, FrameType};
use super::kem::{self, KEM_ALG_MLKEM768};
use super::payload::SessionInitPayload;
use super::{HybridError, PeerKeys, Rand, StaticIdentity, TransportSession, params, read, write};

/// Noise protocol name.
pub const PATTERN: &str = "Noise_KKpsk2_25519_ChaChaPoly_BLAKE2s";
/// Noise prologue.
pub const PROLOGUE: &[u8] = b"nutus/1/kk";

/// Initiator, between sending session-1 and receiving session-2.
pub struct SessionInitiator {
    hs: HandshakeState,
}

impl std::fmt::Debug for SessionInitiator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionInitiator").finish_non_exhaustive()
    }
}

impl SessionInitiator {
    /// Starts a session with a paired peer; returns the session-1 frame.
    pub fn start(local: &StaticIdentity, peer: &PeerKeys) -> Result<(Self, Vec<u8>), HybridError> {
        Self::start_with(local, peer, Rand::os())
    }

    /// [`Self::start`] with fixed randomness, for test vectors.
    #[cfg(feature = "test-vectors")]
    pub fn start_deterministic(
        local: &StaticIdentity,
        peer: &PeerKeys,
        rand: &super::TestRandomness,
    ) -> Result<(Self, Vec<u8>), HybridError> {
        Self::start_with(local, peer, Rand::fixed(rand))
    }

    fn start_with(
        local: &StaticIdentity,
        peer: &PeerKeys,
        rand: Rand<'_>,
    ) -> Result<(Self, Vec<u8>), HybridError> {
        let (ct, ss) = kem::encapsulate(&peer.kem_public, rand.kem_encaps()?)?;
        let mut hs = rand
            .builder(snow::Builder::new(params(PATTERN)?))
            .local_private_key(local.x25519_private())?
            .remote_public_key(&peer.x25519)?
            .prologue(PROLOGUE)?
            .psk(2, &ss)?
            .build_initiator()?;
        let payload = SessionInitPayload {
            kem_alg: KEM_ALG_MLKEM768,
            kem_ciphertext: ct,
        }
        .encode()?;
        let msg = write(&mut hs, &payload)?;
        Ok((Self { hs }, frame::build(FrameType::Session1, &[&msg])))
    }

    /// Processes session-2.
    pub fn finish(mut self, session2: &[u8]) -> Result<TransportSession, HybridError> {
        let msg = frame::expect(session2, FrameType::Session2)?;
        let payload = read(&mut self.hs, msg)?;
        if !payload.is_empty() {
            return Err(HybridError::frame("session-2 payload must be empty"));
        }
        TransportSession::from_handshake(self.hs)
    }
}

/// Responder: answers session-1 with session-2.
#[derive(Debug)]
pub struct SessionResponder;

impl SessionResponder {
    /// Accepts session-1 from `peer`; returns session-2 and the session.
    pub fn accept(
        local: &StaticIdentity,
        peer: &PeerKeys,
        session1: &[u8],
    ) -> Result<(Vec<u8>, TransportSession), HybridError> {
        Self::accept_with(local, peer, session1, Rand::os())
    }

    /// [`Self::accept`] with a fixed ephemeral key, for test vectors.
    #[cfg(feature = "test-vectors")]
    pub fn accept_deterministic(
        local: &StaticIdentity,
        peer: &PeerKeys,
        session1: &[u8],
        rand: &super::TestRandomness,
    ) -> Result<(Vec<u8>, TransportSession), HybridError> {
        Self::accept_with(local, peer, session1, Rand::fixed(rand))
    }

    fn accept_with(
        local: &StaticIdentity,
        peer: &PeerKeys,
        session1: &[u8],
        rand: Rand<'_>,
    ) -> Result<(Vec<u8>, TransportSession), HybridError> {
        let msg = frame::expect(session1, FrameType::Session1)?;
        let mut hs = rand
            .builder(snow::Builder::new(params(PATTERN)?))
            .local_private_key(local.x25519_private())?
            .remote_public_key(&peer.x25519)?
            .prologue(PROLOGUE)?
            .build_responder()?;
        let payload = SessionInitPayload::decode(&read(&mut hs, msg)?)?;
        if payload.kem_alg != KEM_ALG_MLKEM768 {
            return Err(HybridError::UnsupportedKem {
                alg: payload.kem_alg,
            });
        }
        let ss = local.kem().decapsulate(&payload.kem_ciphertext)?;
        hs.set_psk(2, ss.as_ref())?;
        let msg2 = write(&mut hs, &[])?;
        Ok((
            frame::build(FrameType::Session2, &[&msg2]),
            TransportSession::from_handshake(hs)?,
        ))
    }
}
