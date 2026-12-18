// SPDX-License-Identifier: GPL-3.0-or-later
//! Pairing: `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`, phone as initiator.
//!
//! ```text
//! pair-1  phone → laptop   0x01 || IK msg1 (-> e, es, s, ss)   payload = pair-init
//! pair-2  laptop → phone   0x02 || ct || IK msg2 (<- e, ee, se, psk)   payload = pair-resp
//! psk = HKDF-SHA256(salt = pairing_secret, ikm = ML-KEM ss, info = "nutus/1/pair-psk")
//! ```
//! The laptop encapsulates to the phone's ML-KEM key from pair-init; the
//! phone checks the laptop's ML-KEM key in pair-resp against the QR hash.

use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use snow::HandshakeState;
use zeroize::Zeroizing;

use super::frame::{self, FrameType};
use super::kem::{self, KEM_ALG_MLKEM768};
use super::payload::{PAIRING_SECRET_LEN, PairInitPayload, PairRespPayload, PairingQr};
use super::{
    HybridError, PeerKeys, Rand, StaticIdentity, TransportSession, X25519_LEN, read, write,
};

/// Noise protocol name.
pub const PATTERN: &str = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
/// Noise prologue.
pub const PROLOGUE: &[u8] = b"nutus/1/pair";
/// HKDF info for the pairing PSK.
pub const PSK_INFO: &[u8] = b"nutus/1/pair-psk";
/// HKDF info for the pairing comparison code.
pub const CODE_INFO: &[u8] = b"nutus/1/pair-code";

/// The 6-digit code the phone shows and the user types on the laptop.
///
/// Anyone who saw the QR code can complete the handshake (the pairing
/// secret is all it takes), so the QR proves nothing about which device
/// answered. The code comes from the handshake hash, which covers both
/// static keys, both ephemerals and the PSK: a device other than the user's
/// phone ends with a different hash, and its code appears only on its own
/// screen. `HKDF-SHA256(salt = none, ikm = h, info = "nutus/1/pair-code")`,
/// first 4 bytes big-endian, modulo 10^6, zero-padded.
#[must_use]
pub fn pairing_code(handshake_hash: &[u8]) -> String {
    let mut okm = [0u8; 4];
    // A 4-byte output never exceeds HKDF-SHA256's limit.
    let _ = Hkdf::<Sha256>::new(None, handshake_hash).expand(CODE_INFO, &mut okm);
    format!("{:06}", u32::from_be_bytes(okm) % 1_000_000)
}

/// Derives the pairing PSK from the QR secret and the ML-KEM shared secret.
#[must_use]
pub fn derive_psk(pairing_secret: &[u8], kem_ss: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut okm = Zeroizing::new([0u8; 32]);
    // A 32-byte output never exceeds HKDF-SHA256's limit.
    let _ = Hkdf::<Sha256>::new(Some(pairing_secret), kem_ss).expand(PSK_INFO, okm.as_mut());
    okm
}

/// SHA-256 of an ML-KEM public key, as carried in the QR code.
#[must_use]
pub fn kem_key_hash(pk: &[u8]) -> Vec<u8> {
    Sha256::digest(pk).to_vec()
}

/// Builds the QR content for a laptop identity.
#[must_use]
pub fn make_qr(
    laptop: &StaticIdentity,
    pairing_secret: &[u8; PAIRING_SECRET_LEN],
    laptop_name: &str,
    ntfy_url: &str,
) -> PairingQr {
    PairingQr {
        v: super::payload::PAIRING_QR_VERSION,
        laptop_x25519: laptop.x25519_public().to_vec(),
        laptop_kem_sha256: kem_key_hash(laptop.kem().public_key()),
        pairing_secret: pairing_secret.as_slice().into(),
        laptop_name: laptop_name.to_owned(),
        ntfy_url: ntfy_url.to_owned(),
    }
}

/// Phone side, between sending pair-1 and receiving pair-2.
pub struct PairInitiator {
    hs: HandshakeState,
    phone: StaticIdentity,
    qr: PairingQr,
}

impl std::fmt::Debug for PairInitiator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairInitiator")
            .field("qr", &self.qr)
            .finish_non_exhaustive()
    }
}

/// What the phone learns when pairing completes.
#[derive(Debug)]
pub struct PairedLaptop {
    pub peer: PeerKeys,
    pub payload: PairRespPayload,
    pub session: TransportSession,
}

impl PairInitiator {
    /// Starts pairing from a scanned QR code; returns the pair-1 frame.
    pub fn start(
        phone: &StaticIdentity,
        qr: &PairingQr,
        phone_name: &str,
    ) -> Result<(Self, Vec<u8>), HybridError> {
        Self::start_with(phone, qr, phone_name, Rand::os())
    }

    /// [`Self::start`] with fixed randomness, for test vectors.
    #[cfg(feature = "test-vectors")]
    pub fn start_deterministic(
        phone: &StaticIdentity,
        qr: &PairingQr,
        phone_name: &str,
        rand: &super::TestRandomness,
    ) -> Result<(Self, Vec<u8>), HybridError> {
        Self::start_with(phone, qr, phone_name, Rand::fixed(rand))
    }

    fn start_with(
        phone: &StaticIdentity,
        qr: &PairingQr,
        phone_name: &str,
        rand: Rand<'_>,
    ) -> Result<(Self, Vec<u8>), HybridError> {
        let mut hs = phone
            .builder(PATTERN, rand)?
            .remote_public_key(&qr.laptop_x25519)?
            .prologue(PROLOGUE)?
            .build_initiator()?;
        let payload = PairInitPayload {
            kem_alg: KEM_ALG_MLKEM768,
            phone_kem_public: phone.kem().public_key().to_vec(),
            phone_name: phone_name.to_owned(),
        }
        .encode()?;
        let msg = write(&mut hs, &payload)?;
        let frame = frame::build(FrameType::Pair1, &[&msg]);
        Ok((
            Self {
                hs,
                phone: phone.clone(),
                qr: qr.clone(),
            },
            frame,
        ))
    }

    /// Processes pair-2 and completes pairing.
    pub fn finish(mut self, pair2: &[u8]) -> Result<PairedLaptop, HybridError> {
        let body = frame::expect(pair2, FrameType::Pair2)?;
        let (ct, msg) = frame::split_ct(body)?;
        let ss = self.phone.kem().decapsulate(ct)?;
        let psk = derive_psk(&self.qr.pairing_secret, ss.as_ref());
        self.hs.set_psk(2, psk.as_ref())?;
        let payload = PairRespPayload::decode(&Zeroizing::new(read(&mut self.hs, msg)?))?;
        kem::validate_public_key(&payload.laptop_kem_public)?;
        if kem_key_hash(&payload.laptop_kem_public) != self.qr.laptop_kem_sha256 {
            return Err(HybridError::KemKeyMismatch);
        }
        let x25519: [u8; X25519_LEN] =
            self.qr
                .laptop_x25519
                .as_slice()
                .try_into()
                .map_err(|_| HybridError::BadKey {
                    reason: "QR X25519 length".into(),
                })?;
        let peer = PeerKeys {
            x25519,
            kem_public: payload.laptop_kem_public.clone(),
        };
        Ok(PairedLaptop {
            peer,
            payload,
            session: TransportSession::from_handshake(self.hs)?,
        })
    }
}

/// Laptop side: receives pair-1, answers with pair-2.
pub struct PairResponder {
    hs: HandshakeState,
    pairing_secret: Zeroizing<[u8; PAIRING_SECRET_LEN]>,
}

impl std::fmt::Debug for PairResponder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairResponder").finish_non_exhaustive()
    }
}

/// What the laptop learns from pair-1.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingPhone {
    pub peer: PeerKeys,
    pub payload: PairInitPayload,
}

impl PairResponder {
    /// Prepares to receive pair-1 for the QR code shown with `pairing_secret`.
    pub fn new(
        laptop: &StaticIdentity,
        pairing_secret: &[u8; PAIRING_SECRET_LEN],
    ) -> Result<Self, HybridError> {
        Self::new_with(laptop, pairing_secret, Rand::os())
    }

    /// [`Self::new`] with fixed randomness, for test vectors.
    #[cfg(feature = "test-vectors")]
    pub fn new_deterministic(
        laptop: &StaticIdentity,
        pairing_secret: &[u8; PAIRING_SECRET_LEN],
        rand: &super::TestRandomness,
    ) -> Result<Self, HybridError> {
        Self::new_with(laptop, pairing_secret, Rand::fixed(rand))
    }

    fn new_with(
        laptop: &StaticIdentity,
        pairing_secret: &[u8; PAIRING_SECRET_LEN],
        rand: Rand<'_>,
    ) -> Result<Self, HybridError> {
        let hs = laptop
            .builder(PATTERN, rand)?
            .prologue(PROLOGUE)?
            .build_responder()?;
        Ok(Self {
            hs,
            pairing_secret: Zeroizing::new(*pairing_secret),
        })
    }

    /// Reads pair-1. The caller shows the phone name and asks for confirmation.
    pub fn read_init(&mut self, pair1: &[u8]) -> Result<PairingPhone, HybridError> {
        let msg = frame::expect(pair1, FrameType::Pair1)?;
        let payload = PairInitPayload::decode(&read(&mut self.hs, msg)?)?;
        if payload.kem_alg != KEM_ALG_MLKEM768 {
            return Err(HybridError::UnsupportedKem {
                alg: payload.kem_alg,
            });
        }
        kem::validate_public_key(&payload.phone_kem_public)?;
        let x25519: [u8; X25519_LEN] = self
            .hs
            .get_remote_static()
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| HybridError::BadKey {
                reason: "no phone static key".into(),
            })?;
        let peer = PeerKeys {
            x25519,
            kem_public: payload.phone_kem_public.clone(),
        };
        Ok(PairingPhone { peer, payload })
    }

    /// Writes pair-2 and completes pairing.
    pub fn finish(
        self,
        phone: &PairingPhone,
        payload: &PairRespPayload,
    ) -> Result<(Vec<u8>, TransportSession), HybridError> {
        self.finish_with(phone, payload, Rand::os())
    }

    /// [`Self::finish`] with fixed ML-KEM encapsulation randomness, for test vectors.
    #[cfg(feature = "test-vectors")]
    pub fn finish_deterministic(
        self,
        phone: &PairingPhone,
        payload: &PairRespPayload,
        kem_encaps: [u8; kem::ENCAPS_RAND_LEN],
    ) -> Result<(Vec<u8>, TransportSession), HybridError> {
        let rand = Rand {
            ephemeral: None,
            kem_encaps: Some(kem_encaps),
        };
        self.finish_with(phone, payload, rand)
    }

    fn finish_with(
        mut self,
        phone: &PairingPhone,
        payload: &PairRespPayload,
        rand: Rand<'_>,
    ) -> Result<(Vec<u8>, TransportSession), HybridError> {
        let (ct, ss) = kem::encapsulate(&phone.peer.kem_public, rand.kem_encaps()?)?;
        let psk = derive_psk(self.pairing_secret.as_ref(), ss.as_ref());
        self.hs.set_psk(2, psk.as_ref())?;
        let msg = write(&mut self.hs, &Zeroizing::new(payload.encode()?))?;
        let frame = frame::build(FrameType::Pair2, &[&ct, &msg]);
        Ok((frame, TransportSession::from_handshake(self.hs)?))
    }
}
