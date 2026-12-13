// SPDX-License-Identifier: GPL-3.0-or-later
//! UniFFI bindings of nutus-core for the Android app.
//!
//! The phone's roles are exposed: pairing initiator, session responder, and
//! both ends of one-way messages. With the `test-vectors` feature (debug and
//! test builds only) deterministic constructors and the vector runner are
//! exported too.

use std::sync::{Arc, Mutex};

use nutus_core::hybrid::payload::PairingQr;
use nutus_core::hybrid::{self, PeerKeys, StaticIdentity, TransportSession, oneway, pair, session};
use nutus_core::msg::{self, Envelope};

uniffi::setup_scaffolding!("nutus");

/// Errors surfaced to Kotlin.
#[derive(Debug, thiserror::Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum NutusError {
    #[error("codec: {0}")]
    Codec(String),
    #[error("handshake: {0}")]
    Handshake(String),
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    #[error("state: {0}")]
    State(String),
    #[error("vector: {0}")]
    Vector(String),
}

impl From<msg::CodecError> for NutusError {
    fn from(e: msg::CodecError) -> Self {
        Self::Codec(e.to_string())
    }
}

impl From<hybrid::HybridError> for NutusError {
    fn from(e: hybrid::HybridError) -> Self {
        Self::Handshake(e.to_string())
    }
}

fn array<const N: usize>(what: &str, v: &[u8]) -> Result<[u8; N], NutusError> {
    v.try_into()
        .map_err(|_| NutusError::InvalidArgument(format!("{what} must be {N} bytes")))
}

/// Version of the Rust core.
#[uniffi::export]
pub fn core_version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}

/// Encodes an envelope to deterministic CBOR.
#[uniffi::export]
pub fn encode_envelope(envelope: Envelope) -> Result<Vec<u8>, NutusError> {
    Ok(msg::encode_envelope(&envelope)?)
}

/// Decodes an envelope.
#[uniffi::export]
pub fn decode_envelope(bytes: Vec<u8>) -> Result<Envelope, NutusError> {
    Ok(msg::decode_envelope(&bytes)?)
}

/// Decodes a scanned pairing QR payload.
#[uniffi::export]
pub fn decode_pairing_qr(bytes: Vec<u8>) -> Result<PairingQr, NutusError> {
    Ok(PairingQr::decode(&bytes)?)
}

/// A peer's pinned public keys.
#[derive(Clone, Debug, uniffi::Record)]
pub struct Peer {
    pub x25519: Vec<u8>,
    pub kem_public: Vec<u8>,
}

impl Peer {
    fn to_core(&self) -> Result<PeerKeys, NutusError> {
        Ok(PeerKeys {
            x25519: array("peer x25519", &self.x25519)?,
            kem_public: self.kem_public.clone(),
        })
    }
    fn from_core(p: &PeerKeys) -> Self {
        Self {
            x25519: p.x25519.to_vec(),
            kem_public: p.kem_public.clone(),
        }
    }
}

/// This device's static keys. The app stores the two secrets encrypted
/// under a Keystore AES-256-GCM key.
#[derive(Debug, uniffi::Object)]
pub struct Identity(StaticIdentity);

#[uniffi::export]
impl Identity {
    #[uniffi::constructor]
    pub fn from_secrets(
        x25519_private: Vec<u8>,
        kem_seed: Vec<u8>,
    ) -> Result<Arc<Self>, NutusError> {
        let sk = array("x25519_private", &x25519_private)?;
        let seed = array("kem_seed", &kem_seed)?;
        Ok(Arc::new(Self(StaticIdentity::from_secrets(&sk, &seed)?)))
    }

    #[uniffi::constructor]
    pub fn generate() -> Result<Arc<Self>, NutusError> {
        Ok(Arc::new(Self(StaticIdentity::generate()?)))
    }

    pub fn x25519_public(&self) -> Vec<u8> {
        self.0.x25519_public().to_vec()
    }
    pub fn kem_public(&self) -> Vec<u8> {
        self.0.kem().public_key().to_vec()
    }
    pub fn x25519_private(&self) -> Vec<u8> {
        self.0.x25519_private().to_vec()
    }
    pub fn kem_seed(&self) -> Vec<u8> {
        self.0.kem().seed().to_vec()
    }
    pub fn peer(&self) -> Peer {
        Peer::from_core(&self.0.peer_keys())
    }
}

/// An established Noise session.
#[derive(Debug, uniffi::Object)]
pub struct Session(Mutex<TransportSession>);

impl Session {
    fn wrap(s: TransportSession) -> Arc<Self> {
        Arc::new(Self(Mutex::new(s)))
    }
    fn lock(&self) -> Result<std::sync::MutexGuard<'_, TransportSession>, NutusError> {
        self.0
            .lock()
            .map_err(|_| NutusError::State("session lock poisoned".into()))
    }
}

#[uniffi::export]
impl Session {
    pub fn encrypt(&self, payload: Vec<u8>) -> Result<Vec<u8>, NutusError> {
        Ok(self.lock()?.encrypt(&payload)?)
    }
    pub fn decrypt(&self, frame: Vec<u8>) -> Result<Vec<u8>, NutusError> {
        Ok(self.lock()?.decrypt(&frame)?.to_vec())
    }
    pub fn handshake_hash(&self) -> Result<Vec<u8>, NutusError> {
        Ok(self.lock()?.handshake_hash().to_vec())
    }
}

/// Phone side of pairing.
#[derive(Debug, uniffi::Object)]
pub struct PairingInitiator {
    state: Mutex<Option<pair::PairInitiator>>,
    first_frame: Vec<u8>,
}

/// Result of a completed pairing.
#[derive(uniffi::Record)]
pub struct PairingResult {
    pub laptop: Peer,
    pub laptop_name: String,
    pub pairing_id: Vec<u8>,
    pub session: Arc<Session>,
}

#[uniffi::export]
impl PairingInitiator {
    /// Starts pairing from a decoded QR code.
    #[uniffi::constructor]
    pub fn start(
        identity: Arc<Identity>,
        qr: PairingQr,
        phone_name: String,
    ) -> Result<Arc<Self>, NutusError> {
        let (s, f) = pair::PairInitiator::start(&identity.0, &qr, &phone_name)?;
        Ok(Arc::new(Self {
            state: Mutex::new(Some(s)),
            first_frame: f,
        }))
    }

    /// The pair-1 frame to send.
    pub fn first_frame(&self) -> Vec<u8> {
        self.first_frame.clone()
    }

    /// Processes pair-2. Can be called once.
    pub fn finish(&self, frame: Vec<u8>) -> Result<PairingResult, NutusError> {
        let s = self
            .state
            .lock()
            .map_err(|_| NutusError::State("lock poisoned".into()))?
            .take()
            .ok_or_else(|| NutusError::State("pairing already finished".into()))?;
        let done = s.finish(&frame)?;
        Ok(PairingResult {
            laptop: Peer::from_core(&done.peer),
            laptop_name: done.payload.laptop_name,
            pairing_id: done.payload.pairing_id,
            session: Session::wrap(done.session),
        })
    }
}

/// Reply to a session-1 frame.
#[derive(uniffi::Record)]
pub struct SessionAccepted {
    pub frame: Vec<u8>,
    pub session: Arc<Session>,
}

/// Phone side of a BLE session: answers the laptop's session-1.
#[uniffi::export]
pub fn session_accept(
    identity: Arc<Identity>,
    laptop: Peer,
    frame: Vec<u8>,
) -> Result<SessionAccepted, NutusError> {
    let (f, s) = session::SessionResponder::accept(&identity.0, &laptop.to_core()?, &frame)?;
    Ok(SessionAccepted {
        frame: f,
        session: Session::wrap(s),
    })
}

/// Encrypts a one-way (ntfy) message to `receiver`.
#[uniffi::export]
pub fn oneway_seal(
    identity: Arc<Identity>,
    receiver: Peer,
    payload: Vec<u8>,
) -> Result<Vec<u8>, NutusError> {
    Ok(oneway::seal(&identity.0, &receiver.to_core()?, &payload)?)
}

/// Decrypts a one-way message from the sender with pinned key `sender_x25519`.
#[uniffi::export]
pub fn oneway_open(
    identity: Arc<Identity>,
    sender_x25519: Vec<u8>,
    frame: Vec<u8>,
) -> Result<Vec<u8>, NutusError> {
    let sender = array("sender_x25519", &sender_x25519)?;
    Ok(oneway::open(&identity.0, &sender, &frame)?.to_vec())
}

#[cfg(feature = "test-vectors")]
mod test_vectors {
    //! Deterministic variants and the vector runner. Not in release builds.

    use super::*;
    use nutus_core::hybrid::TestRandomness;

    fn rand(ephemeral: &[u8], kem: Option<Vec<u8>>) -> Result<TestRandomness, NutusError> {
        Ok(TestRandomness {
            ephemeral: array("ephemeral", ephemeral)?,
            kem_encaps: kem.map(|k| array("kem_encaps", &k)).transpose()?,
        })
    }

    /// [`PairingInitiator::start`] with a fixed ephemeral key.
    #[uniffi::export]
    pub fn pairing_initiator_deterministic(
        identity: Arc<Identity>,
        qr: PairingQr,
        phone_name: String,
        ephemeral: Vec<u8>,
    ) -> Result<Arc<PairingInitiator>, NutusError> {
        let r = rand(&ephemeral, None)?;
        let (s, f) = pair::PairInitiator::start_deterministic(&identity.0, &qr, &phone_name, &r)?;
        Ok(Arc::new(PairingInitiator {
            state: Mutex::new(Some(s)),
            first_frame: f,
        }))
    }

    /// [`session_accept`] with a fixed ephemeral key.
    #[uniffi::export]
    pub fn session_accept_deterministic(
        identity: Arc<Identity>,
        laptop: Peer,
        frame: Vec<u8>,
        ephemeral: Vec<u8>,
    ) -> Result<SessionAccepted, NutusError> {
        let r = rand(&ephemeral, None)?;
        let (f, s) = session::SessionResponder::accept_deterministic(
            &identity.0,
            &laptop.to_core()?,
            &frame,
            &r,
        )?;
        Ok(SessionAccepted {
            frame: f,
            session: Session::wrap(s),
        })
    }

    /// [`oneway_seal`] with fixed ephemeral key and ML-KEM randomness.
    #[uniffi::export]
    pub fn oneway_seal_deterministic(
        identity: Arc<Identity>,
        receiver: Peer,
        payload: Vec<u8>,
        ephemeral: Vec<u8>,
        kem_encaps: Vec<u8>,
    ) -> Result<Vec<u8>, NutusError> {
        let r = rand(&ephemeral, Some(kem_encaps))?;
        Ok(oneway::seal_deterministic(
            &identity.0,
            &receiver.to_core()?,
            &payload,
            &r,
        )?)
    }

    /// Decodes a pair-1 payload (laptop side), to read vector inputs.
    #[uniffi::export]
    pub fn decode_pair_init(
        bytes: Vec<u8>,
    ) -> Result<nutus_core::hybrid::payload::PairInitPayload, NutusError> {
        Ok(nutus_core::hybrid::payload::PairInitPayload::decode(
            &bytes,
        )?)
    }

    /// Runs one vector file (both roles, in Rust); returns the vector count.
    #[uniffi::export]
    pub fn run_vector_file(name: String, json: String) -> Result<u32, NutusError> {
        let n = nutus_core::vectors::check_file(&name, &json)
            .map_err(|e| NutusError::Vector(e.to_string()))?;
        u32::try_from(n).map_err(|_| NutusError::Vector("too many vectors".into()))
    }

    /// The canonical JSON form used in `cbor.json`, for comparing in Kotlin.
    #[uniffi::export]
    pub fn envelope_to_json(envelope: Envelope) -> Result<String, NutusError> {
        serde_json::to_string(&envelope).map_err(|e| NutusError::Vector(e.to_string()))
    }
}
