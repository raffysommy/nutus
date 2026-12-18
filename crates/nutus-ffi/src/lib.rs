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
    #[error("BLE link: {0}")]
    Link(String),
    #[error("{0}")]
    Totp(String),
    /// SSH data refused; the text starts with the `ssh.md` error code.
    #[error("{0}")]
    Ssh(String),
    /// An ntfy message refused; the text starts with the `ntfy.md` code.
    #[error("{0}")]
    Ntfy(String),
    #[error("{0}")]
    Import(String),
    #[error("{0}")]
    OpenPgp(String),
    #[error("{0}")]
    Pkcs11(String),
    #[error("{0}")]
    Fido(String),
}

impl From<nutus_core::fido::FidoError> for NutusError {
    fn from(e: nutus_core::fido::FidoError) -> Self {
        Self::Fido(e.to_string())
    }
}

impl From<nutus_core::pkcs11::Pkcs11Error> for NutusError {
    fn from(e: nutus_core::pkcs11::Pkcs11Error) -> Self {
        Self::Pkcs11(e.to_string())
    }
}

impl From<nutus_core::openpgp::OpenPgpError> for NutusError {
    fn from(e: nutus_core::openpgp::OpenPgpError) -> Self {
        Self::OpenPgp(e.to_string())
    }
}

impl From<nutus_core::keyimport::ImportError> for NutusError {
    fn from(e: nutus_core::keyimport::ImportError) -> Self {
        Self::Import(e.to_string())
    }
}

impl From<nutus_core::ntfy::NtfyError> for NutusError {
    fn from(e: nutus_core::ntfy::NtfyError) -> Self {
        Self::Ntfy(format!("{}: {e}", e.code()))
    }
}

impl From<nutus_core::ssh::SshError> for NutusError {
    fn from(e: nutus_core::ssh::SshError) -> Self {
        Self::Ssh(format!("{}: {e}", e.code()))
    }
}

impl From<nutus_core::totp::TotpError> for NutusError {
    fn from(e: nutus_core::totp::TotpError) -> Self {
        Self::Totp(e.to_string())
    }
}

/// Raised by Kotlin's `KeystoreDh`.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum KeystoreError {
    #[error("keystore: {reason}")]
    Failed { reason: String },
}

impl From<uniffi::UnexpectedUniFFICallbackError> for KeystoreError {
    fn from(e: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Failed { reason: e.reason }
    }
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

/// X25519 with a key held outside Rust (the Android Keystore).
#[uniffi::export(with_foreign)]
pub trait KeystoreDh: Send + Sync {
    /// The 32-byte X25519 public key.
    fn public_key(&self) -> Vec<u8>;
    /// X25519(private, `peer`): the 32-byte shared secret.
    fn dh(&self, peer: Vec<u8>) -> Result<Vec<u8>, KeystoreError>;
}

struct KeystoreAdapter {
    inner: Arc<dyn KeystoreDh>,
    public: [u8; hybrid::X25519_LEN],
}

impl hybrid::StaticDh for KeystoreAdapter {
    fn public_key(&self) -> [u8; hybrid::X25519_LEN] {
        self.public
    }
    fn dh(&self, peer: &[u8; hybrid::X25519_LEN]) -> Result<[u8; hybrid::X25519_LEN], String> {
        let out = zeroize::Zeroizing::new(self.inner.dh(peer.to_vec()).map_err(|e| e.to_string())?);
        let shared: [u8; hybrid::X25519_LEN] = out
            .as_slice()
            .try_into()
            .map_err(|_| "Keystore returned a shared secret of the wrong length".to_owned())?;
        if shared.iter().all(|&b| b == 0) {
            return Err("low-order X25519 key".into());
        }
        Ok(shared)
    }
}

/// A fresh 64-byte ML-KEM-768 seed, to be stored wrapped by the Keystore.
#[uniffi::export]
pub fn generate_kem_seed() -> Result<Vec<u8>, NutusError> {
    Ok(hybrid::KemKeyPair::generate()?.seed().to_vec())
}

/// Parses a scanned pairing QR code's text (`NUTUS1:` ‖ base45).
#[uniffi::export]
pub fn parse_pairing_qr_text(text: String) -> Result<PairingQr, NutusError> {
    Ok(PairingQr::from_text(&text)?)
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
    // The plaintext may hold an imported key: wipe it once decoded.
    Ok(msg::decode_envelope(&zeroize::Zeroizing::new(bytes))?)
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

    /// An identity whose X25519 key lives in the Android Keystore: Noise
    /// calls `keystore` for every DH with the static key.
    #[uniffi::constructor]
    pub fn with_keystore(
        keystore: Arc<dyn KeystoreDh>,
        kem_seed: Vec<u8>,
    ) -> Result<Arc<Self>, NutusError> {
        let seed = array("kem_seed", &kem_seed)?;
        let public: [u8; hybrid::X25519_LEN] = array("public key", &keystore.public_key())?;
        let id = StaticIdentity::with_external_dh(
            Arc::new(KeystoreAdapter {
                inner: keystore,
                public,
            }),
            &seed,
        )?;
        Ok(Arc::new(Self(id)))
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
    /// The X25519 private key; absent for a Keystore-backed identity.
    pub fn x25519_private(&self) -> Option<Vec<u8>> {
        self.0.x25519_private().map(|k| k.to_vec())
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

/// The 6-digit pairing code for a handshake hash: the phone shows it, the
/// user types it on the laptop.
#[uniffi::export]
pub fn pairing_code(handshake_hash: Vec<u8>) -> String {
    pair::pairing_code(&handshake_hash)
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
    pub pairing_key: Vec<u8>,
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
            pairing_id: done.payload.pairing_id.clone(),
            pairing_key: done.payload.pairing_key.to_vec(),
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

// ---------------------------------------------------------------------------
// BLE link layer (protocol/ble.md)

impl From<nutus_core::ble::BleError> for NutusError {
    fn from(e: nutus_core::ble::BleError) -> Self {
        Self::Link(e.to_string())
    }
}

/// GATT UUIDs.
#[derive(uniffi::Record)]
pub struct BleUuids {
    pub service: String,
    pub rx: String,
    pub tx: String,
}

#[uniffi::export]
pub fn ble_uuids() -> BleUuids {
    BleUuids {
        service: nutus_core::ble::SERVICE_UUID.into(),
        rx: nutus_core::ble::RX_CHAR_UUID.into(),
        tx: nutus_core::ble::TX_CHAR_UUID.into(),
    }
}

/// Advertising tag for `unix_time`'s period.
#[uniffi::export]
pub fn ble_adv_tag(adv_key: Vec<u8>, unix_time: u64) -> Result<Vec<u8>, NutusError> {
    let period = nutus_core::ble::adv_period(unix_time);
    Ok(nutus_core::ble::adv_tag(&adv_key, period)?.to_vec())
}

/// Advertising tag while pairing with the QR code holding `pairing_secret`.
#[uniffi::export]
pub fn ble_pairing_adv_tag(pairing_secret: Vec<u8>) -> Vec<u8> {
    nutus_core::ble::pairing_adv_tag(&pairing_secret).to_vec()
}

/// Splits outgoing frames into ATT values for one connection.
#[derive(Debug, uniffi::Object)]
pub struct BleFragmenter(Mutex<nutus_core::ble::Fragmenter>);

#[uniffi::export]
impl BleFragmenter {
    #[uniffi::constructor]
    pub fn new(att_mtu: u32) -> Result<Arc<Self>, NutusError> {
        Ok(Arc::new(Self(Mutex::new(
            nutus_core::ble::Fragmenter::new(att_mtu as usize)?,
        ))))
    }

    pub fn set_mtu(&self, att_mtu: u32) -> Result<(), NutusError> {
        Ok(lock(&self.0)?.set_mtu(att_mtu as usize)?)
    }

    pub fn fragment(&self, frame: Vec<u8>) -> Result<Vec<Vec<u8>>, NutusError> {
        Ok(lock(&self.0)?.fragment(&frame)?)
    }

    /// Test vectors only.
    pub fn set_next_seq(&self, seq: u16) -> Result<(), NutusError> {
        lock(&self.0)?.set_next_seq(seq);
        Ok(())
    }
}

/// Reassembles incoming ATT values into frames for one connection. An error
/// is fatal for the connection.
#[derive(Debug, uniffi::Object)]
pub struct BleReassembler(Mutex<nutus_core::ble::Reassembler>);

#[uniffi::export]
impl BleReassembler {
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::new(Self(Mutex::new(nutus_core::ble::Reassembler::new())))
    }

    /// Adds one ATT value; returns the frame when it is complete.
    pub fn push(&self, fragment: Vec<u8>) -> Result<Option<Vec<u8>>, NutusError> {
        Ok(lock(&self.0)?.push(&fragment)?)
    }

    /// Test vectors only.
    pub fn set_next_seq(&self, seq: u16) -> Result<(), NutusError> {
        lock(&self.0)?.set_next_seq(seq);
        Ok(())
    }
}

fn lock<T>(m: &Mutex<T>) -> Result<std::sync::MutexGuard<'_, T>, NutusError> {
    m.lock()
        .map_err(|_| NutusError::State("lock poisoned".into()))
}

#[cfg(feature = "test-vectors")]
mod test_laptop {
    //! The laptop's roles, for JVM and device tests of the phone's protocol
    //! engine. Debug builds only.

    use super::*;
    use nutus_core::hybrid::payload::PairRespPayload;

    #[derive(Debug, Default)]
    struct State {
        responder: Option<pair::PairResponder>,
        initiator: Option<session::SessionInitiator>,
        session: Option<TransportSession>,
        phone: Option<PeerKeys>,
    }

    /// Software X25519, to stand in for the Keystore in tests.
    #[uniffi::export]
    pub fn x25519_dh_for_test(private: Vec<u8>, peer: Vec<u8>) -> Result<Vec<u8>, KeystoreError> {
        let fail = |e: String| KeystoreError::Failed { reason: e };
        let sk = array("private", &private).map_err(|e| fail(e.to_string()))?;
        let pk = array("peer", &peer).map_err(|e| fail(e.to_string()))?;
        Ok(hybrid::x25519_dh(&sk, &pk)
            .map_err(|e| fail(e.to_string()))?
            .to_vec())
    }

    /// A laptop in a test: shows a QR code, answers pairing, starts sessions.
    #[derive(Debug, uniffi::Object)]
    pub struct TestLaptop {
        identity: StaticIdentity,
        secret: [u8; 32],
        state: Mutex<State>,
    }

    #[uniffi::export]
    impl TestLaptop {
        #[uniffi::constructor]
        pub fn new() -> Result<Arc<Self>, NutusError> {
            let mut secret = [0u8; 32];
            secret.copy_from_slice(&generate_kem_seed()?[..32]);
            Ok(Arc::new(Self {
                identity: StaticIdentity::generate()?,
                secret,
                state: Mutex::new(State::default()),
            }))
        }

        pub fn qr_text(&self) -> Result<String, NutusError> {
            Ok(pair::make_qr(
                &self.identity,
                &self.secret,
                "test-laptop",
                "https://ntfy.sh",
            )
            .to_text()?)
        }

        pub fn peer(&self) -> Peer {
            Peer::from_core(&self.identity.peer_keys())
        }

        pub fn pairing_adv_tag(&self) -> Vec<u8> {
            nutus_core::ble::pairing_adv_tag(&self.secret).to_vec()
        }

        /// Answers pair-1 with pair-2; the pairing session becomes current.
        pub fn answer_pair1(&self, frame: Vec<u8>) -> Result<Vec<u8>, NutusError> {
            let mut st = lock(&self.state)?;
            let mut r = pair::PairResponder::new(&self.identity, &self.secret)?;
            let phone = r.read_init(&frame)?;
            let payload = PairRespPayload {
                laptop_kem_public: self.identity.kem().public_key().to_vec(),
                laptop_name: "test-laptop".into(),
                pairing_id: vec![7; msg::ID_LEN],
                pairing_key: vec![8; msg::LINK_KEY_LEN].into(),
            };
            let (f2, s) = r.finish(&phone, &payload)?;
            st.phone = Some(phone.peer);
            st.session = Some(s);
            st.responder = None;
            Ok(f2)
        }

        /// The pairing code the laptop asks its user for.
        pub fn pairing_code(&self) -> Result<String, NutusError> {
            let st = lock(&self.state)?;
            let s = st
                .session
                .as_ref()
                .ok_or_else(|| NutusError::State("no session".into()))?;
            Ok(pair::pairing_code(s.handshake_hash()))
        }

        /// Starts a KK session (or a rekey) with the paired phone: session-1.
        pub fn start_session(&self) -> Result<Vec<u8>, NutusError> {
            let mut st = lock(&self.state)?;
            let phone = st
                .phone
                .clone()
                .ok_or_else(|| NutusError::State("not paired".into()))?;
            let (i, f) = session::SessionInitiator::start(&self.identity, &phone)?;
            st.initiator = Some(i);
            Ok(f)
        }

        /// Completes the session with session-2.
        pub fn finish_session(&self, frame: Vec<u8>) -> Result<(), NutusError> {
            let mut st = lock(&self.state)?;
            let i = st
                .initiator
                .take()
                .ok_or_else(|| NutusError::State("no session started".into()))?;
            st.session = Some(i.finish(&frame)?);
            Ok(())
        }

        pub fn encrypt(&self, envelope: Envelope) -> Result<Vec<u8>, NutusError> {
            let mut st = lock(&self.state)?;
            let s = st
                .session
                .as_mut()
                .ok_or_else(|| NutusError::State("no session".into()))?;
            Ok(s.encrypt(&zeroize::Zeroizing::new(msg::encode_envelope(&envelope)?))?)
        }

        pub fn decrypt(&self, frame: Vec<u8>) -> Result<Envelope, NutusError> {
            let mut st = lock(&self.state)?;
            let s = st
                .session
                .as_mut()
                .ok_or_else(|| NutusError::State("no session".into()))?;
            Ok(msg::decode_envelope(&s.decrypt(&frame)?)?)
        }
    }
}

// ---------------------------------------------------------------------------
// TOTP: the phone computes the HMAC in its Keystore; the rest is here.

/// A parsed `otpauth://totp` URI. The secret goes straight into a Keystore
/// HMAC key; the caller overwrites its copy afterwards.
#[derive(uniffi::Record)]
pub struct OtpauthInfo {
    pub issuer: String,
    pub account: String,
    pub secret: Vec<u8>,
    pub alg: msg::Alg,
    pub digits: u32,
    pub period: u32,
}

impl std::fmt::Debug for OtpauthInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OtpauthInfo")
            .field("issuer", &self.issuer)
            .field("account", &self.account)
            .field("secret", &"[redacted]")
            .finish_non_exhaustive()
    }
}

#[uniffi::export]
pub fn parse_otpauth(uri: String) -> Result<OtpauthInfo, NutusError> {
    let o = nutus_core::totp::parse_otpauth(&uri)?;
    Ok(OtpauthInfo {
        issuer: o.issuer.clone(),
        account: o.account.clone(),
        secret: o.secret.to_vec(),
        alg: o.alg.clone(),
        digits: o.digits,
        period: o.period,
    })
}

/// A base32 secret typed by the user.
#[uniffi::export]
pub fn decode_totp_secret(text: String) -> Result<Vec<u8>, NutusError> {
    Ok(nutus_core::totp::decode_secret(&text)?.to_vec())
}

/// Which counter to sign at `unix_time` and how long its code stays valid.
#[derive(Debug, uniffi::Record)]
pub struct TotpTime {
    pub counter: u64,
    pub valid_for: u32,
}

#[uniffi::export]
pub fn totp_code_time(unix_time: u64, period: u32) -> TotpTime {
    let (counter, valid_for) = nutus_core::totp::code_time(unix_time, period);
    TotpTime { counter, valid_for }
}

/// The HMAC message for a counter.
#[uniffi::export]
pub fn totp_counter_bytes(counter: u64) -> Vec<u8> {
    nutus_core::totp::counter_bytes(counter).to_vec()
}

/// The code from the Keystore's HMAC.
#[uniffi::export]
pub fn totp_truncate(hmac: Vec<u8>, digits: u32) -> Result<String, NutusError> {
    nutus_core::totp::truncate(&hmac, digits)
        .ok_or_else(|| NutusError::InvalidArgument("HMAC or digits".into()))
}

#[uniffi::export]
pub fn normalize_origin(text: String) -> Result<String, NutusError> {
    Ok(nutus_core::totp::normalize_origin(&text)?)
}

#[uniffi::export]
pub fn suggest_totp_origins(issuer: String) -> Vec<String> {
    nutus_core::totp::suggest_origins(&issuer)
}

/// The TOTP approval policy.
#[uniffi::export]
pub fn totp_policy(facts: nutus_core::policy::TotpFacts) -> nutus_core::policy::Decision {
    nutus_core::policy::totp(&facts)
}

/// Defaults the app shows and uses.
#[uniffi::export]
pub fn totp_codes_per_hour() -> u32 {
    nutus_core::policy::TOTP_CODES_PER_HOUR
}

#[uniffi::export]
pub fn unlock_window_secs() -> u64 {
    nutus_core::policy::UNLOCK_WINDOW_SECS
}

// ---------------------------------------------------------------------------
// SSH (protocol/ssh.md)

/// A host verified through its `session-bind` signature.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct SshHost {
    /// Host key, SSH wire format.
    pub key: Vec<u8>,
    /// `SHA256:…`
    pub fingerprint: String,
}

/// What the phone may show about an SSH authentication.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct SshAuthCheck {
    /// Reported by the laptop.
    pub user: String,
    /// Verified destination; `None` when unknown.
    pub destination: Option<SshHost>,
    /// Verified hosts the agent was forwarded through, laptop side first.
    pub hops: Vec<SshHost>,
}

fn host(h: nutus_core::ssh::Host) -> SshHost {
    SshHost {
        key: h.key,
        fingerprint: h.fingerprint,
    }
}

/// Checks an `ssh` sign request for the key with SubjectPublicKeyInfo
/// `spki` (`ssh.md`, "Checks on the phone").
#[uniffi::export]
pub fn ssh_check_auth(
    data: Vec<u8>,
    spki: Vec<u8>,
    flags: u32,
    binds: Vec<msg::SessionBind>,
) -> Result<SshAuthCheck, NutusError> {
    use nutus_core::ssh;
    let key = ssh::key_blob(&ssh::key_from_spki(&spki)?);
    let c = ssh::check_auth(&data, &key, flags, &binds)?;
    Ok(SshAuthCheck {
        user: c.user,
        destination: c.destination.map(host),
        hops: c.hops.into_iter().map(host).collect(),
    })
}

/// The SSH signature for what the Keystore returned (`ssh.md`, "Signature").
#[uniffi::export]
pub fn ssh_signature(alg: msg::Alg, raw: Vec<u8>, flags: u32) -> Result<Vec<u8>, NutusError> {
    Ok(nutus_core::ssh::ssh_signature(&alg, &raw, flags)?)
}

/// `SHA256:` fingerprint of a key given as SubjectPublicKeyInfo.
#[uniffi::export]
pub fn ssh_fingerprint_spki(spki: Vec<u8>) -> Result<String, NutusError> {
    use nutus_core::ssh;
    Ok(ssh::fingerprint(&ssh::key_blob(&ssh::key_from_spki(
        &spki,
    )?)))
}

/// `SHA256:` fingerprint of a key in SSH wire format.
#[uniffi::export]
pub fn ssh_fingerprint(blob: Vec<u8>) -> String {
    nutus_core::ssh::fingerprint(&blob)
}

/// The `authorized_keys` line for a key given as SubjectPublicKeyInfo.
#[uniffi::export]
pub fn ssh_authorized_key(spki: Vec<u8>, comment: String) -> Result<String, NutusError> {
    use nutus_core::ssh;
    Ok(ssh::authorized_key(&ssh::key_from_spki(&spki)?, &comment))
}

/// The SSH approval policy.
#[uniffi::export]
pub fn ssh_policy(facts: nutus_core::policy::SshFacts) -> nutus_core::policy::Decision {
    nutus_core::policy::ssh(&facts)
}

#[uniffi::export]
pub fn signatures_per_10_min() -> u32 {
    nutus_core::policy::SIGNATURES_PER_10_MIN
}

/// What the phone may show about SSHSIG data.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct SshsigCheck {
    /// Verified: the signature is valid only for this namespace.
    pub namespace: String,
    pub hash_alg: String,
}

/// Checks an `sshsig` sign request for the key with SubjectPublicKeyInfo
/// `spki` (`ssh.md`, "SSHSIG"); `namespaces` are those the key allows.
#[uniffi::export]
pub fn ssh_check_sshsig(
    data: Vec<u8>,
    spki: Vec<u8>,
    flags: u32,
    namespaces: Vec<String>,
) -> Result<SshsigCheck, NutusError> {
    use nutus_core::ssh;
    let key = ssh::key_blob(&ssh::key_from_spki(&spki)?);
    let c = ssh::check_sshsig(&data, &key, flags, &namespaces)?;
    Ok(SshsigCheck {
        namespace: c.namespace,
        hash_alg: c.hash_alg,
    })
}

/// The Git signature approval policy.
#[uniffi::export]
pub fn git_policy(facts: nutus_core::policy::GitFacts) -> nutus_core::policy::Decision {
    nutus_core::policy::git(&facts)
}

/// Seconds one Git approval lasts for that laptop and key.
#[uniffi::export]
pub fn git_window_secs() -> u64 {
    nutus_core::policy::GIT_WINDOW_SECS
}

/// The namespace `git-ssh` keys allow by default.
#[uniffi::export]
pub fn sshsig_namespace_git() -> String {
    nutus_core::ssh::NAMESPACE_GIT.to_owned()
}

/// Checks an imported PKCS#8 key: its algorithm and public key (`keyimport`).
#[uniffi::export]
pub fn import_inspect(pkcs8: Vec<u8>) -> Result<nutus_core::keyimport::ImportedKey, NutusError> {
    let pkcs8 = zeroize::Zeroizing::new(pkcs8);
    Ok(nutus_core::keyimport::inspect_pkcs8(&pkcs8)?)
}

/// What the phone signs for an `openpgp-v4` request: parses the v4 hashed
/// part, finishes the hash from the laptop's state and returns the input for
/// the Keystore with the signature type. Refuses a hash, algorithm or
/// layout that does not fit the key.
#[uniffi::export]
pub fn openpgp_v4_sign_input(
    alg: msg::Alg,
    hash: String,
    hashed_part: Vec<u8>,
    state: msg::HashState,
) -> Result<nutus_core::openpgp::V4SignInput, NutusError> {
    Ok(nutus_core::openpgp::v4_sign_input(
        alg,
        &hash,
        &hashed_part,
        &state,
    )?)
}

/// A short name for an OpenPGP signature type ("subkey binding").
#[uniffi::export]
pub fn openpgp_signature_type_name(sig_type: u8) -> String {
    nutus_core::openpgp::signature_type_name(sig_type)
}

/// What the Keystore signs for a `pkcs11` key: the digest (ECDSA P-256),
/// or DigestInfo and digest (RSA); refuses other hashes and algorithms.
#[uniffi::export]
pub fn pkcs11_sign_input(
    alg: msg::Alg,
    hash: String,
    digest: Vec<u8>,
) -> Result<Vec<u8>, NutusError> {
    Ok(nutus_core::pkcs11::sign_input(&alg, &hash, &digest)?)
}

/// The PKCS#8 to hand the Keystore (Ed25519 as RFC 8410 v1).
#[uniffi::export]
pub fn import_canonical_pkcs8(pkcs8: Vec<u8>) -> Result<Vec<u8>, NutusError> {
    let pkcs8 = zeroize::Zeroizing::new(pkcs8);
    Ok(nutus_core::keyimport::canonical_pkcs8(&pkcs8)?.to_vec())
}

/// The self-signed certificate the Keystore stores with an imported key.
#[uniffi::export]
pub fn import_certificate(pkcs8: Vec<u8>) -> Result<Vec<u8>, NutusError> {
    let pkcs8 = zeroize::Zeroizing::new(pkcs8);
    Ok(nutus_core::keyimport::certificate(&pkcs8)?)
}

/// Signs with a wrapped Ed25519 key (PKCS#8), zeroizing the key afterwards.
#[uniffi::export]
pub fn import_ed25519_sign(pkcs8: Vec<u8>, message: Vec<u8>) -> Result<Vec<u8>, NutusError> {
    let pkcs8 = zeroize::Zeroizing::new(pkcs8);
    Ok(nutus_core::keyimport::ed25519_sign(&pkcs8, &message)?)
}

/// The pairing's `resp` topic on its ntfy server (`ntfy.md`).
#[uniffi::export]
pub fn ntfy_resp_topic(pairing_key: Vec<u8>) -> Result<String, NutusError> {
    Ok(nutus_core::ntfy::resp_topic(&pairing_key)?)
}

/// The pairing's `req` topic on its ntfy server (`ntfy.md`).
#[uniffi::export]
pub fn ntfy_req_topic(pairing_key: Vec<u8>) -> Result<String, NutusError> {
    Ok(nutus_core::ntfy::req_topic(&pairing_key)?)
}

/// The frame or attachment in one line of ntfy's JSON stream from `server`.
#[uniffi::export]
pub fn ntfy_parse_line(line: String, server: String) -> Option<nutus_core::ntfy::NtfyItem> {
    nutus_core::ntfy::parse_line(&line, &server)
}

/// An attachment body as a frame, if it is one.
#[uniffi::export]
pub fn ntfy_decode_body(body: Vec<u8>) -> Option<Vec<u8>> {
    nutus_core::ntfy::decode_body(&body)
}

/// Largest body or attachment read from ntfy, in bytes.
#[uniffi::export]
pub fn ntfy_max_body_len() -> u64 {
    nutus_core::ntfy::MAX_BODY_LEN as u64
}

/// How far back the phone reads the `req` topic: the freshness window.
#[uniffi::export]
pub fn ntfy_fresh_secs() -> u64 {
    nutus_core::ntfy::FRESH_SECS
}

/// Whether the laptop may post requests to `url` (`ntfy.md`).
#[uniffi::export]
pub fn ntfy_check_endpoint(url: String) -> Result<(), NutusError> {
    Ok(nutus_core::ntfy::check_endpoint(&url)?)
}

/// Seconds an ntfy request may wait for its answer.
#[uniffi::export]
pub fn ntfy_request_limit_secs() -> u64 {
    nutus_core::ntfy::REQUEST_LIMIT_SECS
}

/// The phone's memory of ntfy request ids: accepts each request once, and
/// only while fresh (`ntfy.md`, "Checks"). Shared by all pairings: ids are
/// random, so one cache serves them all.
#[derive(uniffi::Object, Default)]
pub struct NtfyReplayCache(std::sync::Mutex<nutus_core::ntfy::ReplayCache>);

#[uniffi::export]
impl NtfyReplayCache {
    #[uniffi::constructor]
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Accepts the request with `id` and `ts` at the phone's time `now`,
    /// or refuses it as stale or replayed.
    pub fn check(&self, id: Vec<u8>, ts: u64, now: u64) -> Result<(), NutusError> {
        let mut c = self
            .0
            .lock()
            .map_err(|_| NutusError::State("replay cache poisoned".into()))?;
        Ok(c.check(&id, ts, now)?)
    }

    /// The ids still remembered at `now`, to save across restarts.
    pub fn entries(&self, now: u64) -> Result<Vec<SeenRequest>, NutusError> {
        let mut c = self
            .0
            .lock()
            .map_err(|_| NutusError::State("replay cache poisoned".into()))?;
        Ok(c.entries(now)
            .into_iter()
            .map(|(id, expiry)| SeenRequest { id, expiry })
            .collect())
    }

    /// Loads a saved id back after a restart.
    pub fn remember(&self, id: Vec<u8>, expiry: u64) -> Result<(), NutusError> {
        let mut c = self
            .0
            .lock()
            .map_err(|_| NutusError::State("replay cache poisoned".into()))?;
        c.remember(&id, expiry);
        Ok(())
    }
}

/// A request id the replay cache remembers until `expiry` (unix time).
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct SeenRequest {
    pub id: Vec<u8>,
    pub expiry: u64,
}

// ---------------------------------------------------------------------------
// FIDO2 authenticator (CTAP2 relayed from the laptop's virtual security key)

/// Parses a relayed CTAP2 request.
#[uniffi::export]
pub fn fido_parse(request: Vec<u8>) -> nutus_core::fido::FidoCommand {
    nutus_core::fido::parse(&request)
}

/// The authenticatorGetInfo response (status byte included).
#[uniffi::export]
pub fn fido_get_info() -> Vec<u8> {
    nutus_core::fido::get_info()
}

/// Authenticator data of a new credential; it signs this followed by the
/// client data hash for the self attestation.
#[uniffi::export]
pub fn fido_make_credential_auth_data(
    rp_id: String,
    credential_id: Vec<u8>,
    spki: Vec<u8>,
    uv: bool,
    hmac_secret: bool,
    cred_protect: Option<u8>,
) -> Result<Vec<u8>, NutusError> {
    Ok(nutus_core::fido::make_credential_auth_data(
        &rp_id,
        &credential_id,
        &spki,
        uv,
        hmac_secret,
        cred_protect,
    )?)
}

/// The makeCredential response, `packed` self attestation.
#[uniffi::export]
pub fn fido_make_credential_response(auth_data: Vec<u8>, signature: Vec<u8>) -> Vec<u8> {
    nutus_core::fido::make_credential_response(&auth_data, &signature)
}

/// Authenticator data of an assertion; the credential signs it followed by
/// the client data hash.
#[uniffi::export]
pub fn fido_assertion_auth_data(
    rp_id: String,
    up: bool,
    uv: bool,
    extensions: Option<Vec<u8>>,
) -> Vec<u8> {
    nutus_core::fido::assertion_auth_data(&rp_id, up, uv, extensions)
}

/// The getAssertion / getNextAssertion response (status byte included).
#[uniffi::export]
pub fn fido_assertion_response(
    credential_id: Vec<u8>,
    auth_data: Vec<u8>,
    signature: Vec<u8>,
    user: Option<nutus_core::fido::FidoUser>,
    number_of_credentials: Option<u32>,
) -> Vec<u8> {
    nutus_core::fido::assertion_response(
        &credential_id,
        &auth_data,
        &signature,
        user,
        number_of_credentials,
    )
}

/// The hmac-secret key agreement key; its secret stays in Rust.
#[derive(Debug, uniffi::Object)]
pub struct FidoKeyAgreement(nutus_core::fido::KeyAgreement);

#[uniffi::export]
impl FidoKeyAgreement {
    #[uniffi::constructor]
    pub fn new() -> Result<Arc<Self>, NutusError> {
        Ok(Arc::new(Self(nutus_core::fido::KeyAgreement::new()?)))
    }

    /// The clientPIN getKeyAgreement response (status byte included).
    pub fn client_pin_response(&self) -> Vec<u8> {
        self.0.client_pin_response()
    }

    /// The salts (one or two of 32 bytes), after checking saltAuth.
    pub fn salts(
        &self,
        input: nutus_core::fido::HmacSecretInput,
    ) -> Result<Vec<Vec<u8>>, NutusError> {
        Ok(self.0.salts(&input)?.iter().map(|s| s.to_vec()).collect())
    }

    /// The encrypted hmac-secret extension map for the HMAC outputs.
    pub fn hmac_secret_extension(
        &self,
        input: nutus_core::fido::HmacSecretInput,
        outputs: Vec<Vec<u8>>,
    ) -> Result<Vec<u8>, NutusError> {
        Ok(self.0.hmac_secret_extension(&input, &outputs)?)
    }
}
