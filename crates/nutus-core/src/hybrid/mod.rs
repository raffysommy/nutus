// SPDX-License-Identifier: GPL-3.0-or-later
//! Hybrid handshakes: Noise (X25519, ChaChaPoly, BLAKE2s) with an ML-KEM-768
//! shared secret mixed in as the PSK. See `protocol/noise.md`.
//!
//! | Use     | Pattern                                  | KEM encapsulates to          |
//! |---------|------------------------------------------|------------------------------|
//! | pairing | `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`  | phone's ML-KEM key (msg 1)   |
//! | BLE     | `Noise_KKpsk2_25519_ChaChaPoly_BLAKE2s`  | responder's static ML-KEM key|
//! | ntfy    | `Noise_Kpsk0_25519_ChaChaPoly_BLAKE2s`   | receiver's static ML-KEM key |

pub mod frame;
pub mod kem;
pub mod oneway;
pub mod pair;
pub mod payload;
pub mod session;

use std::sync::Arc;

use snow::{HandshakeState, TransportState};
use zeroize::Zeroizing;

pub use frame::FrameType;
pub use kem::KemKeyPair;

use crate::msg::CodecError;

/// X25519 key length.
pub const X25519_LEN: usize = 32;
/// Largest Noise message.
pub(crate) const NOISE_MAX: usize = 65_535;

/// Errors from handshakes and transport sessions.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Error))]
pub enum HybridError {
    #[error("noise: {reason}")]
    Noise { reason: String },
    #[error("bad frame: {reason}")]
    Frame { reason: String },
    #[error("invalid ML-KEM public key")]
    BadKemPublicKey,
    #[error("unsupported KEM algorithm {alg}")]
    UnsupportedKem { alg: u64 },
    #[error("laptop ML-KEM key does not match the hash in the pairing QR code")]
    KemKeyMismatch,
    #[error("invalid key: {reason}")]
    BadKey { reason: String },
    #[error("OS random source failed")]
    Random,
    #[error(transparent)]
    Codec(#[from] CodecError),
}

impl HybridError {
    pub(crate) fn frame(reason: &str) -> Self {
        Self::Frame {
            reason: reason.to_owned(),
        }
    }
}

impl From<snow::Error> for HybridError {
    fn from(e: snow::Error) -> Self {
        Self::Noise {
            reason: e.to_string(),
        }
    }
}

/// A static X25519 key held outside this process (the Android Keystore):
/// only its public key and the DH operation are available.
pub trait StaticDh: Send + Sync {
    /// The X25519 public key.
    fn public_key(&self) -> [u8; X25519_LEN];
    /// X25519(private, `peer`). Errors are reported as a message.
    fn dh(&self, peer: &[u8; X25519_LEN]) -> Result<[u8; X25519_LEN], String>;
}

#[derive(Clone)]
enum StaticSecret {
    Software(Zeroizing<[u8; X25519_LEN]>),
    /// `marker` is passed to snow as the "private key" so that our resolver
    /// recognises the static key and routes its DH to `dh`. It is random per
    /// identity object and is not a secret.
    External {
        dh: Arc<dyn StaticDh>,
        marker: [u8; X25519_LEN],
    },
}

/// This device's long-term keys: X25519 for Noise, ML-KEM-768 for the hybrid PSK.
#[derive(Clone)]
pub struct StaticIdentity {
    x25519: StaticSecret,
    x25519_public: [u8; X25519_LEN],
    kem: KemKeyPair,
}

impl std::fmt::Debug for StaticIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StaticIdentity")
            .field("x25519_public", &hex::encode(self.x25519_public))
            .field(
                "external",
                &matches!(self.x25519, StaticSecret::External { .. }),
            )
            .finish_non_exhaustive()
    }
}

impl StaticIdentity {
    /// Rebuilds an identity from stored secrets.
    pub fn from_secrets(
        x25519_private: &[u8; X25519_LEN],
        kem_seed: &[u8; kem::SEED_LEN],
    ) -> Result<Self, HybridError> {
        Ok(Self {
            x25519_public: x25519_public_key(x25519_private)?,
            x25519: StaticSecret::Software(Zeroizing::new(*x25519_private)),
            kem: KemKeyPair::from_seed(kem_seed),
        })
    }

    /// An identity whose X25519 key lives outside this process.
    pub fn with_external_dh(
        dh: Arc<dyn StaticDh>,
        kem_seed: &[u8; kem::SEED_LEN],
    ) -> Result<Self, HybridError> {
        let mut marker = [0u8; X25519_LEN];
        getrandom::fill(&mut marker).map_err(|_| HybridError::Random)?;
        Ok(Self {
            x25519_public: dh.public_key(),
            x25519: StaticSecret::External { dh, marker },
            kem: KemKeyPair::from_seed(kem_seed),
        })
    }

    /// Generates a new software identity from the OS random source.
    pub fn generate() -> Result<Self, HybridError> {
        let mut sk = Zeroizing::new([0u8; X25519_LEN]);
        getrandom::fill(sk.as_mut()).map_err(|_| HybridError::Random)?;
        let kem = KemKeyPair::generate()?;
        Self::from_secrets(&sk, kem.seed())
    }

    /// The X25519 private key, if it is held in this process.
    #[must_use]
    pub fn x25519_private(&self) -> Option<&[u8; X25519_LEN]> {
        match &self.x25519 {
            StaticSecret::Software(k) => Some(k),
            StaticSecret::External { .. } => None,
        }
    }
    #[must_use]
    pub fn x25519_public(&self) -> &[u8; X25519_LEN] {
        &self.x25519_public
    }
    #[must_use]
    pub fn kem(&self) -> &KemKeyPair {
        &self.kem
    }

    /// The public half, as a peer stores it.
    #[must_use]
    pub fn peer_keys(&self) -> PeerKeys {
        PeerKeys {
            x25519: self.x25519_public,
            kem_public: self.kem.public_key().to_vec(),
        }
    }

    /// A snow builder with this identity as the local static key.
    pub(crate) fn builder<'a>(
        &'a self,
        pattern: &str,
        rand: Rand<'a>,
    ) -> Result<snow::Builder<'a>, HybridError> {
        let (resolver, key): (Resolver, &'a [u8]) = match &self.x25519 {
            StaticSecret::Software(k) => (Resolver { external: None }, k.as_ref()),
            StaticSecret::External { dh, marker } => (
                Resolver {
                    external: Some((Arc::clone(dh), *marker)),
                },
                marker.as_ref(),
            ),
        };
        let b = snow::Builder::with_resolver(params(pattern)?, Box::new(resolver));
        Ok(rand.builder(b).local_private_key(key)?)
    }
}

/// snow resolver: the default primitives, except that a DH object given the
/// identity's marker as its private key delegates to the external key.
struct Resolver {
    external: Option<(Arc<dyn StaticDh>, [u8; X25519_LEN])>,
}

impl snow::resolvers::CryptoResolver for Resolver {
    fn resolve_rng(&self) -> Option<Box<dyn snow::types::Random>> {
        snow::resolvers::DefaultResolver.resolve_rng()
    }
    fn resolve_dh(&self, choice: &snow::params::DHChoice) -> Option<Box<dyn snow::types::Dh>> {
        let inner = snow::resolvers::DefaultResolver.resolve_dh(choice)?;
        Some(Box::new(MaybeExternalDh {
            inner,
            external: self.external.clone(),
            active: None,
        }))
    }
    fn resolve_hash(
        &self,
        choice: &snow::params::HashChoice,
    ) -> Option<Box<dyn snow::types::Hash>> {
        snow::resolvers::DefaultResolver.resolve_hash(choice)
    }
    fn resolve_cipher(
        &self,
        choice: &snow::params::CipherChoice,
    ) -> Option<Box<dyn snow::types::Cipher>> {
        snow::resolvers::DefaultResolver.resolve_cipher(choice)
    }
}

struct MaybeExternalDh {
    inner: Box<dyn snow::types::Dh>,
    external: Option<(Arc<dyn StaticDh>, [u8; X25519_LEN])>,
    /// Set when this object holds the external static key.
    active: Option<ActiveExternal>,
}

struct ActiveExternal {
    dh: Arc<dyn StaticDh>,
    marker: [u8; X25519_LEN],
    public: [u8; X25519_LEN],
}

impl snow::types::Dh for MaybeExternalDh {
    fn name(&self) -> &'static str {
        self.inner.name()
    }
    fn pub_len(&self) -> usize {
        self.inner.pub_len()
    }
    fn priv_len(&self) -> usize {
        self.inner.priv_len()
    }
    fn set(&mut self, privkey: &[u8]) {
        match &self.external {
            Some((dh, marker)) if privkey == marker.as_slice() => {
                self.active = Some(ActiveExternal {
                    dh: Arc::clone(dh),
                    marker: *marker,
                    public: dh.public_key(),
                });
            }
            _ => {
                self.active = None;
                self.inner.set(privkey);
            }
        }
    }
    fn generate(&mut self, rng: &mut dyn snow::types::Random) -> Result<(), snow::Error> {
        self.active = None;
        self.inner.generate(rng)
    }
    fn pubkey(&self) -> &[u8] {
        match &self.active {
            Some(a) => &a.public,
            None => self.inner.pubkey(),
        }
    }
    fn privkey(&self) -> &[u8] {
        match &self.active {
            Some(a) => &a.marker,
            None => self.inner.privkey(),
        }
    }
    fn dh(&self, pubkey: &[u8], out: &mut [u8]) -> Result<(), snow::Error> {
        match &self.active {
            Some(ActiveExternal { dh, .. }) => {
                // snow passes its fixed-size key buffer; the key is its start.
                let peer: [u8; X25519_LEN] = pubkey
                    .get(..X25519_LEN)
                    .and_then(|k| k.try_into().ok())
                    .ok_or(snow::Error::Dh)?;
                let shared = Zeroizing::new(dh.dh(&peer).map_err(|_| snow::Error::Dh)?);
                out.get_mut(..X25519_LEN)
                    .ok_or(snow::Error::Dh)?
                    .copy_from_slice(shared.as_ref());
                Ok(())
            }
            None => self.inner.dh(pubkey, out),
        }
    }
}

/// A peer's pinned public keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerKeys {
    pub x25519: [u8; X25519_LEN],
    pub kem_public: Vec<u8>,
}

/// Computes an X25519 public key.
pub fn x25519_public_key(private: &[u8; X25519_LEN]) -> Result<[u8; X25519_LEN], HybridError> {
    use snow::resolvers::{CryptoResolver, DefaultResolver};
    let mut dh = DefaultResolver
        .resolve_dh(&snow::params::DHChoice::Curve25519)
        .ok_or_else(|| HybridError::BadKey {
            reason: "no X25519".into(),
        })?;
    dh.set(private);
    dh.pubkey().try_into().map_err(|_| HybridError::BadKey {
        reason: "X25519 length".into(),
    })
}

/// X25519(private, peer) in software. The all-zero result (a low-order peer
/// key) is an error.
pub fn x25519_dh(
    private: &[u8; X25519_LEN],
    peer: &[u8; X25519_LEN],
) -> Result<Zeroizing<[u8; X25519_LEN]>, HybridError> {
    use snow::resolvers::{CryptoResolver, DefaultResolver};
    let mut dh = DefaultResolver
        .resolve_dh(&snow::params::DHChoice::Curve25519)
        .ok_or_else(|| HybridError::BadKey {
            reason: "no X25519".into(),
        })?;
    dh.set(private);
    let mut out = Zeroizing::new([0u8; X25519_LEN]);
    dh.dh(peer, out.as_mut())?;
    if out.iter().all(|&b| b == 0) {
        return Err(HybridError::BadKey {
            reason: "low-order X25519 key".into(),
        });
    }
    Ok(out)
}

/// Fixed randomness for test vectors: the Noise ephemeral key and the ML-KEM
/// encapsulation randomness. Only with the `test-vectors` feature.
#[cfg(feature = "test-vectors")]
#[derive(Clone, Debug)]
pub struct TestRandomness {
    pub ephemeral: [u8; X25519_LEN],
    pub kem_encaps: Option<[u8; kem::ENCAPS_RAND_LEN]>,
}

/// Internal randomness source: OS random unless a test override is given.
#[derive(Clone, Copy, Default)]
pub(crate) struct Rand<'a> {
    pub(crate) ephemeral: Option<&'a [u8; X25519_LEN]>,
    pub(crate) kem_encaps: Option<[u8; kem::ENCAPS_RAND_LEN]>,
}

impl<'a> Rand<'a> {
    pub(crate) fn os() -> Self {
        Self::default()
    }

    #[cfg(feature = "test-vectors")]
    pub(crate) fn fixed(t: &'a TestRandomness) -> Self {
        Self {
            ephemeral: Some(&t.ephemeral),
            kem_encaps: t.kem_encaps,
        }
    }

    pub(crate) fn kem_encaps(&self) -> Result<[u8; kem::ENCAPS_RAND_LEN], HybridError> {
        if let Some(r) = self.kem_encaps {
            return Ok(r);
        }
        let mut r = [0u8; kem::ENCAPS_RAND_LEN];
        getrandom::fill(&mut r).map_err(|_| HybridError::Random)?;
        Ok(r)
    }

    pub(crate) fn builder<'b>(&self, b: snow::Builder<'b>) -> snow::Builder<'b>
    where
        'a: 'b,
    {
        match self.ephemeral {
            Some(e) => b.fixed_ephemeral_key_for_testing_only(e),
            None => b,
        }
    }
}

fn params(name: &str) -> Result<snow::params::NoiseParams, HybridError> {
    name.parse().map_err(HybridError::from)
}

pub(crate) fn write(hs: &mut HandshakeState, payload: &[u8]) -> Result<Vec<u8>, HybridError> {
    let mut buf = vec![0u8; NOISE_MAX];
    let n = hs.write_message(payload, &mut buf)?;
    buf.truncate(n);
    Ok(buf)
}

pub(crate) fn read(hs: &mut HandshakeState, msg: &[u8]) -> Result<Zeroizing<Vec<u8>>, HybridError> {
    let mut buf = Zeroizing::new(vec![0u8; NOISE_MAX]);
    let n = hs.read_message(msg, &mut buf)?;
    buf.truncate(n);
    Ok(buf)
}

/// An established session: Noise transport messages in `transport` frames.
pub struct TransportSession {
    state: TransportState,
    handshake_hash: Vec<u8>,
}

impl std::fmt::Debug for TransportSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TransportSession")
            .field("handshake_hash", &hex::encode(&self.handshake_hash))
            .finish_non_exhaustive()
    }
}

impl TransportSession {
    pub(crate) fn from_handshake(hs: HandshakeState) -> Result<Self, HybridError> {
        let handshake_hash = hs.get_handshake_hash().to_vec();
        Ok(Self {
            state: hs.into_transport_mode()?,
            handshake_hash,
        })
    }

    /// The Noise handshake hash, usable as a channel binding.
    #[must_use]
    pub fn handshake_hash(&self) -> &[u8] {
        &self.handshake_hash
    }

    /// The peer's static X25519 key.
    #[must_use]
    pub fn remote_static(&self) -> Option<&[u8]> {
        self.state.get_remote_static()
    }

    /// Encrypts a payload into a `transport` frame.
    pub fn encrypt(&mut self, payload: &[u8]) -> Result<Vec<u8>, HybridError> {
        let mut buf = vec![0u8; NOISE_MAX];
        let n = self.state.write_message(payload, &mut buf)?;
        Ok(frame::build(FrameType::Transport, &[&buf[..n]]))
    }

    /// Decrypts a `transport` frame.
    pub fn decrypt(&mut self, frame_bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>, HybridError> {
        let body = frame::expect(frame_bytes, FrameType::Transport)?;
        let mut buf = Zeroizing::new(vec![0u8; NOISE_MAX]);
        let n = self.state.read_message(body, &mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }
}
