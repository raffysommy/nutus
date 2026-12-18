// SPDX-License-Identifier: GPL-3.0-or-later
//! Data carried outside the envelope: the pairing QR code and the handshake
//! payloads. Same deterministic CBOR rules as messages.

use serde::{Deserialize, Serialize};

use super::X25519_LEN;
use super::kem::{CIPHERTEXT_LEN, KEM_ALG_MLKEM768, PUBLIC_KEY_LEN};
use crate::hexser;
use crate::msg::codec::{MapReader, MapWriter, Wiped, bytes_to_value, check_len, value_to_bytes};
use crate::msg::{CodecError, ID_LEN, LINK_KEY_LEN};
use crate::secret::SecretBytes;

/// Pairing secret length.
pub const PAIRING_SECRET_LEN: usize = 32;
/// SHA-256 length.
pub const SHA256_LEN: usize = 32;
/// Prefix of the pairing QR code's text: the version of the text form.
pub const QR_TEXT_PREFIX: &str = "NUTUS1:";
/// QR code format version.
pub const PAIRING_QR_VERSION: u64 = 1;

/// Shown by `nutus pair`: `{0: v, 1: laptop-x25519, 2: sha256(laptop-mlkem-pk),
/// 3: pairing-secret, 4: laptop-name, 5: ntfy-url}`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct PairingQr {
    pub v: u64,
    #[serde(with = "hexser")]
    pub laptop_x25519: Vec<u8>,
    #[serde(with = "hexser")]
    pub laptop_kem_sha256: Vec<u8>,
    pub pairing_secret: SecretBytes,
    pub laptop_name: String,
    pub ntfy_url: String,
}

impl std::fmt::Debug for PairingQr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairingQr")
            .field("v", &self.v)
            .field("laptop_x25519", &hex::encode(&self.laptop_x25519))
            .field("laptop_name", &self.laptop_name)
            .field("ntfy_url", &self.ntfy_url)
            .finish_non_exhaustive()
    }
}

impl PairingQr {
    /// The QR code's text: `NUTUS1:` then the CBOR in base45, so the whole
    /// code fits QR alphanumeric mode.
    pub fn to_text(&self) -> Result<String, CodecError> {
        Ok(format!(
            "{QR_TEXT_PREFIX}{}",
            crate::base45::encode(&self.encode()?)
        ))
    }

    /// Parses a scanned QR code's text.
    pub fn from_text(text: &str) -> Result<Self, CodecError> {
        let body = text
            .strip_prefix(QR_TEXT_PREFIX)
            .ok_or_else(|| CodecError::Malformed {
                reason: "not a nutus pairing code".into(),
            })?;
        let cbor = crate::base45::decode(body).map_err(|e| CodecError::Malformed {
            reason: e.to_string(),
        })?;
        Self::decode(&cbor)
    }

    pub fn encode(&self) -> Result<Vec<u8>, CodecError> {
        check_len("pairing-qr.1", &self.laptop_x25519, X25519_LEN)?;
        check_len("pairing-qr.2", &self.laptop_kem_sha256, SHA256_LEN)?;
        check_len("pairing-qr.3", &self.pairing_secret, PAIRING_SECRET_LEN)?;
        let mut m = MapWriter::new();
        m.uint(0, self.v)
            .bytes(1, &self.laptop_x25519)
            .bytes(2, &self.laptop_kem_sha256)
            .bytes(3, &self.pairing_secret)
            .text(4, &self.laptop_name)
            .text(5, &self.ntfy_url);
        Ok(value_to_bytes(&Wiped(m.finish()).0))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        let v = Wiped(bytes_to_value(bytes)?);
        let r = MapReader::new("pairing-qr", &v.0)?;
        let version = r.uint(0)?;
        if version != PAIRING_QR_VERSION {
            return Err(CodecError::UnsupportedVersion { version });
        }
        Ok(Self {
            v: version,
            laptop_x25519: r.fixed_bytes(1, X25519_LEN)?,
            laptop_kem_sha256: r.fixed_bytes(2, SHA256_LEN)?,
            pairing_secret: r.fixed_bytes(3, PAIRING_SECRET_LEN)?.into(),
            laptop_name: r.text(4)?,
            ntfy_url: r.text(5)?,
        })
    }
}

/// Encrypted payload of pairing message 1 (phone → laptop):
/// `{0: kem-alg, 1: phone-mlkem-pk, 2: phone-name}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct PairInitPayload {
    pub kem_alg: u64,
    #[serde(with = "hexser")]
    pub phone_kem_public: Vec<u8>,
    pub phone_name: String,
}

impl PairInitPayload {
    pub fn encode(&self) -> Result<Vec<u8>, CodecError> {
        check_len("pair-init.1", &self.phone_kem_public, PUBLIC_KEY_LEN)?;
        let mut m = MapWriter::new();
        m.uint(0, self.kem_alg)
            .bytes(1, &self.phone_kem_public)
            .text(2, &self.phone_name);
        Ok(value_to_bytes(&m.finish()))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        let v = bytes_to_value(bytes)?;
        let r = MapReader::new("pair-init", &v)?;
        let kem_alg = r.uint(0)?;
        // Key 1's length depends on the KEM; only ML-KEM-768 exists so far.
        let len = if kem_alg == KEM_ALG_MLKEM768 {
            PUBLIC_KEY_LEN
        } else {
            r.bytes(1)?.len()
        };
        Ok(Self {
            kem_alg,
            phone_kem_public: r.fixed_bytes(1, len)?,
            phone_name: r.text(2)?,
        })
    }
}

/// Encrypted payload of pairing message 2 (laptop → phone):
/// `{0: laptop-mlkem-pk, 1: laptop-name, 2: pairing-id, 3: pairing-key}`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct PairRespPayload {
    #[serde(with = "hexser")]
    pub laptop_kem_public: Vec<u8>,
    pub laptop_name: String,
    #[serde(with = "hexser")]
    pub pairing_id: Vec<u8>,
    /// Secret shared by this pairing, from which per-pairing keys (ntfy
    /// topics) are derived. pair-2 is protected by X25519 and ML-KEM.
    pub pairing_key: SecretBytes,
}

impl std::fmt::Debug for PairRespPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairRespPayload")
            .field("laptop_name", &self.laptop_name)
            .field("pairing_id", &hex::encode(&self.pairing_id))
            .finish_non_exhaustive()
    }
}

impl PairRespPayload {
    pub fn encode(&self) -> Result<Vec<u8>, CodecError> {
        check_len("pair-resp.0", &self.laptop_kem_public, PUBLIC_KEY_LEN)?;
        check_len("pair-resp.2", &self.pairing_id, ID_LEN)?;
        check_len("pair-resp.3", &self.pairing_key, LINK_KEY_LEN)?;
        let mut m = MapWriter::new();
        m.bytes(0, &self.laptop_kem_public)
            .text(1, &self.laptop_name)
            .bytes(2, &self.pairing_id)
            .bytes(3, &self.pairing_key);
        Ok(value_to_bytes(&Wiped(m.finish()).0))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        let v = Wiped(bytes_to_value(bytes)?);
        let r = MapReader::new("pair-resp", &v.0)?;
        Ok(Self {
            laptop_kem_public: r.fixed_bytes(0, PUBLIC_KEY_LEN)?,
            laptop_name: r.text(1)?,
            pairing_id: r.fixed_bytes(2, ID_LEN)?,
            pairing_key: r.fixed_bytes(3, LINK_KEY_LEN)?.into(),
        })
    }
}

/// Encrypted payload of session message 1: `{0: kem-alg, 1: kem-ciphertext}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct SessionInitPayload {
    pub kem_alg: u64,
    #[serde(with = "hexser")]
    pub kem_ciphertext: Vec<u8>,
}

impl SessionInitPayload {
    pub fn encode(&self) -> Result<Vec<u8>, CodecError> {
        check_len("session-init.1", &self.kem_ciphertext, CIPHERTEXT_LEN)?;
        let mut m = MapWriter::new();
        m.uint(0, self.kem_alg).bytes(1, &self.kem_ciphertext);
        Ok(value_to_bytes(&m.finish()))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        let v = bytes_to_value(bytes)?;
        let r = MapReader::new("session-init", &v)?;
        let kem_alg = r.uint(0)?;
        let len = if kem_alg == KEM_ALG_MLKEM768 {
            CIPHERTEXT_LEN
        } else {
            r.bytes(1)?.len()
        };
        Ok(Self {
            kem_alg,
            kem_ciphertext: r.fixed_bytes(1, len)?,
        })
    }
}
