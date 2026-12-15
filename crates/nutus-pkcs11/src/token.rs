// SPDX-License-Identifier: GPL-3.0-or-later
//! What the token shows: one file per key in `<config>/pkcs11/`, written by
//! `nutus pkcs11 add` and read by the module when an application loads it.
//! Public data only (the key's SubjectPublicKeyInfo and its certificate):
//! the private key stays on the phone.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use x509_cert::der::{Decode, Encode};

#[derive(Debug, thiserror::Error)]
pub enum TokenError {
    #[error("{0}: {1}")]
    Io(PathBuf, std::io::Error),
    #[error("{0}: {1}")]
    Json(PathBuf, serde_json::Error),
    #[error("not a certificate (PEM or DER): {0}")]
    Cert(String),
    #[error("the certificate is for another key")]
    CertKeyMismatch,
    #[error("a pkcs11 key is ECDSA P-256 or RSA, not {0}")]
    Alg(String),
    #[error("bad public key: {0}")]
    Key(String),
}

/// A key the token offers, as stored in `<config>/pkcs11/<id>.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenKey {
    /// The phone's key id, hex (also `CKA_ID`).
    pub id: String,
    pub label: String,
    /// `ecdsa-p256` or `rsa`.
    pub alg: String,
    /// SubjectPublicKeyInfo DER, hex.
    pub spki: String,
    /// X.509 certificate DER, hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert: Option<String>,
}

pub fn dir(config: &Path) -> PathBuf {
    config.join("pkcs11")
}

fn file(config: &Path, id: &str) -> PathBuf {
    dir(config).join(format!("{id}.json"))
}

/// Every key, sorted by label then id; unreadable files are skipped.
pub fn load_all(config: &Path) -> Vec<TokenKey> {
    let Ok(entries) = std::fs::read_dir(dir(config)) else {
        return Vec::new();
    };
    let mut keys: Vec<TokenKey> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .filter_map(|p| std::fs::read(&p).ok())
        .filter_map(|b| serde_json::from_slice::<TokenKey>(&b).ok())
        .filter(|k| Material::of(k).is_ok())
        .collect();
    keys.sort_by(|a, b| (&a.label, &a.id).cmp(&(&b.label, &b.id)));
    keys
}

pub fn save(config: &Path, key: &TokenKey) -> Result<(), TokenError> {
    Material::of(key)?;
    let d = dir(config);
    std::fs::create_dir_all(&d).map_err(|e| TokenError::Io(d.clone(), e))?;
    let p = file(config, &key.id);
    let tmp = p.with_extension("json.tmp");
    let body = serde_json::to_vec_pretty(key).map_err(|e| TokenError::Json(p.clone(), e))?;
    std::fs::write(&tmp, body).map_err(|e| TokenError::Io(tmp.clone(), e))?;
    std::fs::rename(&tmp, &p).map_err(|e| TokenError::Io(p, e))
}

/// Removes a key from the token; false when it was not there.
pub fn remove(config: &Path, id: &str) -> Result<bool, TokenError> {
    let p = file(config, id);
    match std::fs::remove_file(&p) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(TokenError::Io(p, e)),
    }
}

/// A certificate's fields PKCS#11 applications look for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertInfo {
    pub der: Vec<u8>,
    /// DER of the subject and issuer Names.
    pub subject: Vec<u8>,
    pub issuer: Vec<u8>,
    /// DER of the serial number INTEGER.
    pub serial: Vec<u8>,
    pub spki: Vec<u8>,
}

impl CertInfo {
    /// Reads a certificate, PEM (the first one) or DER.
    pub fn parse(bytes: &[u8]) -> Result<Self, TokenError> {
        let der = if bytes.starts_with(b"-----BEGIN") {
            let (label, der) =
                pem_rfc7468::decode_vec(bytes).map_err(|e| TokenError::Cert(e.to_string()))?;
            if label != "CERTIFICATE" {
                return Err(TokenError::Cert(format!("PEM {label}")));
            }
            der
        } else {
            bytes.to_vec()
        };
        let cert =
            x509_cert::Certificate::from_der(&der).map_err(|e| TokenError::Cert(e.to_string()))?;
        let tbs = cert.tbs_certificate();
        let enc =
            |r: x509_cert::der::Result<Vec<u8>>| r.map_err(|e| TokenError::Cert(e.to_string()));
        Ok(Self {
            subject: enc(tbs.subject().to_der())?,
            issuer: enc(tbs.issuer().to_der())?,
            serial: enc(tbs.serial_number().to_der())?,
            spki: enc(tbs.subject_public_key_info().to_der())?,
            der,
        })
    }

    /// Checks the certificate is for `spki_der`.
    pub fn check_key(&self, spki_der: &[u8]) -> Result<(), TokenError> {
        if self.spki == spki_der {
            Ok(())
        } else {
            Err(TokenError::CertKeyMismatch)
        }
    }
}

/// A key's public values as PKCS#11 attributes need them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Material {
    /// `CKA_EC_POINT`: the uncompressed point in a DER OCTET STRING.
    Ec { point: Vec<u8> },
    /// Big-endian modulus and public exponent.
    Rsa { modulus: Vec<u8>, exponent: Vec<u8> },
}

/// `CKA_EC_PARAMS` for P-256: the prime256v1 OID.
pub const P256_PARAMS: [u8; 10] = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

impl Material {
    pub fn of(key: &TokenKey) -> Result<Self, TokenError> {
        let spki = hex::decode(&key.spki).map_err(|e| TokenError::Key(e.to_string()))?;
        match key.alg.as_str() {
            "ecdsa-p256" => {
                use p256::pkcs8::DecodePublicKey;
                // Checks it is a P-256 point, then takes its SEC1 bytes as given.
                p256::PublicKey::from_public_key_der(&spki)
                    .map_err(|e| TokenError::Key(e.to_string()))?;
                let info = x509_cert::spki::SubjectPublicKeyInfoRef::from_der(&spki)
                    .map_err(|e| TokenError::Key(e.to_string()))?;
                let raw = info.subject_public_key.raw_bytes();
                let mut point = vec![0x04, u8::try_from(raw.len()).unwrap_or(0)];
                point.extend_from_slice(raw);
                Ok(Self::Ec { point })
            }
            "rsa" => {
                use rsa::pkcs8::DecodePublicKey;
                use rsa::traits::PublicKeyParts;
                let k = rsa::PublicKey::from_public_key_der(&spki)
                    .map_err(|e| TokenError::Key(e.to_string()))?;
                Ok(Self::Rsa {
                    modulus: k.n().to_be_bytes_trimmed_vartime().to_vec(),
                    exponent: k.e().to_be_bytes_trimmed_vartime().to_vec(),
                })
            }
            other => Err(TokenError::Alg(other.into())),
        }
    }

    /// Length of a signature as PKCS#11 returns it.
    pub fn signature_len(&self) -> usize {
        match self {
            Self::Ec { .. } => 64,
            Self::Rsa { modulus, .. } => modulus.len(),
        }
    }

    /// Key size in bits.
    pub fn bits(&self) -> usize {
        match self {
            Self::Ec { .. } => 256,
            Self::Rsa { modulus, .. } => modulus.len() * 8,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn p256_key(seed: u8, label: &str) -> TokenKey {
        use p256::pkcs8::EncodePublicKey;
        let sk = p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap();
        TokenKey {
            id: hex::encode([seed; 16]),
            label: label.into(),
            alg: "ecdsa-p256".into(),
            spki: hex::encode(sk.verifying_key().to_public_key_der().unwrap().as_bytes()),
            cert: None,
        }
    }

    #[test]
    fn files_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        assert!(load_all(dir.path()).is_empty());
        let b = p256_key(2, "b");
        let a = p256_key(3, "a");
        save(dir.path(), &b).unwrap();
        save(dir.path(), &a).unwrap();
        assert_eq!(load_all(dir.path()), vec![a.clone(), b.clone()]);
        assert!(remove(dir.path(), &a.id).unwrap());
        assert!(!remove(dir.path(), &a.id).unwrap());
        assert_eq!(load_all(dir.path()), vec![b]);
        let bad = TokenKey {
            alg: "ed25519".into(),
            ..p256_key(4, "c")
        };
        assert!(save(dir.path(), &bad).is_err());
    }

    #[test]
    fn ec_point() {
        let k = p256_key(5, "k");
        let Material::Ec { point } = Material::of(&k).unwrap() else {
            panic!()
        };
        assert_eq!(&point[..3], &[0x04, 65, 0x04]);
        assert_eq!(point.len(), 67);
    }
}
