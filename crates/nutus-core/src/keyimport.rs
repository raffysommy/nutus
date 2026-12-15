// SPDX-License-Identifier: GPL-3.0-or-later
//! Imported keys (docs/design/features.md, "Importing and rotating keys"). `ImportKey`
//! carries PKCS#8 DER; the phone checks it here before handing it to the
//! Keystore, and learns the algorithm and the public key to show and store.
//! Ed25519 keys the Keystore cannot import are signed here ("wrapped").

use ed25519_dalek::Signer;
use p256::pkcs8::der::Decode;
use p256::pkcs8::{DecodePrivateKey, EncodePublicKey, ObjectIdentifier, PrivateKeyInfoRef};
use rsa::traits::PublicKeyParts;
use zeroize::Zeroizing;

use crate::msg::Alg;

const OID_EC: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const OID_P256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const OID_P384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const OID_P521: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.35");
const OID_ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
const OID_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");

/// RSA sizes accepted for import (the Keystore's, and what SSH still accepts).
pub const RSA_MIN_BITS: usize = 2048;
pub const RSA_MAX_BITS: usize = 4096;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Error))]
pub enum ImportError {
    #[error("not a PKCS#8 private key")]
    BadPkcs8,
    #[error("unsupported key type: {0}")]
    Unsupported(String),
    #[error("RSA keys must have {min} to {max} bits; this one has {bits}")]
    RsaSize { bits: u32, min: u32, max: u32 },
}

impl ImportError {
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::BadPkcs8 => "bad-pkcs8",
            Self::Unsupported(_) => "unsupported",
            Self::RsaSize { .. } => "rsa-size",
        }
    }
}

/// What a PKCS#8 private key turned out to be.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct ImportedKey {
    pub alg: Alg,
    /// SubjectPublicKeyInfo DER, as `KeyInfo.public_key` carries it.
    pub public_key: Vec<u8>,
    /// RSA modulus size; 0 for other keys.
    pub bits: u32,
}

/// Checks a PKCS#8 private key and derives its public key.
///
/// # Errors
/// Malformed DER, a key type nutus does not import, or an RSA size outside
/// [`RSA_MIN_BITS`]..=[`RSA_MAX_BITS`].
pub fn inspect_pkcs8(der: &[u8]) -> Result<ImportedKey, ImportError> {
    let info = PrivateKeyInfoRef::from_der(der).map_err(|_| ImportError::BadPkcs8)?;
    let oid = info.algorithm.oid;
    let spki = |r: Result<p256::pkcs8::Document, _>| -> Result<Vec<u8>, ImportError> {
        r.map(|d| d.as_bytes().to_vec())
            .map_err(|_: p256::pkcs8::spki::Error| ImportError::BadPkcs8)
    };
    let (alg, public_key, bits) = if oid == OID_ED25519 {
        let k =
            ed25519_dalek::SigningKey::from_pkcs8_der(der).map_err(|_| ImportError::BadPkcs8)?;
        (
            Alg::Ed25519,
            spki(k.verifying_key().to_public_key_der())?,
            0,
        )
    } else if oid == OID_EC {
        let curve = info
            .algorithm
            .parameters_oid()
            .map_err(|_| ImportError::BadPkcs8)?;
        if curve == OID_P256 {
            let k = p256::SecretKey::from_pkcs8_der(der).map_err(|_| ImportError::BadPkcs8)?;
            (Alg::EcdsaP256, spki(k.public_key().to_public_key_der())?, 0)
        } else if curve == OID_P384 {
            let k = p384::SecretKey::from_pkcs8_der(der).map_err(|_| ImportError::BadPkcs8)?;
            (Alg::EcdsaP384, spki(k.public_key().to_public_key_der())?, 0)
        } else if curve == OID_P521 {
            let k = p521::SecretKey::from_pkcs8_der(der).map_err(|_| ImportError::BadPkcs8)?;
            (Alg::EcdsaP521, spki(k.public_key().to_public_key_der())?, 0)
        } else {
            return Err(ImportError::Unsupported(format!("EC curve {curve}")));
        }
    } else if oid == OID_RSA {
        let k = rsa::PrivateKey::from_pkcs8_der(der).map_err(|_| ImportError::BadPkcs8)?;
        k.validate().map_err(|_| ImportError::BadPkcs8)?;
        let bits = k.n().bit_width();
        let ok = usize::try_from(bits).is_ok_and(|b| (RSA_MIN_BITS..=RSA_MAX_BITS).contains(&b));
        if !ok {
            return Err(ImportError::RsaSize {
                bits,
                min: RSA_MIN_BITS as u32,
                max: RSA_MAX_BITS as u32,
            });
        }
        (Alg::Rsa, spki(k.to_public_key().to_public_key_der())?, bits)
    } else {
        return Err(ImportError::Unsupported(format!("algorithm {oid}")));
    };
    Ok(ImportedKey {
        alg,
        public_key,
        bits,
    })
}

/// RFC 8410 PKCS#8 v1 prefix for an Ed25519 seed.
pub(crate) const ED25519_V1_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

/// The PKCS#8 the Keystore accepts: Ed25519 as the 48-byte v1 form (Android's
/// BoringSSL refuses v2 with the public key, which some encoders write);
/// other keys unchanged.
///
/// # Errors
/// The key is not one [`inspect_pkcs8`] accepts.
pub fn canonical_pkcs8(der: &[u8]) -> Result<Zeroizing<Vec<u8>>, ImportError> {
    let k = inspect_pkcs8(der)?;
    if k.alg != Alg::Ed25519 {
        return Ok(Zeroizing::new(der.to_vec()));
    }
    let key = ed25519_dalek::SigningKey::from_pkcs8_der(der).map_err(|_| ImportError::BadPkcs8)?;
    let mut out = Zeroizing::new(ED25519_V1_PREFIX.to_vec());
    out.extend_from_slice(&key.to_bytes());
    Ok(out)
}

/// Signs with an Ed25519 PKCS#8 key held outside the Keystore (wrapped
/// storage): the key exists only for this call and is zeroized on return.
///
/// # Errors
/// The key is not an Ed25519 PKCS#8 key.
pub fn ed25519_sign(pkcs8: &[u8], msg: &[u8]) -> Result<Vec<u8>, ImportError> {
    let pkcs8 = Zeroizing::new(pkcs8.to_vec());
    let key =
        ed25519_dalek::SigningKey::from_pkcs8_der(&pkcs8).map_err(|_| ImportError::BadPkcs8)?;
    Ok(key.sign(msg).to_bytes().to_vec())
}

// ---------------------------------------------------------------------------
// Certificate for the Keystore

/// The Keystore stores an imported private key with a certificate. This one
/// is a minimal X.509 v1 certificate for the key, signed by the key itself:
/// deterministic (fixed serial, names and validity; RFC 6979 ECDSA), so
/// vectors pin it. Nothing relies on it beyond the Keystore's format.
///
/// # Errors
/// The key is not one [`inspect_pkcs8`] accepts.
pub fn certificate(pkcs8: &[u8]) -> Result<Vec<u8>, ImportError> {
    let key = inspect_pkcs8(pkcs8)?;
    let (sig_alg, curve_sig): (Vec<u8>, CertSigner) = match key.alg {
        Alg::Ed25519 => (seq(&[oid(OID_ED25519)]), sign_ed25519),
        Alg::EcdsaP256 => (seq(&[oid(OID_ECDSA_SHA256)]), sign_p256),
        Alg::EcdsaP384 => (seq(&[oid(OID_ECDSA_SHA384)]), sign_p384),
        Alg::EcdsaP521 => (seq(&[oid(OID_ECDSA_SHA512)]), sign_p521),
        Alg::Rsa => (seq(&[oid(OID_RSA_SHA256), NULL.to_vec()]), sign_rsa),
        _ => return Err(ImportError::Unsupported(key.alg.as_str().into())),
    };
    let name = seq(&[set(&[seq(&[
        oid(OID_COMMON_NAME),
        tlv(0x0c, b"nutus imported key"),
    ])])]);
    let validity = seq(&[tlv(0x17, b"200101000000Z"), tlv(0x18, b"99991231235959Z")]);
    let tbs = seq(&[
        tlv(0x02, &[1]),
        sig_alg.clone(),
        name.clone(),
        validity,
        name,
        key.public_key,
    ]);
    let sig = curve_sig(pkcs8, &tbs)?;
    let mut bits = vec![0];
    bits.extend(sig);
    Ok(seq(&[tbs, sig_alg, tlv(0x03, &bits)]))
}

/// Signs a certificate body with a PKCS#8 key.
type CertSigner = fn(&[u8], &[u8]) -> Result<Vec<u8>, ImportError>;

const OID_ECDSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
const OID_ECDSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
const OID_ECDSA_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.4");
const OID_RSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
const OID_COMMON_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.3");
const NULL: [u8; 2] = [0x05, 0x00];

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = body.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes: Vec<u8> = len
            .to_be_bytes()
            .into_iter()
            .skip_while(|b| *b == 0)
            .collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes);
    }
    out.extend_from_slice(body);
    out
}

fn seq(items: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &items.concat())
}

fn set(items: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x31, &items.concat())
}

fn oid(o: ObjectIdentifier) -> Vec<u8> {
    tlv(0x06, o.as_bytes())
}

fn sign_ed25519(pkcs8: &[u8], msg: &[u8]) -> Result<Vec<u8>, ImportError> {
    ed25519_sign(pkcs8, msg)
}

fn sign_p256(pkcs8: &[u8], msg: &[u8]) -> Result<Vec<u8>, ImportError> {
    let k = p256::ecdsa::SigningKey::from_pkcs8_der(pkcs8).map_err(|_| ImportError::BadPkcs8)?;
    let s: p256::ecdsa::Signature = k.sign(msg);
    Ok(s.to_der().as_bytes().to_vec())
}

fn sign_p384(pkcs8: &[u8], msg: &[u8]) -> Result<Vec<u8>, ImportError> {
    let k = p384::ecdsa::SigningKey::from_pkcs8_der(pkcs8).map_err(|_| ImportError::BadPkcs8)?;
    let s: p384::ecdsa::Signature = k.sign(msg);
    Ok(s.to_der().as_bytes().to_vec())
}

fn sign_p521(pkcs8: &[u8], msg: &[u8]) -> Result<Vec<u8>, ImportError> {
    let k = p521::SecretKey::from_pkcs8_der(pkcs8).map_err(|_| ImportError::BadPkcs8)?;
    let k = p521::ecdsa::SigningKey::from(k);
    let s: p521::ecdsa::Signature = k.sign(msg);
    Ok(s.to_der().as_bytes().to_vec())
}

fn sign_rsa(pkcs8: &[u8], msg: &[u8]) -> Result<Vec<u8>, ImportError> {
    use rsa::signature::SignatureEncoding;
    let k = rsa::PrivateKey::from_pkcs8_der(pkcs8).map_err(|_| ImportError::BadPkcs8)?;
    let k = rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(k);
    Ok(k.sign(msg).to_vec())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use p256::pkcs8::EncodePrivateKey;

    #[test]
    fn ed25519_round_trip() {
        let k = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let der = k.to_pkcs8_der().unwrap();
        let i = inspect_pkcs8(der.as_bytes()).unwrap();
        assert_eq!(i.alg, Alg::Ed25519);
        assert_eq!(
            i.public_key,
            k.verifying_key().to_public_key_der().unwrap().as_bytes()
        );
        let sig = ed25519_sign(der.as_bytes(), b"hi").unwrap();
        assert_eq!(sig, k.sign(b"hi").to_bytes());
        let v1 = canonical_pkcs8(der.as_bytes()).unwrap();
        assert_eq!(v1.len(), 48);
        assert_eq!(inspect_pkcs8(&v1).unwrap(), i);
        assert_eq!(*canonical_pkcs8(&v1).unwrap(), *v1);
    }

    #[test]
    fn curves() {
        let k = p384::SecretKey::from_slice(&[3; 48]).unwrap();
        let der = k.to_pkcs8_der().unwrap();
        assert_eq!(inspect_pkcs8(der.as_bytes()).unwrap().alg, Alg::EcdsaP384);
        let k =
            p521::SecretKey::from_slice(&[0; 65].iter().chain(&[5]).copied().collect::<Vec<_>>())
                .unwrap();
        let der = k.to_pkcs8_der().unwrap();
        assert_eq!(inspect_pkcs8(der.as_bytes()).unwrap().alg, Alg::EcdsaP521);
    }

    #[test]
    fn certificates_parse() {
        let k = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let der = k.to_pkcs8_der().unwrap();
        let c = certificate(der.as_bytes()).unwrap();
        assert_eq!(c[0], 0x30);
        // Deterministic.
        assert_eq!(c, certificate(der.as_bytes()).unwrap());
    }

    #[test]
    fn junk_is_refused() {
        assert_eq!(inspect_pkcs8(b"nope"), Err(ImportError::BadPkcs8));
        assert!(ed25519_sign(b"nope", b"x").is_err());
    }
}
