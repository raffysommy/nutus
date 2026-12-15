// SPDX-License-Identifier: GPL-3.0-or-later
//! PKCS#11 signatures (docs/design/features.md, "PKCS#11 module"): the laptop's module sends a
//! digest and the name of its hash (`sign-payload` kind `pkcs11`); the phone
//! signs [`sign_input`] with a `pkcs11` key and returns the raw signature
//! (DER ECDSA, or PKCS#1 v1.5 RSA). The module converts it to what PKCS#11
//! expects with [`ecdsa_der_to_raw`].

use crate::msg::Alg;
use crate::openpgp::HashAlg;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Pkcs11Error {
    #[error("unsupported key algorithm {0}")]
    Unsupported(String),
    #[error("bad digest: {0}")]
    BadDigest(String),
    #[error("bad signature encoding")]
    BadSignature,
}

/// Hashes a `pkcs11` signature may use. SHA-1 is refused.
pub const HASHES: [HashAlg; 3] = [HashAlg::Sha256, HashAlg::Sha384, HashAlg::Sha512];

/// The hash named in `sign-payload` key 2.
pub fn hash_named(name: &str) -> Result<HashAlg, Pkcs11Error> {
    HASHES
        .into_iter()
        .find(|h| h.name() == name)
        .ok_or_else(|| Pkcs11Error::BadDigest(format!("hash {name} not allowed")))
}

/// What the phone's Keystore signs for a `pkcs11` key (digest NONE): the
/// digest for ECDSA P-256, DigestInfo and digest for RSA (PKCS#1 v1.5).
pub fn sign_input(alg: &Alg, hash: &str, digest: &[u8]) -> Result<Vec<u8>, Pkcs11Error> {
    let h = hash_named(hash)?;
    if digest.len() != h.digest_len() {
        return Err(Pkcs11Error::BadDigest(format!(
            "{} bytes for {hash}, expected {}",
            digest.len(),
            h.digest_len()
        )));
    }
    match alg {
        Alg::EcdsaP256 => Ok(digest.to_vec()),
        Alg::Rsa => Ok([h.digest_info(), digest].concat()),
        other => Err(Pkcs11Error::Unsupported(other.as_str().into())),
    }
}

/// Splits a PKCS#1 v1.5 DigestInfo (what `CKM_RSA_PKCS` signs) into its
/// hash and digest; only the allowed hashes, in DER form, are recognised.
pub fn split_digest_info(input: &[u8]) -> Result<(HashAlg, &[u8]), Pkcs11Error> {
    HASHES
        .into_iter()
        .find_map(|h| {
            let prefix = h.digest_info();
            (input.len() == prefix.len() + h.digest_len() && input.starts_with(prefix))
                .then(|| (h, &input[prefix.len()..]))
        })
        .ok_or_else(|| Pkcs11Error::BadDigest("not a SHA-2 DigestInfo".into()))
}

/// The hash a bare `CKM_ECDSA` digest most likely is, by its length.
pub fn hash_of_len(len: usize) -> Result<HashAlg, Pkcs11Error> {
    HASHES
        .into_iter()
        .find(|h| h.digest_len() == len)
        .ok_or_else(|| Pkcs11Error::BadDigest(format!("{len}-byte digest")))
}

/// A DER ECDSA P-256 signature as PKCS#11 returns it: r and s, 32 bytes each.
pub fn ecdsa_der_to_raw(der: &[u8]) -> Result<Vec<u8>, Pkcs11Error> {
    let sig = p256::ecdsa::Signature::from_der(der).map_err(|_| Pkcs11Error::BadSignature)?;
    Ok(sig.to_bytes().to_vec())
}

/// Checks the phone's signature over [`sign_input`] against the key.
#[must_use]
pub fn verify(alg: &Alg, spki: &[u8], input: &[u8], sig: &[u8]) -> bool {
    matches!(alg, Alg::EcdsaP256 | Alg::Rsa) && crate::openpgp::verify_raw(alg, spki, input, sig)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inputs() {
        let d = [7u8; 32];
        assert_eq!(sign_input(&Alg::EcdsaP256, "sha256", &d).unwrap(), d);
        let r = sign_input(&Alg::Rsa, "sha256", &d).unwrap();
        assert_eq!(r.len(), 19 + 32);
        assert_eq!(split_digest_info(&r).unwrap(), (HashAlg::Sha256, &d[..]));
        assert!(sign_input(&Alg::Rsa, "sha1", &[0; 20]).is_err());
        assert!(sign_input(&Alg::EcdsaP256, "sha384", &d).is_err());
        assert!(sign_input(&Alg::Ed25519, "sha256", &d).is_err());
        assert!(split_digest_info(&d).is_err());
        assert_eq!(hash_of_len(48).unwrap(), HashAlg::Sha384);
        assert!(hash_of_len(20).is_err());
    }

    #[test]
    fn sign_and_convert() {
        use p256::ecdsa::signature::hazmat::PrehashSigner;
        use p256::pkcs8::EncodePublicKey;
        let sk = p256::ecdsa::SigningKey::from_slice(&[0x11; 32]).unwrap();
        let spki = sk.verifying_key().to_public_key_der().unwrap();
        let input = sign_input(&Alg::EcdsaP256, "sha384", &[3u8; 48]).unwrap();
        let sig: p256::ecdsa::Signature = sk.sign_prehash(&input).unwrap();
        let der = sig.to_der();
        assert!(verify(
            &Alg::EcdsaP256,
            spki.as_bytes(),
            &input,
            der.as_bytes()
        ));
        assert_eq!(
            ecdsa_der_to_raw(der.as_bytes()).unwrap(),
            sig.to_bytes().to_vec()
        );
        assert!(!verify(
            &Alg::EcdsaP256,
            spki.as_bytes(),
            &[4u8; 48],
            der.as_bytes()
        ));
    }
}
