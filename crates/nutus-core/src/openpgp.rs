// SPDX-License-Identifier: GPL-3.0-or-later
//! OpenPGP for Git signing (docs/design/features.md, "OpenPGP signatures"): v4 public key
//! packets and fingerprints made from a phone key, v4 signatures whose digest
//! the laptop computes and the phone signs, certificates, ASCII armour and,
//! with the `openpgp-secret` feature, reading `gpg --export-secret-keys`.
//!
//! The phone sees only a digest ([`sign_input`]); it is the key's `openpgp`
//! purpose, checked on the phone, that stops the digest from being anything
//! but an OpenPGP signature.

use p256::pkcs8::SubjectPublicKeyInfoRef;
use p256::pkcs8::der::Decode;
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::traits::PublicKeyParts;
use sha2::Digest;

use crate::msg::Alg;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Error))]
pub enum OpenPgpError {
    #[error("unsupported for OpenPGP: {0}")]
    Unsupported(String),
    #[error("not a valid public key")]
    BadKey,
    #[error("the digest does not match the key: {0}")]
    BadDigest(String),
    #[error("the phone's signature is malformed")]
    BadSignature,
    #[error("not ASCII-armoured OpenPGP data: {0}")]
    Armor(String),
    #[error("malformed OpenPGP data: {0}")]
    Packet(String),
    #[error("wrong passphrase")]
    Passphrase,
}

impl OpenPgpError {
    /// A stable short code, for vectors and the CLI.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Unsupported(_) => "unsupported",
            Self::BadKey => "bad-key",
            Self::BadDigest(_) => "bad-digest",
            Self::BadSignature => "bad-signature",
            Self::Armor(_) => "armor",
            Self::Packet(_) => "packet",
            Self::Passphrase => "passphrase",
        }
    }
}

// --- Algorithms ---------------------------------------------------------

/// OpenPGP hash algorithm ids (RFC 9580, 9.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlg {
    Sha256,
    Sha384,
    Sha512,
}

impl HashAlg {
    #[must_use]
    pub fn id(self) -> u8 {
        match self {
            Self::Sha256 => 8,
            Self::Sha384 => 9,
            Self::Sha512 => 10,
        }
    }

    /// The name used in `sign-payload` key 2.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Sha384 => "sha384",
            Self::Sha512 => "sha512",
        }
    }

    #[must_use]
    pub fn digest_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    fn hasher(self) -> Hasher {
        match self {
            Self::Sha256 => Hasher::Sha256(sha2::Sha256::new()),
            Self::Sha384 => Hasher::Sha384(sha2::Sha384::new()),
            Self::Sha512 => Hasher::Sha512(sha2::Sha512::new()),
        }
    }

    /// PKCS#1 v1.5 DigestInfo prefix (RFC 8017, 9.2 note 1).
    #[must_use]
    pub fn digest_info(self) -> &'static [u8] {
        match self {
            Self::Sha256 => &[
                0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x01, 0x05, 0x00, 0x04, 0x20,
            ],
            Self::Sha384 => &[
                0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x02, 0x05, 0x00, 0x04, 0x30,
            ],
            Self::Sha512 => &[
                0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x03, 0x05, 0x00, 0x04, 0x40,
            ],
        }
    }
}

enum Hasher {
    Sha256(sha2::Sha256),
    Sha384(sha2::Sha384),
    Sha512(sha2::Sha512),
}

impl Hasher {
    fn update(&mut self, data: &[u8]) {
        match self {
            Self::Sha256(h) => h.update(data),
            Self::Sha384(h) => h.update(data),
            Self::Sha512(h) => h.update(data),
        }
    }

    fn finish(self) -> Vec<u8> {
        match self {
            Self::Sha256(h) => h.finalize().to_vec(),
            Self::Sha384(h) => h.finalize().to_vec(),
            Self::Sha512(h) => h.finalize().to_vec(),
        }
    }
}

/// The hash each key type signs with: SHA-256, or as long as the curve
/// (GnuPG refuses ECDSA with a shorter hash).
#[must_use]
pub fn hash_for(alg: &Alg) -> HashAlg {
    match alg {
        Alg::EcdsaP384 => HashAlg::Sha384,
        Alg::EcdsaP521 => HashAlg::Sha512,
        _ => HashAlg::Sha256,
    }
}

const PK_RSA: u8 = 1;
const PK_ECDSA: u8 = 19;
const PK_EDDSA: u8 = 22;

const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
const OID_P521: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x23];
const OID_ED25519: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x0f, 0x01];

/// What the phone signs for an `openpgp` request: the digest itself
/// (ECDSA with no further hashing, Ed25519 over the digest bytes as OpenPGP
/// EdDSA specifies), or for RSA the DigestInfo-prefixed digest for
/// `NONEwithRSA`.
///
/// # Errors
/// The hash is not the one for this key type, or the digest has the wrong
/// length.
pub fn sign_input(alg: Alg, hash: &str, digest: &[u8]) -> Result<Vec<u8>, OpenPgpError> {
    let want = hash_for(&alg);
    if !matches!(
        alg,
        Alg::Ed25519 | Alg::EcdsaP256 | Alg::EcdsaP384 | Alg::EcdsaP521 | Alg::Rsa
    ) {
        return Err(OpenPgpError::Unsupported(format!("{alg:?}")));
    }
    if hash != want.name() {
        return Err(OpenPgpError::BadDigest(format!(
            "expected {}, got {hash}",
            want.name()
        )));
    }
    if digest.len() != want.digest_len() {
        return Err(OpenPgpError::BadDigest(format!(
            "{} bytes, expected {}",
            digest.len(),
            want.digest_len()
        )));
    }
    Ok(match alg {
        Alg::Rsa => [want.digest_info(), digest].concat(),
        _ => digest.to_vec(),
    })
}

/// Checks the phone's raw signature over [`sign_input`] against the key's
/// SubjectPublicKeyInfo, before the laptop wraps it in a packet.
#[must_use]
pub fn verify_raw(alg: &Alg, spki: &[u8], input: &[u8], raw: &[u8]) -> bool {
    use p256::pkcs8::DecodePublicKey;
    use signature::hazmat::PrehashVerifier;
    match alg {
        Alg::Ed25519 => {
            let (Ok(k), Ok(sig)) = (
                ed25519_dalek::VerifyingKey::from_public_key_der(spki),
                ed25519_dalek::Signature::from_slice(raw),
            ) else {
                return false;
            };
            k.verify_strict(input, &sig).is_ok()
        }
        Alg::EcdsaP256 => {
            let (Ok(k), Ok(sig)) = (
                p256::ecdsa::VerifyingKey::from_public_key_der(spki),
                p256::ecdsa::Signature::from_der(raw),
            ) else {
                return false;
            };
            k.verify_prehash(input, &sig).is_ok()
        }
        Alg::EcdsaP384 => {
            let (Ok(k), Ok(sig)) = (
                p384::ecdsa::VerifyingKey::from_public_key_der(spki),
                p384::ecdsa::Signature::from_der(raw),
            ) else {
                return false;
            };
            k.verify_prehash(input, &sig).is_ok()
        }
        Alg::EcdsaP521 => {
            let (Ok(k), Ok(sig)) = (
                p521::ecdsa::VerifyingKey::from_public_key_der(spki),
                p521::ecdsa::Signature::from_der(raw),
            ) else {
                return false;
            };
            k.verify_prehash(input, &sig).is_ok()
        }
        Alg::Rsa => {
            let Ok(k) = rsa::PublicKey::from_public_key_der(spki) else {
                return false;
            };
            k.verify(rsa::pkcs1v15::Pkcs1v15Sign::new_unprefixed(), input, raw)
                .is_ok()
        }
        _ => false,
    }
}

// --- Encoding helpers ---------------------------------------------------

/// A multiprecision integer: bit count, then the big-endian bytes without
/// leading zeros (RFC 9580, 3.2).
fn mpi(bytes: &[u8]) -> Vec<u8> {
    let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    let b = &bytes[start..];
    let bits = match b.first() {
        Some(&f) => (b.len() - 1) * 8 + (8 - f.leading_zeros() as usize),
        None => 0,
    };
    let mut out = Vec::with_capacity(2 + b.len());
    out.extend_from_slice(&u16::try_from(bits).unwrap_or(u16::MAX).to_be_bytes());
    out.extend_from_slice(b);
    out
}

/// A packet with a new-format header (RFC 9580, 4.2.1).
fn packet(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![0xc0 | tag];
    let n = body.len();
    if n < 192 {
        out.push(n as u8);
    } else if n < 8384 {
        let m = n - 192;
        out.push((m >> 8) as u8 + 192);
        out.push(m as u8);
    } else {
        out.push(0xff);
        out.extend_from_slice(&(n as u32).to_be_bytes());
    }
    out.extend_from_slice(body);
    out
}

fn subpacket(kind: u8, data: &[u8]) -> Vec<u8> {
    // All subpackets here are short: a one-byte length.
    let mut out = vec![(data.len() + 1) as u8, kind];
    out.extend_from_slice(data);
    out
}

fn len16(n: usize) -> Result<[u8; 2], OpenPgpError> {
    u16::try_from(n)
        .map(u16::to_be_bytes)
        .map_err(|_| OpenPgpError::Packet("too long".into()))
}

// --- Public keys --------------------------------------------------------

/// A v4 public key made from a phone key's algorithm, SubjectPublicKeyInfo
/// and creation time. The creation time is part of the fingerprint, which is
/// why the phone stores it once and never changes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    pub alg: Alg,
    pub created: u32,
    body: Vec<u8>,
}

impl PublicKey {
    /// # Errors
    /// The key type is not usable for OpenPGP or the SPKI does not parse.
    pub fn from_spki(alg: Alg, spki: &[u8], created: u32) -> Result<Self, OpenPgpError> {
        let info = SubjectPublicKeyInfoRef::from_der(spki).map_err(|_| OpenPgpError::BadKey)?;
        let raw = info.subject_public_key.raw_bytes();
        let mut body = vec![4];
        body.extend_from_slice(&created.to_be_bytes());
        match alg {
            Alg::Rsa => {
                let k = rsa::PublicKey::from_pkcs1_der(raw).map_err(|_| OpenPgpError::BadKey)?;
                body.push(PK_RSA);
                body.extend(mpi(&k.n_bytes()));
                body.extend(mpi(&k.e_bytes()));
            }
            Alg::Ed25519 => {
                if raw.len() != 32 {
                    return Err(OpenPgpError::BadKey);
                }
                body.push(PK_EDDSA);
                body.push(OID_ED25519.len() as u8);
                body.extend_from_slice(OID_ED25519);
                body.extend(mpi(&[&[0x40], raw].concat()));
            }
            Alg::EcdsaP256 | Alg::EcdsaP384 | Alg::EcdsaP521 => {
                let (oid, len) = match alg {
                    Alg::EcdsaP256 => (OID_P256, 65),
                    Alg::EcdsaP384 => (OID_P384, 97),
                    _ => (OID_P521, 133),
                };
                if raw.len() != len || raw[0] != 4 {
                    return Err(OpenPgpError::BadKey);
                }
                body.push(PK_ECDSA);
                body.push(oid.len() as u8);
                body.extend_from_slice(oid);
                body.extend(mpi(raw));
            }
            other => return Err(OpenPgpError::Unsupported(format!("{other:?}"))),
        }
        Ok(Self { alg, created, body })
    }

    /// The public key packet body (RFC 9580, 5.5.2).
    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// The v4 fingerprint: SHA-1 over 0x99, a two-byte length and the body.
    #[must_use]
    pub fn fingerprint(&self) -> [u8; 20] {
        v4_fingerprint(&self.body)
    }

    /// The fingerprint as GnuPG prints it, upper-case hex.
    #[must_use]
    pub fn fingerprint_hex(&self) -> String {
        hex::encode_upper(self.fingerprint())
    }

    /// The low 64 bits of the fingerprint.
    #[must_use]
    pub fn key_id(&self) -> [u8; 8] {
        let f = self.fingerprint();
        let mut id = [0; 8];
        id.copy_from_slice(&f[12..]);
        id
    }

    /// The OpenPGP public key algorithm id.
    #[must_use]
    pub fn pk_algo(&self) -> u8 {
        self.body[5]
    }

    /// Public key packet (tag 6).
    #[must_use]
    pub fn packet(&self) -> Vec<u8> {
        packet(6, &self.body)
    }
}

fn v4_fingerprint(body: &[u8]) -> [u8; 20] {
    use sha1::Digest as _;
    let mut h = sha1::Sha1::new();
    h.update([0x99]);
    h.update((body.len() as u16).to_be_bytes());
    h.update(body);
    h.finalize().into()
}

// --- Signatures ---------------------------------------------------------

/// Signature types used here (RFC 9580, 5.2.1).
pub const SIG_BINARY: u8 = 0x00;
pub const SIG_POSITIVE_CERTIFICATION: u8 = 0x13;

/// A v4 signature before the phone has signed it: everything that goes into
/// the digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigBuilder {
    sig_type: u8,
    pk_algo: u8,
    hash: HashAlg,
    key_id: [u8; 8],
    hashed: Vec<u8>,
}

impl SigBuilder {
    /// A detached signature over a binary document (what Git asks for):
    /// creation time and issuer fingerprint hashed, issuer key ID unhashed.
    #[must_use]
    pub fn binary(key: &PublicKey, created: u32) -> Self {
        Self::new(SIG_BINARY, key, created, &[])
    }

    /// The self-certification binding a user ID to the key: may certify (its
    /// own user ID) and sign; preferences for AES-256 and SHA-256; features:
    /// v1 SEIPD.
    #[must_use]
    pub fn certification(key: &PublicKey, created: u32) -> Self {
        let extra = [
            subpacket(27, &[0x03]),
            subpacket(11, &[9, 8, 7]),
            subpacket(21, &[8, 10, 9]),
            subpacket(30, &[0x01]),
        ]
        .concat();
        Self::new(SIG_POSITIVE_CERTIFICATION, key, created, &extra)
    }

    fn new(sig_type: u8, key: &PublicKey, created: u32, extra: &[u8]) -> Self {
        let mut issuer = vec![4];
        issuer.extend_from_slice(&key.fingerprint());
        let hashed = [
            subpacket(33, &issuer),
            subpacket(2, &created.to_be_bytes()),
            extra.to_vec(),
        ]
        .concat();
        Self {
            sig_type,
            pk_algo: key.pk_algo(),
            hash: hash_for(&key.alg),
            key_id: key.key_id(),
            hashed,
        }
    }

    #[must_use]
    pub fn hash(&self) -> HashAlg {
        self.hash
    }

    fn hashed_part(&self) -> Result<Vec<u8>, OpenPgpError> {
        let mut out = vec![4, self.sig_type, self.pk_algo, self.hash.id()];
        out.extend_from_slice(&len16(self.hashed.len())?);
        out.extend_from_slice(&self.hashed);
        Ok(out)
    }

    fn digest_of(&self, prefix: &[&[u8]]) -> Result<Vec<u8>, OpenPgpError> {
        let part = self.hashed_part()?;
        let mut h = self.hash.hasher();
        for p in prefix {
            h.update(p);
        }
        h.update(&part);
        h.update(&[4, 0xff]);
        h.update(&(part.len() as u32).to_be_bytes());
        Ok(h.finish())
    }

    /// The digest of a binary document signature.
    ///
    /// # Errors
    /// Never in practice (the hashed area is short).
    pub fn digest_document(&self, data: &[u8]) -> Result<Vec<u8>, OpenPgpError> {
        self.digest_of(&[data])
    }

    /// The digest of a certification of `user_id` on `key`.
    ///
    /// # Errors
    /// The user ID is too long.
    pub fn digest_user_id(&self, key: &PublicKey, user_id: &str) -> Result<Vec<u8>, OpenPgpError> {
        let uid = user_id.as_bytes();
        let klen = len16(key.body.len())?;
        let ulen = u32::try_from(uid.len())
            .map_err(|_| OpenPgpError::Packet("user ID too long".into()))?
            .to_be_bytes();
        self.digest_of(&[&[0x99], &klen, &key.body, &[0xb4], &ulen, uid])
    }

    /// The signature packet (tag 2) from the digest and the phone's raw
    /// signature: DER ECDSA, raw Ed25519 (R ‖ S) or the PKCS#1 v1.5 block.
    ///
    /// # Errors
    /// The signature does not have the shape the key type produces.
    pub fn packet(&self, digest: &[u8], raw: &[u8]) -> Result<Vec<u8>, OpenPgpError> {
        if digest.len() != self.hash.digest_len() {
            return Err(OpenPgpError::BadDigest("wrong length".into()));
        }
        let mut body = self.hashed_part()?;
        let unhashed = subpacket(16, &self.key_id);
        body.extend_from_slice(&len16(unhashed.len())?);
        body.extend_from_slice(&unhashed);
        body.extend_from_slice(&digest[..2]);
        match self.pk_algo {
            PK_RSA => {
                if raw.len() < 256 {
                    return Err(OpenPgpError::BadSignature);
                }
                body.extend(mpi(raw));
            }
            PK_EDDSA => {
                if raw.len() != 64 {
                    return Err(OpenPgpError::BadSignature);
                }
                body.extend(mpi(&raw[..32]));
                body.extend(mpi(&raw[32..]));
            }
            _ => {
                let (r, s) = der_ecdsa(raw).ok_or(OpenPgpError::BadSignature)?;
                body.extend(mpi(r));
                body.extend(mpi(s));
            }
        }
        Ok(packet(2, &body))
    }
}

/// r and s from a DER ECDSA signature.
fn der_ecdsa(der: &[u8]) -> Option<(&[u8], &[u8])> {
    fn tlv(b: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
        if b.first() != Some(&tag) {
            return None;
        }
        let (len, rest) = match *b.get(1)? {
            n if n < 0x80 => (n as usize, &b[2..]),
            0x81 => (*b.get(2)? as usize, &b[3..]),
            _ => return None,
        };
        (rest.len() >= len).then(|| (&rest[..len], &rest[len..]))
    }
    let (seq, tail) = tlv(der, 0x30)?;
    let (r, rest) = tlv(seq, 0x02)?;
    let (s, end) = tlv(rest, 0x02)?;
    (tail.is_empty() && end.is_empty() && !r.is_empty() && !s.is_empty()).then_some((r, s))
}

/// User ID packet (tag 13).
#[must_use]
pub fn user_id_packet(user_id: &str) -> Vec<u8> {
    packet(13, user_id.as_bytes())
}

/// A transferable public key: key, user ID, self-certification.
#[must_use]
pub fn certificate(key: &PublicKey, user_id: &str, certification: &[u8]) -> Vec<u8> {
    [
        key.packet(),
        user_id_packet(user_id),
        certification.to_vec(),
    ]
    .concat()
}

// --- ASCII armour -------------------------------------------------------

pub const ARMOR_SIGNATURE: &str = "PGP SIGNATURE";
pub const ARMOR_PUBLIC_KEY: &str = "PGP PUBLIC KEY BLOCK";

fn crc24(data: &[u8]) -> u32 {
    let mut crc: u32 = 0x00b7_04ce;
    for &b in data {
        crc ^= u32::from(b) << 16;
        for _ in 0..8 {
            crc <<= 1;
            if crc & 0x0100_0000 != 0 {
                crc ^= 0x0186_4cfb;
            }
        }
    }
    crc & 0x00ff_ffff
}

/// ASCII armour with a CRC-24 line, as GnuPG writes it.
#[must_use]
pub fn armor(kind: &str, data: &[u8]) -> String {
    use base64ct::{Base64, Encoding};
    let b64 = Base64::encode_string(data);
    let mut out = format!("-----BEGIN {kind}-----\n\n");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap_or_default());
        out.push('\n');
    }
    let crc = crc24(data).to_be_bytes();
    out.push('=');
    out.push_str(&Base64::encode_string(&crc[1..]));
    out.push_str(&format!("\n-----END {kind}-----\n"));
    out
}

/// The kind and the bytes of the first armoured block in `text`. Headers
/// are skipped; a CRC line, when present, must match.
///
/// # Errors
/// No complete block, bad base64 or a CRC mismatch.
pub fn dearmor(text: &str) -> Result<(String, Vec<u8>), OpenPgpError> {
    use base64ct::{Base64, Encoding};
    let mut lines = text.lines().map(str::trim_end);
    let kind = lines
        .by_ref()
        .find_map(|l| {
            l.strip_prefix("-----BEGIN ")
                .and_then(|k| k.strip_suffix("-----"))
        })
        .ok_or_else(|| OpenPgpError::Armor("no BEGIN line".into()))?
        .to_owned();
    // Armour headers end at the first blank line.
    let mut body = Vec::new();
    let mut in_headers = true;
    let mut crc = None;
    let mut ended = false;
    for l in lines {
        if in_headers {
            if l.is_empty() {
                in_headers = false;
            } else if !l.contains(':') {
                in_headers = false;
                body.push(l);
            }
            continue;
        }
        if l.starts_with("-----END ") {
            ended = true;
            break;
        }
        if let Some(c) = l.strip_prefix('=') {
            crc = Some(c.to_owned());
            continue;
        }
        body.push(l);
    }
    if !ended {
        return Err(OpenPgpError::Armor("no END line".into()));
    }
    let data =
        Base64::decode_vec(&body.concat()).map_err(|_| OpenPgpError::Armor("bad base64".into()))?;
    if let Some(c) = crc {
        let want =
            Base64::decode_vec(&c).map_err(|_| OpenPgpError::Armor("bad checksum".into()))?;
        if want != crc24(&data).to_be_bytes()[1..] {
            return Err(OpenPgpError::Armor("checksum mismatch".into()));
        }
    }
    Ok((kind, data))
}

// --- Reading packets ----------------------------------------------------

#[cfg(feature = "openpgp-secret")]
/// One packet from a binary stream: tag and body.
#[derive(Debug)]
struct Packet<'a> {
    tag: u8,
    body: &'a [u8],
}

#[cfg(feature = "openpgp-secret")]
fn packets(mut data: &[u8]) -> Result<Vec<Packet<'_>>, OpenPgpError> {
    let bad = |w: &str| OpenPgpError::Packet(w.into());
    let mut out = Vec::new();
    while let Some(&h) = data.first() {
        if h & 0x80 == 0 {
            return Err(bad("not a packet header"));
        }
        let (tag, len, hdr) = if h & 0x40 != 0 {
            let a = *data.get(1).ok_or_else(|| bad("truncated"))? as usize;
            match a {
                0..=191 => (h & 0x3f, a, 2),
                192..=223 => {
                    let b = *data.get(2).ok_or_else(|| bad("truncated"))? as usize;
                    (h & 0x3f, ((a - 192) << 8) + b + 192, 3)
                }
                255 => {
                    let l = data.get(2..6).ok_or_else(|| bad("truncated"))?;
                    (
                        h & 0x3f,
                        u32::from_be_bytes([l[0], l[1], l[2], l[3]]) as usize,
                        6,
                    )
                }
                _ => return Err(bad("partial lengths are not used in keys")),
            }
        } else {
            let tag = (h >> 2) & 0x0f;
            match h & 3 {
                0 => (
                    tag,
                    *data.get(1).ok_or_else(|| bad("truncated"))? as usize,
                    2,
                ),
                1 => {
                    let l = data.get(1..3).ok_or_else(|| bad("truncated"))?;
                    (tag, u16::from_be_bytes([l[0], l[1]]) as usize, 3)
                }
                2 => {
                    let l = data.get(1..5).ok_or_else(|| bad("truncated"))?;
                    (
                        tag,
                        u32::from_be_bytes([l[0], l[1], l[2], l[3]]) as usize,
                        5,
                    )
                }
                _ => return Err(bad("indeterminate length")),
            }
        };
        let body = data.get(hdr..hdr + len).ok_or_else(|| bad("truncated"))?;
        out.push(Packet { tag, body });
        data = &data[hdr + len..];
    }
    Ok(out)
}

#[cfg(feature = "openpgp-secret")]
/// A reader over a packet body.
struct Cursor<'a>(&'a [u8]);

#[cfg(feature = "openpgp-secret")]
impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], OpenPgpError> {
        if self.0.len() < n {
            return Err(OpenPgpError::Packet("truncated key".into()));
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }

    fn u8(&mut self) -> Result<u8, OpenPgpError> {
        Ok(self.take(1)?[0])
    }

    fn mpi(&mut self) -> Result<&'a [u8], OpenPgpError> {
        let b = self.take(2)?;
        let bits = u16::from_be_bytes([b[0], b[1]]) as usize;
        self.take(bits.div_ceil(8))
    }

    fn oid(&mut self) -> Result<&'a [u8], OpenPgpError> {
        let n = self.u8()? as usize;
        self.take(n)
    }
}

#[cfg(feature = "openpgp-secret")]
/// The public fields of a v4 key packet body.
#[derive(Debug)]
struct KeyFields<'a> {
    /// The public part of the body (what the fingerprint covers).
    public: &'a [u8],
    created: u32,
    alg: Option<Alg>,
    /// Public MPIs or point, for checking the secret against.
    material: Vec<&'a [u8]>,
    /// What follows the public part (secret key packets).
    rest: &'a [u8],
}

#[cfg(feature = "openpgp-secret")]
fn key_fields(body: &[u8]) -> Result<KeyFields<'_>, OpenPgpError> {
    let mut c = Cursor(body);
    let version = c.u8()?;
    if version != 4 {
        return Err(OpenPgpError::Unsupported(format!("version {version} keys")));
    }
    let t = c.take(4)?;
    let created = u32::from_be_bytes([t[0], t[1], t[2], t[3]]);
    let algo = c.u8()?;
    let mut material = Vec::new();
    let alg = match algo {
        1..=3 => {
            material.push(c.mpi()?);
            material.push(c.mpi()?);
            Some(Alg::Rsa)
        }
        19 => {
            let oid = c.oid()?;
            material.push(c.mpi()?);
            match oid {
                OID_P256 => Some(Alg::EcdsaP256),
                OID_P384 => Some(Alg::EcdsaP384),
                OID_P521 => Some(Alg::EcdsaP521),
                _ => None,
            }
        }
        22 => {
            let oid = c.oid()?;
            material.push(c.mpi()?);
            (oid == OID_ED25519).then_some(Alg::Ed25519)
        }
        18 => {
            c.oid()?;
            c.mpi()?;
            let n = c.u8()? as usize;
            c.take(n)?;
            None
        }
        16 => {
            for _ in 0..3 {
                c.mpi()?;
            }
            None
        }
        17 => {
            for _ in 0..4 {
                c.mpi()?;
            }
            None
        }
        25 => {
            c.take(32)?;
            None
        }
        26 => {
            c.take(56)?;
            None
        }
        _ => {
            return Err(OpenPgpError::Unsupported(format!(
                "public key algorithm {algo}"
            )));
        }
    };
    let used = body.len() - c.0.len();
    Ok(KeyFields {
        public: &body[..used],
        created,
        alg,
        material,
        rest: c.0,
    })
}

#[cfg(feature = "openpgp-secret")]
pub use secret::*;

#[cfg(feature = "openpgp-secret")]
mod secret {
    //! Secret keys from `gpg --export-secret-keys` (laptop only).

    use aes::cipher::{BlockCipherEncrypt, KeyInit};
    use p256::pkcs8::EncodePrivateKey;
    use rsa::BoxedUint;
    use zeroize::Zeroizing;

    use super::{
        Alg, KeyFields, OpenPgpError, PublicKey, dearmor, key_fields, packet, packets,
        v4_fingerprint,
    };

    /// One key of a secret key export, its secret still protected.
    #[derive(Debug, Clone)]
    pub struct SecretKeyEntry {
        /// Upper-case hex.
        pub fingerprint: String,
        pub created: u32,
        /// `None`: a type nutus cannot hold (it stays out of the import).
        pub alg: Option<Alg>,
        pub primary: bool,
        pub protected: bool,
        /// The key is only a stub (`gnu-dummy`, e.g. on a smart card).
        pub stub: bool,
        body: Vec<u8>,
    }

    /// `gpg --export-secret-keys` output: its keys, its user IDs and the
    /// matching public certificate.
    #[derive(Debug, Clone)]
    pub struct SecretKeyring {
        pub keys: Vec<SecretKeyEntry>,
        pub user_ids: Vec<String>,
        /// The transferable public key: the same packets with the secrets
        /// removed (binary).
        pub public_cert: Vec<u8>,
    }

    /// The parts of [`SecretKeyEntry`] secrets that matter, decrypted.
    pub struct Unlocked {
        pub pkcs8: Zeroizing<Vec<u8>>,
        pub public: PublicKey,
    }

    impl std::fmt::Debug for Unlocked {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("Unlocked")
                .field("pkcs8", &"[redacted]")
                .field("public", &self.public)
                .finish()
        }
    }

    /// Reads an armoured or binary secret key export.
    ///
    /// # Errors
    /// Not OpenPGP, or not a secret key.
    pub fn read_secret_keys(data: &[u8]) -> Result<SecretKeyring, OpenPgpError> {
        let binary;
        let bytes = if data.first().is_some_and(|b| b & 0x80 != 0) {
            data
        } else {
            let text = std::str::from_utf8(data)
                .map_err(|_| OpenPgpError::Armor("neither armoured nor binary".into()))?;
            let (kind, b) = dearmor(text)?;
            if kind != "PGP PRIVATE KEY BLOCK" {
                return Err(OpenPgpError::Armor(format!(
                    "{kind}, not a secret key; export it with gpg --export-secret-keys --armor"
                )));
            }
            binary = b;
            &binary
        };
        let mut ring = SecretKeyring {
            keys: Vec::new(),
            user_ids: Vec::new(),
            public_cert: Vec::new(),
        };
        // Drop the signatures of a subkey that cannot be carried.
        let mut skipping = false;
        for p in packets(bytes)? {
            match p.tag {
                5 | 7 => {
                    let f = match key_fields(p.body) {
                        Ok(f) => f,
                        Err(e) if p.tag == 5 => return Err(e),
                        Err(_) => {
                            skipping = true;
                            continue;
                        }
                    };
                    skipping = false;
                    let (protected, stub) = protection_of(f.rest);
                    ring.keys.push(SecretKeyEntry {
                        fingerprint: hex::encode_upper(v4_fingerprint(f.public)),
                        created: f.created,
                        alg: f.alg,
                        primary: p.tag == 5,
                        protected,
                        stub,
                        body: p.body.to_vec(),
                    });
                    ring.public_cert
                        .extend(packet(if p.tag == 5 { 6 } else { 14 }, f.public));
                }
                13 => {
                    skipping = false;
                    ring.user_ids
                        .push(String::from_utf8_lossy(p.body).into_owned());
                    ring.public_cert.extend(packet(13, p.body));
                }
                17 => {
                    skipping = false;
                    ring.public_cert.extend(packet(17, p.body));
                }
                2 if !skipping => ring.public_cert.extend(packet(2, p.body)),
                _ => {}
            }
        }
        if ring.keys.first().is_none_or(|k| !k.primary) {
            return Err(OpenPgpError::Packet("no secret key in the input".into()));
        }
        Ok(ring)
    }

    fn protection_of(rest: &[u8]) -> (bool, bool) {
        match rest.first() {
            Some(0) | None => (false, false),
            Some(254 | 255) => {
                // usage, cipher, S2K type, hash: a gnu-dummy S2K is 101.
                let stub = rest.get(2) == Some(&101);
                (true, stub)
            }
            Some(_) => (true, false),
        }
    }

    impl SecretKeyEntry {
        /// Decrypts the secret and turns it into PKCS#8 for `ImportKey`.
        /// `passphrase` is called only for a protected key.
        ///
        /// # Errors
        /// Unsupported protection or key type, a wrong passphrase, or a
        /// secret that does not match the public key.
        pub fn unlock(
            &self,
            passphrase: impl FnOnce() -> Result<Zeroizing<String>, OpenPgpError>,
        ) -> Result<Unlocked, OpenPgpError> {
            let f = key_fields(&self.body)?;
            let alg = f.alg.clone().ok_or_else(|| {
                OpenPgpError::Unsupported(
                    "key type; nutus holds Ed25519, ECDSA (P-256, P-384, P-521) and RSA".into(),
                )
            })?;
            if self.stub {
                return Err(OpenPgpError::Unsupported(
                    "a key stub: the secret is on a smart card or not exported".into(),
                ));
            }
            let secret = decrypt(f.rest, passphrase)?;
            let pkcs8 = to_pkcs8(alg.clone(), &f, &secret)?;
            let info = crate::keyimport::inspect_pkcs8(&pkcs8)
                .map_err(|e| OpenPgpError::Unsupported(e.to_string()))?;
            let public = PublicKey::from_spki(alg, &info.public_key, f.created)?;
            if public.body() != f.public {
                return Err(OpenPgpError::Packet(
                    "the secret does not match the public key".into(),
                ));
            }
            let pkcs8 = crate::keyimport::canonical_pkcs8(&pkcs8)
                .map_err(|e| OpenPgpError::Unsupported(e.to_string()))?;
            Ok(Unlocked { pkcs8, public })
        }
    }

    /// The plaintext secret MPIs, checksum verified.
    fn decrypt(
        rest: &[u8],
        passphrase: impl FnOnce() -> Result<Zeroizing<String>, OpenPgpError>,
    ) -> Result<Zeroizing<Vec<u8>>, OpenPgpError> {
        let bad = |w: &str| OpenPgpError::Packet(w.into());
        let (&usage, rest) = rest.split_first().ok_or_else(|| bad("no secret"))?;
        if usage == 0 {
            let (mpis, sum) = rest.split_at(rest.len().checked_sub(2).ok_or_else(|| bad("short"))?);
            check_sum16(mpis, sum)?;
            return Ok(Zeroizing::new(mpis.to_vec()));
        }
        if usage == 253 {
            return Err(OpenPgpError::Unsupported(
                "AEAD-protected secret keys; export with GnuPG 2.4 or remove the passphrase".into(),
            ));
        }
        if usage != 254 && usage != 255 {
            return Err(OpenPgpError::Unsupported(
                "legacy secret key protection; set a new passphrase with gpg --edit-key, passwd"
                    .into(),
            ));
        }
        let mut c = super::Cursor(rest);
        let sym = c.u8()?;
        let key_len = match sym {
            7 => 16,
            8 => 24,
            9 => 32,
            _ => {
                return Err(OpenPgpError::Unsupported(format!(
                    "secret key cipher {sym}; only AES is supported"
                )));
            }
        };
        let s2k_type = c.u8()?;
        let hash = c.u8()?;
        let (salt, count) = match s2k_type {
            0 => (&[][..], 0),
            1 => (c.take(8)?, 0),
            3 => {
                let salt = c.take(8)?;
                let b = c.u8()? as usize;
                (salt, (16 + (b & 15)) << ((b >> 4) + 6))
            }
            _ => return Err(OpenPgpError::Unsupported(format!("S2K type {s2k_type}"))),
        };
        let iv = c.take(16)?;
        let pass = passphrase()?;
        let key = s2k(hash, salt, count, pass.as_bytes(), key_len)?;
        let mut plain = Zeroizing::new(c.0.to_vec());
        cfb_decrypt(&key, iv, &mut plain)?;
        if usage == 254 {
            let n = plain.len().checked_sub(20).ok_or_else(|| bad("short"))?;
            use sha1::Digest;
            let sum: [u8; 20] = sha1::Sha1::digest(&plain[..n]).into();
            if sum[..] != plain[n..] {
                return Err(OpenPgpError::Passphrase);
            }
            plain.truncate(n);
        } else {
            let n = plain.len().checked_sub(2).ok_or_else(|| bad("short"))?;
            let (mpis, sum) = plain.split_at(n);
            check_sum16(mpis, sum).map_err(|_| OpenPgpError::Passphrase)?;
            plain.truncate(n);
        }
        Ok(plain)
    }

    fn check_sum16(data: &[u8], sum: &[u8]) -> Result<(), OpenPgpError> {
        let s = data.iter().fold(0u16, |a, &b| a.wrapping_add(u16::from(b)));
        if s.to_be_bytes()[..] != *sum {
            return Err(OpenPgpError::Packet("secret key checksum".into()));
        }
        Ok(())
    }

    /// String-to-key (RFC 9580, 3.7.1): simple, salted or iterated and salted.
    fn s2k(
        hash: u8,
        salt: &[u8],
        count: usize,
        pass: &[u8],
        len: usize,
    ) -> Result<Zeroizing<Vec<u8>>, OpenPgpError> {
        use sha2::Digest;
        fn run<D: Digest>(pre: usize, salt: &[u8], pass: &[u8], count: usize) -> Vec<u8> {
            let mut h = D::new();
            h.update(vec![0u8; pre]);
            let unit = [salt, pass].concat();
            let total = count.max(unit.len());
            let mut left = total;
            while left > 0 {
                let n = left.min(unit.len());
                h.update(&unit[..n]);
                left -= n;
            }
            let out = h.finalize().to_vec();
            let mut unit = unit;
            zeroize::Zeroize::zeroize(&mut unit);
            out
        }
        let mut out = Zeroizing::new(Vec::new());
        let mut pre = 0;
        while out.len() < len {
            let part = match hash {
                2 => run::<sha1::Sha1>(pre, salt, pass, count),
                8 => run::<sha2::Sha256>(pre, salt, pass, count),
                9 => run::<sha2::Sha384>(pre, salt, pass, count),
                10 => run::<sha2::Sha512>(pre, salt, pass, count),
                _ => return Err(OpenPgpError::Unsupported(format!("S2K hash {hash}"))),
            };
            out.extend_from_slice(&part);
            pre += 1;
        }
        out.truncate(len);
        Ok(out)
    }

    /// AES in CFB mode, as for secret key material (no resynchronisation).
    fn cfb_decrypt(key: &[u8], iv: &[u8], data: &mut [u8]) -> Result<(), OpenPgpError> {
        fn run<C: BlockCipherEncrypt + KeyInit>(
            key: &[u8],
            iv: &[u8],
            data: &mut [u8],
        ) -> Result<(), OpenPgpError> {
            let c =
                C::new_from_slice(key).map_err(|_| OpenPgpError::Packet("key length".into()))?;
            let mut fr = aes::cipher::Block::<C>::default();
            fr.copy_from_slice(iv);
            for chunk in data.chunks_mut(16) {
                let mut ks = fr.clone();
                c.encrypt_block(&mut ks);
                fr[..chunk.len()].copy_from_slice(chunk);
                for (b, k) in chunk.iter_mut().zip(ks.iter()) {
                    *b ^= k;
                }
            }
            Ok(())
        }
        match key.len() {
            16 => run::<aes::Aes128>(key, iv, data),
            24 => run::<aes::Aes192>(key, iv, data),
            _ => run::<aes::Aes256>(key, iv, data),
        }
    }

    fn padded(b: &[u8], len: usize) -> Result<Zeroizing<Vec<u8>>, OpenPgpError> {
        let start = b.iter().position(|&x| x != 0).unwrap_or(b.len());
        let b = &b[start..];
        if b.len() > len {
            return Err(OpenPgpError::Packet("secret too long".into()));
        }
        let mut out = Zeroizing::new(vec![0; len - b.len()]);
        out.extend_from_slice(b);
        Ok(out)
    }

    fn to_pkcs8(
        alg: Alg,
        f: &KeyFields<'_>,
        secret: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, OpenPgpError> {
        let mut c = super::Cursor(secret);
        let bad = || OpenPgpError::Packet("secret key material".into());
        let doc = match alg {
            Alg::Ed25519 => {
                let seed = padded(c.mpi()?, 32)?;
                let mut out = Zeroizing::new(crate::keyimport::ED25519_V1_PREFIX.to_vec());
                out.extend_from_slice(&seed);
                return Ok(out);
            }
            Alg::EcdsaP256 => p256::SecretKey::from_slice(&padded(c.mpi()?, 32)?)
                .map_err(|_| bad())?
                .to_pkcs8_der(),
            Alg::EcdsaP384 => p384::SecretKey::from_slice(&padded(c.mpi()?, 48)?)
                .map_err(|_| bad())?
                .to_pkcs8_der(),
            Alg::EcdsaP521 => p521::SecretKey::from_slice(&padded(c.mpi()?, 66)?)
                .map_err(|_| bad())?
                .to_pkcs8_der(),
            Alg::Rsa => {
                let _d = c.mpi()?;
                let p = c.mpi()?;
                let q = c.mpi()?;
                let uint =
                    |b: &[u8]| BoxedUint::from_be_slice(b, (b.len() * 8) as u32).map_err(|_| bad());
                let e = uint(f.material[1])?;
                let k =
                    rsa::PrivateKey::from_primes(vec![uint(p)?, uint(q)?], e).map_err(|_| bad())?;
                k.to_pkcs8_der()
            }
            _ => return Err(bad()),
        }
        .map_err(|_| bad())?;
        Ok(Zeroizing::new(doc.as_bytes().to_vec()))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use p256::pkcs8::EncodePublicKey;

    #[test]
    fn mpi_encoding() {
        assert_eq!(mpi(&[0, 0, 1]), [0, 1, 1]);
        assert_eq!(mpi(&[0x01, 0xff]), [0, 9, 1, 0xff]);
        assert_eq!(mpi(&[0x80]), [0, 8, 0x80]);
        assert_eq!(mpi(&[]), [0, 0]);
    }

    #[test]
    fn crc24_matches_rfc() {
        // RFC 9580, 6.1: the CRC of no data is the initial value.
        assert_eq!(crc24(b""), 0x00b7_04ce);
    }

    #[test]
    fn armor_round_trip() {
        let data: Vec<u8> = (0..=255).collect();
        let a = armor(ARMOR_SIGNATURE, &data);
        assert_eq!(dearmor(&a).unwrap(), (ARMOR_SIGNATURE.to_owned(), data));
        let broken = a.replace("\n=", "\n=A");
        assert!(dearmor(&broken).is_err());
    }

    #[test]
    fn sign_input_checks_digest() {
        let d = [7u8; 32];
        assert_eq!(sign_input(Alg::EcdsaP256, "sha256", &d).unwrap(), d);
        assert_eq!(sign_input(Alg::Rsa, "sha256", &d).unwrap().len(), 19 + 32);
        assert!(sign_input(Alg::EcdsaP384, "sha256", &d).is_err());
        assert!(sign_input(Alg::Ed25519, "sha256", &d[..31]).is_err());
    }

    #[test]
    fn ed25519_signature_verifies() {
        use ed25519_dalek::{Signer, SigningKey, Verifier};
        let sk = SigningKey::from_bytes(&[3; 32]);
        let spki = sk.verifying_key().to_public_key_der().unwrap();
        let key = PublicKey::from_spki(Alg::Ed25519, spki.as_bytes(), 1_700_000_000).unwrap();
        let b = SigBuilder::binary(&key, 1_700_000_100);
        let digest = b.digest_document(b"hello").unwrap();
        let raw = sk.sign(&digest).to_bytes();
        sk.verifying_key()
            .verify(&digest, &ed25519_dalek::Signature::from_bytes(&raw))
            .unwrap();
        let input = sign_input(Alg::Ed25519, "sha256", &digest).unwrap();
        assert!(verify_raw(&Alg::Ed25519, spki.as_bytes(), &input, &raw));
        assert!(!verify_raw(&Alg::Ed25519, spki.as_bytes(), b"other", &raw));
        let p = b.packet(&digest, &raw).unwrap();
        assert_eq!(p[0], 0xc2);
        #[cfg(feature = "openpgp-secret")]
        assert_eq!(packets(&p).unwrap().len(), 1);
    }
}
