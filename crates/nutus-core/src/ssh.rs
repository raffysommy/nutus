// SPDX-License-Identifier: GPL-3.0-or-later
//! SSH data that both the laptop and the phone check (`protocol/ssh.md`):
//! public keys in SSH wire format, `session-bind@openssh.com` host
//! signatures, the user-authentication request an agent is asked to sign,
//! and signatures converted from what the Android Keystore returns.
//!
//! The phone trusts nothing the laptop says about the destination: it
//! verifies each host signature itself and shows only those hosts as
//! verified.

use sha2::{Digest, Sha256};
use signature::Verifier;
use ssh_key::public::{EcdsaPublicKey, Ed25519PublicKey, KeyData, RsaPublicKey};
use ssh_key::{Algorithm, Mpint, Signature};

use crate::msg::{Alg, SessionBind};

/// Start of an SSHSIG blob (`PROTOCOL.sshsig`); an SSH user-authentication
/// request never starts with it.
pub const SSHSIG_MAGIC: &[u8] = b"SSHSIG";

/// ssh-agent sign flags (draft-miller-ssh-agent, 4.5.1).
pub const FLAG_RSA_SHA2_256: u32 = 2;
pub const FLAG_RSA_SHA2_512: u32 = 4;

/// Why SSH data was rejected. [`SshError::code`] is the stable text used in
/// vectors and logs.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SshError {
    #[error("malformed SSH data")]
    Malformed,
    #[error("unsupported key type")]
    UnsupportedKey,
    #[error("malformed or unsupported public key info")]
    BadSpki,
    #[error("unsupported signature algorithm {0}")]
    BadSignatureAlg(String),
    #[error("host signature does not verify")]
    BadHostSignature,
    #[error("not an SSH user-authentication request")]
    NotUserAuth,
    #[error("an SSHSIG blob is not an SSH authentication")]
    Sshsig,
    #[error("the request is for another key")]
    KeyMismatch,
    #[error("the request's algorithm does not match the key")]
    AlgMismatch,
    #[error("the session does not match the bound host")]
    SessionMismatch,
    #[error("the request names a host key other than the bound host's")]
    HostMismatch,
    #[error("a host other than the last is not marked as forwarding")]
    BadChain,
    #[error("malformed signature from the key store")]
    BadSignature,
    #[error("not SSHSIG data")]
    NotSshsig,
    #[error("unsupported SSHSIG hash")]
    BadHash,
    #[error("SSHSIG namespace not allowed for this key")]
    Namespace,
}

impl SshError {
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::UnsupportedKey => "unsupported-key",
            Self::BadSpki => "bad-spki",
            Self::BadSignatureAlg(_) => "bad-signature-alg",
            Self::BadHostSignature => "bad-host-signature",
            Self::NotUserAuth => "not-userauth",
            Self::Sshsig => "sshsig",
            Self::KeyMismatch => "key-mismatch",
            Self::AlgMismatch => "alg-mismatch",
            Self::SessionMismatch => "session-mismatch",
            Self::HostMismatch => "host-mismatch",
            Self::BadChain => "bad-chain",
            Self::BadSignature => "bad-signature",
            Self::NotSshsig => "not-sshsig",
            Self::BadHash => "bad-hash",
            Self::Namespace => "namespace",
        }
    }
}

// ---------------------------------------------------------------------------
// SSH wire format (RFC 4251, 5)

/// Reads SSH wire-format values from a byte slice.
#[derive(Debug)]
pub struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    #[must_use]
    pub fn new(b: &'a [u8]) -> Self {
        Self(b)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], SshError> {
        if self.0.len() < n {
            return Err(SshError::Malformed);
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }

    pub fn u8(&mut self) -> Result<u8, SshError> {
        Ok(self.take(1)?[0])
    }

    pub fn u32(&mut self) -> Result<u32, SshError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn bool(&mut self) -> Result<bool, SshError> {
        Ok(self.u8()? != 0)
    }

    pub fn string(&mut self) -> Result<&'a [u8], SshError> {
        let n = self.u32()? as usize;
        self.take(n)
    }

    pub fn text(&mut self) -> Result<&'a str, SshError> {
        std::str::from_utf8(self.string()?).map_err(|_| SshError::Malformed)
    }

    #[must_use]
    pub fn rest(&self) -> &'a [u8] {
        self.0
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Fails unless everything was read.
    pub fn finish(&self) -> Result<(), SshError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(SshError::Malformed)
        }
    }
}

/// Appends an SSH `string`.
pub fn put_string(out: &mut Vec<u8>, s: &[u8]) {
    // Every caller's data is bounded by a message limit far below 4 GiB.
    let n = u32::try_from(s.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&n.to_be_bytes());
    out.extend_from_slice(s);
}

/// Appends an SSH `mpint` holding the unsigned big-endian integer `v`.
pub fn put_mpint(out: &mut Vec<u8>, v: &[u8]) {
    let v = strip_zeros(v);
    if v.first().is_some_and(|b| b & 0x80 != 0) {
        let mut padded = Vec::with_capacity(v.len() + 1);
        padded.push(0);
        padded.extend_from_slice(v);
        put_string(out, &padded);
    } else {
        put_string(out, v);
    }
}

fn strip_zeros(v: &[u8]) -> &[u8] {
    let n = v.iter().take_while(|b| **b == 0).count();
    &v[n..]
}

// ---------------------------------------------------------------------------
// DER, just enough for SubjectPublicKeyInfo and ECDSA signatures

mod der {
    use super::SshError;

    /// Reads one TLV with tag `tag`; returns its contents and the rest.
    pub(super) fn read(input: &[u8], tag: u8) -> Result<(&[u8], &[u8]), SshError> {
        let bad = || SshError::BadSpki;
        let (&t, rest) = input.split_first().ok_or_else(bad)?;
        if t != tag {
            return Err(bad());
        }
        let (&l0, mut rest) = rest.split_first().ok_or_else(bad)?;
        let len = if l0 < 0x80 {
            usize::from(l0)
        } else {
            let n = usize::from(l0 & 0x7f);
            if n == 0 || n > 4 || rest.len() < n {
                return Err(bad());
            }
            let mut len = 0usize;
            for &b in &rest[..n] {
                len = (len << 8) | usize::from(b);
            }
            // Definite, minimal lengths only.
            if len < 0x80 || rest[0] == 0 {
                return Err(bad());
            }
            rest = &rest[n..];
            len
        };
        if rest.len() < len {
            return Err(bad());
        }
        Ok(rest.split_at(len))
    }

    pub(super) const SEQUENCE: u8 = 0x30;
    pub(super) const INTEGER: u8 = 0x02;
    pub(super) const BIT_STRING: u8 = 0x03;
    pub(super) const OID: u8 = 0x06;
    pub(super) const NULL: u8 = 0x05;
}

const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
const OID_P521: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x23];
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];

/// Converts a DER SubjectPublicKeyInfo (what `KeyInfo` carries) to a key.
pub fn key_from_spki(spki: &[u8]) -> Result<KeyData, SshError> {
    let (body, rest) = der::read(spki, der::SEQUENCE)?;
    if !rest.is_empty() {
        return Err(SshError::BadSpki);
    }
    let (alg_id, rest) = der::read(body, der::SEQUENCE)?;
    let (bits, rest) = der::read(rest, der::BIT_STRING)?;
    if !rest.is_empty() {
        return Err(SshError::BadSpki);
    }
    let (&unused, key) = bits.split_first().ok_or(SshError::BadSpki)?;
    if unused != 0 {
        return Err(SshError::BadSpki);
    }
    let (oid, params) = der::read(alg_id, der::OID)?;
    match oid {
        OID_EC_PUBLIC_KEY => {
            let (curve, rest) = der::read(params, der::OID)?;
            if !rest.is_empty() || ![OID_P256, OID_P384, OID_P521].contains(&curve) {
                return Err(SshError::BadSpki);
            }
            let k = EcdsaPublicKey::from_sec1_bytes(key).map_err(|_| SshError::BadSpki)?;
            let want = match curve {
                OID_P256 => "nistp256",
                OID_P384 => "nistp384",
                _ => "nistp521",
            };
            if k.curve().as_str() != want {
                return Err(SshError::BadSpki);
            }
            Ok(KeyData::Ecdsa(k))
        }
        OID_ED25519 => {
            if !params.is_empty() {
                return Err(SshError::BadSpki);
            }
            let k: [u8; 32] = key.try_into().map_err(|_| SshError::BadSpki)?;
            Ok(KeyData::Ed25519(Ed25519PublicKey(k)))
        }
        OID_RSA => {
            let (_null, rest) = der::read(params, der::NULL)?;
            if !rest.is_empty() {
                return Err(SshError::BadSpki);
            }
            let (seq, rest) = der::read(key, der::SEQUENCE)?;
            if !rest.is_empty() {
                return Err(SshError::BadSpki);
            }
            let (n, rest) = der::read(seq, der::INTEGER)?;
            let (e, rest) = der::read(rest, der::INTEGER)?;
            if !rest.is_empty() {
                return Err(SshError::BadSpki);
            }
            let mp = |v: &[u8]| Mpint::from_bytes(strip_zeros(v));
            let k = RsaPublicKey::new(
                mp(e).map_err(|_| SshError::BadSpki)?,
                mp(n).map_err(|_| SshError::BadSpki)?,
            )
            .map_err(|_| SshError::BadSpki)?;
            Ok(KeyData::Rsa(k))
        }
        _ => Err(SshError::BadSpki),
    }
}

/// Encodes a key in SSH wire format (RFC 4253 6.6, RFC 5656 3.1,
/// RFC 8709 4). Only the key types [`parse_key`] accepts.
#[must_use]
pub fn key_blob(key: &KeyData) -> Vec<u8> {
    let mut out = Vec::new();
    put_string(&mut out, key.algorithm().as_str().as_bytes());
    match key {
        KeyData::Ecdsa(k) => {
            put_string(&mut out, k.curve().as_str().as_bytes());
            put_string(&mut out, k.as_sec1_bytes());
        }
        KeyData::Ed25519(k) => put_string(&mut out, &k.0),
        KeyData::Rsa(k) => {
            put_mpint(&mut out, k.e().as_bytes());
            put_mpint(&mut out, k.n().as_bytes());
        }
        _ => {}
    }
    out
}

/// Decodes a key in SSH wire format (certificates are not keys here).
pub fn parse_key(blob: &[u8]) -> Result<KeyData, SshError> {
    use ssh_key::encoding::{Decode, Decoder};
    let mut r = Decoder::from_bytes(blob).map_err(|_| SshError::Malformed)?;
    let key = KeyData::decode(&mut r).map_err(|_| SshError::UnsupportedKey)?;
    if !r.is_finished() {
        return Err(SshError::Malformed);
    }
    match key {
        KeyData::Ecdsa(_) | KeyData::Ed25519(_) | KeyData::Rsa(_) => Ok(key),
        _ => Err(SshError::UnsupportedKey),
    }
}

/// The OpenSSH SHA-256 fingerprint of a key blob: `SHA256:` and unpadded
/// base64, as `ssh-keygen -l` prints it.
#[must_use]
pub fn fingerprint(blob: &[u8]) -> String {
    format!("SHA256:{}", b64_nopad(&Sha256::digest(blob)))
}

fn b64_nopad(b: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..=c.len() {
            s.push(char::from(T[(n >> (18 - 6 * i)) as usize & 63]));
        }
    }
    s
}

fn b64(b: &[u8]) -> String {
    let mut s = b64_nopad(b);
    while !s.len().is_multiple_of(4) {
        s.push('=');
    }
    s
}

/// The SSH algorithm name of a key (`ecdsa-sha2-nistp256`, `ssh-ed25519`,
/// `ssh-rsa`).
#[must_use]
pub fn key_type(key: &KeyData) -> String {
    key.algorithm().as_str().to_owned()
}

/// One `authorized_keys` line for a key.
#[must_use]
pub fn authorized_key(key: &KeyData, comment: &str) -> String {
    let line = format!("{} {}", key_type(key), b64(&key_blob(key)));
    if comment.is_empty() {
        line
    } else {
        format!("{line} {comment}")
    }
}

// ---------------------------------------------------------------------------
// Signatures

/// Verifies a full SSH signature (`string alg, string blob`) over `msg`.
/// SHA-1 `ssh-rsa` signatures are refused.
pub fn verify(key: &KeyData, msg: &[u8], sig: &[u8]) -> Result<(), SshError> {
    let sig = Signature::try_from(sig).map_err(|_| SshError::Malformed)?;
    let alg = sig.algorithm();
    let ok_alg = match key {
        KeyData::Rsa(_) => matches!(
            alg,
            Algorithm::Rsa {
                hash: Some(ssh_key::HashAlg::Sha256 | ssh_key::HashAlg::Sha512)
            }
        ),
        _ => alg == key.algorithm(),
    };
    if !ok_alg {
        return Err(SshError::BadSignatureAlg(alg.as_str().to_owned()));
    }
    key.verify(msg, &sig)
        .map_err(|_| SshError::BadHostSignature)
}

/// Verifies a `session-bind` host signature and returns the host key's
/// fingerprint.
pub fn verify_session_bind(b: &SessionBind) -> Result<String, SshError> {
    let key = parse_key(&b.host_key)?;
    verify(&key, &b.session_id, &b.signature)?;
    Ok(fingerprint(&b.host_key))
}

/// Builds the SSH signature for `alg` from what the Keystore returned:
/// DER `ECDSA-Sig-Value` for ECDSA, 64 raw bytes for Ed25519, the raw
/// PKCS#1 v1.5 signature for RSA (`flags` picks SHA-256 or SHA-512).
pub fn ssh_signature(alg: &Alg, raw: &[u8], flags: u32) -> Result<Vec<u8>, SshError> {
    let mut out = Vec::new();
    match alg {
        Alg::EcdsaP256 | Alg::EcdsaP384 | Alg::EcdsaP521 => {
            let (name, size) = match alg {
                Alg::EcdsaP256 => ("ecdsa-sha2-nistp256", 32),
                Alg::EcdsaP384 => ("ecdsa-sha2-nistp384", 48),
                _ => ("ecdsa-sha2-nistp521", 66),
            };
            let bad = |_| SshError::BadSignature;
            let (seq, rest) = der::read(raw, der::SEQUENCE).map_err(bad)?;
            let (r, rest2) = der::read(seq, der::INTEGER).map_err(bad)?;
            let (s, rest3) = der::read(rest2, der::INTEGER).map_err(bad)?;
            if !rest.is_empty() || !rest3.is_empty() {
                return Err(SshError::BadSignature);
            }
            let (r, s) = (strip_zeros(r), strip_zeros(s));
            if r.is_empty() || s.is_empty() || r.len() > size || s.len() > size {
                return Err(SshError::BadSignature);
            }
            let mut inner = Vec::new();
            put_mpint(&mut inner, r);
            put_mpint(&mut inner, s);
            put_string(&mut out, name.as_bytes());
            put_string(&mut out, &inner);
        }
        Alg::Ed25519 => {
            if raw.len() != 64 {
                return Err(SshError::BadSignature);
            }
            put_string(&mut out, b"ssh-ed25519");
            put_string(&mut out, raw);
        }
        Alg::Rsa => {
            let name = rsa_sig_name(flags).ok_or(SshError::BadSignatureAlg("ssh-rsa".into()))?;
            put_string(&mut out, name.as_bytes());
            put_string(&mut out, raw);
        }
        other => return Err(SshError::BadSignatureAlg(other.as_str().to_owned())),
    }
    Ok(out)
}

/// The RSA signature algorithm the agent flags ask for; `None` for SHA-1.
#[must_use]
pub fn rsa_sig_name(flags: u32) -> Option<&'static str> {
    if flags & FLAG_RSA_SHA2_512 != 0 {
        Some("rsa-sha2-512")
    } else if flags & FLAG_RSA_SHA2_256 != 0 {
        Some("rsa-sha2-256")
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// User authentication requests (RFC 4252, 7)

const SSH_MSG_USERAUTH_REQUEST: u8 = 50;

/// The publickey user-authentication request an agent is asked to sign.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserAuth {
    pub session_id: Vec<u8>,
    pub user: String,
    pub service: String,
    /// Signature algorithm the client will use.
    pub alg: String,
    /// The key, SSH wire format.
    pub key: Vec<u8>,
    /// The server's host key, for `publickey-hostbound-v00@openssh.com`
    /// (OpenSSH 8.9+, PROTOCOL 2.5): the server refuses the signature
    /// unless it is its own key.
    pub host_key: Option<Vec<u8>>,
}

/// Parses the data of an agent sign request as a user-authentication
/// request.
pub fn parse_userauth(data: &[u8]) -> Result<UserAuth, SshError> {
    if data.starts_with(SSHSIG_MAGIC) {
        return Err(SshError::Sshsig);
    }
    let not = |_| SshError::NotUserAuth;
    let mut r = Reader::new(data);
    let session_id = r.string().map_err(not)?.to_vec();
    if r.u8().map_err(not)? != SSH_MSG_USERAUTH_REQUEST {
        return Err(SshError::NotUserAuth);
    }
    let user = r.text().map_err(not)?.to_owned();
    let service = r.text().map_err(not)?.to_owned();
    let hostbound = match r.string().map_err(not)? {
        b"publickey" => false,
        HOSTBOUND => true,
        _ => return Err(SshError::NotUserAuth),
    };
    if !r.bool().map_err(not)? {
        return Err(SshError::NotUserAuth);
    }
    let alg = r.text().map_err(not)?.to_owned();
    let key = r.string().map_err(not)?.to_vec();
    let host_key = if hostbound {
        let k = r.string().map_err(not)?;
        if k.is_empty() {
            return Err(SshError::NotUserAuth);
        }
        Some(k.to_vec())
    } else {
        None
    };
    r.finish().map_err(not)?;
    if session_id.is_empty() {
        return Err(SshError::NotUserAuth);
    }
    Ok(UserAuth {
        session_id,
        user,
        service,
        alg,
        key,
        host_key,
    })
}

/// The user-authentication method that names the server's host key.
pub const HOSTBOUND: &[u8] = b"publickey-hostbound-v00@openssh.com";

/// The namespace Git signs with; the only one a `git-ssh` key allows by
/// default.
pub const NAMESPACE_GIT: &str = "git";

/// What the phone may show about SSHSIG data it is asked to sign.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshsigCheck {
    /// Verified: the signature is valid only for this namespace.
    pub namespace: String,
    /// `sha256` or `sha512`.
    pub hash_alg: String,
}

/// The phone's checks of an `sshsig` sign request (`protocol/ssh.md`,
/// "SSHSIG"), in order; `namespaces` are those the key allows.
pub fn check_sshsig(
    data: &[u8],
    key: &[u8],
    flags: u32,
    namespaces: &[String],
) -> Result<SshsigCheck, SshError> {
    let not = |_| SshError::NotSshsig;
    let rest = data.strip_prefix(SSHSIG_MAGIC).ok_or(SshError::NotSshsig)?;
    let mut r = Reader::new(rest);
    let namespace = r.text().map_err(not)?.to_owned();
    let reserved = r.string().map_err(not)?;
    let hash_alg = r.text().map_err(not)?.to_owned();
    let hash = r.string().map_err(not)?;
    r.finish().map_err(not)?;
    if namespace.is_empty() || !reserved.is_empty() {
        return Err(SshError::NotSshsig);
    }
    if !matches!(
        (hash_alg.as_str(), hash.len()),
        ("sha256", 32) | ("sha512", 64)
    ) {
        return Err(SshError::BadHash);
    }
    if !namespaces.contains(&namespace) {
        return Err(SshError::Namespace);
    }
    let rsa_flags = FLAG_RSA_SHA2_256 | FLAG_RSA_SHA2_512;
    let flags_ok = match parse_key(key)? {
        KeyData::Rsa(_) => rsa_sig_name(flags).is_some(),
        _ => flags & rsa_flags == 0,
    };
    if !flags_ok {
        return Err(SshError::AlgMismatch);
    }
    Ok(SshsigCheck {
        namespace,
        hash_alg,
    })
}

/// A host that the request passes through, verified by its signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Host {
    /// Host key, SSH wire format.
    pub key: Vec<u8>,
    pub fingerprint: String,
}

/// What the phone may show about an SSH authentication.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthCheck {
    /// User name requested (reported: the server never sees it signed by
    /// anything the phone can check beyond this request).
    pub user: String,
    /// The host this signature logs in to, when the agent connection was
    /// bound to it; `None` is "destination unknown".
    pub destination: Option<Host>,
    /// Hosts the agent was forwarded through, in order (laptop first).
    pub hops: Vec<Host>,
}

/// Checks an `ssh` sign request for `key` (SSH wire format) with the
/// session bindings of its agent connection.
///
/// - The data must be a publickey user-authentication request for this key,
///   with the key's signature algorithm (RSA: the one the flags ask for).
/// - Every binding's host signature must verify.
/// - Every binding but the last must be marked as forwarding. If the last
///   is not forwarding, the request's session must be that binding's
///   session: the host is then the verified destination. If the last is
///   forwarding, the destination is unknown (a host beyond the last hop).
pub fn check_auth(
    data: &[u8],
    key: &[u8],
    flags: u32,
    binds: &[SessionBind],
) -> Result<AuthCheck, SshError> {
    let ua = parse_userauth(data)?;
    if ua.key != key {
        return Err(SshError::KeyMismatch);
    }
    let parsed = parse_key(key)?;
    let want = match &parsed {
        KeyData::Rsa(_) => rsa_sig_name(flags).map(str::to_owned),
        k => Some(key_type(k)),
    };
    if want.as_deref() != Some(ua.alg.as_str()) {
        return Err(SshError::AlgMismatch);
    }
    let mut hosts = Vec::with_capacity(binds.len());
    for b in binds {
        let fingerprint = verify_session_bind(b)?;
        hosts.push(Host {
            key: b.host_key.clone(),
            fingerprint,
        });
    }
    let Some(last) = binds.last() else {
        return Ok(AuthCheck {
            user: ua.user,
            destination: None,
            hops: Vec::new(),
        });
    };
    if binds[..binds.len() - 1].iter().any(|b| !b.forwarded) {
        return Err(SshError::BadChain);
    }
    if last.forwarded {
        return Ok(AuthCheck {
            user: ua.user,
            destination: None,
            hops: hosts,
        });
    }
    if last.session_id != ua.session_id {
        return Err(SshError::SessionMismatch);
    }
    if ua.host_key.as_ref().is_some_and(|k| *k != last.host_key) {
        return Err(SshError::HostMismatch);
    }
    let destination = hosts.pop();
    Ok(AuthCheck {
        user: ua.user,
        destination,
        hops: hosts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64() {
        assert_eq!(b64(b""), "");
        assert_eq!(b64(b"f"), "Zg==");
        assert_eq!(b64(b"fo"), "Zm8=");
        assert_eq!(b64(b"foo"), "Zm9v");
        assert_eq!(b64_nopad(b"foob"), "Zm9vYg");
    }

    #[test]
    fn mpint() {
        let mut v = Vec::new();
        put_mpint(&mut v, &[0, 0, 0x80, 1]);
        assert_eq!(v, [0, 0, 0, 3, 0, 0x80, 1]);
        v.clear();
        put_mpint(&mut v, &[0, 0x7f]);
        assert_eq!(v, [0, 0, 0, 1, 0x7f]);
        v.clear();
        put_mpint(&mut v, &[0]);
        assert_eq!(v, [0, 0, 0, 0]);
    }

    #[test]
    fn userauth_rejects_sshsig_and_junk() {
        assert_eq!(parse_userauth(b"SSHSIG\0\0\0\x01"), Err(SshError::Sshsig));
        assert_eq!(parse_userauth(b"\0\0\0\x01x"), Err(SshError::NotUserAuth));
        assert_eq!(parse_userauth(b""), Err(SshError::NotUserAuth));
    }

    #[test]
    fn der_rejects_long_form_for_short_lengths() {
        assert!(der::read(&[0x30, 0x81, 0x05, 1, 2, 3, 4, 5], der::SEQUENCE).is_err());
        assert!(der::read(&[0x30, 0x05, 1, 2, 3, 4, 5], der::SEQUENCE).is_ok());
    }
}
