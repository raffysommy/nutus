// SPDX-License-Identifier: GPL-3.0-or-later
//! The token in safe Rust: objects, their attributes, searches and the
//! signing operations of each session. `module.rs` only translates the C
//! calls into these.

use std::collections::{HashMap, VecDeque};

use cryptoki_sys::*;
use nutus_core::msg::Alg;
use nutus_core::openpgp::HashAlg;
use nutus_core::pkcs11 as core;
use sha2::Digest;

use crate::token::{CertInfo, Material, P256_PARAMS, TokenKey};

/// The token's only slot.
pub const SLOT: CK_SLOT_ID = 1;

/// A key with what its objects need.
#[derive(Debug)]
pub struct Loaded {
    pub key: TokenKey,
    pub id: Vec<u8>,
    pub spki: Vec<u8>,
    pub alg: Alg,
    pub material: Material,
    pub cert: Option<CertInfo>,
}

impl Loaded {
    pub fn new(key: TokenKey) -> Option<Self> {
        let material = Material::of(&key).ok()?;
        let cert = key
            .cert
            .as_ref()
            .and_then(|c| hex::decode(c).ok())
            .and_then(|der| CertInfo::parse(&der).ok());
        Some(Self {
            id: hex::decode(&key.id).ok()?,
            spki: hex::decode(&key.spki).ok()?,
            alg: Alg::from_text(&key.alg),
            material,
            cert,
            key,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Private = 1,
    Public = 2,
    Cert = 3,
}

/// Object handles: four per key, so they stay stable for the module's life.
fn handle(key: usize, kind: Kind) -> CK_OBJECT_HANDLE {
    (key as CK_OBJECT_HANDLE) * 4 + kind as CK_OBJECT_HANDLE
}

fn unhandle(h: CK_OBJECT_HANDLE) -> Option<(usize, Kind)> {
    let kind = match h % 4 {
        1 => Kind::Private,
        2 => Kind::Public,
        3 => Kind::Cert,
        _ => return None,
    };
    Some((usize::try_from(h / 4).ok()?, kind))
}

/// What a PKCS#11 mechanism asks of the phone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mech {
    /// `CKM_ECDSA`: the caller hashed.
    Ecdsa,
    /// `CKM_ECDSA_SHA*`: the module hashes.
    EcdsaSha(HashAlg),
    /// `CKM_RSA_PKCS`: the caller gives a DigestInfo.
    RsaPkcs,
    /// `CKM_SHA*_RSA_PKCS`: the module hashes.
    ShaRsaPkcs(HashAlg),
}

pub const EC_MECHS: [CK_MECHANISM_TYPE; 4] = [
    CKM_ECDSA,
    CKM_ECDSA_SHA256,
    CKM_ECDSA_SHA384,
    CKM_ECDSA_SHA512,
];
pub const RSA_MECHS: [CK_MECHANISM_TYPE; 4] = [
    CKM_RSA_PKCS,
    CKM_SHA256_RSA_PKCS,
    CKM_SHA384_RSA_PKCS,
    CKM_SHA512_RSA_PKCS,
];

impl Mech {
    pub fn of(m: CK_MECHANISM_TYPE) -> Option<Self> {
        Some(match m {
            CKM_ECDSA => Self::Ecdsa,
            CKM_ECDSA_SHA256 => Self::EcdsaSha(HashAlg::Sha256),
            CKM_ECDSA_SHA384 => Self::EcdsaSha(HashAlg::Sha384),
            CKM_ECDSA_SHA512 => Self::EcdsaSha(HashAlg::Sha512),
            CKM_RSA_PKCS => Self::RsaPkcs,
            CKM_SHA256_RSA_PKCS => Self::ShaRsaPkcs(HashAlg::Sha256),
            CKM_SHA384_RSA_PKCS => Self::ShaRsaPkcs(HashAlg::Sha384),
            CKM_SHA512_RSA_PKCS => Self::ShaRsaPkcs(HashAlg::Sha512),
            _ => return None,
        })
    }

    fn fits(self, alg: &Alg) -> bool {
        match self {
            Self::Ecdsa | Self::EcdsaSha(_) => *alg == Alg::EcdsaP256,
            Self::RsaPkcs | Self::ShaRsaPkcs(_) => *alg == Alg::Rsa,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Ecdsa => "CKM_ECDSA",
            Self::EcdsaSha(HashAlg::Sha256) => "CKM_ECDSA_SHA256",
            Self::EcdsaSha(HashAlg::Sha384) => "CKM_ECDSA_SHA384",
            Self::EcdsaSha(HashAlg::Sha512) => "CKM_ECDSA_SHA512",
            Self::RsaPkcs => "CKM_RSA_PKCS",
            Self::ShaRsaPkcs(HashAlg::Sha256) => "CKM_SHA256_RSA_PKCS",
            Self::ShaRsaPkcs(HashAlg::Sha384) => "CKM_SHA384_RSA_PKCS",
            Self::ShaRsaPkcs(HashAlg::Sha512) => "CKM_SHA512_RSA_PKCS",
        }
    }

    /// The hash and digest the phone signs for `data`.
    fn digest(self, data: &[u8]) -> Result<(HashAlg, Vec<u8>), CK_RV> {
        match self {
            Self::Ecdsa => core::hash_of_len(data.len())
                .map(|h| (h, data.to_vec()))
                .map_err(|_| CKR_DATA_LEN_RANGE),
            Self::RsaPkcs => core::split_digest_info(data)
                .map(|(h, d)| (h, d.to_vec()))
                .map_err(|_| CKR_DATA_INVALID),
            Self::EcdsaSha(h) | Self::ShaRsaPkcs(h) => Ok((h, hash(h, data))),
        }
    }
}

fn hash(h: HashAlg, data: &[u8]) -> Vec<u8> {
    match h {
        HashAlg::Sha256 => sha2::Sha256::digest(data).to_vec(),
        HashAlg::Sha384 => sha2::Sha384::digest(data).to_vec(),
        HashAlg::Sha512 => sha2::Sha512::digest(data).to_vec(),
    }
}

/// A signing operation in progress.
#[derive(Debug)]
pub struct SignOp {
    key: usize,
    mech: Mech,
    data: Vec<u8>,
}

#[derive(Debug, Default)]
pub struct Session {
    pub rw: bool,
    find: Option<VecDeque<CK_OBJECT_HANDLE>>,
    sign: Option<SignOp>,
}

/// One request for the phone, made outside the token's lock.
#[derive(Debug)]
pub struct Request {
    pub key_hex: String,
    pub hash: HashAlg,
    pub digest: Vec<u8>,
    pub context: Vec<(String, String)>,
    alg: Alg,
    spki: Vec<u8>,
    sig_len: usize,
}

impl Request {
    /// The signature PKCS#11 returns, from the phone's: checked against the
    /// key, then ECDSA as r ‖ s and RSA padded to the modulus length.
    pub fn finish(&self, phone_sig: &[u8]) -> Result<Vec<u8>, CK_RV> {
        let input = core::sign_input(&self.alg, self.hash.name(), &self.digest)
            .map_err(|_| CKR_GENERAL_ERROR)?;
        if !core::verify(&self.alg, &self.spki, &input, phone_sig) {
            return Err(CKR_DEVICE_ERROR);
        }
        match self.alg {
            Alg::EcdsaP256 => core::ecdsa_der_to_raw(phone_sig).map_err(|_| CKR_DEVICE_ERROR),
            _ if phone_sig.len() <= self.sig_len => {
                let mut out = vec![0; self.sig_len - phone_sig.len()];
                out.extend_from_slice(phone_sig);
                Ok(out)
            }
            _ => Err(CKR_DEVICE_ERROR),
        }
    }
}

#[derive(Debug, Default)]
pub struct Token {
    pub keys: Vec<Loaded>,
    sessions: HashMap<CK_SESSION_HANDLE, Session>,
    next_session: CK_SESSION_HANDLE,
    pub logged_in: bool,
}

fn ulong(v: CK_ULONG) -> Vec<u8> {
    v.to_ne_bytes().to_vec()
}

fn bool(b: bool) -> Vec<u8> {
    vec![if b { CK_TRUE } else { CK_FALSE }]
}

/// An attribute's value: `Ok(None)` when the object has no such attribute.
type Attr = Result<Option<Vec<u8>>, CK_RV>;

impl Token {
    pub fn new(keys: Vec<TokenKey>) -> Self {
        Self {
            keys: keys.into_iter().filter_map(Loaded::new).collect(),
            next_session: 1,
            ..Self::default()
        }
    }

    // --- Sessions ---------------------------------------------------------

    pub fn open(&mut self, rw: bool) -> CK_SESSION_HANDLE {
        let h = self.next_session;
        self.next_session += 1;
        self.sessions.insert(
            h,
            Session {
                rw,
                ..Session::default()
            },
        );
        h
    }

    pub fn close(&mut self, h: CK_SESSION_HANDLE) -> bool {
        self.sessions.remove(&h).is_some()
    }

    pub fn close_all(&mut self) {
        self.sessions.clear();
        self.logged_in = false;
    }

    pub fn session(&mut self, h: CK_SESSION_HANDLE) -> Result<&mut Session, CK_RV> {
        self.sessions.get_mut(&h).ok_or(CKR_SESSION_HANDLE_INVALID)
    }

    // --- Objects ----------------------------------------------------------

    fn objects(&self) -> impl Iterator<Item = CK_OBJECT_HANDLE> + '_ {
        self.keys.iter().enumerate().flat_map(|(i, k)| {
            let cert = k.cert.as_ref().map(|_| handle(i, Kind::Cert));
            [
                Some(handle(i, Kind::Private)),
                Some(handle(i, Kind::Public)),
                cert,
            ]
            .into_iter()
            .flatten()
        })
    }

    fn object(&self, h: CK_OBJECT_HANDLE) -> Option<(&Loaded, Kind)> {
        let (i, kind) = unhandle(h)?;
        let k = self.keys.get(i)?;
        (kind != Kind::Cert || k.cert.is_some()).then_some((k, kind))
    }

    /// The value of attribute `t` of object `h`.
    pub fn attribute(&self, h: CK_OBJECT_HANDLE, t: CK_ATTRIBUTE_TYPE) -> Attr {
        let (k, kind) = self.object(h).ok_or(CKR_OBJECT_HANDLE_INVALID)?;
        let class = match kind {
            Kind::Private => CKO_PRIVATE_KEY,
            Kind::Public => CKO_PUBLIC_KEY,
            Kind::Cert => CKO_CERTIFICATE,
        };
        let subject = k.cert.as_ref().map(|c| c.subject.clone());
        let common = match t {
            CKA_CLASS => Some(ulong(class)),
            CKA_TOKEN => Some(bool(true)),
            CKA_PRIVATE | CKA_MODIFIABLE | CKA_COPYABLE | CKA_DESTROYABLE => Some(bool(false)),
            CKA_LABEL => Some(k.key.label.as_bytes().to_vec()),
            CKA_ID => Some(k.id.clone()),
            _ => None,
        };
        if common.is_some() {
            return Ok(common);
        }
        if kind == Kind::Cert {
            let c = k.cert.as_ref().ok_or(CKR_OBJECT_HANDLE_INVALID)?;
            return Ok(match t {
                CKA_CERTIFICATE_TYPE => Some(ulong(CKC_X_509)),
                CKA_VALUE => Some(c.der.clone()),
                CKA_SUBJECT => Some(c.subject.clone()),
                CKA_ISSUER => Some(c.issuer.clone()),
                CKA_SERIAL_NUMBER => Some(c.serial.clone()),
                CKA_TRUSTED => Some(bool(false)),
                CKA_CERTIFICATE_CATEGORY => Some(ulong(0)),
                CKA_PUBLIC_KEY_INFO => Some(c.spki.clone()),
                _ => None,
            });
        }
        let private = kind == Kind::Private;
        let key_type = match k.material {
            Material::Ec { .. } => CKK_EC,
            Material::Rsa { .. } => CKK_RSA,
        };
        let key_common = match t {
            CKA_KEY_TYPE => Some(ulong(key_type)),
            CKA_DERIVE | CKA_LOCAL => Some(bool(false)),
            CKA_SUBJECT => Some(subject.unwrap_or_default()),
            CKA_PUBLIC_KEY_INFO => Some(k.spki.clone()),
            _ => None,
        };
        if key_common.is_some() {
            return Ok(key_common);
        }
        let material = match (&k.material, t) {
            (Material::Ec { .. }, CKA_EC_PARAMS) => Some(P256_PARAMS.to_vec()),
            (Material::Ec { point }, CKA_EC_POINT) if !private => Some(point.clone()),
            (Material::Rsa { modulus, .. }, CKA_MODULUS) => Some(modulus.clone()),
            (Material::Rsa { exponent, .. }, CKA_PUBLIC_EXPONENT) => Some(exponent.clone()),
            (Material::Rsa { .. }, CKA_MODULUS_BITS) if !private => {
                Some(ulong(k.material.bits() as CK_ULONG))
            }
            _ => None,
        };
        if material.is_some() {
            return Ok(material);
        }
        if private {
            match t {
                CKA_SIGN | CKA_SENSITIVE | CKA_ALWAYS_SENSITIVE | CKA_NEVER_EXTRACTABLE => {
                    Ok(Some(bool(true)))
                }
                CKA_DECRYPT
                | CKA_UNWRAP
                | CKA_SIGN_RECOVER
                | CKA_EXTRACTABLE
                | CKA_ALWAYS_AUTHENTICATE
                | CKA_WRAP_WITH_TRUSTED => Ok(Some(bool(false))),
                CKA_VALUE | CKA_PRIVATE_EXPONENT | CKA_PRIME_1 | CKA_PRIME_2 | CKA_EXPONENT_1
                | CKA_EXPONENT_2 | CKA_COEFFICIENT => Err(CKR_ATTRIBUTE_SENSITIVE),
                _ => Ok(None),
            }
        } else {
            Ok(match t {
                CKA_VERIFY => Some(bool(true)),
                CKA_ENCRYPT | CKA_WRAP | CKA_VERIFY_RECOVER | CKA_TRUSTED => Some(bool(false)),
                _ => None,
            })
        }
    }

    /// Starts a search for objects whose attributes equal every `(type, value)`.
    pub fn find_init(
        &mut self,
        s: CK_SESSION_HANDLE,
        template: &[(CK_ATTRIBUTE_TYPE, Vec<u8>)],
    ) -> Result<(), CK_RV> {
        let found: VecDeque<_> = self
            .objects()
            .filter(|&h| {
                template
                    .iter()
                    .all(|(t, v)| matches!(self.attribute(h, *t), Ok(Some(ref a)) if a == v))
            })
            .collect();
        let session = self.session(s)?;
        if session.find.is_some() {
            return Err(CKR_OPERATION_ACTIVE);
        }
        session.find = Some(found);
        Ok(())
    }

    pub fn find(
        &mut self,
        s: CK_SESSION_HANDLE,
        max: usize,
    ) -> Result<Vec<CK_OBJECT_HANDLE>, CK_RV> {
        let found = self
            .session(s)?
            .find
            .as_mut()
            .ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
        let n = max.min(found.len());
        Ok(found.drain(..n).collect())
    }

    pub fn find_final(&mut self, s: CK_SESSION_HANDLE) -> Result<(), CK_RV> {
        self.session(s)?
            .find
            .take()
            .map(|_| ())
            .ok_or(CKR_OPERATION_NOT_INITIALIZED)
    }

    // --- Signing ----------------------------------------------------------

    pub fn sign_init(
        &mut self,
        s: CK_SESSION_HANDLE,
        mech: CK_MECHANISM_TYPE,
        key: CK_OBJECT_HANDLE,
    ) -> Result<(), CK_RV> {
        let mech = Mech::of(mech).ok_or(CKR_MECHANISM_INVALID)?;
        let (i, kind) = unhandle(key).ok_or(CKR_KEY_HANDLE_INVALID)?;
        let k = self.keys.get(i).ok_or(CKR_KEY_HANDLE_INVALID)?;
        if kind != Kind::Private {
            return Err(CKR_KEY_FUNCTION_NOT_PERMITTED);
        }
        if !mech.fits(&k.alg) {
            return Err(CKR_KEY_TYPE_INCONSISTENT);
        }
        let session = self.session(s)?;
        if session.sign.is_some() {
            return Err(CKR_OPERATION_ACTIVE);
        }
        session.sign = Some(SignOp {
            key: i,
            mech,
            data: Vec::new(),
        });
        Ok(())
    }

    /// The signature length of the session's operation.
    pub fn sign_len(&mut self, s: CK_SESSION_HANDLE) -> Result<usize, CK_RV> {
        let i = self
            .session(s)?
            .sign
            .as_ref()
            .ok_or(CKR_OPERATION_NOT_INITIALIZED)?
            .key;
        Ok(self.keys[i].material.signature_len())
    }

    pub fn sign_update(&mut self, s: CK_SESSION_HANDLE, data: &[u8]) -> Result<(), CK_RV> {
        let op = self
            .session(s)?
            .sign
            .as_mut()
            .ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
        op.data.extend_from_slice(data);
        Ok(())
    }

    /// Ends the session's operation and makes its request for the phone.
    pub fn sign_take(&mut self, s: CK_SESSION_HANDLE, program: &str) -> Result<Request, CK_RV> {
        let op = self
            .session(s)?
            .sign
            .take()
            .ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
        let k = &self.keys[op.key];
        let (hash, digest) = op.mech.digest(&op.data)?;
        Ok(Request {
            key_hex: k.key.id.clone(),
            hash,
            digest,
            context: vec![
                ("app".into(), program.into()),
                ("mechanism".into(), op.mech.name().into()),
            ],
            alg: k.alg.clone(),
            spki: k.spki.clone(),
            sig_len: k.material.signature_len(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::hazmat::PrehashSigner;
    use p256::pkcs8::EncodePublicKey;

    fn token() -> (Token, p256::ecdsa::SigningKey) {
        let sk = p256::ecdsa::SigningKey::from_slice(&[9; 32]).unwrap();
        let key = TokenKey {
            id: hex::encode([1u8; 16]),
            label: "work".into(),
            alg: "ecdsa-p256".into(),
            spki: hex::encode(sk.verifying_key().to_public_key_der().unwrap().as_bytes()),
            cert: None,
        };
        (Token::new(vec![key]), sk)
    }

    #[test]
    fn objects_and_search() {
        let (mut t, _) = token();
        let s = t.open(false);
        t.find_init(s, &[(CKA_CLASS, ulong(CKO_PRIVATE_KEY))])
            .unwrap();
        assert_eq!(t.find(s, 10).unwrap(), vec![handle(0, Kind::Private)]);
        assert_eq!(t.find_init(s, &[]), Err(CKR_OPERATION_ACTIVE));
        t.find_final(s).unwrap();
        t.find_init(s, &[(CKA_ID, vec![1; 16])]).unwrap();
        assert_eq!(t.find(s, 10).unwrap().len(), 2, "no certificate yet");
        t.find_final(s).unwrap();
        let p = handle(0, Kind::Private);
        assert_eq!(t.attribute(p, CKA_VALUE), Err(CKR_ATTRIBUTE_SENSITIVE));
        assert_eq!(
            t.attribute(p, CKA_EC_PARAMS),
            Ok(Some(P256_PARAMS.to_vec()))
        );
        assert_eq!(
            t.attribute(handle(0, Kind::Cert), CKA_CLASS),
            Err(CKR_OBJECT_HANDLE_INVALID)
        );
        assert_eq!(t.attribute(p, CKA_MODULUS), Ok(None));
    }

    #[test]
    fn signing_checks_and_converts() {
        let (mut t, sk) = token();
        let s = t.open(true);
        assert_eq!(
            t.sign_init(s, CKM_RSA_PKCS, handle(0, Kind::Private)),
            Err(CKR_KEY_TYPE_INCONSISTENT)
        );
        assert_eq!(
            t.sign_init(s, CKM_ECDSA, handle(0, Kind::Public)),
            Err(CKR_KEY_FUNCTION_NOT_PERMITTED)
        );
        t.sign_init(s, CKM_ECDSA_SHA256, handle(0, Kind::Private))
            .unwrap();
        assert_eq!(t.sign_len(s), Ok(64));
        t.sign_update(s, b"hello ").unwrap();
        t.sign_update(s, b"world").unwrap();
        let req = t.sign_take(s, "test").unwrap();
        assert_eq!(req.digest, sha2::Sha256::digest(b"hello world").to_vec());
        assert_eq!(req.hash, HashAlg::Sha256);
        let sig: p256::ecdsa::Signature = sk.sign_prehash(&req.digest).unwrap();
        assert_eq!(
            req.finish(sig.to_der().as_bytes()),
            Ok(sig.to_bytes().to_vec())
        );
        // A signature that does not verify never reaches the application.
        let other: p256::ecdsa::Signature = sk.sign_prehash(&[7; 32]).unwrap();
        assert_eq!(req.finish(other.to_der().as_bytes()), Err(CKR_DEVICE_ERROR));
        assert_eq!(t.sign_len(s), Err(CKR_OPERATION_NOT_INITIALIZED));

        // CKM_ECDSA takes a digest of a known SHA-2 length only.
        t.sign_init(s, CKM_ECDSA, handle(0, Kind::Private)).unwrap();
        t.sign_update(s, &[1; 20]).unwrap();
        assert_eq!(t.sign_take(s, "test").unwrap_err(), CKR_DATA_LEN_RANGE);
    }
}
