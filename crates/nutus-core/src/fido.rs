// SPDX-License-Identifier: GPL-3.0-or-later
//! CTAP2 authenticator rules (FIDO2 security key, Phase 10).
//!
//! The laptop's virtual USB security key relays CTAP2 requests to the
//! phone (`ctap-request`, `protocol/nutus.cddl`). The phone is the
//! authenticator: this module parses the requests and builds the
//! responses; the app keeps the credentials (one Keystore P-256 key per
//! credential, purpose `fido`), asks the user and signs.
//!
//! What is supported: CTAP 2.0 `authenticatorMakeCredential`,
//! `authenticatorGetAssertion`, `authenticatorGetNextAssertion`,
//! `authenticatorGetInfo`, and `authenticatorClientPIN` `getKeyAgreement`
//! (PIN protocol 1) for the `hmac-secret` extension. ES256 only, `packed`
//! self attestation, signature counter 0. No PIN: user verification is built in
//! (biometric or a recent unlock on the phone).

use ciborium::Value;
use hmac::{KeyInit, Mac};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::msg::codec::value_to_bytes;

/// CTAP2 command bytes.
pub mod cmd {
    pub const MAKE_CREDENTIAL: u8 = 0x01;
    pub const GET_ASSERTION: u8 = 0x02;
    pub const GET_INFO: u8 = 0x04;
    pub const CLIENT_PIN: u8 = 0x06;
    pub const RESET: u8 = 0x07;
    pub const GET_NEXT_ASSERTION: u8 = 0x08;
    pub const SELECTION: u8 = 0x0b;
}

/// CTAP status codes used here.
pub mod status {
    pub const OK: u8 = 0x00;
    pub const INVALID_COMMAND: u8 = 0x01;
    pub const INVALID_PARAMETER: u8 = 0x02;
    pub const INVALID_LENGTH: u8 = 0x03;
    pub const CBOR_UNEXPECTED_TYPE: u8 = 0x11;
    pub const INVALID_CBOR: u8 = 0x12;
    pub const MISSING_PARAMETER: u8 = 0x14;
    pub const CREDENTIAL_EXCLUDED: u8 = 0x19;
    pub const UNSUPPORTED_ALGORITHM: u8 = 0x26;
    pub const OPERATION_DENIED: u8 = 0x27;
    pub const UNSUPPORTED_OPTION: u8 = 0x2b;
    pub const INVALID_OPTION: u8 = 0x2c;
    pub const KEEPALIVE_CANCEL: u8 = 0x2d;
    pub const NO_CREDENTIALS: u8 = 0x2e;
    pub const USER_ACTION_TIMEOUT: u8 = 0x2f;
    pub const NOT_ALLOWED: u8 = 0x30;
    pub const PIN_AUTH_INVALID: u8 = 0x33;
    pub const PIN_NOT_SET: u8 = 0x35;
    pub const INVALID_SUBCOMMAND: u8 = 0x3e;
    pub const OTHER: u8 = 0x7f;
}

/// Authenticator data flags.
pub mod flags {
    pub const UP: u8 = 0x01;
    pub const UV: u8 = 0x04;
    pub const AT: u8 = 0x40;
    pub const ED: u8 = 0x80;
}

/// nutus's AAGUID (random, fixed; attestation is `none`).
pub const AAGUID: [u8; 16] = [
    0x92, 0x4a, 0x88, 0x52, 0x19, 0x5c, 0xb3, 0x11, 0x08, 0x63, 0xe8, 0x61, 0x97, 0x5d, 0xf0, 0xcb,
];
/// Largest CTAP2 message accepted (getInfo `maxMsgSize`).
pub const MAX_MSG_SIZE: usize = 2048;
/// Credentials accepted in one allow or exclude list.
pub const MAX_CREDENTIALS_IN_LIST: usize = 16;
/// Longest credential id accepted in a list. nutus makes 16-byte ids.
pub const MAX_CREDENTIAL_ID_LEN: usize = 64;
/// Length of credential ids nutus makes.
pub const CREDENTIAL_ID_LEN: usize = 16;
/// COSE algorithm ES256.
pub const ES256: i64 = -7;
const ECDH_ES_HKDF_256: i64 = -25;
const HMAC_SECRET: &str = "hmac-secret";
const CRED_PROTECT: &str = "credProtect";

/// A request or helper failed; `status` is the CTAP status to return.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("CTAP status {status:#04x}: {reason}")]
pub struct FidoError {
    pub status: u8,
    pub reason: String,
}

fn err(status: u8, reason: impl Into<String>) -> FidoError {
    FidoError {
        status,
        reason: reason.into(),
    }
}

/// A WebAuthn user entity.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct FidoUser {
    pub id: Vec<u8>,
    pub name: Option<String>,
    pub display_name: Option<String>,
}

/// `authenticatorMakeCredential`, the parts nutus uses.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct MakeCredential {
    pub client_data_hash: Vec<u8>,
    pub rp_id: String,
    pub rp_name: Option<String>,
    pub user: FidoUser,
    /// `pubKeyCredParams` offers ES256.
    pub es256: bool,
    pub exclude_list: Vec<Vec<u8>>,
    /// A discoverable credential (passkey) is asked for.
    pub rk: bool,
    /// User verification is asked for.
    pub uv: bool,
    /// The `hmac-secret` extension is asked for.
    pub hmac_secret: bool,
    /// The `credProtect` level asked for (1 to 3), if any.
    pub cred_protect: Option<u8>,
    /// Names of every extension asked for, for logs.
    pub extensions: Vec<String>,
    /// `pinAuth`, present only from platforms that think a PIN is set.
    pub pin_auth: Option<Vec<u8>>,
}

/// The `hmac-secret` input of a getAssertion.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct HmacSecretInput {
    /// The platform's key agreement key, SEC1 uncompressed.
    pub platform_key: Vec<u8>,
    pub salt_enc: Vec<u8>,
    pub salt_auth: Vec<u8>,
}

/// `authenticatorGetAssertion`, the parts nutus uses.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct GetAssertion {
    pub rp_id: String,
    pub client_data_hash: Vec<u8>,
    pub allow_list: Vec<Vec<u8>>,
    /// User presence is asked for (default true). False for silent probes.
    pub up: bool,
    pub uv: bool,
    pub hmac_secret: Option<HmacSecretInput>,
    pub pin_auth: Option<Vec<u8>>,
}

/// A parsed CTAP2 request.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum FidoCommand {
    MakeCredential(MakeCredential),
    GetAssertion(GetAssertion),
    GetInfo,
    GetNextAssertion,
    ClientPin {
        protocol: u64,
        sub_command: u64,
    },
    Selection,
    Reset,
    /// Not understood or malformed: answer with `status`.
    Invalid {
        status: u8,
        reason: String,
    },
}

/// Parses a CTAP2 request (command byte followed by its CBOR parameters).
#[must_use]
pub fn parse(request: &[u8]) -> FidoCommand {
    match parse_inner(request) {
        Ok(c) => c,
        Err(e) => FidoCommand::Invalid {
            status: e.status,
            reason: e.reason,
        },
    }
}

fn parse_inner(request: &[u8]) -> Result<FidoCommand, FidoError> {
    let (&c, params) = request
        .split_first()
        .ok_or_else(|| err(status::INVALID_LENGTH, "empty request"))?;
    if request.len() > MAX_MSG_SIZE {
        return Err(err(status::INVALID_LENGTH, "request too long"));
    }
    let map = |name: &str| -> Result<Params, FidoError> {
        let v: Value = ciborium::from_reader(params)
            .map_err(|e| err(status::INVALID_CBOR, format!("{name}: {e}")))?;
        Params::new(v)
    };
    Ok(match c {
        cmd::GET_INFO => FidoCommand::GetInfo,
        cmd::GET_NEXT_ASSERTION => FidoCommand::GetNextAssertion,
        cmd::SELECTION => FidoCommand::Selection,
        cmd::RESET => FidoCommand::Reset,
        cmd::MAKE_CREDENTIAL => {
            FidoCommand::MakeCredential(make_credential(&map("makeCredential")?)?)
        }
        cmd::GET_ASSERTION => FidoCommand::GetAssertion(get_assertion(&map("getAssertion")?)?),
        cmd::CLIENT_PIN => {
            let p = map("clientPIN")?;
            FidoCommand::ClientPin {
                protocol: p.uint(1)?,
                sub_command: p.uint(2)?,
            }
        }
        other => {
            return Err(err(
                status::INVALID_COMMAND,
                format!("command {other:#04x}"),
            ));
        }
    })
}

/// A CBOR map with integer keys, as CTAP2 parameters are.
struct Params(Vec<(Value, Value)>);

impl Params {
    fn new(v: Value) -> Result<Self, FidoError> {
        match v {
            Value::Map(m) => Ok(Self(m)),
            _ => Err(err(
                status::CBOR_UNEXPECTED_TYPE,
                "parameters are not a map",
            )),
        }
    }
    fn get(&self, key: i64) -> Option<&Value> {
        self.0
            .iter()
            .find(|(k, _)| k.as_integer().and_then(|i| i64::try_from(i).ok()) == Some(key))
            .map(|(_, v)| v)
    }
    fn need(&self, key: i64) -> Result<&Value, FidoError> {
        self.get(key)
            .ok_or_else(|| err(status::MISSING_PARAMETER, format!("parameter {key}")))
    }
    fn uint(&self, key: i64) -> Result<u64, FidoError> {
        self.need(key)?
            .as_integer()
            .and_then(|i| u64::try_from(i).ok())
            .ok_or_else(|| err(status::CBOR_UNEXPECTED_TYPE, format!("parameter {key}")))
    }
}

fn text_field<'a>(m: &'a [(Value, Value)], name: &str) -> Option<&'a Value> {
    m.iter()
        .find(|(k, _)| k.as_text() == Some(name))
        .map(|(_, v)| v)
}

fn as_map<'a>(v: &'a Value, what: &str) -> Result<&'a [(Value, Value)], FidoError> {
    v.as_map()
        .map(Vec::as_slice)
        .ok_or_else(|| err(status::CBOR_UNEXPECTED_TYPE, format!("{what} is not a map")))
}

fn as_bytes(v: &Value, what: &str) -> Result<Vec<u8>, FidoError> {
    v.as_bytes()
        .cloned()
        .ok_or_else(|| err(status::CBOR_UNEXPECTED_TYPE, format!("{what} is not bytes")))
}

fn opt_text(m: &[(Value, Value)], name: &str) -> Result<Option<String>, FidoError> {
    match text_field(m, name) {
        None => Ok(None),
        Some(v) => v
            .as_text()
            .map(|s| Some(s.to_owned()))
            .ok_or_else(|| err(status::CBOR_UNEXPECTED_TYPE, format!("{name} is not text"))),
    }
}

fn client_data_hash(p: &Params, key: i64) -> Result<Vec<u8>, FidoError> {
    let h = as_bytes(p.need(key)?, "clientDataHash")?;
    if h.len() != 32 {
        return Err(err(
            status::INVALID_LENGTH,
            "clientDataHash is not 32 bytes",
        ));
    }
    Ok(h)
}

/// Credential ids of `public-key` descriptors in an allow or exclude list.
fn credential_list(v: Option<&Value>) -> Result<Vec<Vec<u8>>, FidoError> {
    let Some(v) = v else { return Ok(Vec::new()) };
    let list = v.as_array().ok_or_else(|| {
        err(
            status::CBOR_UNEXPECTED_TYPE,
            "credential list is not an array",
        )
    })?;
    if list.len() > MAX_CREDENTIALS_IN_LIST {
        return Err(err(status::INVALID_LENGTH, "credential list too long"));
    }
    let mut ids = Vec::new();
    for d in list {
        let d = as_map(d, "credential descriptor")?;
        let id = as_bytes(
            text_field(d, "id").ok_or_else(|| err(status::MISSING_PARAMETER, "credential id"))?,
            "credential id",
        )?;
        if opt_text(d, "type")?.as_deref() == Some("public-key")
            && id.len() <= MAX_CREDENTIAL_ID_LEN
        {
            ids.push(id);
        }
    }
    Ok(ids)
}

/// Reads option `name` from an options map.
fn option(options: Option<&Value>, name: &str) -> Result<Option<bool>, FidoError> {
    let Some(o) = options else { return Ok(None) };
    match text_field(as_map(o, "options")?, name) {
        None => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(err(status::CBOR_UNEXPECTED_TYPE, format!("option {name}"))),
    }
}

fn pin_auth(p: &Params, key: i64) -> Result<Option<Vec<u8>>, FidoError> {
    p.get(key).map(|v| as_bytes(v, "pinAuth")).transpose()
}

fn make_credential(p: &Params) -> Result<MakeCredential, FidoError> {
    let client_data_hash = client_data_hash(p, 1)?;
    let rp = as_map(p.need(2)?, "rp")?;
    let rp_id = opt_text(rp, "id")?.ok_or_else(|| err(status::MISSING_PARAMETER, "rp id"))?;
    let user = as_map(p.need(3)?, "user")?;
    let user_id = as_bytes(
        text_field(user, "id").ok_or_else(|| err(status::MISSING_PARAMETER, "user id"))?,
        "user id",
    )?;
    if user_id.len() > 64 {
        return Err(err(status::INVALID_LENGTH, "user id longer than 64 bytes"));
    }
    let params = p
        .need(4)?
        .as_array()
        .ok_or_else(|| err(status::CBOR_UNEXPECTED_TYPE, "pubKeyCredParams"))?;
    let mut es256 = false;
    for c in params {
        let c = as_map(c, "pubKeyCredParam")?;
        let alg = text_field(c, "alg")
            .and_then(Value::as_integer)
            .and_then(|i| i64::try_from(i).ok());
        if opt_text(c, "type")?.as_deref() == Some("public-key") && alg == Some(ES256) {
            es256 = true;
        }
    }
    let options = p.get(7);
    if option(options, "up")? == Some(false) {
        return Err(err(status::INVALID_OPTION, "up=false in makeCredential"));
    }
    let ext: &[(Value, Value)] = match p.get(6) {
        None => &[],
        Some(e) => as_map(e, "extensions")?,
    };
    let hmac_secret = matches!(text_field(ext, HMAC_SECRET), Some(Value::Bool(true)));
    let cred_protect = match text_field(ext, CRED_PROTECT) {
        None => None,
        Some(v) => match v.as_integer().and_then(|i| u8::try_from(i).ok()) {
            Some(n @ 1..=3) => Some(n),
            _ => return Err(err(status::INVALID_PARAMETER, "credProtect level")),
        },
    };
    let extensions = ext
        .iter()
        .filter_map(|(k, _)| k.as_text().map(str::to_owned))
        .collect();
    Ok(MakeCredential {
        client_data_hash,
        rp_id,
        rp_name: opt_text(rp, "name")?,
        user: FidoUser {
            id: user_id,
            name: opt_text(user, "name")?,
            display_name: opt_text(user, "displayName")?,
        },
        es256,
        exclude_list: credential_list(p.get(5))?,
        rk: option(options, "rk")?.unwrap_or(false),
        uv: option(options, "uv")?.unwrap_or(false),
        hmac_secret,
        cred_protect,
        extensions,
        pin_auth: pin_auth(p, 8)?,
    })
}

fn get_assertion(p: &Params) -> Result<GetAssertion, FidoError> {
    let rp_id = p
        .need(1)?
        .as_text()
        .ok_or_else(|| err(status::CBOR_UNEXPECTED_TYPE, "rpId"))?
        .to_owned();
    let client_data_hash = client_data_hash(p, 2)?;
    let hmac_secret = match p.get(4) {
        None => None,
        Some(e) => match text_field(as_map(e, "extensions")?, HMAC_SECRET) {
            None => None,
            Some(h) => Some(hmac_secret_input(&Params(
                as_map(h, HMAC_SECRET)?.to_vec(),
            ))?),
        },
    };
    let options = p.get(5);
    let up = option(options, "up")?.unwrap_or(true);
    // CTAP 2.1 §12.5: hmac-secret needs user presence. A silent probe must
    // never yield the secret, which keys disks and files.
    if !up && hmac_secret.is_some() {
        return Err(err(status::UNSUPPORTED_OPTION, "hmac-secret with up=false"));
    }
    Ok(GetAssertion {
        rp_id,
        client_data_hash,
        allow_list: credential_list(p.get(3))?,
        up,
        uv: option(options, "uv")?.unwrap_or(false),
        hmac_secret,
        pin_auth: pin_auth(p, 6)?,
    })
}

fn hmac_secret_input(p: &Params) -> Result<HmacSecretInput, FidoError> {
    let key = Params(as_map(p.need(1)?, "keyAgreement")?.to_vec());
    let coord = |k: i64| -> Result<Vec<u8>, FidoError> {
        let c = as_bytes(key.need(k)?, "key coordinate")?;
        if c.len() != 32 {
            return Err(err(
                status::INVALID_PARAMETER,
                "key coordinate is not 32 bytes",
            ));
        }
        Ok(c)
    };
    if key.uint(1)? != 2 || key.get(-1).and_then(Value::as_integer).map(i128::from) != Some(1) {
        return Err(err(
            status::INVALID_PARAMETER,
            "keyAgreement is not a P-256 key",
        ));
    }
    let mut platform_key = vec![0x04];
    platform_key.extend(coord(-2)?);
    platform_key.extend(coord(-3)?);
    let salt_enc = as_bytes(p.need(2)?, "saltEnc")?;
    if salt_enc.len() != 32 && salt_enc.len() != 64 {
        return Err(err(status::INVALID_LENGTH, "saltEnc is not 32 or 64 bytes"));
    }
    let salt_auth = as_bytes(p.need(3)?, "saltAuth")?;
    if salt_auth.len() != 16 {
        return Err(err(status::INVALID_LENGTH, "saltAuth is not 16 bytes"));
    }
    if let Some(proto) = p.get(4)
        && proto.as_integer().map(i128::from) != Some(1)
    {
        return Err(err(status::INVALID_PARAMETER, "only PIN protocol 1"));
    }
    Ok(HmacSecretInput {
        platform_key,
        salt_enc,
        salt_auth,
    })
}

// ---------------------------------------------------------------------------
// Responses

/// Builds a map sorted in CTAP2 canonical order (shorter keys first, then
/// bytewise), which for nutus's keys equals the deterministic order.
fn cmap(mut entries: Vec<(Value, Value)>) -> Value {
    entries.sort_by_cached_key(|(k, _)| {
        let b = value_to_bytes(k);
        (b.len(), b)
    });
    Value::Map(entries)
}

fn int(i: i64) -> Value {
    Value::Integer(i.into())
}

fn text(s: &str) -> Value {
    Value::Text(s.to_owned())
}

fn ok_response(v: &Value) -> Vec<u8> {
    let mut out = vec![status::OK];
    out.extend(value_to_bytes(v));
    out
}

/// The `authenticatorGetInfo` response (status byte included).
#[must_use]
pub fn get_info() -> Vec<u8> {
    ok_response(&cmap(vec![
        (int(1), Value::Array(vec![text("FIDO_2_0")])),
        (
            int(2),
            Value::Array(vec![text(CRED_PROTECT), text(HMAC_SECRET)]),
        ),
        (int(3), Value::Bytes(AAGUID.to_vec())),
        (
            int(4),
            cmap(vec![
                (text("rk"), Value::Bool(true)),
                (text("up"), Value::Bool(true)),
                (text("uv"), Value::Bool(true)),
                (text("plat"), Value::Bool(false)),
            ]),
        ),
        (int(5), int(MAX_MSG_SIZE as i64)),
        (int(6), Value::Array(vec![int(1)])),
        (int(7), int(MAX_CREDENTIALS_IN_LIST as i64)),
        (int(8), int(MAX_CREDENTIAL_ID_LEN as i64)),
    ]))
}

fn point_of_spki(spki: &[u8]) -> Result<Vec<u8>, FidoError> {
    use p256::pkcs8::DecodePublicKey;
    let k = p256::PublicKey::from_public_key_der(spki)
        .map_err(|_| err(status::OTHER, "not a P-256 public key"))?;
    Ok(k.to_sec1_bytes().to_vec())
}

fn cose_p256(point: &[u8], alg: i64) -> Value {
    cmap(vec![
        (int(1), int(2)),
        (int(3), int(alg)),
        (int(-1), int(1)),
        (int(-2), Value::Bytes(point[1..33].to_vec())),
        (int(-3), Value::Bytes(point[33..65].to_vec())),
    ])
}

/// SHA-256 of the relying party id.
#[must_use]
pub fn rp_id_hash(rp_id: &str) -> [u8; 32] {
    Sha256::digest(rp_id.as_bytes()).into()
}

fn auth_data(
    rp_id: &str,
    flags: u8,
    attested: Option<&[u8]>,
    extensions: Option<&[u8]>,
) -> Vec<u8> {
    let mut d = rp_id_hash(rp_id).to_vec();
    d.push(flags);
    d.extend(0u32.to_be_bytes());
    if let Some(a) = attested {
        d.extend(a);
    }
    if let Some(e) = extensions {
        d.extend(e);
    }
    d
}

/// The authenticator data of a new credential. The credential signs it
/// followed by the client data hash for its self attestation
/// ([`make_credential_response`]).
pub fn make_credential_auth_data(
    rp_id: &str,
    credential_id: &[u8],
    spki: &[u8],
    uv: bool,
    hmac_secret: bool,
    cred_protect: Option<u8>,
) -> Result<Vec<u8>, FidoError> {
    let point = point_of_spki(spki)?;
    let id_len = u16::try_from(credential_id.len())
        .map_err(|_| err(status::OTHER, "credential id too long"))?;
    let mut attested = AAGUID.to_vec();
    attested.extend(id_len.to_be_bytes());
    attested.extend(credential_id);
    attested.extend(value_to_bytes(&cose_p256(&point, ES256)));
    let mut f = flags::UP | flags::AT;
    if uv {
        f |= flags::UV;
    }
    let mut ext = Vec::new();
    if let Some(n) = cred_protect {
        ext.push((text(CRED_PROTECT), int(i64::from(n))));
    }
    if hmac_secret {
        ext.push((text(HMAC_SECRET), Value::Bool(true)));
    }
    let ext = (!ext.is_empty()).then(|| {
        f |= flags::ED;
        value_to_bytes(&cmap(ext))
    });
    Ok(auth_data(rp_id, f, Some(&attested), ext.as_deref()))
}

/// The `authenticatorMakeCredential` response (status byte included) with
/// `packed` self attestation: `signature` is the new credential's ES256
/// signature (DER) over the authenticator data followed by the client data
/// hash. (OpenSSH refuses `none`; a software authenticator has no vendor
/// certificate to offer.)
#[must_use]
pub fn make_credential_response(auth_data: &[u8], signature: &[u8]) -> Vec<u8> {
    ok_response(&cmap(vec![
        (int(1), text("packed")),
        (int(2), Value::Bytes(auth_data.to_vec())),
        (
            int(3),
            cmap(vec![
                (text("alg"), int(ES256)),
                (text("sig"), Value::Bytes(signature.to_vec())),
            ]),
        ),
    ]))
}

/// The authenticator data of an assertion; the credential signs it followed
/// by the client data hash. `extensions` is the CBOR map from
/// [`KeyAgreement::hmac_secret_extension`], if any.
#[must_use]
pub fn assertion_auth_data(
    rp_id: &str,
    up: bool,
    uv: bool,
    extensions: Option<Vec<u8>>,
) -> Vec<u8> {
    let mut f = 0;
    if up {
        f |= flags::UP;
    }
    if uv {
        f |= flags::UV;
    }
    if extensions.is_some() {
        f |= flags::ED;
    }
    auth_data(rp_id, f, None, extensions.as_deref())
}

/// The `authenticatorGetAssertion` (or GetNextAssertion) response, status
/// byte included. `user` is given for discoverable credentials; its name
/// and display name only after user verification.
#[must_use]
pub fn assertion_response(
    credential_id: &[u8],
    auth_data: &[u8],
    signature: &[u8],
    user: Option<FidoUser>,
    number_of_credentials: Option<u32>,
) -> Vec<u8> {
    let mut m = vec![
        (
            int(1),
            cmap(vec![
                (text("id"), Value::Bytes(credential_id.to_vec())),
                (text("type"), text("public-key")),
            ]),
        ),
        (int(2), Value::Bytes(auth_data.to_vec())),
        (int(3), Value::Bytes(signature.to_vec())),
    ];
    if let Some(u) = user {
        let mut um = vec![(text("id"), Value::Bytes(u.id))];
        if let Some(n) = u.name {
            um.push((text("name"), Value::Text(n)));
        }
        if let Some(n) = u.display_name {
            um.push((text("displayName"), Value::Text(n)));
        }
        m.push((int(4), cmap(um)));
    }
    if let Some(n) = number_of_credentials.filter(|&n| n > 1) {
        m.push((int(5), int(i64::from(n))));
    }
    ok_response(&cmap(m))
}

// ---------------------------------------------------------------------------
// hmac-secret (PIN protocol 1 key agreement)

/// The authenticator's key agreement key for `hmac-secret`. Made fresh when
/// the app starts; the platform asks for it with clientPIN getKeyAgreement.
pub struct KeyAgreement {
    secret: p256::SecretKey,
}

impl std::fmt::Debug for KeyAgreement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KeyAgreement(..)")
    }
}

impl KeyAgreement {
    /// A new random key.
    pub fn new() -> Result<Self, FidoError> {
        loop {
            let mut b = Zeroizing::new([0u8; 32]);
            getrandom::fill(b.as_mut_slice()).map_err(|_| err(status::OTHER, "no randomness"))?;
            if let Ok(secret) = p256::SecretKey::from_slice(b.as_slice()) {
                return Ok(Self { secret });
            }
        }
    }

    /// The clientPIN getKeyAgreement response (status byte included).
    #[must_use]
    pub fn client_pin_response(&self) -> Vec<u8> {
        let point = self.secret.public_key().to_sec1_bytes();
        ok_response(&cmap(vec![(int(1), cose_p256(&point, ECDH_ES_HKDF_256))]))
    }

    /// PIN protocol 1 shared secret: SHA-256 of the ECDH x coordinate.
    fn shared(&self, platform_key: &[u8]) -> Result<Zeroizing<[u8; 32]>, FidoError> {
        let p = p256::PublicKey::from_sec1_bytes(platform_key)
            .map_err(|_| err(status::INVALID_PARAMETER, "bad platform key"))?;
        let x = p256::ecdh::diffie_hellman(self.secret.to_nonzero_scalar(), p.as_affine());
        Ok(Zeroizing::new(Sha256::digest(x.raw_secret_bytes()).into()))
    }

    /// The salts (one or two, 32 bytes each), after checking `saltAuth`.
    pub fn salts(&self, input: &HmacSecretInput) -> Result<Vec<Zeroizing<Vec<u8>>>, FidoError> {
        let k = self.shared(&input.platform_key)?;
        let mut mac = <hmac::Hmac<Sha256> as KeyInit>::new_from_slice(k.as_slice())
            .map_err(|_| err(status::OTHER, "hmac key"))?;
        mac.update(&input.salt_enc);
        let tag = mac.finalize().into_bytes();
        if !constant_eq(&tag[..16], &input.salt_auth) {
            return Err(err(status::PIN_AUTH_INVALID, "saltAuth does not match"));
        }
        let mut plain = Zeroizing::new(input.salt_enc.clone());
        cbc(&k, &mut plain, false)?;
        Ok(plain
            .chunks(32)
            .map(|c| Zeroizing::new(c.to_vec()))
            .collect())
    }

    /// The `hmac-secret` extension output for the HMAC results (one per
    /// salt, 32 bytes each): CBOR map `{"hmac-secret": encrypted}`.
    pub fn hmac_secret_extension(
        &self,
        input: &HmacSecretInput,
        outputs: &[Vec<u8>],
    ) -> Result<Vec<u8>, FidoError> {
        if outputs.is_empty() || outputs.len() > 2 || outputs.iter().any(|o| o.len() != 32) {
            return Err(err(
                status::OTHER,
                "hmac outputs are not one or two of 32 bytes",
            ));
        }
        let k = self.shared(&input.platform_key)?;
        let mut data = Zeroizing::new(outputs.concat());
        cbc(&k, &mut data, true)?;
        Ok(value_to_bytes(&cmap(vec![(
            text(HMAC_SECRET),
            Value::Bytes(data.to_vec()),
        )])))
    }
}

fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// AES-256-CBC with a zero IV and no padding (PIN protocol 1).
fn cbc(key: &[u8; 32], data: &mut [u8], encrypt: bool) -> Result<(), FidoError> {
    use aes::cipher::{Block, BlockCipherDecrypt, BlockCipherEncrypt, KeyInit as _};
    if !data.len().is_multiple_of(16) {
        return Err(err(
            status::INVALID_LENGTH,
            "not a multiple of the AES block",
        ));
    }
    let c = aes::Aes256::new_from_slice(key).map_err(|_| err(status::OTHER, "aes key"))?;
    let mut prev = [0u8; 16];
    for chunk in data.chunks_mut(16) {
        let mut b = Block::<aes::Aes256>::default();
        if encrypt {
            for (i, x) in chunk.iter().enumerate() {
                b[i] = x ^ prev[i];
            }
            c.encrypt_block(&mut b);
            chunk.copy_from_slice(&b);
            prev.copy_from_slice(&b);
        } else {
            b.copy_from_slice(chunk);
            c.decrypt_block(&mut b);
            let next: [u8; 16] = chunk.try_into().unwrap_or_default();
            for (i, x) in chunk.iter_mut().enumerate() {
                *x = b[i] ^ prev[i];
            }
            prev = next;
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    fn cbor(v: &Value) -> Vec<u8> {
        let mut out = Vec::new();
        ciborium::into_writer(v, &mut out).unwrap();
        out
    }

    fn tmap(e: Vec<(&str, Value)>) -> Value {
        Value::Map(e.into_iter().map(|(k, v)| (text(k), v)).collect())
    }

    fn request(c: u8, params: Value) -> Vec<u8> {
        let mut r = vec![c];
        r.extend(cbor(&params));
        r
    }

    fn make_credential_request(algs: &[i64], ext: bool) -> Vec<u8> {
        let mut m = vec![
            (int(1), Value::Bytes(vec![7; 32])),
            (
                int(2),
                tmap(vec![
                    ("id", text("webauthn.io")),
                    ("name", text("WebAuthn.io")),
                ]),
            ),
            (
                int(3),
                tmap(vec![
                    ("id", Value::Bytes(b"alice-id".to_vec())),
                    ("name", text("alice")),
                    ("displayName", text("Alice")),
                ]),
            ),
            (
                int(4),
                Value::Array(
                    algs.iter()
                        .map(|a| tmap(vec![("alg", int(*a)), ("type", text("public-key"))]))
                        .collect(),
                ),
            ),
            (
                int(5),
                Value::Array(vec![tmap(vec![
                    ("id", Value::Bytes(vec![1; 16])),
                    ("type", text("public-key")),
                ])]),
            ),
            (
                int(7),
                tmap(vec![("rk", Value::Bool(true)), ("uv", Value::Bool(true))]),
            ),
        ];
        if ext {
            m.push((
                int(6),
                tmap(vec![
                    ("hmac-secret", Value::Bool(true)),
                    ("credProtect", int(2)),
                ]),
            ));
        }
        request(cmd::MAKE_CREDENTIAL, Value::Map(m))
    }

    #[test]
    fn parses_make_credential() {
        let FidoCommand::MakeCredential(m) = parse(&make_credential_request(&[-8, -7, -257], true))
        else {
            panic!("not makeCredential");
        };
        assert_eq!(m.rp_id, "webauthn.io");
        assert_eq!(m.user.name.as_deref(), Some("alice"));
        assert_eq!(m.user.display_name.as_deref(), Some("Alice"));
        assert!(m.es256 && m.rk && m.uv && m.hmac_secret);
        assert_eq!(m.cred_protect, Some(2));
        assert_eq!(m.extensions, vec!["hmac-secret", "credProtect"]);
        assert_eq!(m.exclude_list, vec![vec![1; 16]]);
        let FidoCommand::MakeCredential(m) = parse(&make_credential_request(&[-257], false)) else {
            panic!("not makeCredential");
        };
        assert!(!m.es256 && !m.hmac_secret);
    }

    #[test]
    fn refuses_malformed_requests() {
        let status_of = |r: &[u8]| match parse(r) {
            FidoCommand::Invalid { status, .. } => status,
            other => panic!("parsed {other:?}"),
        };
        assert_eq!(status_of(&[]), status::INVALID_LENGTH);
        assert_eq!(status_of(&[0x42]), status::INVALID_COMMAND);
        assert_eq!(status_of(&[cmd::GET_ASSERTION, 0xff]), status::INVALID_CBOR);
        assert_eq!(
            status_of(&request(cmd::GET_ASSERTION, int(1))),
            status::CBOR_UNEXPECTED_TYPE
        );
        assert_eq!(
            status_of(&request(
                cmd::GET_ASSERTION,
                Value::Map(vec![(int(1), text("x"))])
            )),
            status::MISSING_PARAMETER
        );
        let short_hash = Value::Map(vec![
            (int(1), text("x")),
            (int(2), Value::Bytes(vec![0; 31])),
        ]);
        assert_eq!(
            status_of(&request(cmd::GET_ASSERTION, short_hash)),
            status::INVALID_LENGTH
        );
        assert_eq!(
            status_of(&vec![cmd::GET_INFO; MAX_MSG_SIZE + 1]),
            status::INVALID_LENGTH
        );
    }

    #[test]
    fn make_credential_response_layout() {
        let sk = p256::SecretKey::from_slice(&[0x42; 32]).unwrap();
        use p256::pkcs8::EncodePublicKey;
        let spki = sk.public_key().to_public_key_der().unwrap();
        let ad = make_credential_auth_data(
            "webauthn.io",
            &[9; 16],
            spki.as_bytes(),
            true,
            true,
            Some(2),
        )
        .unwrap();
        let r = make_credential_response(&ad, &[0x30, 0]);
        assert_eq!(r[0], status::OK);
        let v: Value = ciborium::from_reader(&r[1..]).unwrap();
        let m = v.as_map().unwrap();
        assert_eq!(m[0].1, text("packed"));
        assert_eq!(m[1].1.as_bytes().unwrap(), &ad);
        let st = m[2].1.as_map().unwrap();
        assert_eq!(
            (st[0].0.clone(), st[0].1.clone()),
            (text("alg"), int(ES256))
        );
        assert_eq!(&ad[..32], &rp_id_hash("webauthn.io"));
        assert_eq!(ad[32], flags::UP | flags::UV | flags::AT | flags::ED);
        assert_eq!(&ad[33..37], &[0, 0, 0, 0]);
        assert_eq!(&ad[37..53], &AAGUID);
        assert_eq!(&ad[53..55], &[0, 16]);
        assert_eq!(&ad[55..71], &[9; 16]);
        // COSE key, then the extensions map.
        let mut rest = &ad[71..];
        let key: Value = ciborium::from_reader(&mut rest).unwrap();
        let point = sk.public_key().to_sec1_bytes();
        assert_eq!(key, cose_p256(&point, ES256));
        let ext: Value = ciborium::from_reader(rest).unwrap();
        assert_eq!(
            ext,
            cmap(vec![
                (text(HMAC_SECRET), Value::Bool(true)),
                (text(CRED_PROTECT), int(2)),
            ])
        );
        // Same length: "credProtect" sorts before "hmac-secret".
        assert_eq!(ext.as_map().unwrap()[0].0, text(CRED_PROTECT));
        // CTAP2 canonical: "plat" (longer) after "uv" in getInfo.
        let info = get_info();
        let v: Value = ciborium::from_reader(&info[1..]).unwrap();
        let opts = v.as_map().unwrap()[3].1.as_map().unwrap();
        assert_eq!(opts[3].0, text("plat"));
    }

    #[test]
    fn assertion_signature_verifies() {
        use p256::ecdsa::signature::{Signer, Verifier};
        let sk = p256::ecdsa::SigningKey::from_slice(&[0x42; 32]).unwrap();
        let ad = assertion_auth_data("example.com", true, false, None);
        assert_eq!(ad.len(), 37);
        assert_eq!(ad[32], flags::UP);
        let cdh = [3u8; 32];
        let sig: p256::ecdsa::Signature = sk.sign(&[&ad[..], &cdh].concat());
        let der = sig.to_der();
        let user = FidoUser {
            id: b"u".to_vec(),
            name: Some("bob".into()),
            display_name: None,
        };
        let r = assertion_response(&[5; 16], &ad, der.as_bytes(), Some(user), Some(2));
        let v: Value = ciborium::from_reader(&r[1..]).unwrap();
        let m = v.as_map().unwrap();
        assert_eq!(m.len(), 5);
        let s = p256::ecdsa::Signature::from_der(m[2].1.as_bytes().unwrap()).unwrap();
        let signed = [m[1].1.as_bytes().unwrap().as_slice(), &cdh].concat();
        assert!(sk.verifying_key().verify(&signed, &s).is_ok());
    }

    /// Plays the platform side of hmac-secret against the authenticator.
    #[test]
    fn hmac_secret_round_trip() {
        let ka = KeyAgreement::new().unwrap();
        let resp = ka.client_pin_response();
        let v: Value = ciborium::from_reader(&resp[1..]).unwrap();
        let cose = Params(v.as_map().unwrap()[0].1.as_map().unwrap().clone());
        assert_eq!(cose.get(3), Some(&int(ECDH_ES_HKDF_256)));
        let mut auth_point = vec![0x04];
        auth_point.extend(cose.need(-2).unwrap().as_bytes().unwrap());
        auth_point.extend(cose.need(-3).unwrap().as_bytes().unwrap());
        let platform = KeyAgreement::new().unwrap();
        let shared = platform.shared(&auth_point).unwrap();

        let salts = [[0x11u8; 32], [0x22; 32]].concat();
        let mut salt_enc = salts.clone();
        cbc(&shared, &mut salt_enc, true).unwrap();
        let mut mac = <hmac::Hmac<Sha256> as KeyInit>::new_from_slice(shared.as_slice()).unwrap();
        mac.update(&salt_enc);
        let salt_auth = mac.finalize().into_bytes()[..16].to_vec();
        let platform_key = platform.secret.public_key().to_sec1_bytes().to_vec();

        // Through the parser, as a browser would send it.
        let cose_platform = cose_p256(&platform_key, ECDH_ES_HKDF_256);
        let ga = request(
            cmd::GET_ASSERTION,
            Value::Map(vec![
                (int(1), text("example.com")),
                (int(2), Value::Bytes(vec![0; 32])),
                (
                    int(4),
                    tmap(vec![(
                        "hmac-secret",
                        Value::Map(vec![
                            (int(1), cose_platform),
                            (int(2), Value::Bytes(salt_enc.clone())),
                            (int(3), Value::Bytes(salt_auth.clone())),
                        ]),
                    )]),
                ),
            ]),
        );
        let FidoCommand::GetAssertion(g) = parse(&ga) else {
            panic!("not getAssertion")
        };
        assert!(g.up && !g.uv);
        let input = g.hmac_secret.clone().unwrap();

        // The same request as a silent probe is refused.
        let Value::Map(mut silent) = ciborium::from_reader::<Value, _>(&ga[1..]).unwrap() else {
            panic!("not a map")
        };
        silent.push((int(5), tmap(vec![("up", Value::Bool(false))])));
        match parse(&request(cmd::GET_ASSERTION, Value::Map(silent))) {
            FidoCommand::Invalid { status: s, .. } => assert_eq!(s, status::UNSUPPORTED_OPTION),
            other => panic!("parsed {other:?}"),
        }
        assert_eq!(input.platform_key, platform_key);

        let got = ka.salts(&input).unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].as_slice(), &[0x11; 32]);
        assert_eq!(got[1].as_slice(), &[0x22; 32]);

        let ext = ka
            .hmac_secret_extension(&input, &[vec![0xaa; 32], vec![0xbb; 32]])
            .unwrap();
        let v: Value = ciborium::from_reader(ext.as_slice()).unwrap();
        let mut out = v.as_map().unwrap()[0].1.as_bytes().unwrap().clone();
        cbc(&shared, &mut out, false).unwrap();
        assert_eq!(out, [[0xaa; 32], [0xbb; 32]].concat());

        let mut bad = input.clone();
        bad.salt_auth[0] ^= 1;
        assert_eq!(ka.salts(&bad).unwrap_err().status, status::PIN_AUTH_INVALID);
    }
}
