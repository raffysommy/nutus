// SPDX-License-Identifier: GPL-3.0-or-later
//! Test vectors: generation (`examples/gen_vectors.rs`) and checking (native
//! tests and, through nutus-ffi, Kotlin). Formats are described in
//! `protocol/README.md`.

use serde::{Deserialize, Serialize};
use serde_json::Value as Json;
use sha2::{Digest, Sha256};

use crate::ble;
use crate::hybrid::kem::{self, ENCAPS_RAND_LEN, SEED_LEN};
use crate::hybrid::payload::{
    PAIRING_QR_VERSION, PairInitPayload, PairRespPayload, PairingQr, SessionInitPayload,
};
use crate::hybrid::{
    StaticIdentity, TestRandomness, TransportSession, X25519_LEN, oneway, pair, session,
};
use crate::msg::codec::{MapWriter, bytes_to_value, diag, value_to_bytes};
use crate::msg::*;

/// Vector file format version.
pub const FORMAT_VERSION: u32 = 1;

/// A failed vector check.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{vector}: {reason}")]
pub struct VectorError {
    pub vector: String,
    pub reason: String,
}

fn fail(vector: &str, reason: impl ToString) -> VectorError {
    VectorError {
        vector: vector.to_owned(),
        reason: reason.to_string(),
    }
}

type Result<T> = std::result::Result<T, VectorError>;

// ---------------------------------------------------------------------------
// File formats

/// `protocol/vectors/cbor.json`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CborFile {
    pub format: u32,
    pub description: String,
    pub vectors: Vec<CborVector>,
}

/// One CBOR vector.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CborVector {
    pub name: String,
    /// `envelope`, `pairing-qr`, `pair-init`, `pair-resp` or `session-init`.
    pub kind: String,
    /// Canonical JSON form of the decoded value (absent for error vectors).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<Json>,
    /// CBOR diagnostic notation of `cbor` (absent for malformed input).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diag: Option<String>,
    /// The encoding, hex.
    pub cbor: String,
    /// Decoding must fail with this error code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Decodes to `value` but does not re-encode to `cbor` (unknown keys).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub decode_only: bool,
}

/// `protocol/vectors/handshake-*.json`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HandshakeFile {
    pub format: u32,
    pub description: String,
    pub vectors: Vec<HandshakeVector>,
}

/// One handshake run with fixed keys and randomness.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HandshakeVector {
    pub name: String,
    /// `pair`, `session` or `oneway`.
    pub kind: String,
    pub protocol_name: String,
    pub prologue: String,
    pub initiator: Party,
    pub responder: Party,
    /// Pairing only: the QR secret and the QR code's CBOR.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pairing_secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qr: Option<String>,
    /// Pairing only: the QR code's text (`NUTUS1:` ‖ base45(qr)).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qr_text: Option<String>,
    /// Randomness for ML-KEM encapsulation, and its results.
    pub kem_encaps_rand: String,
    pub kem_ciphertext: String,
    pub kem_shared_secret: String,
    pub psk: String,
    /// Handshake messages, then transport messages.
    pub messages: Vec<VectorMessage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handshake_hash: Option<String>,
}

/// One side's fixed keys.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Party {
    /// `phone` or `laptop`.
    pub device: String,
    pub static_private: String,
    pub static_public: String,
    /// ML-KEM-768 key generation seed (d || z).
    pub kem_seed: String,
    pub kem_public_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ephemeral_private: Option<String>,
}

/// One message on the wire.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VectorMessage {
    /// `initiator` or `responder`.
    pub sender: String,
    pub payload: String,
    pub frame: String,
}

// ---------------------------------------------------------------------------
// Fixed inputs

/// Deterministic test bytes: SHA-256("nutus-test-vector:<label>:<i>") blocks.
#[must_use]
pub fn fixed_bytes(label: &str, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 32);
    let mut i = 0u32;
    while out.len() < len {
        out.extend_from_slice(&Sha256::digest(format!("nutus-test-vector:{label}:{i}")));
        i += 1;
    }
    out.truncate(len);
    out
}

fn fixed_array<const N: usize>(label: &str) -> [u8; N] {
    let mut a = [0u8; N];
    a.copy_from_slice(&fixed_bytes(label, N));
    a
}

fn arr<const N: usize>(v: &str, field: &str, hex_str: &str) -> Result<[u8; N]> {
    let b = hex::decode(hex_str).map_err(|e| fail(v, format!("{field}: {e}")))?;
    b.as_slice()
        .try_into()
        .map_err(|_| fail(v, format!("{field}: expected {N} bytes")))
}

fn unhex(v: &str, field: &str, hex_str: &str) -> Result<Vec<u8>> {
    hex::decode(hex_str).map_err(|e| fail(v, format!("{field}: {e}")))
}

const TS: u64 = 1_797_000_000;

fn id(label: &str) -> Vec<u8> {
    fixed_bytes(label, ID_LEN)
}

fn env(label: &str, msg: Message) -> Envelope {
    Envelope {
        v: PROTOCOL_VERSION,
        id: id(label),
        ts: TS,
        msg,
    }
}

// ---------------------------------------------------------------------------
// CBOR vectors

/// Error code of a codec error, as used in vector files.
#[must_use]
pub fn error_code(e: &CodecError) -> &'static str {
    match e {
        CodecError::Malformed { .. } => "malformed",
        CodecError::NotCanonical { .. } => "not-canonical",
        CodecError::TooLarge { .. } => "too-large",
        CodecError::MissingField { .. } => "missing-field",
        CodecError::WrongType { .. } => "wrong-type",
        CodecError::WrongLength { .. } => "wrong-length",
        CodecError::OutOfRange { .. } => "out-of-range",
        CodecError::UnsupportedVersion { .. } => "unsupported-version",
        CodecError::UnknownType { .. } => "unknown-type",
        CodecError::Duplicate { .. } => "duplicate",
    }
}

fn sample_envelopes() -> Vec<(&'static str, Envelope)> {
    let key = |l: &str| fixed_bytes(l, ID_LEN);
    let failure = |status: FailureStatus, reason: Option<&str>| Failure {
        status,
        reason: reason.map(str::to_owned),
    };
    vec![
        (
            "hello",
            env(
                "hello",
                Message::Hello(Hello {
                    versions: vec![1],
                    name: "laptop-x".into(),
                    capabilities: vec!["ble".into(), "ntfy".into()],
                }),
            ),
        ),
        (
            "hello-ack",
            env(
                "hello-ack",
                Message::HelloAck(HelloAck {
                    version: 1,
                    name: "Pixel 9".into(),
                    capabilities: vec!["strongbox".into()],
                }),
            ),
        ),
        ("ping", env("ping", Message::Ping)),
        ("pong", env("ping", Message::Pong)),
        (
            "pair-confirm",
            env(
                "pair-confirm",
                Message::PairConfirm(PairConfirm {
                    accepted: true,
                    adv_key: Some(fixed_bytes("adv-key", LINK_KEY_LEN)),
                }),
            ),
        ),
        (
            "pair-confirm-laptop",
            env(
                "pair-confirm-laptop",
                Message::PairConfirm(PairConfirm {
                    accepted: true,
                    adv_key: None,
                }),
            ),
        ),
        (
            "pair-confirm-rejected",
            env(
                "pair-confirm-rejected",
                Message::PairConfirm(PairConfirm {
                    accepted: false,
                    adv_key: None,
                }),
            ),
        ),
        (
            "list-keys/all",
            env(
                "list-keys/all",
                Message::ListKeys(ListKeys { purpose: None }),
            ),
        ),
        (
            "list-keys/ssh-auth",
            env(
                "list-keys/ssh-auth",
                Message::ListKeys(ListKeys {
                    purpose: Some(Purpose::SshAuth),
                }),
            ),
        ),
        (
            "keys",
            env(
                "keys",
                Message::Keys(Keys {
                    keys: vec![
                        KeyInfo {
                            key_id: key("key/ssh"),
                            alg: Alg::EcdsaP256,
                            purpose: Purpose::SshAuth,
                            protection: Protection::Window,
                            storage: Storage::StrongBox,
                            origin: KeyOrigin::Generated,
                            label: "work".into(),
                            created: TS - 86_400,
                            public_key: Some(fixed_bytes("spki/p256", 91)),
                            totp_origins: vec![],
                            retiring: false,
                        },
                        KeyInfo {
                            key_id: key("key/git"),
                            alg: Alg::Ed25519,
                            purpose: Purpose::GitSsh,
                            protection: Protection::AppPolicy,
                            storage: Storage::Software,
                            origin: KeyOrigin::Imported,
                            label: "old id_ed25519".into(),
                            created: TS - 2 * 86_400,
                            public_key: Some(fixed_bytes("spki/ed25519", 44)),
                            totp_origins: vec![],
                            retiring: true,
                        },
                        KeyInfo {
                            key_id: key("key/totp"),
                            alg: Alg::HmacSha1,
                            purpose: Purpose::Totp,
                            protection: Protection::AppPolicy,
                            storage: Storage::Tee,
                            origin: KeyOrigin::Imported,
                            label: "Contoso (Entra ID)".into(),
                            created: TS - 3600,
                            public_key: None,
                            totp_origins: vec!["https://login.microsoftonline.com".into()],
                            retiring: false,
                        },
                    ],
                }),
            ),
        ),
        (
            "sign-request/ssh-bound",
            env(
                "sign-request/ssh-bound",
                Message::SignRequest(SignRequest {
                    key_id: key("key/ssh"),
                    purpose: Purpose::SshAuth,
                    payload: SignPayload {
                        kind: PayloadKind::Ssh,
                        data: fixed_bytes("ssh-userauth-data", 120),
                        hash_alg: None,
                    },
                    flags: 0,
                    session_binds: vec![
                        SessionBind {
                            host_key: fixed_bytes("host-key/1", 51),
                            session_id: fixed_bytes("session-id/1", 32),
                            signature: fixed_bytes("host-sig/1", 83),
                            forwarded: false,
                        },
                        SessionBind {
                            host_key: fixed_bytes("host-key/2", 51),
                            session_id: fixed_bytes("session-id/2", 32),
                            signature: fixed_bytes("host-sig/2", 83),
                            forwarded: true,
                        },
                    ],
                    reported: vec![
                        ContextField {
                            name: "user".into(),
                            value: "raffaele".into(),
                        },
                        ContextField {
                            name: "process".into(),
                            value: "ssh".into(),
                        },
                    ],
                }),
            ),
        ),
        (
            "sign-request/ssh-rsa-sha2-512",
            env(
                "sign-request/ssh-rsa-sha2-512",
                Message::SignRequest(SignRequest {
                    key_id: key("key/rsa"),
                    purpose: Purpose::SshAuth,
                    payload: SignPayload {
                        kind: PayloadKind::Ssh,
                        data: fixed_bytes("ssh-userauth-data/rsa", 64),
                        hash_alg: None,
                    },
                    flags: 4,
                    session_binds: vec![],
                    reported: vec![],
                }),
            ),
        ),
        (
            "sign-request/sshsig",
            env(
                "sign-request/sshsig",
                Message::SignRequest(SignRequest {
                    key_id: key("key/git"),
                    purpose: Purpose::GitSsh,
                    payload: SignPayload {
                        kind: PayloadKind::Sshsig,
                        data: [b"SSHSIG".as_slice(), &fixed_bytes("sshsig-rest", 70)].concat(),
                        hash_alg: None,
                    },
                    flags: 0,
                    session_binds: vec![],
                    reported: vec![ContextField {
                        name: "repo".into(),
                        value: "nutus".into(),
                    }],
                }),
            ),
        ),
        (
            "sign-request/openpgp",
            env(
                "sign-request/openpgp",
                Message::SignRequest(SignRequest {
                    key_id: key("key/pgp"),
                    purpose: Purpose::OpenPgp,
                    payload: SignPayload {
                        kind: PayloadKind::OpenPgp,
                        data: fixed_bytes("openpgp-digest", 32),
                        hash_alg: Some("sha256".into()),
                    },
                    flags: 0,
                    session_binds: vec![],
                    reported: vec![],
                }),
            ),
        ),
        (
            "sign-response/signature",
            env(
                "sign-request/ssh-bound",
                Message::SignResponse(SignResponse::Signature {
                    signature: fixed_bytes("signature", 72),
                }),
            ),
        ),
        (
            "sign-response/denied",
            env(
                "sign-request/sshsig",
                Message::SignResponse(SignResponse::Failure(failure(
                    FailureStatus::Denied,
                    Some("user denied"),
                ))),
            ),
        ),
        (
            "sign-response/timeout",
            env(
                "sign-request/openpgp",
                Message::SignResponse(SignResponse::Failure(failure(FailureStatus::Timeout, None))),
            ),
        ),
        (
            "totp-request",
            env(
                "totp-request",
                Message::TotpRequest(TotpRequest {
                    account_id: key("key/totp"),
                    origin: "https://login.microsoftonline.com".into(),
                }),
            ),
        ),
        (
            "totp-response/code",
            env(
                "totp-request",
                Message::TotpResponse(TotpResponse::Code {
                    code: "287082".into(),
                    valid_for: 21,
                }),
            ),
        ),
        (
            "totp-response/refused",
            env(
                "totp-request",
                Message::TotpResponse(TotpResponse::Failure(failure(
                    FailureStatus::Error,
                    Some("totp is refused over ntfy"),
                ))),
            ),
        ),
        (
            "import-key",
            env(
                "import-key",
                Message::ImportKey(ImportKey {
                    purpose: Purpose::GitSsh,
                    protection: Protection::AppPolicy,
                    label: "id_ed25519".into(),
                    pkcs8: fixed_bytes("not-a-real-pkcs8", 48),
                    created: Some(1_600_000_000),
                }),
            ),
        ),
        (
            "import-result/imported",
            env(
                "import-key",
                Message::ImportResult(ImportResult::Imported {
                    key_id: key("key/imported"),
                    storage: Storage::Tee,
                    protection: Protection::AppPolicy,
                }),
            ),
        ),
        (
            "import-result/failure",
            env(
                "import-key",
                Message::ImportResult(ImportResult::Failure(failure(
                    FailureStatus::Error,
                    Some("unsupported key type"),
                ))),
            ),
        ),
        (
            "open-enum/unknown-purpose",
            env(
                "open-enum",
                Message::ListKeys(ListKeys {
                    purpose: Some(Purpose::Other("future-purpose".into())),
                }),
            ),
        ),
    ]
}

fn ok_vector(name: &str, kind: &str, value: Json, cbor: &[u8]) -> CborVector {
    CborVector {
        name: name.to_owned(),
        kind: kind.to_owned(),
        value: Some(value),
        diag: bytes_to_value(cbor).ok().map(|v| diag(&v)),
        cbor: hex::encode(cbor),
        error: None,
        decode_only: false,
    }
}

fn err_vector(name: &str, cbor: &[u8], error: &str) -> CborVector {
    CborVector {
        name: name.to_owned(),
        kind: "envelope".to_owned(),
        value: None,
        diag: None,
        cbor: hex::encode(cbor),
        error: Some(error.to_owned()),
        decode_only: false,
    }
}

fn to_json<T: Serialize>(name: &str, v: &T) -> Result<Json> {
    serde_json::to_value(v).map_err(|e| fail(name, e))
}

/// Raw envelope map with the given entries in the given order.
fn raw_map(entries: Vec<(i64, ciborium::Value)>) -> ciborium::Value {
    ciborium::Value::Map(
        entries
            .into_iter()
            .map(|(k, v)| (ciborium::Value::Integer(k.into()), v))
            .collect(),
    )
}

fn int(v: u64) -> ciborium::Value {
    ciborium::Value::Integer(v.into())
}

/// Builds every CBOR vector.
pub fn generate_cbor() -> Result<CborFile> {
    let mut vectors = Vec::new();
    for (name, e) in sample_envelopes() {
        let cbor = encode_envelope(&e).map_err(|err| fail(name, err))?;
        vectors.push(ok_vector(name, "envelope", to_json(name, &e)?, &cbor));
    }

    let laptop = party_identity("laptop");
    let phone = party_identity("phone");
    let qr = pair::make_qr(
        &laptop,
        &fixed_array("pairing-secret"),
        "laptop-x",
        "https://ntfy.sh",
    );
    let cbor = qr.encode().map_err(|e| fail("pairing-qr", e))?;
    vectors.push(ok_vector(
        "pairing-qr",
        "pairing-qr",
        to_json("pairing-qr", &qr)?,
        &cbor,
    ));
    let pi = pair_init_payload(&phone);
    let cbor = pi.encode().map_err(|e| fail("pair-init", e))?;
    vectors.push(ok_vector(
        "pair-init",
        "pair-init",
        to_json("pair-init", &pi)?,
        &cbor,
    ));
    let pr = pair_resp_payload(&laptop);
    let cbor = pr.encode().map_err(|e| fail("pair-resp", e))?;
    vectors.push(ok_vector(
        "pair-resp",
        "pair-resp",
        to_json("pair-resp", &pr)?,
        &cbor,
    ));
    let si = SessionInitPayload {
        kem_alg: kem::KEM_ALG_MLKEM768,
        kem_ciphertext: fixed_bytes("session-init/ct", kem::CIPHERTEXT_LEN),
    };
    let cbor = si.encode().map_err(|e| fail("session-init", e))?;
    vectors.push(ok_vector(
        "session-init",
        "session-init",
        to_json("session-init", &si)?,
        &cbor,
    ));

    // Decode-only: an unknown body key is ignored.
    let hello = &sample_envelopes()[0].1;
    let mut m = MapWriter::new();
    m.put(0, ciborium::Value::Array(vec![int(1)]))
        .text(1, "laptop-x")
        .put(
            2,
            ciborium::Value::Array(vec![
                ciborium::Value::Text("ble".into()),
                ciborium::Value::Text("ntfy".into()),
            ]),
        )
        .text(9, "added by a newer laptop");
    let body = m.finish();
    let raw = raw_map(vec![
        (0, int(1)),
        (1, int(1)),
        (2, ciborium::Value::Bytes(hello.id.clone())),
        (3, int(TS)),
        (4, body),
    ]);
    let cbor = value_to_bytes(&raw);
    let mut v = ok_vector(
        "hello/unknown-key-ignored",
        "envelope",
        to_json("hello", hello)?,
        &cbor,
    );
    v.decode_only = true;
    vectors.push(v);

    // Error vectors, built from the ping envelope:
    // a5 00 01 01 03 02 50 <id 16> 03 1a <ts 4> 04 a0
    let ping = encode_envelope(&env("ping", Message::Ping)).map_err(|e| fail("ping", e))?;
    let ts_at = 1 + 2 + 2 + 2 + ID_LEN; // offset of the ts value header (0x1a)
    let mut long_ts = ping[..ts_at].to_vec();
    long_ts.push(0x1b);
    long_ts.extend_from_slice(&TS.to_be_bytes());
    long_ts.extend_from_slice(&ping[ts_at + 5..]);
    vectors.push(err_vector(
        "error/non-shortest-integer",
        &long_ts,
        "not-canonical",
    ));

    let mut indefinite = ping[..ping.len() - 1].to_vec();
    indefinite.extend_from_slice(&[0xbf, 0xff]);
    vectors.push(err_vector(
        "error/indefinite-length-map",
        &indefinite,
        "not-canonical",
    ));

    let unsorted = raw_map(vec![
        (1, int(3)),
        (0, int(1)),
        (2, ciborium::Value::Bytes(id("ping"))),
        (3, int(TS)),
        (4, raw_map(vec![])),
    ]);
    vectors.push(err_vector(
        "error/unsorted-keys",
        &value_to_bytes(&unsorted),
        "not-canonical",
    ));

    let mut trailing = ping.clone();
    trailing.push(0x00);
    vectors.push(err_vector("error/trailing-bytes", &trailing, "malformed"));

    let float_ts = raw_map(vec![
        (0, int(1)),
        (1, int(3)),
        (2, ciborium::Value::Bytes(id("ping"))),
        (3, ciborium::Value::Float(1.5)),
        (4, raw_map(vec![])),
    ]);
    vectors.push(err_vector(
        "error/float",
        &value_to_bytes(&float_ts),
        "malformed",
    ));

    let unknown = raw_map(vec![
        (0, int(1)),
        (1, int(99)),
        (2, ciborium::Value::Bytes(id("ping"))),
        (3, int(TS)),
        (4, raw_map(vec![])),
    ]);
    vectors.push(err_vector(
        "error/unknown-type",
        &value_to_bytes(&unknown),
        "unknown-type",
    ));

    let v2 = raw_map(vec![
        (0, int(2)),
        (1, int(3)),
        (2, ciborium::Value::Bytes(id("ping"))),
        (3, int(TS)),
        (4, raw_map(vec![])),
    ]);
    vectors.push(err_vector(
        "error/unsupported-version",
        &value_to_bytes(&v2),
        "unsupported-version",
    ));

    let short_id = raw_map(vec![
        (0, int(1)),
        (1, int(3)),
        (2, ciborium::Value::Bytes(fixed_bytes("ping", 15))),
        (3, int(TS)),
        (4, raw_map(vec![])),
    ]);
    vectors.push(err_vector(
        "error/short-id",
        &value_to_bytes(&short_id),
        "wrong-length",
    ));

    let no_payload = raw_map(vec![
        (0, int(1)),
        (1, int(18)),
        (2, ciborium::Value::Bytes(id("x"))),
        (3, int(TS)),
        (
            4,
            raw_map(vec![
                (0, ciborium::Value::Bytes(id("key/ssh"))),
                (1, ciborium::Value::Text("ssh-auth".into())),
            ]),
        ),
    ]);
    vectors.push(err_vector(
        "error/missing-field",
        &value_to_bytes(&no_payload),
        "missing-field",
    ));

    let ping_body_flag = raw_map(vec![
        (0, int(1)),
        (1, int(18)),
        (2, ciborium::Value::Bytes(id("x"))),
        (3, int(TS)),
        (
            4,
            raw_map(vec![
                (0, ciborium::Value::Bytes(id("key/ssh"))),
                (1, ciborium::Value::Text("ssh-auth".into())),
                (
                    2,
                    raw_map(vec![
                        (0, ciborium::Value::Text("ssh".into())),
                        (1, ciborium::Value::Bytes(vec![1, 2, 3])),
                    ]),
                ),
                (3, int(0)),
            ]),
        ),
    ]);
    vectors.push(err_vector(
        "error/default-value-present",
        &value_to_bytes(&ping_body_flag),
        "not-canonical",
    ));

    Ok(CborFile {
        format: FORMAT_VERSION,
        description: "Deterministic CBOR encodings of nutus messages; see protocol/README.md"
            .into(),
        vectors,
    })
}

/// Checks a CBOR vector file; returns the number of vectors checked.
pub fn check_cbor_json(json: &str) -> Result<usize> {
    let file: CborFile = serde_json::from_str(json).map_err(|e| fail("cbor.json", e))?;
    if file.format != FORMAT_VERSION {
        return Err(fail(
            "cbor.json",
            format!("unsupported format {}", file.format),
        ));
    }
    for v in &file.vectors {
        check_cbor_vector(v)?;
    }
    Ok(file.vectors.len())
}

fn check_cbor_vector(v: &CborVector) -> Result<()> {
    let n = v.name.as_str();
    let cbor = unhex(n, "cbor", &v.cbor)?;
    if let Some(code) = &v.error {
        return match decode_kind(&v.kind, &cbor) {
            Ok(_) => Err(fail(n, format!("decoded, expected error {code}"))),
            Err(Some(e)) if error_code(&e) == code => Ok(()),
            Err(Some(e)) => Err(fail(n, format!("got {}, expected {code}", error_code(&e)))),
            Err(None) => Err(fail(n, "unknown kind")),
        };
    }
    let want = v.value.as_ref().ok_or_else(|| fail(n, "no value"))?;
    let (got, reencoded) = match decode_kind(&v.kind, &cbor) {
        Ok(x) => x,
        Err(Some(e)) => return Err(fail(n, format!("decode failed: {e}"))),
        Err(None) => return Err(fail(n, "unknown kind")),
    };
    if &got != want {
        return Err(fail(n, format!("decoded value differs: {got}")));
    }
    if let Some(d) = &v.diag {
        let actual = crate::msg::diag_bytes(&cbor).map_err(|e| fail(n, e))?;
        if &actual != d {
            return Err(fail(n, format!("diag differs: {actual}")));
        }
    }
    if !v.decode_only {
        if reencoded != cbor {
            return Err(fail(n, "re-encoding differs"));
        }
        if encode_json_kind(n, &v.kind, want)? != cbor {
            return Err(fail(n, "encoding the JSON value differs"));
        }
    }
    Ok(())
}

/// Decodes per kind; returns the JSON form and the re-encoding.
fn decode_kind(
    kind: &str,
    cbor: &[u8],
) -> std::result::Result<(Json, Vec<u8>), Option<CodecError>> {
    fn pair<T: Serialize>(
        t: &T,
        re: std::result::Result<Vec<u8>, CodecError>,
    ) -> std::result::Result<(Json, Vec<u8>), Option<CodecError>> {
        Ok((
            serde_json::to_value(t).map_err(|_| None)?,
            re.map_err(Some)?,
        ))
    }
    match kind {
        "envelope" => {
            let e = decode_envelope(cbor).map_err(Some)?;
            pair(&e, encode_envelope(&e))
        }
        "pairing-qr" => {
            let q = PairingQr::decode(cbor).map_err(Some)?;
            pair(&q, q.encode())
        }
        "pair-init" => {
            let p = PairInitPayload::decode(cbor).map_err(Some)?;
            pair(&p, p.encode())
        }
        "pair-resp" => {
            let p = PairRespPayload::decode(cbor).map_err(Some)?;
            pair(&p, p.encode())
        }
        "session-init" => {
            let p = SessionInitPayload::decode(cbor).map_err(Some)?;
            pair(&p, p.encode())
        }
        _ => Err(None),
    }
}

fn encode_json_kind(n: &str, kind: &str, value: &Json) -> Result<Vec<u8>> {
    fn from<T: for<'de> Deserialize<'de>>(n: &str, v: &Json) -> Result<T> {
        serde_json::from_value(v.clone()).map_err(|e| fail(n, e))
    }
    let r = match kind {
        "envelope" => encode_envelope(&from::<Envelope>(n, value)?),
        "pairing-qr" => from::<PairingQr>(n, value)?.encode(),
        "pair-init" => from::<PairInitPayload>(n, value)?.encode(),
        "pair-resp" => from::<PairRespPayload>(n, value)?.encode(),
        "session-init" => from::<SessionInitPayload>(n, value)?.encode(),
        _ => return Err(fail(n, "unknown kind")),
    };
    r.map_err(|e| fail(n, e))
}

// ---------------------------------------------------------------------------
// Handshake vectors

fn party_identity(device: &str) -> StaticIdentity {
    let sk: [u8; X25519_LEN] = fixed_array(&format!("{device}/static-x25519"));
    let seed: [u8; SEED_LEN] = fixed_array(&format!("{device}/static-mlkem-seed"));
    // Fixed 32/64-byte inputs always give a valid identity.
    StaticIdentity::from_secrets(&sk, &seed).unwrap_or_else(|_| unreachable!())
}

fn party(device: &str, id: &StaticIdentity, ephemeral: Option<&[u8; 32]>) -> Party {
    Party {
        device: device.to_owned(),
        // Vector identities are always software keys.
        static_private: id.x25519_private().map(hex::encode).unwrap_or_default(),
        static_public: hex::encode(id.x25519_public()),
        kem_seed: hex::encode(id.kem().seed()),
        kem_public_sha256: hex::encode(pair::kem_key_hash(id.kem().public_key())),
        ephemeral_private: ephemeral.map(hex::encode),
    }
}

fn load_party(v: &str, p: &Party) -> Result<StaticIdentity> {
    let sk: [u8; X25519_LEN] = arr(v, "static_private", &p.static_private)?;
    let seed: [u8; SEED_LEN] = arr(v, "kem_seed", &p.kem_seed)?;
    let id = StaticIdentity::from_secrets(&sk, &seed).map_err(|e| fail(v, e))?;
    if hex::encode(id.x25519_public()) != p.static_public {
        return Err(fail(v, format!("{}: static_public mismatch", p.device)));
    }
    if hex::encode(pair::kem_key_hash(id.kem().public_key())) != p.kem_public_sha256 {
        return Err(fail(v, format!("{}: kem_public_sha256 mismatch", p.device)));
    }
    Ok(id)
}

fn test_rand(v: &str, p: &Party, kem: Option<[u8; ENCAPS_RAND_LEN]>) -> Result<TestRandomness> {
    let e = p
        .ephemeral_private
        .as_deref()
        .ok_or_else(|| fail(v, "missing ephemeral"))?;
    Ok(TestRandomness {
        ephemeral: arr(v, "ephemeral_private", e)?,
        kem_encaps: kem,
    })
}

fn pair_init_payload(phone: &StaticIdentity) -> PairInitPayload {
    PairInitPayload {
        kem_alg: kem::KEM_ALG_MLKEM768,
        phone_kem_public: phone.kem().public_key().to_vec(),
        phone_name: "Pixel 9".into(),
    }
}

fn pair_resp_payload(laptop: &StaticIdentity) -> PairRespPayload {
    PairRespPayload {
        laptop_kem_public: laptop.kem().public_key().to_vec(),
        laptop_name: "laptop-x".into(),
        pairing_id: id("pairing-id"),
        pairing_key: fixed_bytes("pairing-key", LINK_KEY_LEN),
    }
}

fn msg(sender: &str, payload: &[u8], frame: &[u8]) -> VectorMessage {
    VectorMessage {
        sender: sender.into(),
        payload: hex::encode(payload),
        frame: hex::encode(frame),
    }
}

/// Two transport messages each way, carrying Ping and Pong envelopes.
fn transport_messages(
    name: &str,
    init: &mut TransportSession,
    resp: &mut TransportSession,
) -> Result<Vec<VectorMessage>> {
    let mut out = Vec::new();
    for i in 0..2 {
        let ping = encode_envelope(&env(&format!("{name}/ping/{i}"), Message::Ping))
            .map_err(|e| fail(name, e))?;
        let f = init.encrypt(&ping).map_err(|e| fail(name, e))?;
        resp.decrypt(&f).map_err(|e| fail(name, e))?;
        out.push(msg("initiator", &ping, &f));
        let pong = encode_envelope(&env(&format!("{name}/ping/{i}"), Message::Pong))
            .map_err(|e| fail(name, e))?;
        let f = resp.encrypt(&pong).map_err(|e| fail(name, e))?;
        init.decrypt(&f).map_err(|e| fail(name, e))?;
        out.push(msg("responder", &pong, &f));
    }
    Ok(out)
}

fn kem_ct_of(frame: &[u8]) -> &[u8] {
    &frame[1..=kem::CIPHERTEXT_LEN]
}

/// Builds the pairing vector (`handshake-pair.json`).
pub fn generate_pair() -> Result<HandshakeFile> {
    let n = "pair";
    let phone = party_identity("phone");
    let laptop = party_identity("laptop");
    let secret: [u8; 32] = fixed_array("pairing-secret");
    let qr = pair::make_qr(&laptop, &secret, "laptop-x", "https://ntfy.sh");
    let e_phone: [u8; 32] = fixed_array("pair/phone-ephemeral");
    let e_laptop: [u8; 32] = fixed_array("pair/laptop-ephemeral");
    let kem_rand: [u8; 32] = fixed_array("pair/kem-encaps");

    let r_phone = TestRandomness {
        ephemeral: e_phone,
        kem_encaps: None,
    };
    let r_laptop = TestRandomness {
        ephemeral: e_laptop,
        kem_encaps: None,
    };
    let init_payload = pair_init_payload(&phone);
    let (pi, f1) =
        pair::PairInitiator::start_deterministic(&phone, &qr, &init_payload.phone_name, &r_phone)
            .map_err(|e| fail(n, e))?;
    let mut pr = pair::PairResponder::new_deterministic(&laptop, &secret, &r_laptop)
        .map_err(|e| fail(n, e))?;
    let seen = pr.read_init(&f1).map_err(|e| fail(n, e))?;
    let resp_payload = pair_resp_payload(&laptop);
    let (f2, mut l_sess) = pr
        .finish_deterministic(&seen, &resp_payload, kem_rand)
        .map_err(|e| fail(n, e))?;
    let done = pi.finish(&f2).map_err(|e| fail(n, e))?;
    let mut p_sess = done.session;

    let ct = kem_ct_of(&f2).to_vec();
    let ss = phone.kem().decapsulate(&ct).map_err(|e| fail(n, e))?;
    let psk = pair::derive_psk(&secret, ss.as_ref());
    let mut messages = vec![
        msg(
            "initiator",
            &init_payload.encode().map_err(|e| fail(n, e))?,
            &f1,
        ),
        msg(
            "responder",
            &resp_payload.encode().map_err(|e| fail(n, e))?,
            &f2,
        ),
    ];
    let hash = hex::encode(p_sess.handshake_hash());
    messages.extend(transport_messages(n, &mut p_sess, &mut l_sess)?);
    Ok(HandshakeFile {
        format: FORMAT_VERSION,
        description: "Pairing: Noise IKpsk2 + ML-KEM-768, phone initiates; see protocol/noise.md"
            .into(),
        vectors: vec![HandshakeVector {
            name: n.into(),
            kind: "pair".into(),
            protocol_name: pair::PATTERN.into(),
            prologue: hex::encode(pair::PROLOGUE),
            initiator: party("phone", &phone, Some(&e_phone)),
            responder: party("laptop", &laptop, Some(&e_laptop)),
            pairing_secret: Some(hex::encode(secret)),
            qr: Some(hex::encode(qr.encode().map_err(|e| fail(n, e))?)),
            qr_text: Some(qr.to_text().map_err(|e| fail(n, e))?),
            kem_encaps_rand: hex::encode(kem_rand),
            kem_ciphertext: hex::encode(&ct),
            kem_shared_secret: hex::encode(ss.as_ref()),
            psk: hex::encode(psk.as_ref()),
            messages,
            handshake_hash: Some(hash),
        }],
    })
}

/// Builds the session vector (`handshake-session.json`).
pub fn generate_session() -> Result<HandshakeFile> {
    let n = "session";
    let phone = party_identity("phone");
    let laptop = party_identity("laptop");
    let e_laptop: [u8; 32] = fixed_array("session/laptop-ephemeral");
    let e_phone: [u8; 32] = fixed_array("session/phone-ephemeral");
    let kem_rand: [u8; 32] = fixed_array("session/kem-encaps");
    let (si, f1) = session::SessionInitiator::start_deterministic(
        &laptop,
        &phone.peer_keys(),
        &TestRandomness {
            ephemeral: e_laptop,
            kem_encaps: Some(kem_rand),
        },
    )
    .map_err(|e| fail(n, e))?;
    let (f2, mut p_sess) = session::SessionResponder::accept_deterministic(
        &phone,
        &laptop.peer_keys(),
        &f1,
        &TestRandomness {
            ephemeral: e_phone,
            kem_encaps: None,
        },
    )
    .map_err(|e| fail(n, e))?;
    let mut l_sess = si.finish(&f2).map_err(|e| fail(n, e))?;

    let (ct, ss) = kem::encapsulate(phone.kem().public_key(), kem_rand).map_err(|e| fail(n, e))?;
    let payload = SessionInitPayload {
        kem_alg: kem::KEM_ALG_MLKEM768,
        kem_ciphertext: ct.clone(),
    }
    .encode()
    .map_err(|e| fail(n, e))?;
    let mut messages = vec![msg("initiator", &payload, &f1), msg("responder", &[], &f2)];
    let hash = hex::encode(l_sess.handshake_hash());
    messages.extend(transport_messages(n, &mut l_sess, &mut p_sess)?);
    Ok(HandshakeFile {
        format: FORMAT_VERSION,
        description:
            "BLE session: Noise KKpsk2 + ML-KEM-768, laptop initiates; see protocol/noise.md".into(),
        vectors: vec![HandshakeVector {
            name: n.into(),
            kind: "session".into(),
            protocol_name: session::PATTERN.into(),
            prologue: hex::encode(session::PROLOGUE),
            initiator: party("laptop", &laptop, Some(&e_laptop)),
            responder: party("phone", &phone, Some(&e_phone)),
            pairing_secret: None,
            qr: None,
            qr_text: None,
            kem_encaps_rand: hex::encode(kem_rand),
            kem_ciphertext: hex::encode(&ct),
            kem_shared_secret: hex::encode(ss.as_ref()),
            psk: hex::encode(ss.as_ref()),
            messages,
            handshake_hash: Some(hash),
        }],
    })
}

/// Builds the one-way vectors (`handshake-oneway.json`): a request from the
/// laptop and a response from the phone.
pub fn generate_oneway() -> Result<HandshakeFile> {
    let phone = party_identity("phone");
    let laptop = party_identity("laptop");
    let mut vectors = Vec::new();
    for (n, sender_dev, sender, receiver_dev, receiver, msg_body) in [
        (
            "oneway/request",
            "laptop",
            &laptop,
            "phone",
            &phone,
            Message::Ping,
        ),
        (
            "oneway/response",
            "phone",
            &phone,
            "laptop",
            &laptop,
            Message::Pong,
        ),
    ] {
        let e: [u8; 32] = fixed_array(&format!("{n}/ephemeral"));
        let kem_rand: [u8; 32] = fixed_array(&format!("{n}/kem-encaps"));
        let payload = encode_envelope(&env(n, msg_body)).map_err(|err| fail(n, err))?;
        let frame = oneway::seal_deterministic(
            sender,
            &receiver.peer_keys(),
            &payload,
            &TestRandomness {
                ephemeral: e,
                kem_encaps: Some(kem_rand),
            },
        )
        .map_err(|err| fail(n, err))?;
        let ct = kem_ct_of(&frame).to_vec();
        let ss = receiver
            .kem()
            .decapsulate(&ct)
            .map_err(|err| fail(n, err))?;
        vectors.push(HandshakeVector {
            name: n.into(),
            kind: "oneway".into(),
            protocol_name: oneway::PATTERN.into(),
            prologue: hex::encode(oneway::PROLOGUE),
            initiator: party(sender_dev, sender, Some(&e)),
            responder: party(receiver_dev, receiver, None),
            pairing_secret: None,
            qr: None,
            qr_text: None,
            kem_encaps_rand: hex::encode(kem_rand),
            kem_ciphertext: hex::encode(&ct),
            kem_shared_secret: hex::encode(ss.as_ref()),
            psk: hex::encode(ss.as_ref()),
            messages: vec![msg("initiator", &payload, &frame)],
            handshake_hash: None,
        });
    }
    Ok(HandshakeFile {
        format: FORMAT_VERSION,
        description:
            "ntfy messages: Noise Kpsk0 + ML-KEM-768, one per direction; see protocol/noise.md"
                .into(),
        vectors,
    })
}

/// Checks a handshake vector file; returns the number of vectors checked.
pub fn check_handshake_json(json: &str) -> Result<usize> {
    let file: HandshakeFile = serde_json::from_str(json).map_err(|e| fail("handshake", e))?;
    if file.format != FORMAT_VERSION {
        return Err(fail(
            "handshake",
            format!("unsupported format {}", file.format),
        ));
    }
    for v in &file.vectors {
        match v.kind.as_str() {
            "pair" => check_pair(v)?,
            "session" => check_session(v)?,
            "oneway" => check_oneway(v)?,
            other => return Err(fail(&v.name, format!("unknown kind {other}"))),
        }
    }
    Ok(file.vectors.len())
}

fn expect_eq(v: &str, what: &str, got: &[u8], want_hex: &str) -> Result<()> {
    if hex::encode(got) == want_hex {
        Ok(())
    } else {
        Err(fail(v, format!("{what} differs: got {}", hex::encode(got))))
    }
}

fn message<'a>(v: &'a HandshakeVector, i: usize, sender: &str) -> Result<&'a VectorMessage> {
    let m = v
        .messages
        .get(i)
        .ok_or_else(|| fail(&v.name, format!("missing message {i}")))?;
    if m.sender != sender {
        return Err(fail(
            &v.name,
            format!("message {i}: expected sender {sender}"),
        ));
    }
    Ok(m)
}

fn check_kem(v: &HandshakeVector, receiver: &StaticIdentity, frame_ct: &[u8]) -> Result<Vec<u8>> {
    let n = &v.name;
    expect_eq(n, "kem_ciphertext", frame_ct, &v.kem_ciphertext)?;
    let rand: [u8; 32] = arr(n, "kem_encaps_rand", &v.kem_encaps_rand)?;
    let (ct, _) = kem::encapsulate(receiver.kem().public_key(), rand).map_err(|e| fail(n, e))?;
    expect_eq(
        n,
        "kem_ciphertext (re-encapsulated)",
        &ct,
        &v.kem_ciphertext,
    )?;
    let ss = receiver
        .kem()
        .decapsulate(frame_ct)
        .map_err(|e| fail(n, e))?;
    expect_eq(n, "kem_shared_secret", ss.as_ref(), &v.kem_shared_secret)?;
    Ok(ss.to_vec())
}

fn check_transport(
    v: &HandshakeVector,
    init: &mut TransportSession,
    resp: &mut TransportSession,
) -> Result<()> {
    let n = &v.name;
    for (i, m) in v.messages.iter().enumerate().skip(2) {
        let payload = unhex(n, "payload", &m.payload)?;
        let (tx, rx) = match m.sender.as_str() {
            "initiator" => (&mut *init, &mut *resp),
            "responder" => (&mut *resp, &mut *init),
            other => return Err(fail(n, format!("message {i}: bad sender {other}"))),
        };
        let f = tx.encrypt(&payload).map_err(|e| fail(n, e))?;
        expect_eq(n, &format!("message {i} frame"), &f, &m.frame)?;
        let back = rx.decrypt(&f).map_err(|e| fail(n, e))?;
        expect_eq(n, &format!("message {i} payload"), &back, &m.payload)?;
        decode_envelope(&back).map_err(|e| fail(n, format!("message {i}: {e}")))?;
    }
    Ok(())
}

fn check_pair(v: &HandshakeVector) -> Result<()> {
    let n = v.name.as_str();
    expect_eq(n, "prologue", pair::PROLOGUE, &v.prologue)?;
    if v.protocol_name != pair::PATTERN {
        return Err(fail(n, "protocol_name"));
    }
    let phone = load_party(n, &v.initiator)?;
    let laptop = load_party(n, &v.responder)?;
    let secret: [u8; 32] = arr(
        n,
        "pairing_secret",
        v.pairing_secret.as_deref().unwrap_or(""),
    )?;
    let qr = PairingQr::decode(&unhex(n, "qr", v.qr.as_deref().unwrap_or(""))?)
        .map_err(|e| fail(n, e))?;
    if qr.v != PAIRING_QR_VERSION
        || qr.laptop_x25519 != laptop.x25519_public()
        || qr.pairing_secret != secret
    {
        return Err(fail(n, "QR content does not match the laptop"));
    }
    let text = v.qr_text.as_deref().unwrap_or("");
    if PairingQr::from_text(text).map_err(|e| fail(n, e))? != qr {
        return Err(fail(n, "qr_text does not decode to qr"));
    }
    expect_eq(
        n,
        "qr_text",
        qr.to_text().map_err(|e| fail(n, e))?.as_bytes(),
        &hex::encode(text),
    )?;
    let m1 = message(v, 0, "initiator")?;
    let m2 = message(v, 1, "responder")?;
    let init_payload =
        PairInitPayload::decode(&unhex(n, "payload", &m1.payload)?).map_err(|e| fail(n, e))?;
    let resp_payload =
        PairRespPayload::decode(&unhex(n, "payload", &m2.payload)?).map_err(|e| fail(n, e))?;

    let (pi, f1) = pair::PairInitiator::start_deterministic(
        &phone,
        &qr,
        &init_payload.phone_name,
        &test_rand(n, &v.initiator, None)?,
    )
    .map_err(|e| fail(n, e))?;
    expect_eq(n, "pair-1 frame", &f1, &m1.frame)?;
    let mut pr = pair::PairResponder::new_deterministic(
        &laptop,
        &secret,
        &test_rand(n, &v.responder, None)?,
    )
    .map_err(|e| fail(n, e))?;
    let seen = pr.read_init(&f1).map_err(|e| fail(n, e))?;
    if seen.payload != init_payload || seen.peer != phone.peer_keys() {
        return Err(fail(n, "laptop read a different pair-init"));
    }
    let kem_rand: [u8; 32] = arr(n, "kem_encaps_rand", &v.kem_encaps_rand)?;
    let (f2, mut l_sess) = pr
        .finish_deterministic(&seen, &resp_payload, kem_rand)
        .map_err(|e| fail(n, e))?;
    expect_eq(n, "pair-2 frame", &f2, &m2.frame)?;
    let ss = check_kem(v, &phone, kem_ct_of(&f2))?;
    expect_eq(n, "psk", pair::derive_psk(&secret, &ss).as_ref(), &v.psk)?;
    let done = pi.finish(&f2).map_err(|e| fail(n, e))?;
    if done.payload != resp_payload || done.peer != laptop.peer_keys() {
        return Err(fail(n, "phone read a different pair-resp"));
    }
    let mut p_sess = done.session;
    let want_hash = v.handshake_hash.as_deref().unwrap_or("");
    expect_eq(
        n,
        "handshake hash (phone)",
        p_sess.handshake_hash(),
        want_hash,
    )?;
    expect_eq(
        n,
        "handshake hash (laptop)",
        l_sess.handshake_hash(),
        want_hash,
    )?;
    check_transport(v, &mut p_sess, &mut l_sess)
}

fn check_session(v: &HandshakeVector) -> Result<()> {
    let n = v.name.as_str();
    expect_eq(n, "prologue", session::PROLOGUE, &v.prologue)?;
    if v.protocol_name != session::PATTERN {
        return Err(fail(n, "protocol_name"));
    }
    let init = load_party(n, &v.initiator)?;
    let resp = load_party(n, &v.responder)?;
    let kem_rand: [u8; 32] = arr(n, "kem_encaps_rand", &v.kem_encaps_rand)?;
    let m1 = message(v, 0, "initiator")?;
    let m2 = message(v, 1, "responder")?;
    let (si, f1) = session::SessionInitiator::start_deterministic(
        &init,
        &resp.peer_keys(),
        &test_rand(n, &v.initiator, Some(kem_rand))?,
    )
    .map_err(|e| fail(n, e))?;
    expect_eq(n, "session-1 frame", &f1, &m1.frame)?;
    let sip =
        SessionInitPayload::decode(&unhex(n, "payload", &m1.payload)?).map_err(|e| fail(n, e))?;
    let ss = check_kem(v, &resp, &sip.kem_ciphertext)?;
    expect_eq(n, "psk", &ss, &v.psk)?;
    let (f2, mut r_sess) = session::SessionResponder::accept_deterministic(
        &resp,
        &init.peer_keys(),
        &f1,
        &test_rand(n, &v.responder, None)?,
    )
    .map_err(|e| fail(n, e))?;
    expect_eq(n, "session-2 frame", &f2, &m2.frame)?;
    let mut i_sess = si.finish(&f2).map_err(|e| fail(n, e))?;
    let want_hash = v.handshake_hash.as_deref().unwrap_or("");
    expect_eq(
        n,
        "handshake hash (initiator)",
        i_sess.handshake_hash(),
        want_hash,
    )?;
    expect_eq(
        n,
        "handshake hash (responder)",
        r_sess.handshake_hash(),
        want_hash,
    )?;
    check_transport(v, &mut i_sess, &mut r_sess)
}

fn check_oneway(v: &HandshakeVector) -> Result<()> {
    let n = v.name.as_str();
    expect_eq(n, "prologue", oneway::PROLOGUE, &v.prologue)?;
    if v.protocol_name != oneway::PATTERN {
        return Err(fail(n, "protocol_name"));
    }
    let sender = load_party(n, &v.initiator)?;
    let receiver = load_party(n, &v.responder)?;
    let kem_rand: [u8; 32] = arr(n, "kem_encaps_rand", &v.kem_encaps_rand)?;
    let m = message(v, 0, "initiator")?;
    let payload = unhex(n, "payload", &m.payload)?;
    let frame = oneway::seal_deterministic(
        &sender,
        &receiver.peer_keys(),
        &payload,
        &test_rand(n, &v.initiator, Some(kem_rand))?,
    )
    .map_err(|e| fail(n, e))?;
    expect_eq(n, "frame", &frame, &m.frame)?;
    let ss = check_kem(v, &receiver, kem_ct_of(&frame))?;
    expect_eq(n, "psk", &ss, &v.psk)?;
    let back = oneway::open(&receiver, sender.x25519_public(), &frame).map_err(|e| fail(n, e))?;
    expect_eq(n, "payload", &back, &m.payload)?;
    decode_envelope(&back).map_err(|e| fail(n, e))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// BLE link layer

/// `protocol/vectors/ble.json`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BleFile {
    pub format: u32,
    pub description: String,
    pub fragmentation: Vec<FragVector>,
    pub reassembly_errors: Vec<FragErrorVector>,
    pub adv_tags: Vec<AdvTagVector>,
    pub pairing_adv_tags: Vec<PairingAdvTagVector>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PairingAdvTagVector {
    pub pairing_secret: String,
    pub tag: String,
}

/// A frame split for one ATT MTU, starting at sequence number `seq_start`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FragVector {
    pub name: String,
    pub att_mtu: u64,
    pub seq_start: u16,
    pub frame: String,
    pub fragments: Vec<String>,
}

/// Fragments fed to a fresh reassembler (expecting sequence 0): every one
/// but the last is accepted, the last fails with `error`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FragErrorVector {
    pub name: String,
    pub fragments: Vec<String>,
    /// `bad-fragment` or `sequence`. (Frames over the limit are covered by
    /// unit tests: their vector would be 130 KB.)
    pub error: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AdvTagVector {
    pub adv_key: String,
    pub unix_time: u64,
    pub period: u64,
    pub tag: String,
}

fn ble_error_code(e: &ble::BleError) -> &'static str {
    match e {
        ble::BleError::BadFragment { .. } => "bad-fragment",
        ble::BleError::Sequence { .. } => "sequence",
        ble::BleError::TooLong { .. } => "too-long",
        ble::BleError::BadMtu { .. } => "bad-mtu",
        ble::BleError::BadKey => "bad-key",
    }
}

fn split(name: &str, mtu: usize, seq_start: u16, frame: &[u8]) -> Result<FragVector> {
    let mut f = ble::Fragmenter::new(mtu).map_err(|e| fail(name, e))?;
    f.set_next_seq(seq_start);
    let frags = f.fragment(frame).map_err(|e| fail(name, e))?;
    Ok(FragVector {
        name: name.into(),
        att_mtu: mtu as u64,
        seq_start,
        frame: hex::encode(frame),
        fragments: frags.iter().map(hex::encode).collect(),
    })
}

/// Builds `ble.json`.
pub fn generate_ble() -> Result<BleFile> {
    let small = fixed_bytes("ble/frame-small", 17);
    let medium = fixed_bytes("ble/frame-medium", 600);
    let mut fragmentation = vec![
        split("one fragment at the minimum MTU", 23, 0, &small)?,
        split("minimum MTU", 23, 0, &medium[..60])?,
        split("sequence wraps", 23, u16::MAX - 1, &medium[..60])?,
        split("MTU 185", 185, 7, &medium)?,
        split("MTU 517", 517, 0, &medium)?,
    ];
    // A pair-2-sized frame at the usual Android MTU.
    fragmentation.push(split(
        "pair-2 size at MTU 517",
        517,
        3,
        &fixed_bytes("ble/frame-large", 1 + 1088 + 1280),
    )?);

    let mut f = ble::Fragmenter::new(23).map_err(|e| fail("ble", e))?;
    let three = f.fragment(&medium[..40]).map_err(|e| fail("ble", e))?;
    let hexes = |v: &[Vec<u8>]| v.iter().map(hex::encode).collect::<Vec<_>>();
    let reassembly_errors = vec![
        FragErrorVector {
            name: "lost fragment".into(),
            fragments: hexes(&[three[0].clone(), three[2].clone()]),
            error: "sequence".into(),
        },
        FragErrorVector {
            name: "starts at sequence 1".into(),
            fragments: hexes(&[three[1].clone()]),
            error: "sequence".into(),
        },
        FragErrorVector {
            name: "continuation without a first fragment".into(),
            fragments: vec!["000000aa".into()],
            error: "bad-fragment".into(),
        },
        FragErrorVector {
            name: "first fragment inside a frame".into(),
            fragments: vec!["010000aa".into(), "010001bb".into()],
            error: "bad-fragment".into(),
        },
        FragErrorVector {
            name: "reserved flag".into(),
            fragments: vec!["070000aa".into()],
            error: "bad-fragment".into(),
        },
        FragErrorVector {
            name: "no data".into(),
            fragments: vec!["030000".into()],
            error: "bad-fragment".into(),
        },
        FragErrorVector {
            name: "too short".into(),
            fragments: vec!["0300".into()],
            error: "bad-fragment".into(),
        },
    ];

    let key = fixed_bytes("ble/adv-key", LINK_KEY_LEN);
    let mut adv_tags = Vec::new();
    for t in [0, 899, 900, 1_765_584_000, 1_765_584_899] {
        let period = ble::adv_period(t);
        adv_tags.push(AdvTagVector {
            adv_key: hex::encode(&key),
            unix_time: t,
            period,
            tag: hex::encode(ble::adv_tag(&key, period).map_err(|e| fail("ble", e))?),
        });
    }
    let pairing_adv_tags = (0..2)
        .map(|i| {
            let secret = fixed_bytes(&format!("ble/pairing-secret/{i}"), 32);
            PairingAdvTagVector {
                tag: hex::encode(ble::pairing_adv_tag(&secret)),
                pairing_secret: hex::encode(secret),
            }
        })
        .collect();
    Ok(BleFile {
        format: 1,
        description: "BLE link layer (protocol/ble.md): fragmentation of frames into ATT \
                      values, reassembly errors, advertising tags."
            .into(),
        fragmentation,
        reassembly_errors,
        adv_tags,
        pairing_adv_tags,
    })
}

/// Checks `ble.json`; returns the number of checks.
pub fn check_ble_json(json: &str) -> Result<usize> {
    let n = "ble.json";
    let file: BleFile = serde_json::from_str(json).map_err(|e| fail(n, e))?;
    let mut checks = 0;
    for v in &file.fragmentation {
        let name = v.name.as_str();
        let mtu = usize::try_from(v.att_mtu).map_err(|e| fail(name, e))?;
        let frame = unhex(name, "frame", &v.frame)?;
        let mine = split(name, mtu, v.seq_start, &frame)?;
        if mine.fragments != v.fragments {
            return Err(fail(name, "fragments differ"));
        }
        let mut r = ble::Reassembler::new();
        r.set_next_seq(v.seq_start);
        let mut out = None;
        for (i, x) in v.fragments.iter().enumerate() {
            let got = r
                .push(&unhex(name, "fragment", x)?)
                .map_err(|e| fail(name, e))?;
            if got.is_some() != (i + 1 == v.fragments.len()) {
                return Err(fail(name, "frame completed at the wrong fragment"));
            }
            out = got;
        }
        if out.as_deref() != Some(frame.as_slice()) {
            return Err(fail(name, "reassembled frame differs"));
        }
        checks += 2;
    }
    for v in &file.reassembly_errors {
        let name = v.name.as_str();
        let mut r = ble::Reassembler::new();
        let (last, init) = v
            .fragments
            .split_last()
            .ok_or_else(|| fail(name, "no fragments"))?;
        for x in init {
            r.push(&unhex(name, "fragment", x)?)
                .map_err(|e| fail(name, e))?;
        }
        match r.push(&unhex(name, "fragment", last)?) {
            Err(e) if ble_error_code(&e) == v.error => checks += 1,
            other => return Err(fail(name, format!("expected {}, got {other:?}", v.error))),
        }
    }
    for v in &file.adv_tags {
        let key = unhex(n, "adv_key", &v.adv_key)?;
        if ble::adv_period(v.unix_time) != v.period {
            return Err(fail(n, format!("period of {}", v.unix_time)));
        }
        let tag = ble::adv_tag(&key, v.period).map_err(|e| fail(n, e))?;
        expect_eq(n, "adv tag", &tag, &v.tag)?;
        checks += 1;
    }
    for v in &file.pairing_adv_tags {
        let secret = unhex(n, "pairing_secret", &v.pairing_secret)?;
        expect_eq(n, "pairing adv tag", &ble::pairing_adv_tag(&secret), &v.tag)?;
        checks += 1;
    }
    Ok(checks)
}

// ---------------------------------------------------------------------------
// TOTP

/// `protocol/vectors/totp.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpFile {
    pub format: u32,
    pub description: String,
    pub hotp: Vec<HotpVector>,
    pub code_time: Vec<CodeTimeVector>,
    pub otpauth: Vec<OtpauthVector>,
    pub origins: Vec<OriginVector>,
}

/// HMAC over the 8-byte counter, then RFC 4226 truncation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotpVector {
    pub name: String,
    pub alg: String,
    pub secret: String,
    pub counter: u64,
    pub digits: u32,
    pub hmac: String,
    pub code: String,
}

/// Which counter to use at a time, and for how long the code stays valid.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeTimeVector {
    pub unix_time: u64,
    pub period: u32,
    pub counter: u64,
    pub valid_for: u32,
}

/// An `otpauth://` URI: the parsed fields, or an error code.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtpauthVector {
    pub uri: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parsed: Option<OtpauthParsed>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtpauthParsed {
    pub issuer: String,
    pub account: String,
    pub secret: String,
    pub alg: String,
    pub digits: u32,
    pub period: u32,
}

/// An origin as typed: its normalised form, or `null` if refused.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginVector {
    pub input: String,
    pub origin: Option<String>,
}

fn totp_error_code(e: &crate::totp::TotpError) -> &'static str {
    use crate::totp::TotpError as E;
    match e {
        E::NotTotp => "not-totp",
        E::BadSecret => "bad-secret",
        E::BadAlgorithm(_) => "bad-algorithm",
        E::BadDigits => "bad-digits",
        E::BadPeriod => "bad-period",
        E::BadEncoding => "bad-encoding",
        E::BadOrigin(_) => "bad-origin",
    }
}

fn hmac_for_vectors(name: &str, alg: &Alg, key: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
    use hmac::{KeyInit, Mac};
    fn mac<M: Mac + KeyInit>(key: &[u8], msg: &[u8]) -> Option<Vec<u8>> {
        let mut m = <M as KeyInit>::new_from_slice(key).ok()?;
        m.update(msg);
        Some(m.finalize().into_bytes().to_vec())
    }
    match alg {
        Alg::HmacSha1 => mac::<hmac::Hmac<sha1::Sha1>>(key, msg),
        Alg::HmacSha256 => mac::<hmac::Hmac<sha2::Sha256>>(key, msg),
        Alg::HmacSha512 => mac::<hmac::Hmac<sha2::Sha512>>(key, msg),
        _ => None,
    }
    .ok_or_else(|| fail(name, "unsupported HMAC"))
}

/// Builds `totp.json`.
pub fn generate_totp() -> Result<TotpFile> {
    use crate::totp;
    // RFC 6238 appendix B: the secret is the ASCII digits, repeated to the
    // hash's block-size-independent lengths 20, 32 and 64.
    let rfc = |len: usize| -> Vec<u8> { b"1234567890".iter().copied().cycle().take(len).collect() };
    let mut hotp = Vec::new();
    for (alg, len) in [
        (Alg::HmacSha1, 20),
        (Alg::HmacSha256, 32),
        (Alg::HmacSha512, 64),
    ] {
        for t in [59u64, 1_111_111_109, 1_234_567_890, 20_000_000_000] {
            let name = format!("rfc6238/{}/{t}", alg.as_str());
            let key = rfc(len);
            let counter = t / 30;
            let h = hmac_for_vectors(&name, &alg, &key, &totp::counter_bytes(counter))?;
            let code = totp::truncate(&h, 8).ok_or_else(|| fail(&name, "truncate"))?;
            hotp.push(HotpVector {
                name,
                alg: alg.as_str().into(),
                secret: hex::encode(&key),
                counter,
                digits: 8,
                hmac: hex::encode(&h),
                code,
            });
        }
    }
    let key = fixed_bytes("totp/secret", 20);
    for (counter, digits) in [(0u64, 6u32), (1, 6), (56_666_666, 7)] {
        let name = format!("fixed/{counter}/{digits}");
        let h = hmac_for_vectors(&name, &Alg::HmacSha1, &key, &totp::counter_bytes(counter))?;
        let code = totp::truncate(&h, digits).ok_or_else(|| fail(&name, "truncate"))?;
        hotp.push(HotpVector {
            name,
            alg: "hmac-sha1".into(),
            secret: hex::encode(&key),
            counter,
            digits,
            hmac: hex::encode(&h),
            code,
        });
    }
    let code_time = [
        (60u64, 30u32),
        (84, 30),
        (85, 30),
        (86, 30),
        (89, 30),
        (1_797_196_619, 30),
        (119, 60),
        (116, 60),
    ]
    .into_iter()
    .map(|(unix_time, period)| {
        let (counter, valid_for) = totp::code_time(unix_time, period);
        CodeTimeVector {
            unix_time,
            period,
            counter,
            valid_for,
        }
    })
    .collect();
    let otpauth = [
        "otpauth://totp/ACME%20Co:john.doe@email.com?secret=HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ&issuer=ACME%20Co&algorithm=SHA256&digits=8&period=60",
        "otpauth://totp/Microsoft:alice@contoso.com?secret=jbswy3dpehpk3pxp&issuer=Microsoft",
        "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP",
        "OTPAUTH://TOTP/Example:bob?SECRET=JBSW%20Y3DP%20EHPK%203PXP&Algorithm=sha512&unknown=1",
        "otpauth://hotp/alice?secret=JBSWY3DPEHPK3PXP&counter=0",
        "otpauth://totp/alice",
        "otpauth://totp/alice?secret=JBSW",
        "otpauth://totp/alice?secret=JBSWY3DPEHPK3PX1",
        "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&digits=5",
        "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&period=0",
        "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&algorithm=MD5",
        "otpauth://totp/al%2ice?secret=JBSWY3DPEHPK3PXP",
    ]
    .into_iter()
    .map(|uri| match totp::parse_otpauth(uri) {
        Ok(o) => OtpauthVector {
            uri: uri.into(),
            parsed: Some(OtpauthParsed {
                issuer: o.issuer.clone(),
                account: o.account.clone(),
                secret: hex::encode(&*o.secret),
                alg: o.alg.as_str().into(),
                digits: o.digits,
                period: o.period,
            }),
            error: None,
        },
        Err(e) => OtpauthVector {
            uri: uri.into(),
            parsed: None,
            error: Some(totp_error_code(&e).into()),
        },
    })
    .collect();
    let origins = [
        "https://login.microsoftonline.com",
        "Login.MicrosoftOnline.com/",
        "https://example.com:443",
        "https://example.com:8443",
        "http://example.com",
        "https://example.com/login",
        "https://user@example.com",
        "https://localhost",
        "https://exa_mple.com",
        "https://-bad.example.com",
        "ftp://example.com",
    ]
    .into_iter()
    .map(|input| OriginVector {
        input: input.into(),
        origin: totp::normalize_origin(input).ok(),
    })
    .collect();
    Ok(TotpFile {
        format: FORMAT_VERSION,
        description: "TOTP: HMAC + RFC 4226 truncation, code timing (next code when fewer than 5 s remain), otpauth URI parsing, origin normalisation".into(),
        hotp,
        code_time,
        otpauth,
        origins,
    })
}

/// Checks `totp.json` against this implementation.
pub fn check_totp_json(json: &str) -> Result<usize> {
    use crate::totp;
    let n = "totp.json";
    let file: TotpFile = serde_json::from_str(json).map_err(|e| fail(n, e))?;
    let mut checks = 0;
    for v in &file.hotp {
        let name = v.name.as_str();
        let key = unhex(name, "secret", &v.secret)?;
        let alg = Alg::from_text(&v.alg);
        let h = hmac_for_vectors(name, &alg, &key, &totp::counter_bytes(v.counter))?;
        expect_eq(name, "hmac", &h, &v.hmac)?;
        let code = totp::truncate(&h, v.digits).ok_or_else(|| fail(name, "truncate"))?;
        if code != v.code {
            return Err(fail(name, format!("code {code}, expected {}", v.code)));
        }
        checks += 1;
    }
    for v in &file.code_time {
        if totp::code_time(v.unix_time, v.period) != (v.counter, v.valid_for) {
            return Err(fail(n, format!("code time at {}", v.unix_time)));
        }
        checks += 1;
    }
    for v in &file.otpauth {
        let got = match totp::parse_otpauth(&v.uri) {
            Ok(o) => (
                Some(OtpauthParsed {
                    issuer: o.issuer.clone(),
                    account: o.account.clone(),
                    secret: hex::encode(&*o.secret),
                    alg: o.alg.as_str().into(),
                    digits: o.digits,
                    period: o.period,
                }),
                None,
            ),
            Err(e) => (None, Some(totp_error_code(&e).to_owned())),
        };
        if got != (v.parsed.clone(), v.error.clone()) {
            return Err(fail(n, format!("otpauth {}", v.uri)));
        }
        checks += 1;
    }
    for v in &file.origins {
        if totp::normalize_origin(&v.input).ok() != v.origin {
            return Err(fail(n, format!("origin {}", v.input)));
        }
        checks += 1;
    }
    Ok(checks)
}

/// Every vector file: (file name, generated JSON).
pub fn generate_all() -> Result<Vec<(&'static str, String)>> {
    fn pretty<T: Serialize>(t: &T) -> Result<String> {
        serde_json::to_string_pretty(t)
            .map(|s| s + "\n")
            .map_err(|e| fail("json", e))
    }
    Ok(vec![
        ("cbor.json", pretty(&generate_cbor()?)?),
        ("handshake-pair.json", pretty(&generate_pair()?)?),
        ("handshake-session.json", pretty(&generate_session()?)?),
        ("handshake-oneway.json", pretty(&generate_oneway()?)?),
        ("ble.json", pretty(&generate_ble()?)?),
        ("totp.json", pretty(&generate_totp()?)?),
    ])
}

/// Checks one vector file by name.
pub fn check_file(name: &str, json: &str) -> Result<usize> {
    if name == "cbor.json" {
        check_cbor_json(json)
    } else if name == "ble.json" {
        check_ble_json(json)
    } else if name == "totp.json" {
        check_totp_json(json)
    } else {
        check_handshake_json(json)
    }
}
