// SPDX-License-Identifier: GPL-3.0-or-later
//! Test vectors: generation (`examples/gen_vectors.rs`) and checking (native
//! tests and, through nutus-ffi, Kotlin). Formats are described in
//! `protocol/README.md`.

use serde::{Deserialize, Serialize};
use serde_json::Value as Json;
use sha2::{Digest, Sha256, Sha512};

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
    /// Pairing only: the comparison code from the handshake hash.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pairing_code: Option<String>,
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
                    push_endpoint: None,
                    push_address: None,
                }),
            ),
        ),
        (
            "hello-ack-push-endpoint",
            env(
                "hello-ack",
                Message::HelloAck(HelloAck {
                    version: 1,
                    name: "Pixel 9".into(),
                    capabilities: vec!["strongbox".into()],
                    push_endpoint: Some("https://ntfy.sh/upAbCdEf012345?up=1".into()),
                    push_address: None,
                }),
            ),
        ),
        (
            "hello-ack-fcm",
            env(
                "hello-ack",
                Message::HelloAck(HelloAck {
                    version: 1,
                    name: "Pixel 9".into(),
                    capabilities: vec!["strongbox".into()],
                    push_endpoint: None,
                    push_address: Some(PushAddress {
                        kind: PUSH_KIND_FCM.into(),
                        address: "fcm-registration-token-0123456789:APA91b".into(),
                        relay: Some("https://relay.example.org".into()),
                    }),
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
                    adv_key: Some(fixed_bytes("adv-key", LINK_KEY_LEN).into()),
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
                        hash_state: None,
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
                        hash_state: None,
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
                        hash_state: None,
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
                        hash_state: None,
                    },
                    flags: 0,
                    session_binds: vec![],
                    reported: vec![],
                }),
            ),
        ),
        (
            "sign-request/openpgp-v4",
            env(
                "sign-request/openpgp-v4",
                Message::SignRequest(SignRequest {
                    key_id: key("key/pgp"),
                    purpose: Purpose::OpenPgp,
                    payload: SignPayload {
                        kind: PayloadKind::OpenPgpV4,
                        // Binary signature, ECDSA, SHA-256, a creation time
                        // and an issuer fingerprint subpacket.
                        data: [
                            &[4u8, 0x00, 19, 8, 0, 29, 5, 2][..],
                            &[0x65, 0x53, 0xf1, 0x00],
                            &[22, 33, 4],
                            &fixed_bytes("openpgp-fingerprint", 20),
                        ]
                        .concat(),
                        hash_alg: Some("sha256".into()),
                        hash_state: Some(HashState {
                            state: fixed_bytes("openpgp-state", 32),
                            hashed: 192,
                            tail: fixed_bytes("openpgp-tail", 27),
                        }),
                    },
                    flags: 0,
                    session_binds: vec![],
                    reported: vec![ContextField {
                        name: "client".into(),
                        value: "nutus-gpg".into(),
                    }],
                }),
            ),
        ),
        (
            "sign-request/pkcs11",
            env(
                "sign-request/pkcs11",
                Message::SignRequest(SignRequest {
                    key_id: key("key/pkcs11"),
                    purpose: Purpose::Pkcs11,
                    payload: SignPayload {
                        kind: PayloadKind::Pkcs11,
                        data: fixed_bytes("pkcs11-digest", 48),
                        hash_alg: Some("sha384".into()),
                        hash_state: None,
                    },
                    flags: 0,
                    session_binds: vec![],
                    reported: vec![ContextField {
                        name: "app".into(),
                        value: "firefox".into(),
                    }],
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
            "ctap-request",
            env(
                "ctap-request",
                // authenticatorGetInfo: the command byte alone.
                Message::CtapRequest(CtapRequest { ctap: vec![0x04] }),
            ),
        ),
        (
            "ctap-response/ctap",
            env(
                "ctap-request",
                // CTAP2_OK followed by {1: ["FIDO_2_0"]}.
                Message::CtapResponse(CtapResponse::Ctap {
                    ctap: [&[0x00, 0xa1, 0x01, 0x81, 0x68][..], b"FIDO_2_0"].concat(),
                }),
            ),
        ),
        (
            "ctap-response/refused",
            env(
                "ctap-request",
                Message::CtapResponse(CtapResponse::Failure(failure(
                    FailureStatus::Error,
                    Some("ctap is refused over ntfy"),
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
                    pkcs8: fixed_bytes("not-a-real-pkcs8", 48).into(),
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
            "rotate-key",
            env(
                "rotate-key",
                Message::RotateKey(RotateKey {
                    key_id: key("key/git"),
                    alg: None,
                    label: None,
                }),
            ),
        ),
        (
            "rotate-key/alg-label",
            env(
                "rotate-key",
                Message::RotateKey(RotateKey {
                    key_id: key("key/git"),
                    alg: Some(Alg::EcdsaP256),
                    label: Some("git 2026".into()),
                }),
            ),
        ),
        (
            "rotate-result/rotated",
            env(
                "rotate-key",
                Message::RotateResult(RotateResult::Rotated {
                    key: KeyInfo {
                        key_id: key("key/rotated"),
                        alg: Alg::EcdsaP256,
                        purpose: Purpose::GitSsh,
                        protection: Protection::AppPolicy,
                        storage: Storage::StrongBox,
                        origin: KeyOrigin::Generated,
                        label: "git 2026".into(),
                        created: TS,
                        public_key: Some(fixed_bytes("spki/p256-rotated", 91)),
                        totp_origins: vec![],
                        retiring: false,
                    },
                    hosts: vec![
                        "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU".into(),
                        "SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s".into(),
                    ],
                }),
            ),
        ),
        (
            "rotate-result/no-hosts",
            env(
                "rotate-key",
                Message::RotateResult(RotateResult::Rotated {
                    key: KeyInfo {
                        key_id: key("key/rotated"),
                        alg: Alg::Ed25519,
                        purpose: Purpose::SshAuth,
                        protection: Protection::PerUse,
                        storage: Storage::Tee,
                        origin: KeyOrigin::Generated,
                        label: "laptop".into(),
                        created: TS,
                        public_key: Some(fixed_bytes("spki/ed25519-rotated", 44)),
                        totp_origins: vec![],
                        retiring: false,
                    },
                    hosts: vec![],
                }),
            ),
        ),
        (
            "rotate-result/failure",
            env(
                "rotate-key",
                Message::RotateResult(RotateResult::Failure(failure(
                    FailureStatus::Denied,
                    Some("not over ntfy"),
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

    let long_origin = raw_map(vec![
        (0, int(1)),
        (1, int(32)),
        (2, ciborium::Value::Bytes(id("totp-request"))),
        (3, int(TS)),
        (
            4,
            raw_map(vec![
                (0, ciborium::Value::Bytes(fixed_bytes("key/totp", ID_LEN))),
                (
                    1,
                    ciborium::Value::Text(format!("https://{}.example", "a".repeat(505))),
                ),
            ]),
        ),
    ]);
    vectors.push(err_vector(
        "error/long-origin",
        &value_to_bytes(&long_origin),
        "out-of-range",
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
        pairing_key: fixed_bytes("pairing-key", LINK_KEY_LEN).into(),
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
    let code = pair::pairing_code(p_sess.handshake_hash());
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
            pairing_code: Some(code),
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
            pairing_code: None,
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
            pairing_code: None,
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
        || *qr.pairing_secret != secret[..]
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
    if v.pairing_code.as_deref() != Some(pair::pairing_code(p_sess.handshake_hash()).as_str()) {
        return Err(fail(n, "pairing code"));
    }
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
// ntfy transport

/// `protocol/vectors/ntfy.json`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NtfyFile {
    pub format: u32,
    pub description: String,
    pub topics: Vec<TopicVector>,
    /// Requests checked in order against one replay cache.
    pub replay: Vec<ReplayStep>,
    pub endpoints: Vec<EndpointVector>,
    /// Attachment URLs read from a topic on `server`.
    pub attachments: Vec<AttachmentVector>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TopicVector {
    pub pairing_key: String,
    pub req_topic: String,
    pub resp_topic: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AttachmentVector {
    pub server: String,
    pub url: String,
    pub ok: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReplayStep {
    pub id: String,
    pub ts: u64,
    pub now: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EndpointVector {
    pub url: String,
    pub ok: bool,
}

fn replay_steps() -> Vec<(Vec<u8>, u64, u64)> {
    let t = 1_800_000_000;
    let (a, b, c, d) = (id("ntfy/a"), id("ntfy/b"), id("ntfy/c"), id("ntfy/d"));
    vec![
        (a.clone(), t, t),             // fresh
        (a.clone(), t, t + 1),         // replay
        (b.clone(), t - 121, t + 1),   // stale (past)
        (b.clone(), t + 122, t + 1),   // stale (future)
        (b.clone(), t + 121, t + 1),   // edge of the window: fresh
        (b, t + 121, t + 2),           // replay
        (c.clone(), t + 100, t + 220), // fresh
        (c, t + 101, t + 220),         // same id, another ts: replay
        (a, t + 240, t + 240),         // a was fresh until t + 120: forgotten
        (d.clone(), t + 360, t + 240), // fresh, 120 s ahead
        (d, t + 360, t + 480),         // 240 s later, still fresh: replay
    ]
}

/// Builds `ntfy.json`.
pub fn generate_ntfy() -> Result<NtfyFile> {
    use crate::ntfy;
    let topics = ["ntfy/pairing-key-1", "ntfy/pairing-key-2"]
        .iter()
        .map(|l| {
            let key = fixed_bytes(l, 32);
            Ok(TopicVector {
                req_topic: ntfy::req_topic(&key).map_err(|e| fail("ntfy", e))?,
                resp_topic: ntfy::resp_topic(&key).map_err(|e| fail("ntfy", e))?,
                pairing_key: hex::encode(key),
            })
        })
        .collect::<Result<_>>()?;
    let mut cache = ntfy::ReplayCache::new();
    let replay = replay_steps()
        .into_iter()
        .map(|(id, ts, now)| ReplayStep {
            error: cache.check(&id, ts, now).err().map(|e| e.code().into()),
            id: hex::encode(id),
            ts,
            now,
        })
        .collect();
    let endpoints = [
        "https://ntfy.sh/upAbCdEf012345?up=1",
        "https://push.example.org:8443/up/x",
        "http://localhost:8080/up1",
        "http://127.0.0.1/up1",
        "http://[::1]:8080/up1",
        "http://ntfy.sh/upAbCdEf012345",
        "http://localhost.example.org/up",
        "https://user@example.org/up",
        "https://exa mple.org/up",
        "https://",
        "ftp://example.org/up",
        "ntfy.sh/up",
    ]
    .iter()
    .map(|u| EndpointVector {
        url: (*u).into(),
        ok: ntfy::check_endpoint(u).is_ok(),
    })
    .collect();
    let attachments = [
        ("https://ntfy.sh", "https://ntfy.sh/file/AbC123.txt"),
        ("https://ntfy.sh/", "https://ntfy.sh/file/AbC123.txt"),
        (
            "https://push.example.org:8443",
            "https://push.example.org:8443/file/x",
        ),
        ("https://ntfy.sh", "https://ntfy.sh.example.org/file/x"),
        ("https://ntfy.sh", "http://ntfy.sh/file/x"),
        ("https://ntfy.sh", "https://ntfy.sh:8443/file/x"),
        ("https://ntfy.sh", "https://example.org/https://ntfy.sh/x"),
        ("https://ntfy.sh", "https://ntfy.sh/"),
        ("https://ntfy.sh", "https://ntfy.sh/file/a b"),
    ]
    .iter()
    .map(|(server, url)| AttachmentVector {
        server: (*server).into(),
        url: (*url).into(),
        ok: ntfy::attachment_allowed(url, server),
    })
    .collect();
    Ok(NtfyFile {
        format: 1,
        description: "ntfy transport (protocol/ntfy.md): req and resp topic names, a \
                      sequence of requests through one replay cache, endpoint validation, \
                      attachment URLs."
            .into(),
        topics,
        replay,
        endpoints,
        attachments,
    })
}

/// Checks `ntfy.json`; returns the number of checks.
pub fn check_ntfy_json(json: &str) -> Result<usize> {
    use crate::ntfy;
    let n = "ntfy.json";
    let file: NtfyFile = serde_json::from_str(json).map_err(|e| fail(n, e))?;
    let mut checks = 0;
    for v in &file.topics {
        let key = unhex(n, "pairing_key", &v.pairing_key)?;
        let t = ntfy::req_topic(&key).map_err(|e| fail(n, e))?;
        if t != v.req_topic {
            return Err(fail(n, format!("req topic {t} != {}", v.req_topic)));
        }
        let t = ntfy::resp_topic(&key).map_err(|e| fail(n, e))?;
        if t != v.resp_topic {
            return Err(fail(n, format!("topic {t} != {}", v.resp_topic)));
        }
        checks += 2;
    }
    let mut cache = ntfy::ReplayCache::new();
    for (i, v) in file.replay.iter().enumerate() {
        let id = unhex(n, "id", &v.id)?;
        let got = cache
            .check(&id, v.ts, v.now)
            .err()
            .map(|e| e.code().to_owned());
        if got != v.error {
            return Err(fail(
                n,
                format!("replay step {i}: {got:?} != {:?}", v.error),
            ));
        }
        checks += 1;
    }
    for v in &file.endpoints {
        if ntfy::check_endpoint(&v.url).is_ok() != v.ok {
            return Err(fail(n, format!("endpoint {}", v.url)));
        }
        checks += 1;
    }
    for v in &file.attachments {
        if ntfy::attachment_allowed(&v.url, &v.server) != v.ok {
            return Err(fail(n, format!("attachment {} on {}", v.url, v.server)));
        }
        checks += 1;
    }
    Ok(checks)
}

// ---------------------------------------------------------------------------
// Imported keys

/// `protocol/vectors/import.json`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ImportFile {
    pub format: u32,
    pub description: String,
    pub keys: Vec<ImportVector>,
    pub errors: Vec<ImportErrorVector>,
    pub ed25519_sign: Vec<Ed25519SignVector>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ImportVector {
    pub name: String,
    pub pkcs8: String,
    pub alg: String,
    pub public_key: String,
    pub bits: u32,
    /// OpenSSH SHA256 fingerprint of the public key.
    pub fingerprint: String,
    /// The self-signed certificate stored with the key in the Keystore.
    pub certificate: String,
    /// The PKCS#8 handed to the Keystore (`canonical_pkcs8`).
    pub keystore_pkcs8: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ImportErrorVector {
    pub name: String,
    pub pkcs8: String,
    pub error: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Ed25519SignVector {
    pub pkcs8: String,
    pub message: String,
    pub signature: String,
}

// Test-only keys made with `openssl genpkey` (PKCS#8 DER, base64). Never use
// them for anything else.
const TEST_RSA_2048: &[&str] = &[
    "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC0Vmw5BXiKLJze0Wq+H0/AmATJhXT9v2+XiuDp",
    "SZfI0drGqPencS5zJ0vrPhKr6ngfao8X8/3J9iFr2TMWc7x1LH4bh2l+zIVN3WU93VjJuJrqHiJPL6Z137WUIJyP",
    "LUCGPpzv5M0QORJok5dct5zfpcMk+LGfgCgaqNmamA35Il+3+CSFePQcK5/qVL+t5H/t+LkAVjL0TxRROEmbLfAo",
    "7WWLMyPsgB6zfVtq9yE14ys/zoACw9k0zcmpzWLK+HcvH6vycx7LJkooWZcF6/0KnuTdw/2s1bINDSJOla9XHOuL",
    "kVOt/nwjIebvryhIBM/Kpvkc48oB7SgZZ7U1qlMDAgMBAAECggEAERmy2HNe20dgtrZH93BTqTEhHxTjI56wD8Ax",
    "FJ4QYRAZPUZPeZa/b1b2GYAA2EF7E4uQtxZBZhHLWIU3lXTzFW9bI/Qiuk3dhCUu0P94yGQTeIjT+wtLLxlACCRR",
    "hDgnyrMMQalCErw+tSDttPKKUyDOUOauPTAzXVfOjpzFkm6ZwgBwk/Filc7JPcvqRSUP4Zmf13aqYXvDJD7jeHV0",
    "h5f9BnrVJ0jUbuy0C3tSGvH3gGFxBtOh6485CUwgHaW3fQ89A9kRpFPAsaM9Hc6vM56pYyP4/5AUkJVJlGvCAhpl",
    "gtnYfkQihER2ZxVo1z40GwVHclrDU0GWVjK62DiNXQKBgQDYNS7frIB9O/49LJhu5aKNJiK2tmDxC5BsflzVotEo",
    "Bom8k/oUNvWqEGYrn5hlDqB8+z22UNSbyWYGG0rKoGoKUuykGLjTiMpGROlQg0mK6IwsyRvLIXGQlvWIpccQ6GoJ",
    "qmIvxzQh5MOhZ85FKhEIiHZldYhvHeKHHMESrFSjBQKBgQDVhy+SJyM+PyJ85VuW3xC9t1Ej4QQdQs87Ig0qTQ9w",
    "x82Qmc0BCg0NWnB51T3WhvN8zNZuHBr/lFikSiRd4tgytBZwYG22/FrHS+4NAGhxv/RmZrNa9E8YjoF2SSlPctz/",
    "nIpPFrwmSAy4mrD2ChMHvQ446yIGtcjGxUiREn6MZwKBgDGdKq97R1T1smbZV/WCzqVzTd39xgsqay7qZGVF4pc7",
    "wNm8X1PKNN+cucVi7zapf5yOjt/Kdq91LOtT0frjitHpq5IQdkFcj4ZGg//M0NCGgrw4Ph+EAip66cc8u4yeuM6V",
    "AckS/lyUwWvFhWkLuTLrFbg8m11cT0JQD+I4F4f9AoGBAJPoyd4OuE4FA8nKQrB2oi0Yj98vnl76iXwnsUDtElYI",
    "QW/56dTfdn0aebEbMnOpFX8MkTjCxTznMKPVK+3RFfvBXY3IbheEJQnKogJllvO8iPpqB7FobGXRSQJ72V7MbSOu",
    "9uukDv7hh9ZUaWJ1RgtlPTXWQsKtJ3/w5rx/OCPfAoGAXwvvwEZHyP1couBP8N4mKNIIib1sBCa2ercO0g03CL2b",
    "iMARt4FHmKyvnwhCwsubj7qWokxKESiyB73Jx3BD9GVRhEvk1IsLHHNMKvyy7rhSht7TY+yg55C0wU3krJNOEYKI",
    "P4s9b9/Fk0PTzdLHrBVmMPgxOyUNecW1DY1kTYo=",
];
const TEST_RSA_1024: &[&str] = &[
    "MIICdgIBADANBgkqhkiG9w0BAQEFAASCAmAwggJcAgEAAoGBAO88Cm8TLgfpxdf8ecoXP5G3O8QX1xdQybhcB8if",
    "lD/B7lhR83iwytQul2MCuRyhRcI7f54cL9xONV78DsZVxm/rMq+48jitGPyMXL649jV7bmT1uYiRGBDiJOZ8z54o",
    "L1CTLkWpGgmFumcQBvUe6wzMR4Zv2hA71v/zZXn6TJiXAgMBAAECgYBuchmfDgvCO3rLLBRN6E3AyAcfkKIMcY+v",
    "PU2aoZGfnbibrbnpjjUVoCzj2O38+bdq5G0WYYz2+GRLZbKsfg0N2ctAMlqUxWyh6KVc4uI7EgbrTSssS1H+wWwc",
    "K9nN4exI/uYBBJuFjjYcMGfZbmB5DkuiLAAcG0zLx4OiSPY8AQJBAPxnsdEV89h0AmYYvLzyk66Iz1t1a1ZWJT/c",
    "YzPZ/vCXmd2H22lD+Crh9O9EBTV5uU9+HIuRDkPMys3mFIyHA+ECQQDypFMULFo4Z/61KdU9aMbbot2W06uXpC/4",
    "kANJC1Xg3VdPCrsdnWTNAYNED50B/2kF4pcLHpDU5tBjgXq2Qyt3AkEA6WIgQwqfXEd4aFr7OWK7Nyj9Qr4Br+Ub",
    "sD7h43Hwjxo+hV43fNACSfSAfDRS9K1GscAUOOC5ZeuYomXaHk5BQQJAGS0TsbQoaFHiC8obZhPJDmEHvO6Zj1Jp",
    "59CJhrq2Xm6Y8Iqcf6YlH2BYzmcQU3S84O9x3KV/QZfxZ2G36dFuYQJAR42n6DZyk2z0QgsMAKM4TaMxiI3mJyuY",
    "xn7K8yN7iqerwW5zUSyS/CIHbHUPzkaLZJYBP+M3kCaiYCVCbI7Muw==",
];
const TEST_SECP256K1: &[&str] = &[
    "MIGEAgEAMBAGByqGSM49AgEGBSuBBAAKBG0wawIBAQQgMZpzjDuoTpPdUZur+83w+Ogso08+j0u3m+bQqISV8Heh",
    "RANCAAS0g/FkK8tKhCOaMIcv3uiciaVOdV4zFPBuIelw1QwHhZCB1oAxQhfWL3mayVVbebwC80U02oCE3eUTJZ1Q",
    "kNvW",
];

fn b64_const(lines: &[&str]) -> Result<Vec<u8>> {
    use base64ct::{Base64, Encoding};
    Base64::decode_vec(&lines.concat()).map_err(|e| fail("import", e))
}

fn import_inputs() -> Result<Vec<(&'static str, Vec<u8>)>> {
    use p256::pkcs8::EncodePrivateKey;
    let der = |r: core::result::Result<p256::pkcs8::SecretDocument, p256::pkcs8::Error>| {
        r.map(|d| d.as_bytes().to_vec())
            .map_err(|e| fail("import", e))
    };
    let mut p521 = fixed_bytes("import/p521", 66);
    p521[0] = 0;
    Ok(vec![
        (
            "ed25519",
            der(ed25519_dalek::SigningKey::from_bytes(
                &fixed_bytes("import/ed25519", 32)
                    .try_into()
                    .map_err(|_| fail("import", "seed"))?,
            )
            .to_pkcs8_der())?,
        ),
        (
            "ecdsa-p256",
            der(p256::SecretKey::from_slice(&fixed_bytes("import/p256", 32))
                .map_err(|e| fail("import", e))?
                .to_pkcs8_der())?,
        ),
        (
            "ecdsa-p384",
            der(p384::SecretKey::from_slice(&fixed_bytes("import/p384", 48))
                .map_err(|e| fail("import", e))?
                .to_pkcs8_der())?,
        ),
        (
            "ecdsa-p521",
            der(p521::SecretKey::from_slice(&p521)
                .map_err(|e| fail("import", e))?
                .to_pkcs8_der())?,
        ),
        ("rsa-2048", b64_const(TEST_RSA_2048)?),
    ])
}

fn import_errors() -> Result<Vec<(&'static str, Vec<u8>)>> {
    let mut x25519 =
        hex::decode("302e020100300506032b656e04220420").map_err(|e| fail("import", e))?;
    x25519.extend(fixed_bytes("import/x25519", 32));
    Ok(vec![
        ("not-der", b"not a key".to_vec()),
        ("x25519", x25519),
        ("secp256k1", b64_const(TEST_SECP256K1)?),
        ("rsa-1024", b64_const(TEST_RSA_1024)?),
    ])
}

fn import_vector(name: &str, pkcs8: &[u8]) -> Result<ImportVector> {
    use crate::keyimport;
    let k = keyimport::inspect_pkcs8(pkcs8).map_err(|e| fail(name, e))?;
    let key = crate::ssh::key_from_spki(&k.public_key).map_err(|e| fail(name, e))?;
    Ok(ImportVector {
        name: name.into(),
        pkcs8: hex::encode(pkcs8),
        alg: k.alg.as_str().into(),
        public_key: hex::encode(&k.public_key),
        bits: k.bits,
        fingerprint: crate::ssh::fingerprint(&crate::ssh::key_blob(&key)),
        certificate: hex::encode(keyimport::certificate(pkcs8).map_err(|e| fail(name, e))?),
        keystore_pkcs8: hex::encode(
            &*keyimport::canonical_pkcs8(pkcs8).map_err(|e| fail(name, e))?,
        ),
    })
}

/// Builds `import.json`.
pub fn generate_import() -> Result<ImportFile> {
    use crate::keyimport;
    let keys = import_inputs()?
        .iter()
        .map(|(n, d)| import_vector(n, d))
        .collect::<Result<_>>()?;
    let errors = import_errors()?
        .into_iter()
        .map(|(n, d)| {
            let e = keyimport::inspect_pkcs8(&d)
                .err()
                .ok_or_else(|| fail(n, "accepted"))?;
            Ok(ImportErrorVector {
                name: n.into(),
                pkcs8: hex::encode(d),
                error: e.code().into(),
            })
        })
        .collect::<Result<_>>()?;
    let (_, ed) = import_inputs()?
        .into_iter()
        .next()
        .ok_or_else(|| fail("import", "no ed25519 input"))?;
    let message = b"SSHSIG wrapped Ed25519 test".to_vec();
    let signature = keyimport::ed25519_sign(&ed, &message).map_err(|e| fail("import", e))?;
    Ok(ImportFile {
        format: 1,
        description:
            "Imported keys (docs/design/features.md, Importing and rotating keys): PKCS#8 DER as \
                      ImportKey carries it, the algorithm and public key the phone derives, \
                      refused inputs, and the wrapped Ed25519 signer."
                .into(),
        keys,
        errors,
        ed25519_sign: vec![Ed25519SignVector {
            pkcs8: hex::encode(&ed),
            message: hex::encode(&message),
            signature: hex::encode(signature),
        }],
    })
}

/// Checks `import.json`; returns the number of checks.
pub fn check_import_json(json: &str) -> Result<usize> {
    use crate::keyimport;
    let n = "import.json";
    let file: ImportFile = serde_json::from_str(json).map_err(|e| fail(n, e))?;
    let mut checks = 0;
    for v in &file.keys {
        let got = import_vector(&v.name, &unhex(n, "pkcs8", &v.pkcs8)?)?;
        if got.alg != v.alg
            || got.public_key != v.public_key
            || got.bits != v.bits
            || got.fingerprint != v.fingerprint
            || got.certificate != v.certificate
            || got.keystore_pkcs8 != v.keystore_pkcs8
        {
            return Err(fail(n, format!("key {}", v.name)));
        }
        checks += 1;
    }
    for v in &file.errors {
        let got = keyimport::inspect_pkcs8(&unhex(n, "pkcs8", &v.pkcs8)?)
            .err()
            .map(|e| e.code());
        if got != Some(v.error.as_str()) {
            return Err(fail(n, format!("error {}: {got:?}", v.name)));
        }
        checks += 1;
    }
    for v in &file.ed25519_sign {
        let sig = keyimport::ed25519_sign(
            &unhex(n, "pkcs8", &v.pkcs8)?,
            &unhex(n, "message", &v.message)?,
        )
        .map_err(|e| fail(n, e))?;
        if hex::encode(sig) != v.signature {
            return Err(fail(n, "ed25519 signature"));
        }
        checks += 1;
    }
    Ok(checks)
}

// ---------------------------------------------------------------------------
// OpenPGP

/// `protocol/vectors/openpgp.json`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OpenPgpFile {
    pub format: u32,
    pub description: String,
    pub keys: Vec<PgpKeyVector>,
    pub signatures: Vec<PgpSigVector>,
    pub certificates: Vec<PgpCertVector>,
    pub sign_input_errors: Vec<PgpSignInputError>,
    pub secret_keys: Vec<PgpSecretVector>,
    pub secret_key_errors: Vec<PgpSecretError>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PgpKeyVector {
    pub name: String,
    pub alg: String,
    /// The phone's SubjectPublicKeyInfo and creation time.
    pub spki: String,
    pub created: u32,
    pub public_key_packet: String,
    pub fingerprint: String,
    /// Test only: the private key behind the deterministic signatures.
    pub pkcs8: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PgpSigVector {
    pub key: String,
    pub data: String,
    pub created: u32,
    pub hash: String,
    /// What the laptop sends: `sign-payload` key 1 (the v4 hashed part,
    /// whose second byte is the signature type) and key 3.
    pub hashed_part: String,
    pub hash_state: HashState,
    /// The digest the phone computes from them.
    pub digest: String,
    /// What the phone signs (`sign_input`).
    pub sign_input: String,
    /// The phone's raw signature (deterministic test signer).
    pub raw: String,
    pub armored: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PgpCertVector {
    pub key: String,
    pub user_id: String,
    pub created: u32,
    pub hashed_part: String,
    pub hash_state: HashState,
    pub digest: String,
    pub raw: String,
    pub armored: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PgpSignInputError {
    pub alg: String,
    pub hash: String,
    pub digest: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PgpSecretVector {
    pub name: String,
    /// `gpg --export-secret-keys --armor` output (GnuPG 2.4).
    pub armored: String,
    pub passphrase: String,
    pub fingerprint: String,
    pub created: u32,
    pub alg: String,
    /// What `ImportKey` carries.
    pub pkcs8: String,
    pub user_ids: Vec<String>,
    /// The same certificate with the secrets removed.
    pub public_cert: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PgpSecretError {
    pub name: String,
    pub armored: String,
    pub passphrase: String,
    pub error: String,
}

// Throwaway keys made with GnuPG 2.4.4 (`--quick-gen-key ALG sign`,
// passphrase "nutus test", the last one without a passphrase). Never use
// them for anything else.
const GPG_ED25519: &str = r"-----BEGIN PGP PRIVATE KEY BLOCK-----

lIYEayBF+BYJKwYBBAHaRw8BAQdA5V2AN4ZXDy4LK9TaFjySdTs40CdGRydnGQ9v
as6weJT+BwMCh+5KBp7ePiP/qdpld7jrt3xyIX8juCl5isIEHyH4KC6SxA9PlNyl
+uS92SbO+y+b3XDXTY3gPdeMj1JFdX41CCUFckSe7SWUCLx1W/KVk7QqTnV0dXMg
VGVzdCBFZDI1NTE5IDxlZDI1NTE5QG51dHVzLmludmFsaWQ+iJMEExYKADsWIQSg
ckfTT/2V6ZthyH9vqfJyNMts6QUCayBF+AIbAwULCQgHAgIiAgYVCgkICwIEFgID
AQIeBwIXgAAKCRBvqfJyNMts6TNOAP94r4ITfnFd3ZgMjet0yvuGTxQQnkI9fyAS
Olpbwhy+5wD/acqrqfferORYfVRaSLAU8tSmcWb1BfTcRu7wQbamfQo=
=QO0Q
-----END PGP PRIVATE KEY BLOCK-----
";
const GPG_P256: &str = r"-----BEGIN PGP PRIVATE KEY BLOCK-----

lKUEayBF+xMIKoZIzj0DAQcCAwTOLxvtu5w6iV8bajs2MdhGT8dfkqTG0UdYfAIE
V+PRjS6MbpTb+Ve6aXQOguSd4H301Yq0PI3gYvk7EKApnX38/gcDAr07VhpSifVs
/z8SCMKgu7M14HsaSRHow58RYEHVuAUrCG+tubfrG33v6mE5jubDGdzSaeR+FSB2
Z/vbHi3z7IFJyErlNtCPTRv7JCXoMX20JE51dHVzIFRlc3QgUDI1NiA8cDI1NkBu
dXR1cy5pbnZhbGlkPoiTBBMTCAA7FiEEQUTa9tKd2pFyJNK0PuWuB48uIgUFAmsg
RfsCGwMFCwkIBwICIgIGFQoJCAsCBBYCAwECHgcCF4AACgkQPuWuB48uIgXAJQEA
glwbQymJ7jfM0DkWyWQ7IMdoGVZxEJ08PeCQhW6YndcBAIJZZNDTKhrQuOe0PY2l
xlmYMJGRyUNoPcVmmtejtQSo
=c0su
-----END PGP PRIVATE KEY BLOCK-----
";
const GPG_P384: &str = r"-----BEGIN PGP PRIVATE KEY BLOCK-----

lNIEayBF/hMFK4EEACIDAwTKjIAV+tLvSKC87IuBW/YeXx8BP0KRhxeqh5gbKl+j
EcRi+F5YENJj8BBY4NqDyAgkqhQcp1SUxQ9IWXnAQohV2ff67gu4RAr8KHJQ+VZA
pG2Z4L6TZokF2IE0cRTE9Dv+BwMCmWVTQIdHo0D/htyD0kjOnXUYFQl2VS9FaDQE
0ViwFkl0WPg/heohRkjMguDslsIQVmH1oDICWu19oUSIW5ZsBhzhaWtk1qk4WZRn
AhAQbLZLgGu+zLRSlX+q/Ww8M9W0JE51dHVzIFRlc3QgUDM4NCA8cDM4NEBudXR1
cy5pbnZhbGlkPoizBBMTCQA7FiEEqagk5eQDXDOg1cJJ780Wls10YXcFAmsgRf4C
GwMFCwkIBwICIgIGFQoJCAsCBBYCAwECHgcCF4AACgkQ780Wls10YXehUgF7BMWx
4PB7piiIEAcRL7x+M+ayAb9oq0Gmn38/qmbGwITjGiNj4asChbmbIDuIHe7rAX0b
+ihuBfhqll9pWlab8bBowNJuxAKu42bNvf4rkP1yQ7CvCSA+fA4zWKbhIIHeSHM=
=H/dD
-----END PGP PRIVATE KEY BLOCK-----
";
const GPG_RSA: &str = r"-----BEGIN PGP PRIVATE KEY BLOCK-----

lQPGBGsgRfwBCADqOaBuf6eyvsFkob01lPzPKzaen4sgtZtF6vozmEesL8OhbGku
ZrK0ehaz24CEjghC2h1WLk4KQ0iaBAXa0E1irFtXFQhzjKKHQ9iaD/bL3xHqoRyg
vpTmJCj7iM6/r6ZxMiD9wCmxtKvrqABhGyAHmDgiYbGOZqDsG4lURPLCwG4USWkz
MFmVP/UwugO7Mzc/PF/sjce2Ij2c29JyKldX5lZQwHoYQk8qzHGV15LgbIWHgg74
Er/MWCqBo1PSU903xL5oQxZFV15K971apExP7ZUUs09BC+7aITYGBmr8W5rgY+6G
n7mZ+6y7zy+/M/5JuSbh+PjYJu7YVoXvy4F/ABEBAAH+BwMCz65MOC+nVlf/Tcyu
MvKieyPtQBjZRzsCDhnKTClpZgBLSQqHm6fyW5JY2BDFNjAdSOVzCwpQjutZwCiw
nP/HmaIwoxManSZFYjygO7Ha8mMBKmcGu3O1qVl8IrgGV7CVR/NZVP5G/3IvDGLY
vJDD7WJFEljW4urKU1sPEUzBkiaaxCDG0/o08ubi2KZCQt1MC7AqYF+qoX3m4pA1
cXBpB8L3fVvokPmbFa/2sLtLvwfxSmI+nmhPPdfbB/IUyc5tThTfEYCU/+eT1JW7
AqyATfERJiqa8AwPB2oYgnMBBG2Y+ob1qESkjuDrqNmOQ7dAZjU1DFziYjGqh+L5
rY0YlBXQOUZORVf2M0KUrWnHEhUsiGymUKLwZYXN7UfMmwV1vTCUvRGfwiXUoUgz
MTr4DhkB0S6x8AXDDQtZXh/V+iNRG6P8iq0b/r6Ajw0WI11dKQIVkKNqayt0ncjX
ZiW6N3s10NOI1QWt73FjEoGGhZV15hFKp81IKCNR1OuVieroahLiOxJJcu6iGgFs
XRJxeqzOqds2/K9EB6FTrRgiRBQVKQQaSeh0Amr5Q+1tOa84l1FIAvzX1ok89+ZH
JIdCSzeJ0WQRsaRuOQvdibyMxvvDQN305imTLrwaNfP/DYPAa2EyFi2aEDG52ZgV
Yr9fspKTYrIRg4bquo1N5cqygIOiwWKwHeuTGYnAZP0Tf0g14sRs4o55jsa4dQbP
ioDntTfTxBoxM2jtr0dscWGPLI+KJfuvrxil2S9wlxGtigeuz1hHXfSI4clcoHtI
hMob6BV6yBfbxrN6hh8Sd+dFe8WCUJUmRWEX26fJGamcdwsFBNUrob+x/QFq7JnJ
4ac0D/AWkeD+KRdFQQ5xCR+Yu9hB8zjZ5jV9nH6VrjNxGWbSZnxPeBeX6mXAHc0s
oG1l5Kg7r9PMtCJOdXR1cyBUZXN0IFJTQSA8cnNhQG51dHVzLmludmFsaWQ+iQFR
BBMBCgA7FiEEKe+Io00sRw4xxh5H47aE2aDv41QFAmsgRfwCGwMFCwkIBwICIgIG
FQoJCAsCBBYCAwECHgcCF4AACgkQ47aE2aDv41RyMwf+Mv1qy0EqHvLzK+4SPa89
2V9dNcRI5piIABwQ8pab6MyfmLsF0dUqbxNvvJP91SQJCIf4YvL9t89yP4h67Hx1
xTMeDyZYFz5lHJWFstaKHtQG5fe+26uQhzTBA1Hs5FuRAMg44BZaRxj7VO6J/a0n
GCuj3VE9kw8suzXadKNk9HGKo8GgR/nuVYIPR6Zr4BBWZr70NUTDXP5nYC3mvEeJ
YCpgsnnnJHhM+q+YGFy6D32qJxCRuqwpECpXWs/NMyGmNu7Ty+MWouw6uI0mBF3y
suuKRtm/o3AkH/cPQbhBfyWQi98vZJ4qs8puPxCLVA5dYyJZ4j9B7ai9nOXkH/g1
Vg==
=Mm2F
-----END PGP PRIVATE KEY BLOCK-----
";
const GPG_PLAIN: &str = r"-----BEGIN PGP PRIVATE KEY BLOCK-----

lFgEayBGABYJKwYBBAHaRw8BAQdAFPBDvWVUiiZrba0PhT+RA8hnJyefJ6xixnMl
0qCZe7QAAQD2roe5pUdirAY01vZUQwbdTsVlinqveJMmTqH3tLsQ0RDxtCFOdXR1
cyBQbGFpbiA8cGxhaW5AbnV0dXMuaW52YWxpZD6IkwQTFgoAOxYhBPCWBVhvlPBe
+kapXEPHKfBvEahmBQJrIEYAAhsDBQsJCAcCAiICBhUKCQgLAgQWAgMBAh4HAheA
AAoJEEPHKfBvEahmCegBAKZyl/bQ06q/D0jZLAbUkxpwi7mA9vOe8vDfEW0NyTRv
AQDhYqS0Z//70v94UbLkeQ7gbdkmIbdgAYoAwMldhbp1Bw==
=qtv3
-----END PGP PRIVATE KEY BLOCK-----
";

const PGP_KEY_CREATED: u32 = 1_700_000_000;
const PGP_CERT_CREATED: u32 = 1_700_000_050;
const PGP_SIG_CREATED: u32 = 1_700_000_100;
const PGP_PASSPHRASE: &str = "nutus test";

fn pgp_err(v: &str) -> impl Fn(crate::openpgp::OpenPgpError) -> VectorError + '_ {
    move |e| fail(v, e)
}

/// The phone's signature over `sign_input`, made here with the private key:
/// deterministic (Ed25519, RFC 6979 ECDSA, PKCS#1 v1.5).
fn pgp_test_sign(alg: &Alg, pkcs8: &[u8], input: &[u8]) -> Result<Vec<u8>> {
    use p256::pkcs8::DecodePrivateKey;
    use signature::hazmat::PrehashSigner;
    let v = "openpgp";
    Ok(match alg {
        Alg::Ed25519 => crate::keyimport::ed25519_sign(pkcs8, input).map_err(|e| fail(v, e))?,
        Alg::EcdsaP256 => {
            let k = p256::ecdsa::SigningKey::from_pkcs8_der(pkcs8).map_err(|e| fail(v, e))?;
            let s: p256::ecdsa::Signature = k.sign_prehash(input).map_err(|e| fail(v, e))?;
            s.to_der().as_bytes().to_vec()
        }
        Alg::EcdsaP384 => {
            let k = p384::ecdsa::SigningKey::from_pkcs8_der(pkcs8).map_err(|e| fail(v, e))?;
            let s: p384::ecdsa::Signature = k.sign_prehash(input).map_err(|e| fail(v, e))?;
            s.to_der().as_bytes().to_vec()
        }
        Alg::EcdsaP521 => {
            let k = p521::SecretKey::from_pkcs8_der(pkcs8).map_err(|e| fail(v, e))?;
            let k = p521::ecdsa::SigningKey::from(k);
            let s: p521::ecdsa::Signature = k.sign_prehash(input).map_err(|e| fail(v, e))?;
            s.to_der().as_bytes().to_vec()
        }
        Alg::Rsa => {
            let k = rsa::PrivateKey::from_pkcs8_der(pkcs8).map_err(|e| fail(v, e))?;
            k.sign(rsa::pkcs1v15::Pkcs1v15Sign::new_unprefixed(), input)
                .map_err(|e| fail(v, e))?
        }
        other => return Err(fail(v, format!("{other:?}"))),
    })
}

/// Name, algorithm, PKCS#8 and OpenPGP key of each vector key.
type PgpKey = (String, Alg, Vec<u8>, crate::openpgp::PublicKey);

fn pgp_keys() -> Result<Vec<PgpKey>> {
    use crate::{keyimport, openpgp};
    import_inputs()?
        .into_iter()
        .map(|(name, pkcs8)| {
            let i = keyimport::inspect_pkcs8(&pkcs8).map_err(|e| fail(name, e))?;
            let key = openpgp::PublicKey::from_spki(i.alg.clone(), &i.public_key, PGP_KEY_CREATED)
                .map_err(pgp_err(name))?;
            Ok((name.to_owned(), i.alg, pkcs8, key))
        })
        .collect()
}

fn pgp_secret_vector(name: &str, armored: &str, passphrase: &str) -> Result<PgpSecretVector> {
    use crate::openpgp;
    let ring = openpgp::read_secret_keys(armored.as_bytes()).map_err(pgp_err(name))?;
    let primary = &ring.keys[0];
    let pass = passphrase.to_owned();
    let u = primary
        .unlock(|| Ok(zeroize::Zeroizing::new(pass)))
        .map_err(pgp_err(name))?;
    if u.public.fingerprint_hex() != primary.fingerprint {
        return Err(fail(name, "fingerprint changed"));
    }
    Ok(PgpSecretVector {
        name: name.into(),
        armored: armored.into(),
        passphrase: passphrase.into(),
        fingerprint: primary.fingerprint.clone(),
        created: primary.created,
        alg: u.public.alg.as_str().into(),
        pkcs8: hex::encode(&*u.pkcs8),
        user_ids: ring.user_ids.clone(),
        public_cert: hex::encode(&ring.public_cert),
    })
}

fn pgp_secret_inputs() -> Vec<(&'static str, &'static str, &'static str)> {
    vec![
        ("ed25519", GPG_ED25519, PGP_PASSPHRASE),
        ("ecdsa-p256", GPG_P256, PGP_PASSPHRASE),
        ("ecdsa-p384", GPG_P384, PGP_PASSPHRASE),
        ("rsa-2048", GPG_RSA, PGP_PASSPHRASE),
        ("unprotected", GPG_PLAIN, ""),
    ]
}

fn pgp_secret_error(name: &str, armored: &str, passphrase: &str) -> Result<String> {
    let pass = passphrase.to_owned();
    let r = crate::openpgp::read_secret_keys(armored.as_bytes()).and_then(|ring| {
        ring.keys[0]
            .unlock(|| Ok(zeroize::Zeroizing::new(pass)))
            .map(|_| ())
    });
    match r {
        Ok(()) => Err(fail(name, "accepted")),
        Err(e) => Ok(e.code().into()),
    }
}

fn pgp_secret_error_inputs() -> Vec<(&'static str, String, &'static str)> {
    vec![
        ("wrong-passphrase", GPG_ED25519.into(), "not the passphrase"),
        (
            "public-key-only",
            GPG_ED25519.replace("PRIVATE KEY BLOCK", "PUBLIC KEY BLOCK"),
            PGP_PASSPHRASE,
        ),
        ("not-armored", "hello".into(), PGP_PASSPHRASE),
    ]
}

pub fn generate_openpgp() -> Result<OpenPgpFile> {
    use crate::openpgp::{self, SigBuilder};
    let keys = pgp_keys()?;
    let mut key_vectors = Vec::new();
    let mut signatures = Vec::new();
    let mut certificates = Vec::new();
    let data = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904
author nutus <test@nutus.invalid> 1700000100 +0000
committer nutus <test@nutus.invalid> 1700000100 +0000

signed through the phone
"
    .to_vec();
    for (name, alg, pkcs8, key) in &keys {
        let i = crate::keyimport::inspect_pkcs8(pkcs8).map_err(|e| fail(name, e))?;
        key_vectors.push(PgpKeyVector {
            name: name.clone(),
            alg: alg.as_str().into(),
            spki: hex::encode(&i.public_key),
            created: PGP_KEY_CREATED,
            public_key_packet: hex::encode(key.packet()),
            fingerprint: key.fingerprint_hex(),
            pkcs8: hex::encode(pkcs8),
        });
        let user_id = format!("nutus {name} <{name}@nutus.invalid>");
        let c = SigBuilder::certification(key, PGP_CERT_CREATED);
        let req = c.request_user_id(key, &user_id).map_err(pgp_err(name))?;
        let digest = c.digest_user_id(key, &user_id).map_err(pgp_err(name))?;
        let phone =
            openpgp::v4_sign_input(alg.clone(), c.hash().name(), &req.hashed_part, &req.state)
                .map_err(pgp_err(name))?;
        if phone.digest != digest || phone.sig_type != openpgp::SIG_POSITIVE_CERTIFICATION {
            return Err(fail(
                name,
                "the phone computes another certification digest",
            ));
        }
        let input = phone.input;
        let raw = pgp_test_sign(alg, pkcs8, &input)?;
        if !openpgp::verify_raw(alg, &i.public_key, &input, &raw) {
            return Err(fail(name, "certification does not verify"));
        }
        let sig = c.packet(&digest, &raw).map_err(pgp_err(name))?;
        certificates.push(PgpCertVector {
            key: name.clone(),
            user_id: user_id.clone(),
            created: PGP_CERT_CREATED,
            hashed_part: hex::encode(&req.hashed_part),
            hash_state: req.state,
            digest: hex::encode(&digest),
            raw: hex::encode(&raw),
            armored: openpgp::armor(
                openpgp::ARMOR_PUBLIC_KEY,
                &openpgp::certificate(key, &user_id, &sig),
            ),
        });
        let b = SigBuilder::binary(key, PGP_SIG_CREATED);
        let req = b.request_document(&data).map_err(pgp_err(name))?;
        let digest = b.digest_document(&data).map_err(pgp_err(name))?;
        let phone =
            openpgp::v4_sign_input(alg.clone(), b.hash().name(), &req.hashed_part, &req.state)
                .map_err(pgp_err(name))?;
        if phone.digest != digest || phone.sig_type != openpgp::SIG_BINARY {
            return Err(fail(name, "the phone computes another signature digest"));
        }
        let input = phone.input;
        let raw = pgp_test_sign(alg, pkcs8, &input)?;
        if !openpgp::verify_raw(alg, &i.public_key, &input, &raw) {
            return Err(fail(name, "signature does not verify"));
        }
        signatures.push(PgpSigVector {
            key: name.clone(),
            data: hex::encode(&data),
            created: PGP_SIG_CREATED,
            hash: b.hash().name().into(),
            hashed_part: hex::encode(&req.hashed_part),
            hash_state: req.state,
            digest: hex::encode(&digest),
            sign_input: hex::encode(&input),
            raw: hex::encode(&raw),
            armored: openpgp::armor(
                openpgp::ARMOR_SIGNATURE,
                &b.packet(&digest, &raw).map_err(pgp_err(name))?,
            ),
        });
    }
    let sign_input_errors = vec![
        PgpSignInputError {
            alg: "ecdsa-p256".into(),
            hash: "sha512".into(),
            digest: hex::encode([1u8; 64]),
        },
        PgpSignInputError {
            alg: "ecdsa-p384".into(),
            hash: "sha256".into(),
            digest: hex::encode([1u8; 32]),
        },
        PgpSignInputError {
            alg: "ed25519".into(),
            hash: "sha256".into(),
            digest: hex::encode([1u8; 31]),
        },
        PgpSignInputError {
            alg: "rsa".into(),
            hash: "sha1".into(),
            digest: hex::encode([1u8; 20]),
        },
    ];
    let secret_keys = pgp_secret_inputs()
        .into_iter()
        .map(|(n, a, p)| pgp_secret_vector(n, a, p))
        .collect::<Result<_>>()?;
    let secret_key_errors = pgp_secret_error_inputs()
        .into_iter()
        .map(|(n, a, p)| {
            Ok(PgpSecretError {
                name: n.into(),
                error: pgp_secret_error(n, &a, p)?,
                armored: a,
                passphrase: p.into(),
            })
        })
        .collect::<Result<_>>()?;
    Ok(OpenPgpFile {
        format: 1,
        description: "OpenPGP (docs/design/features.md, OpenPGP signatures): v4 public keys \
                      made from phone keys, detached binary signatures and self-certifications \
                      (the hashed part and paused hash sent to the phone, the digest it \
                      computes, what it signs, its raw signature, the armoured result), refused sign inputs, and secret keys exported by GnuPG \
                      turned into the PKCS#8 that ImportKey carries."
            .into(),
        keys: key_vectors,
        signatures,
        certificates,
        sign_input_errors,
        secret_keys,
        secret_key_errors,
    })
}

pub fn check_openpgp_json(json: &str) -> Result<usize> {
    let n = "openpgp.json";
    let file: OpenPgpFile = serde_json::from_str(json).map_err(|e| fail(n, e))?;
    let want = generate_openpgp()?;
    let mut checks = 0;
    // Everything but the refused sign inputs is regenerated and compared.
    let parts = |f: &OpenPgpFile| -> Result<Vec<Vec<Json>>> {
        let v = |x: Json| match x {
            Json::Array(a) => a,
            _ => Vec::new(),
        };
        let j = |t: core::result::Result<Json, serde_json::Error>| t.map(v).map_err(|e| fail(n, e));
        Ok(vec![
            j(serde_json::to_value(&f.keys))?,
            j(serde_json::to_value(&f.signatures))?,
            j(serde_json::to_value(&f.certificates))?,
            j(serde_json::to_value(&f.secret_keys))?,
            j(serde_json::to_value(&f.secret_key_errors))?,
        ])
    };
    for (got, want) in parts(&file)?.into_iter().zip(parts(&want)?) {
        if got.len() != want.len() {
            return Err(fail(n, "vector count"));
        }
        for (a, b) in got.iter().zip(&want) {
            if a != b {
                return Err(fail(
                    n,
                    format!(
                        "vector differs: {}",
                        a.get("name").or(a.get("key")).unwrap_or(&Json::Null)
                    ),
                ));
            }
            checks += 1;
        }
    }
    for e in &file.sign_input_errors {
        let alg = Alg::from_text(&e.alg);
        if crate::openpgp::sign_input(alg, &e.hash, &unhex(n, "digest", &e.digest)?).is_ok() {
            return Err(fail(n, "sign input accepted"));
        }
        checks += 1;
    }
    // Every signature also verifies against its parsed vector inputs.
    for s in &file.signatures {
        let input = crate::openpgp::sign_input(
            Alg::from_text(
                &file
                    .keys
                    .iter()
                    .find(|k| k.name == s.key)
                    .ok_or_else(|| fail(n, "key"))?
                    .alg,
            ),
            &s.hash,
            &unhex(n, "digest", &s.digest)?,
        )
        .map_err(pgp_err(n))?;
        if hex::encode(input) != s.sign_input {
            return Err(fail(n, "sign input"));
        }
        checks += 1;
    }
    Ok(checks)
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

// ---------------------------------------------------------------------------
// SSH

// Test-only key material (generated 2026-12-14), never used outside vectors.
const SSH_ED25519_SEED: &str = "e4fa5dabb71e752e80276dc2dd8e8574b8d92835c2102fcc94041d4d7c503890";
const SSH_P256_SCALAR: &str = "5de741db869e4e160102a8a6522addbef1ca98f2d79d30b6679725cfdca00ca6";
const SSH_P384_SCALAR: &str = "c8434364d8f067f6f4817f9b5c3ed6fefdfc0a9bbc097cdf17d2d19a8c180acdd2d60be410f7bc5efb460bffd175d5a1";
const SSH_RSA_P: &str = "fa595e0bf16914e3d332f64acb8867c44ab3e28a7c0644ba3249ec683920ec72c6be7e3f00e1741f43a67802f1a12307b1c18b61cba57f20787a3359c5f1a50cf53be07a517d31d4fbd48836e75d7545d3265157d8e856473dbf1c4f6ce6930271dd7a9791d513af947dc37a6cdff4c17fb6acbb2f72c8cbd70c2e9c4d9ecd59";
const SSH_RSA_Q: &str = "f41c65ae4fc0c9d36267bd0cae700cb3e04acb37044d01e000b7eb72b77f46b534185c3e88d8fb9edcfc1a70ab9a594ba889693029496b5cc92a363b98710832460fce14903fd3d5c37709ee978a890816fb6f62dcdb6901cde8393777d2e03a4656d5204265f429e720a7a597a5c5fa8eedb7a5a1bb4a1af375e6f03ed910eb";
const SSH_RSA_E: u32 = 65537;
const SSH_P256_DER_R_HIGH: &str = "3046022100dc0d77e6987ca3de9d26002e8de72f9f804d77aa95b8678e13bd2d5213ebb601022100d6b1df062e5ce14bb8d4781580c1bfca13407a1dc974ff2a83efdc47e60635b4";
const SSH_P256_DER_PLAIN: &str = "30450220145a29a579197cc6420da102f28c5be4d88567149440f9fd53d25b80c944f093022100aa6078da1cf702d8e33950e736edd81ba6bcaa27e44df62557ea6502c7be11cf";
const SSH_P256_DER_S_SHORT: &str = "3045022100818fc0e8398bf6e65eaa7208149c6c2ab8c67c2b7f66859b7600dd18b73b507e022000ecf8e754bb899740ce443862bf13011385215775c580639abb9953c76b2689";
const SSH_P384_DER: &str = "306502304c1b1589ceea0b237ac5e238d2be5e685a59a2c6c66d299acd1c92038b289b9ab397da383d9cfc97d1c85089ebe9bd120231009fdde1031edca8d8e8324892422faf0bf94c26009740e4fb0b4dfa26a446489b88779fb98829fe1da671603ee8ccf81a";
const SSH_ED25519_RAW: &str = "97c8fc8b9d48456310c9fa377d721a548ba47a999e49d48258fdc5a9e03e01d17030ef0916ee930978af5983095cf37cebac9b7f2822de024fc973fec8ad5306";
// SubjectPublicKeyInfo of the keys above, from Python's cryptography; the generator checks its own encoding against them.
const SSH_ED25519_SPKI: &str =
    "302a300506032b657003210038785647bff653249db48931be4e1044fb431bf685bc2cc7d65d2f0084cb50b7";
const SSH_P256_SPKI: &str = "3059301306072a8648ce3d020106082a8648ce3d030107034200043feba7a2daa5e9115cea8458213f98483b231c25b692678b8328a6bfc862e7ea7d5e070bc54cfb70873bc254ae0e53cb6a375e867016a8e81605de1fbf4fef64";
const SSH_P384_SPKI: &str = "3076301006072a8648ce3d020106052b81040022036200041f55683035e810d8855e4906c8c06e2edfbd8cde0e95017337930bba7630e1d1dff0cff39598c28e5a820d66f27603acd50bcb19e9fb098732deeee752fe2c134465c6bd451630ab2e482871288ef5f084b60d42c66894318cd00a43b920b5a3";
const SSH_RSA_SPKI: &str = "30820122300d06092a864886f70d01010105000382010f003082010a0282010100eeb8f2d9643d4e2f1411cafa20774e4b5b046c5909bfa49e752ff3da0b5c54ccee91bbafacbf9e1f5b06b4ddd4fa63d52fe68e1d7266f3687d4a077625d59e2cd78ffd7daa590fd9356ced4593e54b0c3ade27bc68ef71f100fc87295d0e5a2fad6d9b6d38332b83ed602880ae4de037f6e9f4bacd9b4b79910a88caa469108e860817a71440c7df1be76dca38fa815bac4d4375f31135b92f697e78468c7e3fe43f3611bf93cde64ae7e7669d5108999812b5cfd541e98db21d91ae6e49dbe2d6dc2243bae72573e30f798c643564c295ef227938c9949bbcd93126fd8a3f96a1fbefc28c612131d1a01433a31ad39a012ff8a948b238fb4e6e491ccc0d10b30203010001";

/// `protocol/vectors/ssh.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshFile {
    pub format: u32,
    pub description: String,
    pub keys: Vec<SshKeyVector>,
    pub signatures: Vec<SshSignatureVector>,
    pub session_binds: Vec<SshBindVector>,
    pub auth: Vec<SshAuthVector>,
    pub sshsig: Vec<SshsigVector>,
}

/// An `sshsig` sign request's data checked for a key: the verified namespace
/// and hash algorithm, or the error code.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshsigVector {
    pub name: String,
    pub data: String,
    pub key: String,
    pub flags: u32,
    /// Namespaces the key allows.
    pub namespaces: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash_alg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// SSHSIG signed data (`PROTOCOL.sshsig`).
fn sshsig_data(namespace: &[u8], reserved: &[u8], hash_alg: &[u8], hash: &[u8]) -> Vec<u8> {
    use crate::ssh::put_string;
    let mut d = b"SSHSIG".to_vec();
    put_string(&mut d, namespace);
    put_string(&mut d, reserved);
    put_string(&mut d, hash_alg);
    put_string(&mut d, hash);
    d
}

/// A SubjectPublicKeyInfo (what the phone's `KeyInfo` carries) and its SSH
/// forms; or the error code for a malformed one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshKeyVector {
    pub name: String,
    pub spki: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorized_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// A Keystore signature (`raw`) turned into an SSH signature, which must
/// verify over `message` with `key` (SSH wire format).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshSignatureVector {
    pub name: String,
    pub alg: String,
    pub flags: u32,
    pub raw: String,
    pub key: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_signature: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// A `session-bind` message: the host key's fingerprint if its signature
/// verifies, else the error code.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshBindVector {
    pub name: String,
    pub bind: SessionBind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// An `ssh` sign request checked against its key and bindings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshAuthVector {
    pub name: String,
    pub data: String,
    pub key: String,
    pub flags: u32,
    pub binds: Vec<SessionBind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<SshAuthResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshAuthResult {
    pub user: String,
    /// Fingerprint of the verified destination; `null` when unknown.
    pub destination: Option<String>,
    /// Fingerprints of the hosts the agent was forwarded through.
    pub hops: Vec<String>,
}

/// The test keys, as signers producing what the Keystore would return.
enum TestKey {
    Ed25519(ed25519_dalek::SigningKey),
    P256(p256::ecdsa::SigningKey),
    P384(p384::ecdsa::SigningKey),
    Rsa(Box<rsa::PrivateKey>),
}

impl TestKey {
    fn load(name: &str) -> Result<(Self, Vec<u8>)> {
        let v = "ssh.json";
        let (key, spki) = match name {
            "ed25519" => (
                Self::Ed25519(ed25519_dalek::SigningKey::from_bytes(&arr(
                    v,
                    name,
                    SSH_ED25519_SEED,
                )?)),
                SSH_ED25519_SPKI,
            ),
            "p256" => (
                Self::P256(
                    p256::ecdsa::SigningKey::from_slice(&unhex(v, name, SSH_P256_SCALAR)?)
                        .map_err(|e| fail(v, e))?,
                ),
                SSH_P256_SPKI,
            ),
            "p384" => (
                Self::P384(
                    p384::ecdsa::SigningKey::from_slice(&unhex(v, name, SSH_P384_SCALAR)?)
                        .map_err(|e| fail(v, e))?,
                ),
                SSH_P384_SPKI,
            ),
            _ => {
                let big = |h: &str| -> Result<rsa::BoxedUint> {
                    let b = unhex(v, name, h)?;
                    let bits = u32::try_from(b.len() * 8).map_err(|e| fail(v, e))?;
                    rsa::BoxedUint::from_be_slice(&b, bits).map_err(|e| fail(v, format!("{e:?}")))
                };
                let e = rsa::BoxedUint::from(u64::from(SSH_RSA_E));
                let k = rsa::PrivateKey::from_p_q(big(SSH_RSA_P)?, big(SSH_RSA_Q)?, e)
                    .map_err(|e| fail(v, e))?;
                (Self::Rsa(Box::new(k)), SSH_RSA_SPKI)
            }
        };
        let blob = crate::ssh::key_blob(
            &crate::ssh::key_from_spki(&unhex(v, name, spki)?).map_err(|e| fail(name, e))?,
        );
        Ok((key, blob))
    }

    fn alg(&self) -> Alg {
        match self {
            Self::Ed25519(_) => Alg::Ed25519,
            Self::P256(_) => Alg::EcdsaP256,
            Self::P384(_) => Alg::EcdsaP384,
            Self::Rsa(_) => Alg::Rsa,
        }
    }

    /// What the Keystore returns: DER ECDSA, raw Ed25519, raw PKCS#1 v1.5.
    fn raw_sign(&self, msg: &[u8], flags: u32) -> Vec<u8> {
        use signature::{SignatureEncoding, Signer};
        match self {
            Self::Ed25519(k) => k.sign(msg).to_bytes().to_vec(),
            Self::P256(k) => {
                let s: p256::ecdsa::Signature = k.sign(msg);
                s.to_der().as_bytes().to_vec()
            }
            Self::P384(k) => {
                let s: p384::ecdsa::Signature = k.sign(msg);
                s.to_der().as_bytes().to_vec()
            }
            Self::Rsa(k) => {
                if flags & crate::ssh::FLAG_RSA_SHA2_512 != 0 {
                    rsa::pkcs1v15::SigningKey::<sha2::Sha512>::new((**k).clone())
                        .sign(msg)
                        .to_vec()
                } else {
                    rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new((**k).clone())
                        .sign(msg)
                        .to_vec()
                }
            }
        }
    }

    fn ssh_sign(&self, msg: &[u8], flags: u32) -> Result<Vec<u8>> {
        crate::ssh::ssh_signature(&self.alg(), &self.raw_sign(msg, flags), flags)
            .map_err(|e| fail("ssh.json", e))
    }
}

fn ssh_userauth(session_id: &[u8], user: &str, alg: &str, key: &[u8]) -> Vec<u8> {
    ssh_userauth_method(session_id, user, alg, key, None)
}

/// With `host`, the `publickey-hostbound-v00@openssh.com` form.
fn ssh_userauth_method(
    session_id: &[u8],
    user: &str,
    alg: &str,
    key: &[u8],
    host: Option<&[u8]>,
) -> Vec<u8> {
    use crate::ssh::put_string;
    let mut d = Vec::new();
    put_string(&mut d, session_id);
    d.push(50);
    put_string(&mut d, user.as_bytes());
    put_string(&mut d, b"ssh-connection");
    put_string(
        &mut d,
        if host.is_some() {
            crate::ssh::HOSTBOUND
        } else {
            b"publickey"
        },
    );
    d.push(1);
    put_string(&mut d, alg.as_bytes());
    put_string(&mut d, key);
    if let Some(h) = host {
        put_string(&mut d, h);
    }
    d
}

fn ssh_err<T>(r: std::result::Result<T, crate::ssh::SshError>) -> (Option<T>, Option<String>) {
    match r {
        Ok(t) => (Some(t), None),
        Err(e) => (None, Some(e.code().to_owned())),
    }
}

fn auth_result(c: crate::ssh::AuthCheck) -> SshAuthResult {
    SshAuthResult {
        user: c.user,
        destination: c.destination.map(|h| h.fingerprint),
        hops: c.hops.into_iter().map(|h| h.fingerprint).collect(),
    }
}

/// Builds `ssh.json`.
#[allow(clippy::too_many_lines)]
pub fn generate_ssh() -> Result<SshFile> {
    use crate::ssh;
    let mut keys = Vec::new();
    for (name, spki) in [
        ("ed25519", SSH_ED25519_SPKI),
        ("ecdsa-p256", SSH_P256_SPKI),
        ("ecdsa-p384", SSH_P384_SPKI),
        ("rsa-2048", SSH_RSA_SPKI),
    ] {
        let k = ssh::key_from_spki(&unhex(name, "spki", spki)?).map_err(|e| fail(name, e))?;
        let blob = ssh::key_blob(&k);
        keys.push(SshKeyVector {
            name: name.into(),
            spki: spki.into(),
            fingerprint: Some(ssh::fingerprint(&blob)),
            authorized_key: Some(ssh::authorized_key(&k, "nutus")),
            blob: Some(hex::encode(blob)),
            error: None,
        });
    }
    let p256 = unhex("p256", "spki", SSH_P256_SPKI)?;
    let mut bad_oid = p256.clone();
    bad_oid[9] ^= 1; // the id-ecPublicKey OID
    let mut bad_point = p256.clone();
    bad_point[26] = 0x05; // not an uncompressed point
    for (name, spki) in [
        ("truncated", p256[..p256.len() - 1].to_vec()),
        ("trailing-byte", [p256.as_slice(), &[0]].concat()),
        ("unknown-algorithm", bad_oid),
        ("bad-point", bad_point),
    ] {
        keys.push(SshKeyVector {
            name: name.into(),
            error: Some(
                ssh::key_from_spki(&spki)
                    .err()
                    .ok_or_else(|| fail(name, "accepted"))?
                    .code()
                    .into(),
            ),
            spki: hex::encode(spki),
            blob: None,
            fingerprint: None,
            authorized_key: None,
        });
    }

    let (ed, ed_blob) = TestKey::load("ed25519")?;
    let (p2, p2_blob) = TestKey::load("p256")?;
    let (p3, p3_blob) = TestKey::load("p384")?;
    let (rs, rs_blob) = TestKey::load("rsa")?;

    let msg = b"nutus vector message".to_vec();
    let mut signatures = Vec::new();
    for (name, alg, raw, key, flags) in [
        (
            "ecdsa-p256/r-high",
            Alg::EcdsaP256,
            SSH_P256_DER_R_HIGH.to_owned(),
            &p2_blob,
            0,
        ),
        (
            "ecdsa-p256/s-short",
            Alg::EcdsaP256,
            SSH_P256_DER_S_SHORT.to_owned(),
            &p2_blob,
            0,
        ),
        (
            "ecdsa-p256/plain",
            Alg::EcdsaP256,
            SSH_P256_DER_PLAIN.to_owned(),
            &p2_blob,
            0,
        ),
        (
            "ecdsa-p384",
            Alg::EcdsaP384,
            SSH_P384_DER.to_owned(),
            &p3_blob,
            0,
        ),
        (
            "ed25519",
            Alg::Ed25519,
            SSH_ED25519_RAW.to_owned(),
            &ed_blob,
            0,
        ),
        (
            "rsa-sha2-256",
            Alg::Rsa,
            hex::encode(rs.raw_sign(&msg, 2)),
            &rs_blob,
            2,
        ),
        (
            "rsa-sha2-512",
            Alg::Rsa,
            hex::encode(rs.raw_sign(&msg, 4)),
            &rs_blob,
            4,
        ),
        (
            "rsa-sha1-refused",
            Alg::Rsa,
            hex::encode(rs.raw_sign(&msg, 2)),
            &rs_blob,
            0,
        ),
        (
            "ed25519-wrong-length",
            Alg::Ed25519,
            SSH_ED25519_RAW[..126].to_owned(),
            &ed_blob,
            0,
        ),
        (
            "ecdsa-p256-not-der",
            Alg::EcdsaP256,
            SSH_ED25519_RAW.to_owned(),
            &p2_blob,
            0,
        ),
    ] {
        let raw_b = unhex(name, "raw", &raw)?;
        let (sig, error) = ssh_err(ssh::ssh_signature(&alg, &raw_b, flags));
        if let Some(s) = &sig {
            let k = ssh::parse_key(key).map_err(|e| fail(name, e))?;
            ssh::verify(&k, &msg, s).map_err(|e| fail(name, e))?;
        }
        signatures.push(SshSignatureVector {
            name: name.into(),
            alg: alg.as_str().into(),
            flags,
            raw,
            key: hex::encode(key),
            message: hex::encode(&msg),
            ssh_signature: sig.map(hex::encode),
            error,
        });
    }

    let sid = |l: &str| fixed_bytes(&format!("ssh/session/{l}"), 32);
    let bind =
        |host: &TestKey, blob: &[u8], s: &[u8], flags: u32, fwd: bool| -> Result<SessionBind> {
            Ok(SessionBind {
                host_key: blob.to_vec(),
                session_id: s.to_vec(),
                signature: host.ssh_sign(s, flags)?,
                forwarded: fwd,
            })
        };
    let mut tampered = bind(&ed, &ed_blob, &sid("a"), 0, false)?;
    let last = tampered.signature.len() - 1;
    tampered.signature[last] ^= 1;
    let mut sha1 = bind(&rs, &rs_blob, &sid("a"), 2, false)?;
    {
        // Same signature bytes, labelled as SHA-1 "ssh-rsa".
        let mut r = ssh::Reader::new(&sha1.signature);
        let _ = r.string().map_err(|e| fail("sha1", e))?;
        let body = r.string().map_err(|e| fail("sha1", e))?.to_vec();
        let mut s = Vec::new();
        ssh::put_string(&mut s, b"ssh-rsa");
        ssh::put_string(&mut s, &body);
        sha1.signature = s;
    }
    let mut other_key = bind(&ed, &ed_blob, &sid("a"), 0, false)?;
    other_key.host_key.clone_from(&p2_blob);
    let mut unknown_type = bind(&ed, &ed_blob, &sid("a"), 0, false)?;
    unknown_type.host_key = {
        let mut b = Vec::new();
        ssh::put_string(&mut b, b"ssh-dss");
        ssh::put_string(&mut b, &[1, 2, 3]);
        b
    };
    let mut session_binds = Vec::new();
    for (name, b) in [
        ("ed25519", bind(&ed, &ed_blob, &sid("a"), 0, false)?),
        ("ecdsa-p256", bind(&p2, &p2_blob, &sid("a"), 0, false)?),
        (
            "ecdsa-p384-forwarded",
            bind(&p3, &p3_blob, &sid("b"), 0, true)?,
        ),
        ("rsa-sha2-256", bind(&rs, &rs_blob, &sid("a"), 2, false)?),
        ("rsa-sha2-512", bind(&rs, &rs_blob, &sid("a"), 4, false)?),
        ("tampered", tampered),
        ("rsa-sha1-refused", sha1),
        ("wrong-host-key", other_key),
        ("unsupported-host-key", unknown_type),
    ] {
        let (fingerprint, error) = ssh_err(ssh::verify_session_bind(&b));
        session_binds.push(SshBindVector {
            name: name.into(),
            bind: b,
            fingerprint,
            error,
        });
    }

    // The phone's key is P-256 (RSA for the flags cases); hosts A (p384),
    // B (ed25519), C (rsa).
    let user = "alice";
    let p256_alg = "ecdsa-sha2-nistp256";
    let host_a = |s: &[u8], fwd| bind(&p3, &p3_blob, s, 0, fwd);
    let host_b = |s: &[u8], fwd| bind(&ed, &ed_blob, s, 0, fwd);
    let host_c = |s: &[u8], fwd| bind(&rs, &rs_blob, s, 4, fwd);
    let (sa, sb, sc) = (sid("hop-a"), sid("hop-b"), sid("hop-c"));
    let data = |s: &[u8]| ssh_userauth(s, user, p256_alg, &p2_blob);
    let mut sshsig = b"SSHSIG".to_vec();
    sshsig.extend_from_slice(&data(&sb));
    type Case<'a> = (&'a str, Vec<u8>, Vec<u8>, u32, Vec<SessionBind>);
    let mut cases: Vec<Case> = vec![
        ("unbound", data(&sb), p2_blob.clone(), 0, vec![]),
        (
            "direct",
            data(&sb),
            p2_blob.clone(),
            0,
            vec![host_b(&sb, false)?],
        ),
        (
            "forwarded-once",
            data(&sb),
            p2_blob.clone(),
            0,
            vec![host_a(&sa, true)?, host_b(&sb, false)?],
        ),
        (
            "forwarded-twice",
            data(&sc),
            p2_blob.clone(),
            0,
            vec![host_a(&sa, true)?, host_b(&sb, true)?, host_c(&sc, false)?],
        ),
        (
            "beyond-last-hop",
            data(&sb),
            p2_blob.clone(),
            0,
            vec![host_a(&sa, true)?],
        ),
        (
            "session-mismatch",
            data(&sa),
            p2_blob.clone(),
            0,
            vec![host_b(&sb, false)?],
        ),
        (
            "unforwarded-hop",
            data(&sb),
            p2_blob.clone(),
            0,
            vec![host_a(&sa, false)?, host_b(&sb, false)?],
        ),
        (
            "bad-host-signature",
            data(&sb),
            p2_blob.clone(),
            0,
            vec![{
                let mut b = host_b(&sb, false)?;
                b.session_id.clone_from(&sa);
                b
            }],
        ),
        (
            "other-key",
            ssh_userauth(&sb, user, p256_alg, &p3_blob),
            p2_blob.clone(),
            0,
            vec![],
        ),
        (
            "wrong-alg",
            ssh_userauth(&sb, user, "ssh-ed25519", &p2_blob),
            p2_blob.clone(),
            0,
            vec![],
        ),
        (
            "rsa-sha2-512",
            ssh_userauth(&sb, user, "rsa-sha2-512", &rs_blob),
            rs_blob.clone(),
            4,
            vec![],
        ),
        (
            "rsa-flags-sha1",
            ssh_userauth(&sb, user, "ssh-rsa", &rs_blob),
            rs_blob.clone(),
            0,
            vec![],
        ),
        (
            "rsa-flags-mismatch",
            ssh_userauth(&sb, user, "rsa-sha2-256", &rs_blob),
            rs_blob.clone(),
            4,
            vec![],
        ),
        ("sshsig", sshsig, p2_blob.clone(), 0, vec![]),
        (
            "trailing-data",
            [data(&sb), vec![0]].concat(),
            p2_blob.clone(),
            0,
            vec![],
        ),
    ];
    cases.push(("empty", Vec::new(), p2_blob.clone(), 0, vec![]));
    // OpenSSH 8.9+: the request names the server's host key.
    let hb = |s: &[u8], host: &[u8]| ssh_userauth_method(s, user, p256_alg, &p2_blob, Some(host));
    cases.extend([
        (
            "hostbound-unbound",
            hb(&sb, &ed_blob),
            p2_blob.clone(),
            0,
            vec![],
        ),
        (
            "hostbound-direct",
            hb(&sb, &ed_blob),
            p2_blob.clone(),
            0,
            vec![host_b(&sb, false)?],
        ),
        (
            "hostbound-forwarded",
            hb(&sb, &ed_blob),
            p2_blob.clone(),
            0,
            vec![host_a(&sa, true)?, host_b(&sb, false)?],
        ),
        (
            "hostbound-beyond-last-hop",
            hb(&sb, &ed_blob),
            p2_blob.clone(),
            0,
            vec![host_a(&sa, true)?],
        ),
        (
            "hostbound-other-host",
            hb(&sb, &p3_blob),
            p2_blob.clone(),
            0,
            vec![host_b(&sb, false)?],
        ),
        (
            "hostbound-empty-host",
            hb(&sb, &[]),
            p2_blob.clone(),
            0,
            vec![],
        ),
        (
            "hostbound-missing-host",
            {
                let mut d = hb(&sb, &ed_blob);
                d.truncate(d.len() - 4 - ed_blob.len());
                d
            },
            p2_blob.clone(),
            0,
            vec![],
        ),
    ]);
    let auth = cases
        .into_iter()
        .map(|(name, data, key, flags, binds)| {
            let (result, error) = ssh_err(ssh::check_auth(&data, &key, flags, &binds));
            SshAuthVector {
                name: name.into(),
                data: hex::encode(&data),
                key: hex::encode(&key),
                flags,
                binds,
                result: result.map(auth_result),
                error,
            }
        })
        .collect();
    // SSHSIG: the hash of "commit" with SHA-512 (ssh-keygen's default) and
    // SHA-256.
    let h512 = Sha512::digest(b"commit").to_vec();
    let h256 = Sha256::digest(b"commit").to_vec();
    let git = |hash_alg: &[u8], hash: &[u8]| sshsig_data(b"git", b"", hash_alg, hash);
    let git_only = vec![ssh::NAMESPACE_GIT.to_owned()];
    type SigCase<'a> = (&'a str, Vec<u8>, &'a [u8], u32, Vec<String>);
    let sig_cases: Vec<SigCase> = vec![
        (
            "git-sha512",
            git(b"sha512", &h512),
            &p2_blob,
            0,
            git_only.clone(),
        ),
        (
            "git-sha256",
            git(b"sha256", &h256),
            &ed_blob,
            0,
            git_only.clone(),
        ),
        (
            "git-rsa-sha2-512",
            git(b"sha512", &h512),
            &rs_blob,
            4,
            git_only.clone(),
        ),
        (
            "rsa-no-sha2-flag",
            git(b"sha512", &h512),
            &rs_blob,
            0,
            git_only.clone(),
        ),
        (
            "ecdsa-with-rsa-flag",
            git(b"sha512", &h512),
            &p2_blob,
            4,
            git_only.clone(),
        ),
        (
            "file-namespace",
            sshsig_data(b"file", b"", b"sha512", &h512),
            &p2_blob,
            0,
            git_only.clone(),
        ),
        (
            "file-namespace-allowed",
            sshsig_data(b"file", b"", b"sha512", &h512),
            &p2_blob,
            0,
            vec!["git".into(), "file".into()],
        ),
        (
            "empty-namespace",
            sshsig_data(b"", b"", b"sha512", &h512),
            &p2_blob,
            0,
            git_only.clone(),
        ),
        (
            "reserved-not-empty",
            sshsig_data(b"git", b"x", b"sha512", &h512),
            &p2_blob,
            0,
            git_only.clone(),
        ),
        (
            "unknown-hash",
            git(b"sha1", &h256[..20]),
            &p2_blob,
            0,
            git_only.clone(),
        ),
        (
            "short-hash",
            git(b"sha512", &h256),
            &p2_blob,
            0,
            git_only.clone(),
        ),
        (
            "trailing-data",
            [git(b"sha512", &h512), vec![0]].concat(),
            &p2_blob,
            0,
            git_only.clone(),
        ),
        ("userauth", data(&sb), &p2_blob, 0, git_only.clone()),
        (
            "magic-only",
            b"SSHSIG".to_vec(),
            &p2_blob,
            0,
            git_only.clone(),
        ),
    ];
    let sshsig = sig_cases
        .into_iter()
        .map(|(name, data, key, flags, namespaces)| {
            let (r, error) = ssh_err(ssh::check_sshsig(&data, key, flags, &namespaces));
            SshsigVector {
                name: name.into(),
                data: hex::encode(&data),
                key: hex::encode(key),
                flags,
                namespaces,
                namespace: r.as_ref().map(|c| c.namespace.clone()),
                hash_alg: r.map(|c| c.hash_alg),
                error,
            }
        })
        .collect();
    Ok(SshFile {
        format: FORMAT_VERSION,
        description: "SSH: SubjectPublicKeyInfo to SSH keys and fingerprints, Keystore signatures to SSH signatures, session-bind host signatures, user-authentication checks with session bindings, SSHSIG checks (protocol/ssh.md)".into(),
        keys,
        signatures,
        session_binds,
        auth,
        sshsig,
    })
}

/// Checks `ssh.json` against this implementation.
pub fn check_ssh_json(json: &str) -> Result<usize> {
    use crate::ssh;
    let n = "ssh.json";
    let file: SshFile = serde_json::from_str(json).map_err(|e| fail(n, e))?;
    let mut checks = 0;
    for v in &file.keys {
        let name = v.name.as_str();
        let got = match ssh::key_from_spki(&unhex(name, "spki", &v.spki)?) {
            Ok(k) => {
                let blob = ssh::key_blob(&k);
                (
                    Some(hex::encode(&blob)),
                    Some(ssh::fingerprint(&blob)),
                    Some(ssh::authorized_key(&k, "nutus")),
                    None,
                )
            }
            Err(e) => (None, None, None, Some(e.code().to_owned())),
        };
        if got
            != (
                v.blob.clone(),
                v.fingerprint.clone(),
                v.authorized_key.clone(),
                v.error.clone(),
            )
        {
            return Err(fail(name, format!("key: got {got:?}")));
        }
        checks += 1;
    }
    for v in &file.signatures {
        let name = v.name.as_str();
        let raw = unhex(name, "raw", &v.raw)?;
        let (sig, error) = ssh_err(ssh::ssh_signature(&Alg::from_text(&v.alg), &raw, v.flags));
        if (sig.clone().map(hex::encode), error) != (v.ssh_signature.clone(), v.error.clone()) {
            return Err(fail(name, "signature conversion differs"));
        }
        if let Some(s) = sig {
            let k = ssh::parse_key(&unhex(name, "key", &v.key)?).map_err(|e| fail(name, e))?;
            ssh::verify(&k, &unhex(name, "message", &v.message)?, &s).map_err(|e| fail(name, e))?;
        }
        checks += 1;
    }
    for v in &file.session_binds {
        if ssh_err(ssh::verify_session_bind(&v.bind)) != (v.fingerprint.clone(), v.error.clone()) {
            return Err(fail(&v.name, "session-bind result differs"));
        }
        checks += 1;
    }
    for v in &file.auth {
        let name = v.name.as_str();
        let data = unhex(name, "data", &v.data)?;
        let key = unhex(name, "key", &v.key)?;
        let (r, e) = ssh_err(ssh::check_auth(&data, &key, v.flags, &v.binds));
        if (r.map(auth_result), e) != (v.result.clone(), v.error.clone()) {
            return Err(fail(name, "auth check differs"));
        }
        checks += 1;
    }
    for v in &file.sshsig {
        let name = v.name.as_str();
        let data = unhex(name, "data", &v.data)?;
        let key = unhex(name, "key", &v.key)?;
        let (r, e) = ssh_err(ssh::check_sshsig(&data, &key, v.flags, &v.namespaces));
        let got = (
            r.as_ref().map(|c| c.namespace.clone()),
            r.map(|c| c.hash_alg),
            e,
        );
        if got != (v.namespace.clone(), v.hash_alg.clone(), v.error.clone()) {
            return Err(fail(name, "sshsig check differs"));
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
        ("ntfy.json", pretty(&generate_ntfy()?)?),
        ("totp.json", pretty(&generate_totp()?)?),
        ("ssh.json", pretty(&generate_ssh()?)?),
        ("import.json", pretty(&generate_import()?)?),
        ("openpgp.json", pretty(&generate_openpgp()?)?),
    ])
}

/// Checks one vector file by name.
pub fn check_file(name: &str, json: &str) -> Result<usize> {
    if name == "cbor.json" {
        check_cbor_json(json)
    } else if name == "ble.json" {
        check_ble_json(json)
    } else if name == "ntfy.json" {
        check_ntfy_json(json)
    } else if name == "totp.json" {
        check_totp_json(json)
    } else if name == "ssh.json" {
        check_ssh_json(json)
    } else if name == "import.json" {
        check_import_json(json)
    } else if name == "openpgp.json" {
        check_openpgp_json(json)
    } else {
        check_handshake_json(json)
    }
}
