// SPDX-License-Identifier: GPL-3.0-or-later
//! Message types. The wire format is defined in `protocol/nutus.cddl`; the
//! integer map keys used on the wire are listed next to each field.

use serde::{Deserialize, Serialize};

use crate::hexser;

/// Protocol version carried in every envelope (`v`).
pub const PROTOCOL_VERSION: u64 = 1;
/// Size of envelope ids, key ids and account ids.
pub const ID_LEN: usize = 16;
/// Length of the BLE advertising key and of the pairing key.
pub const LINK_KEY_LEN: usize = 32;

/// Defines an open text enumeration: known values get a variant, anything
/// else round-trips through `Other`, so newer peers can add values without
/// breaking older ones.
macro_rules! open_enum {
    ($(#[$meta:meta])* $name:ident { $($(#[$vmeta:meta])* $variant:ident = $text:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Clone, Debug, PartialEq, Eq, Hash)]
        #[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
        pub enum $name {
            $($(#[$vmeta])* $variant,)+
            /// A value this version does not know.
            Other(String),
        }

        impl $name {
            /// The wire text of this value.
            #[must_use]
            pub fn as_str(&self) -> &str {
                match self {
                    $(Self::$variant => $text,)+
                    Self::Other(s) => s,
                }
            }

            /// Parses wire text; unknown text becomes `Other`.
            #[must_use]
            pub fn from_text(s: &str) -> Self {
                match s {
                    $($text => Self::$variant,)+
                    other => Self::Other(other.to_owned()),
                }
            }
        }

        impl Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_str(self.as_str())
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let s = String::deserialize(d)?;
                Ok(Self::from_text(&s))
            }
        }
    };
}

open_enum!(
    /// What a key may be used for. Fixed at creation; one purpose per key.
    Purpose {
        SshAuth = "ssh-auth",
        GitSsh = "git-ssh",
        OpenPgp = "openpgp",
        Totp = "totp",
        Fido = "fido",
        Approve = "approve",
        Pkcs11 = "pkcs11",
    }
);

open_enum!(
    /// Key algorithm. Post-quantum signature algorithms are added here later.
    Alg {
        EcdsaP256 = "ecdsa-p256",
        EcdsaP384 = "ecdsa-p384",
        EcdsaP521 = "ecdsa-p521",
        Ed25519 = "ed25519",
        Rsa = "rsa",
        HmacSha1 = "hmac-sha1",
        HmacSha256 = "hmac-sha256",
        HmacSha512 = "hmac-sha512",
    }
);

open_enum!(
    /// Who enforces approval for a key.
    Protection {
        PerUse = "per-use",
        Window = "window",
        AppPolicy = "app-policy",
    }
);

open_enum!(
    /// Where the key material lives.
    Storage {
        StrongBox = "strongbox",
        Tee = "tee",
        Software = "software",
    }
);

open_enum!(
    /// Whether a key was generated on the phone or imported.
    KeyOrigin {
        Generated = "generated",
        Imported = "imported",
    }
);

open_enum!(
    /// What a sign request's payload is.
    PayloadKind {
        Ssh = "ssh",
        Sshsig = "sshsig",
        /// A bare digest. Retired: the phone refuses it, since it cannot
        /// tell a commit signature from a certification.
        OpenPgp = "openpgp",
        /// A v4 signature's hashed part plus the hash state of the data
        /// before it; the phone finishes the hash and reads the type.
        OpenPgpV4 = "openpgp-v4",
        Pkcs11 = "pkcs11",
    }
);

open_enum!(
    /// Why a request did not succeed.
    FailureStatus {
        Denied = "denied",
        Timeout = "timeout",
        Error = "error",
    }
);

/// `{v, type, id, ts, body}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct Envelope {
    /// Key 0. Protocol version.
    pub v: u64,
    /// Key 2. Random per request; a response echoes the id of its request.
    #[serde(with = "hexser")]
    pub id: Vec<u8>,
    /// Key 3. Unix time in seconds.
    pub ts: u64,
    /// Keys 1 (type) and 4 (body).
    #[serde(flatten)]
    pub msg: Message,
}

/// The message carried by an envelope. Wire type numbers are in
/// [`Message::type_id`]; 64–127 are reserved for roadmap messages.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "body", rename_all = "kebab-case")]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum Message {
    /// 1
    Hello(Hello),
    /// 2
    HelloAck(HelloAck),
    /// 3, empty body
    Ping,
    /// 4, empty body
    Pong,
    /// 5
    PairConfirm(PairConfirm),
    /// 16
    ListKeys(ListKeys),
    /// 17
    Keys(Keys),
    /// 18
    SignRequest(SignRequest),
    /// 19
    SignResponse(SignResponse),
    /// 32
    TotpRequest(TotpRequest),
    /// 33
    TotpResponse(TotpResponse),
    /// 48
    ImportKey(ImportKey),
    /// 49
    ImportResult(ImportResult),
    /// 50
    RotateKey(RotateKey),
    /// 51
    RotateResult(RotateResult),
    /// 64
    CtapRequest(CtapRequest),
    /// 65
    CtapResponse(CtapResponse),
}

impl Message {
    /// Wire type number.
    #[must_use]
    pub fn type_id(&self) -> u64 {
        match self {
            Self::Hello(_) => 1,
            Self::HelloAck(_) => 2,
            Self::Ping => 3,
            Self::Pong => 4,
            Self::PairConfirm(_) => 5,
            Self::ListKeys(_) => 16,
            Self::Keys(_) => 17,
            Self::SignRequest(_) => 18,
            Self::SignResponse(_) => 19,
            Self::TotpRequest(_) => 32,
            Self::TotpResponse(_) => 33,
            Self::ImportKey(_) => 48,
            Self::ImportResult(_) => 49,
            Self::RotateKey(_) => 50,
            Self::RotateResult(_) => 51,
            Self::CtapRequest(_) => 64,
            Self::CtapResponse(_) => 65,
        }
    }
}

/// Hello: `{0: [+ uint] versions, 1: name, 2: [* capability]}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct Hello {
    pub versions: Vec<u64>,
    pub name: String,
    pub capabilities: Vec<String>,
}

/// HelloAck: `{0: version, 1: name, 2: [* capability], ? 3: push endpoint,
/// ? 4: push address}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct HelloAck {
    pub version: u64,
    pub name: String,
    pub capabilities: Vec<String>,
    /// The phone's UnifiedPush endpoint for this pairing (`ntfy.md`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    pub push_endpoint: Option<String>,
    /// Another way to wake the phone, such as Firebase (`ntfy.md`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    pub push_address: Option<PushAddress>,
}

/// PushAddress: `{0: kind, 1: address, ? 2: relay}`. `kind` is open text:
/// `"fcm"` is a Firebase Cloud Messaging registration token, woken through
/// the wake relay at `relay` (`ntfy.md`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct PushAddress {
    pub kind: String,
    pub address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    pub relay: Option<String>,
}

/// The [`PushAddress::kind`] of a Firebase Cloud Messaging token.
pub const PUSH_KIND_FCM: &str = "fcm";

/// PairConfirm: `{0: accepted, ? 1: adv-key}`. Sent by each side over the
/// new session once its user has accepted or rejected the pairing; a pairing
/// is stored only when both sides accepted. The phone's acceptance carries
/// its 32-byte BLE advertising key (protocol/ble.md); the laptop's has none.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct PairConfirm {
    pub accepted: bool,
    #[serde(
        default,
        with = "crate::hexser::opt",
        skip_serializing_if = "Option::is_none"
    )]
    pub adv_key: Option<Vec<u8>>,
}

impl std::fmt::Debug for PairConfirm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairConfirm")
            .field("accepted", &self.accepted)
            .field("adv_key", &self.adv_key.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// ListKeys: `{? 0: purpose}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct ListKeys {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<Purpose>,
}

/// Keys: `{0: [* key-info]}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct Keys {
    pub keys: Vec<KeyInfo>,
}

/// One key (or TOTP account) held by the phone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct KeyInfo {
    /// 0
    #[serde(with = "hexser")]
    pub key_id: Vec<u8>,
    /// 1
    pub alg: Alg,
    /// 2
    pub purpose: Purpose,
    /// 3
    pub protection: Protection,
    /// 4
    pub storage: Storage,
    /// 5
    pub origin: KeyOrigin,
    /// 6
    pub label: String,
    /// 7, unix seconds
    pub created: u64,
    /// 8, SubjectPublicKeyInfo DER; absent for TOTP accounts
    #[serde(default, skip_serializing_if = "Option::is_none", with = "hexser::opt")]
    pub public_key: Option<Vec<u8>>,
    /// 9, TOTP origin allow-list; omitted when empty
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub totp_origins: Vec<String>,
    /// 10, omitted when false
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub retiring: bool,
}

/// SignRequest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct SignRequest {
    /// 0
    #[serde(with = "hexser")]
    pub key_id: Vec<u8>,
    /// 1
    pub purpose: Purpose,
    /// 2
    pub payload: SignPayload,
    /// 3, ssh-agent sign flags; omitted when 0
    #[serde(default, skip_serializing_if = "is_zero")]
    pub flags: u32,
    /// 4, session-bind messages seen on the agent connection; omitted when empty
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub session_binds: Vec<SessionBind>,
    /// 5, context reported by the laptop (unverified); omitted when empty.
    /// Sorted by name, names unique.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reported: Vec<ContextField>,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_zero(v: &u32) -> bool {
    *v == 0
}

/// `{0: kind, 1: data, ? 2: hash-alg, ? 3: hash-state}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct SignPayload {
    pub kind: PayloadKind,
    #[serde(with = "hexser")]
    pub data: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash_alg: Option<String>,
    /// `openpgp-v4` only: the hash of the signed data, paused before the
    /// signature's hashed part (`data`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash_state: Option<HashState>,
}

/// A SHA-2 computation paused after whole blocks:
/// `{0: chaining value, 1: bytes hashed, 2: tail}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct HashState {
    /// The chaining value, as big-endian words (32 bytes for SHA-256, 64
    /// for SHA-384 and SHA-512).
    #[serde(with = "hexser")]
    pub state: Vec<u8>,
    /// Bytes already compressed into it: a multiple of the block size.
    pub hashed: u64,
    /// The data after those blocks, shorter than one block.
    #[serde(with = "hexser")]
    pub tail: Vec<u8>,
}

/// One `session-bind@openssh.com` message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct SessionBind {
    /// 0, host key in SSH wire format
    #[serde(with = "hexser")]
    pub host_key: Vec<u8>,
    /// 1
    #[serde(with = "hexser")]
    pub session_id: Vec<u8>,
    /// 2, host signature over the session id
    #[serde(with = "hexser")]
    pub signature: Vec<u8>,
    /// 3
    pub forwarded: bool,
}

/// A name/value pair reported by the laptop.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct ContextField {
    pub name: String,
    pub value: String,
}

/// Failure body fields: `{-1: status, ? -2: reason}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct Failure {
    pub status: FailureStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// SignResponse: `{0: signature}` or a failure.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum SignResponse {
    Signature {
        #[serde(with = "hexser")]
        signature: Vec<u8>,
    },
    Failure(Failure),
}

/// TotpRequest: `{0: account-id, 1: origin}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct TotpRequest {
    #[serde(with = "hexser")]
    pub account_id: Vec<u8>,
    pub origin: String,
}

/// TotpResponse: `{0: code, 1: valid-for seconds}` or a failure.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum TotpResponse {
    Code { code: String, valid_for: u32 },
    Failure(Failure),
}

/// CtapRequest: `{0: ctap}`. One CTAP2 authenticator request relayed from
/// the laptop's virtual security key: the command byte followed by its CBOR
/// parameters, exactly as the browser sent it. BLE only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CtapRequest {
    #[serde(with = "hexser")]
    pub ctap: Vec<u8>,
}

/// CtapResponse: `{0: ctap}`, the CTAP2 response (status byte followed by
/// its CBOR), or a failure when the phone does not act as an authenticator
/// at all (for example over ntfy). CTAP errors travel inside `ctap`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum CtapResponse {
    Ctap {
        #[serde(with = "hexser")]
        ctap: Vec<u8>,
    },
    Failure(Failure),
}

/// ImportKey: `{0: purpose, 1: protection, 2: label, 3: pkcs8, ? 4: created}`.
///
/// Carries private key material: callers zeroize it after use.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct ImportKey {
    pub purpose: Purpose,
    pub protection: Protection,
    pub label: String,
    /// PKCS#8 DER private key.
    #[serde(with = "hexser")]
    pub pkcs8: Vec<u8>,
    /// Original creation time (OpenPGP fingerprints depend on it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<u64>,
}

impl std::fmt::Debug for ImportKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImportKey")
            .field("purpose", &self.purpose)
            .field("protection", &self.protection)
            .field("label", &self.label)
            .field("pkcs8", &"<redacted>")
            .field("created", &self.created)
            .finish()
    }
}

/// RotateKey: `{0: key-id, ? 1: alg, ? 2: label}`. The phone generates a
/// key with the old key's purpose and protection and marks the old one
/// retiring. BLE only, like import.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct RotateKey {
    #[serde(with = "hexser")]
    pub key_id: Vec<u8>,
    /// The new key's algorithm; the phone picks when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    pub alg: Option<Alg>,
    /// The new key's label; the phone derives one when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    pub label: Option<String>,
}

/// RotateResult: `{0: key-info, ? 1: [+ host fingerprint]}` or a failure.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
// UniFFI records cannot be boxed; one message at a time, so the size is moot.
#[allow(clippy::large_enum_variant)]
pub enum RotateResult {
    Rotated {
        /// The new key.
        key: KeyInfo,
        /// SHA256 fingerprints of the hosts the old key was used for.
        hosts: Vec<String>,
    },
    Failure(Failure),
}

/// ImportResult: `{0: key-id, 1: storage, 2: protection}` or a failure.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum ImportResult {
    Imported {
        #[serde(with = "hexser")]
        key_id: Vec<u8>,
        storage: Storage,
        protection: Protection,
    },
    Failure(Failure),
}
