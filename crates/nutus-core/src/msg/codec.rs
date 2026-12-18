// SPDX-License-Identifier: GPL-3.0-or-later
//! Deterministic CBOR codec (RFC 8949 §4.2.1 core deterministic encoding).
//!
//! Decoding is strict about encoding and lenient about content: the input
//! must be the deterministic encoding of its value (shortest integers,
//! definite lengths, map keys sorted bytewise and unique, no tags, floats or
//! null), optional fields must be absent rather than hold their default, and
//! unknown map keys are ignored.

use ciborium::value::Value;
use zeroize::{Zeroize, Zeroizing};

use crate::secret::SecretBytes;

use super::types::{
    Alg, ContextField, CtapRequest, CtapResponse, Envelope, Failure, FailureStatus, HashState,
    Hello, HelloAck, ID_LEN, ImportKey, ImportResult, KeyInfo, KeyOrigin, Keys, LINK_KEY_LEN,
    ListKeys, Message, PROTOCOL_VERSION, PairConfirm, PayloadKind, Protection, Purpose, RotateKey,
    RotateResult, SessionBind, SignPayload, SignRequest, SignResponse, Storage, TotpRequest,
    TotpResponse,
};

/// Largest encoded message: one Noise message (65535 bytes) minus its tag.
pub const MAX_MESSAGE_LEN: usize = 65_535 - 16;

/// Longest TOTP origin (`scheme://host[:port]`; a DNS name is at most 253
/// bytes). The phone logs it, so it must not be able to fill the log.
pub const MAX_ORIGIN_LEN: usize = 512;

fn check_origin(field: &str, origin: &str) -> Result<()> {
    if origin.is_empty() || origin.len() > MAX_ORIGIN_LEN {
        return Err(CodecError::OutOfRange {
            field: field.into(),
        });
    }
    Ok(())
}

/// Errors from encoding or decoding.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Error))]
pub enum CodecError {
    #[error("malformed CBOR: {reason}")]
    Malformed { reason: String },
    #[error("CBOR is not in deterministic encoding: {reason}")]
    NotCanonical { reason: String },
    #[error("message too large: {len} bytes")]
    TooLarge { len: u64 },
    #[error("missing field {field}")]
    MissingField { field: String },
    #[error("field {field} has the wrong type")]
    WrongType { field: String },
    #[error("field {field} has length {actual}, expected {expected}")]
    WrongLength {
        field: String,
        expected: u64,
        actual: u64,
    },
    #[error("value out of range in {field}")]
    OutOfRange { field: String },
    #[error("unsupported protocol version {version}")]
    UnsupportedVersion { version: u64 },
    #[error("unknown message type {type_id}")]
    UnknownType { type_id: u64, id: Vec<u8> },
    #[error("duplicate name {name} in {field}")]
    Duplicate { field: String, name: String },
}

type Result<T> = std::result::Result<T, CodecError>;

fn malformed(reason: impl ToString) -> CodecError {
    CodecError::Malformed {
        reason: reason.to_string(),
    }
}
fn not_canonical(reason: impl Into<String>) -> CodecError {
    CodecError::NotCanonical {
        reason: reason.into(),
    }
}

// ---------------------------------------------------------------------------
// Raw value layer

/// Serializes a value. Values built by this module are always deterministic.
///
/// The output is allocated once at its final size: a growing Vec would leave
/// partial copies of secrets (imported keys) in freed memory.
pub(crate) fn value_to_bytes(v: &Value) -> Vec<u8> {
    let mut len = Counter(0);
    if ciborium::ser::into_writer(v, &mut len).is_err() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(len.0);
    // Writing into a Vec cannot fail, and every Value we build is serializable.
    if ciborium::ser::into_writer(v, &mut out).is_err() {
        out.zeroize();
    }
    out
}

/// Counts the bytes written to it.
struct Counter(usize);

impl std::io::Write for Counter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 += buf.len();
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Zeroizes every byte and text string in `v`, before it is dropped: the
/// values of a message may hold an imported key or a pairing secret.
pub(crate) fn wipe(v: &mut Value) {
    match v {
        Value::Bytes(b) => b.zeroize(),
        Value::Text(t) => t.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(wipe),
        Value::Map(entries) => entries.iter_mut().for_each(|(k, val)| {
            wipe(k);
            wipe(val);
        }),
        _ => {}
    }
}

/// A value zeroized when dropped (see [`wipe`]).
pub(crate) struct Wiped(pub(crate) Value);

impl Drop for Wiped {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

/// Parses bytes into a value and checks deterministic encoding.
pub(crate) fn bytes_to_value(bytes: &[u8]) -> Result<Value> {
    if bytes.len() > MAX_MESSAGE_LEN {
        return Err(CodecError::TooLarge {
            len: bytes.len() as u64,
        });
    }
    let mut rest = bytes;
    let value = Wiped(ciborium::de::from_reader(&mut rest).map_err(malformed)?);
    if !rest.is_empty() {
        return Err(malformed("trailing bytes"));
    }
    check_value(&value.0)?;
    // Shortest-form integers and lengths, definite lengths: re-encoding the
    // parsed value must reproduce the input exactly.
    if *Zeroizing::new(value_to_bytes(&value.0)) != bytes {
        return Err(not_canonical("not the shortest definite-length encoding"));
    }
    let mut value = value;
    Ok(std::mem::replace(&mut value.0, Value::Null))
}

fn check_value(v: &Value) -> Result<()> {
    match v {
        Value::Integer(_) | Value::Bytes(_) | Value::Text(_) | Value::Bool(_) => Ok(()),
        Value::Array(items) => items.iter().try_for_each(check_value),
        Value::Map(entries) => {
            let mut prev: Option<Vec<u8>> = None;
            for (k, val) in entries {
                if !matches!(k, Value::Integer(_) | Value::Text(_)) {
                    return Err(malformed("map keys must be integers or text"));
                }
                let enc = value_to_bytes(k);
                if prev.as_ref().is_some_and(|p| *p >= enc) {
                    return Err(not_canonical("map keys not sorted or not unique"));
                }
                prev = Some(enc);
                check_value(val)?;
            }
            Ok(())
        }
        Value::Tag(..) => Err(malformed("tags are not used")),
        Value::Float(_) => Err(malformed("floats are not used")),
        Value::Null => Err(malformed("null is not used")),
        _ => Err(malformed("unsupported CBOR item")),
    }
}

/// CBOR diagnostic notation (RFC 8949 §8) of a value, for test vectors.
#[must_use]
pub fn diag(v: &Value) -> String {
    match v {
        Value::Integer(i) => i128::from(*i).to_string(),
        Value::Bytes(b) => format!("h'{}'", hex::encode(b)),
        Value::Text(t) => serde_json_escape(t),
        Value::Bool(b) => b.to_string(),
        Value::Array(items) => {
            let parts: Vec<String> = items.iter().map(diag).collect();
            format!("[{}]", parts.join(", "))
        }
        Value::Map(entries) => {
            let parts: Vec<String> = entries
                .iter()
                .map(|(k, v)| format!("{}: {}", diag(k), diag(v)))
                .collect();
            format!("{{{}}}", parts.join(", "))
        }
        other => format!("{other:?}"),
    }
}

fn serde_json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Decodes bytes and returns their diagnostic notation.
pub fn diag_bytes(bytes: &[u8]) -> Result<String> {
    Ok(diag(&bytes_to_value(bytes)?))
}

// ---------------------------------------------------------------------------
// Map helpers

/// Builds a map whose entries are sorted by encoded key on `finish`.
#[derive(Default)]
pub(crate) struct MapWriter {
    entries: Vec<(Value, Value)>,
}

impl MapWriter {
    pub(crate) fn new() -> Self {
        Self::default()
    }
    pub(crate) fn put(&mut self, key: i64, v: Value) -> &mut Self {
        self.entries.push((Value::Integer(key.into()), v));
        self
    }
    pub(crate) fn uint(&mut self, key: i64, v: u64) -> &mut Self {
        self.put(key, Value::Integer(v.into()))
    }
    pub(crate) fn bytes(&mut self, key: i64, v: &[u8]) -> &mut Self {
        self.put(key, Value::Bytes(v.to_vec()))
    }
    pub(crate) fn text(&mut self, key: i64, v: &str) -> &mut Self {
        self.put(key, Value::Text(v.to_owned()))
    }
    pub(crate) fn finish(mut self) -> Value {
        sort_entries(&mut self.entries);
        Value::Map(self.entries)
    }
}

fn sort_entries(entries: &mut [(Value, Value)]) {
    entries.sort_by_cached_key(|(k, _)| value_to_bytes(k));
}

/// Reads fields of a decoded map by integer key; unknown keys are ignored.
pub(crate) struct MapReader<'a> {
    name: &'static str,
    entries: &'a [(Value, Value)],
}

impl<'a> MapReader<'a> {
    pub(crate) fn new(name: &'static str, v: &'a Value) -> Result<Self> {
        match v {
            Value::Map(entries) => Ok(Self { name, entries }),
            _ => Err(CodecError::WrongType {
                field: name.to_owned(),
            }),
        }
    }

    fn field(&self, key: i64) -> String {
        format!("{}.{}", self.name, key)
    }

    pub(crate) fn has(&self, key: i64) -> bool {
        self.get(key).is_some()
    }

    pub(crate) fn get(&self, key: i64) -> Option<&'a Value> {
        self.entries.iter().find_map(|(k, v)| match k {
            Value::Integer(i) if i128::from(*i) == i128::from(key) => Some(v),
            _ => None,
        })
    }

    pub(crate) fn req(&self, key: i64) -> Result<&'a Value> {
        self.get(key).ok_or_else(|| CodecError::MissingField {
            field: self.field(key),
        })
    }

    pub(crate) fn wrong(&self, key: i64) -> CodecError {
        CodecError::WrongType {
            field: self.field(key),
        }
    }

    pub(crate) fn as_uint(&self, key: i64, v: &Value) -> Result<u64> {
        match v {
            Value::Integer(i) => u64::try_from(*i).map_err(|_| CodecError::OutOfRange {
                field: self.field(key),
            }),
            _ => Err(self.wrong(key)),
        }
    }
    pub(crate) fn uint(&self, key: i64) -> Result<u64> {
        self.as_uint(key, self.req(key)?)
    }
    pub(crate) fn opt_uint(&self, key: i64) -> Result<Option<u64>> {
        self.get(key).map(|v| self.as_uint(key, v)).transpose()
    }
    pub(crate) fn bytes(&self, key: i64) -> Result<Vec<u8>> {
        match self.req(key)? {
            Value::Bytes(b) => Ok(b.clone()),
            _ => Err(self.wrong(key)),
        }
    }
    pub(crate) fn opt_bytes(&self, key: i64) -> Result<Option<Vec<u8>>> {
        match self.get(key) {
            None => Ok(None),
            Some(Value::Bytes(b)) => Ok(Some(b.clone())),
            Some(_) => Err(self.wrong(key)),
        }
    }
    pub(crate) fn fixed_bytes(&self, key: i64, len: usize) -> Result<Vec<u8>> {
        let b = self.bytes(key)?;
        check_len(&self.field(key), &b, len)?;
        Ok(b)
    }
    pub(crate) fn text(&self, key: i64) -> Result<String> {
        match self.req(key)? {
            Value::Text(t) => Ok(t.clone()),
            _ => Err(self.wrong(key)),
        }
    }
    pub(crate) fn opt_text(&self, key: i64) -> Result<Option<String>> {
        match self.get(key) {
            None => Ok(None),
            Some(Value::Text(t)) => Ok(Some(t.clone())),
            Some(_) => Err(self.wrong(key)),
        }
    }
    pub(crate) fn bool(&self, key: i64) -> Result<bool> {
        match self.req(key)? {
            Value::Bool(b) => Ok(*b),
            _ => Err(self.wrong(key)),
        }
    }
    pub(crate) fn array(&self, key: i64) -> Result<&'a [Value]> {
        match self.req(key)? {
            Value::Array(a) => Ok(a),
            _ => Err(self.wrong(key)),
        }
    }
    /// An optional array that must be absent rather than empty.
    pub(crate) fn opt_nonempty_array(&self, key: i64) -> Result<&'a [Value]> {
        match self.get(key) {
            None => Ok(&[]),
            Some(Value::Array(a)) if a.is_empty() => Err(not_canonical(format!(
                "{} is empty instead of absent",
                self.field(key)
            ))),
            Some(Value::Array(a)) => Ok(a),
            Some(_) => Err(self.wrong(key)),
        }
    }
    pub(crate) fn texts(&self, key: i64, items: &[Value]) -> Result<Vec<String>> {
        items
            .iter()
            .map(|v| match v {
                Value::Text(t) => Ok(t.clone()),
                _ => Err(self.wrong(key)),
            })
            .collect()
    }
    pub(crate) fn uints(&self, key: i64, items: &[Value]) -> Result<Vec<u64>> {
        items.iter().map(|v| self.as_uint(key, v)).collect()
    }
}

pub(crate) fn check_len(field: &str, b: &[u8], len: usize) -> Result<()> {
    if b.len() == len {
        Ok(())
    } else {
        Err(CodecError::WrongLength {
            field: field.to_owned(),
            expected: len as u64,
            actual: b.len() as u64,
        })
    }
}

fn texts_value(items: &[String]) -> Value {
    Value::Array(items.iter().map(|s| Value::Text(s.clone())).collect())
}

// ---------------------------------------------------------------------------
// Envelope

/// Encodes an envelope.
pub fn encode_envelope(env: &Envelope) -> Result<Vec<u8>> {
    if env.v != PROTOCOL_VERSION {
        return Err(CodecError::UnsupportedVersion { version: env.v });
    }
    check_len("envelope.id", &env.id, ID_LEN)?;
    let mut m = MapWriter::new();
    m.uint(0, env.v)
        .uint(1, env.msg.type_id())
        .bytes(2, &env.id)
        .uint(3, env.ts)
        .put(4, encode_body(&env.msg)?);
    let mut bytes = value_to_bytes(&Wiped(m.finish()).0);
    if bytes.len() > MAX_MESSAGE_LEN {
        let len = bytes.len() as u64;
        bytes.zeroize();
        return Err(CodecError::TooLarge { len });
    }
    Ok(bytes)
}

/// Decodes an envelope.
pub fn decode_envelope(bytes: &[u8]) -> Result<Envelope> {
    let value = Wiped(bytes_to_value(bytes)?);
    let r = MapReader::new("envelope", &value.0)?;
    let v = r.uint(0)?;
    if v != PROTOCOL_VERSION {
        return Err(CodecError::UnsupportedVersion { version: v });
    }
    let type_id = r.uint(1)?;
    let id = r.fixed_bytes(2, ID_LEN)?;
    let ts = r.uint(3)?;
    let body = r.req(4)?;
    let msg = decode_body(type_id, &id, body)?;
    Ok(Envelope { v, id, ts, msg })
}

fn empty_map() -> Value {
    Value::Map(Vec::new())
}

fn encode_body(msg: &Message) -> Result<Value> {
    Ok(match msg {
        Message::Hello(h) => {
            let mut m = MapWriter::new();
            m.put(
                0,
                Value::Array(
                    h.versions
                        .iter()
                        .map(|v| Value::Integer((*v).into()))
                        .collect(),
                ),
            )
            .text(1, &h.name)
            .put(2, texts_value(&h.capabilities));
            m.finish()
        }
        Message::HelloAck(h) => {
            let mut m = MapWriter::new();
            m.uint(0, h.version)
                .text(1, &h.name)
                .put(2, texts_value(&h.capabilities));
            if let Some(e) = &h.push_endpoint {
                m.text(3, e);
            }
            if let Some(a) = &h.push_address {
                let mut p = MapWriter::new();
                p.text(0, &a.kind).text(1, &a.address);
                if let Some(r) = &a.relay {
                    p.text(2, r);
                }
                m.put(4, p.finish());
            }
            m.finish()
        }
        Message::Ping | Message::Pong => empty_map(),
        Message::PairConfirm(c) => {
            let mut m = MapWriter::new();
            m.put(0, Value::Bool(c.accepted));
            if let Some(k) = &c.adv_key {
                check_len("pair-confirm.1", k, LINK_KEY_LEN)?;
                m.bytes(1, k);
            }
            m.finish()
        }
        Message::ListKeys(l) => {
            let mut m = MapWriter::new();
            if let Some(p) = &l.purpose {
                m.text(0, p.as_str());
            }
            m.finish()
        }
        Message::Keys(k) => {
            let items: Result<Vec<Value>> = k.keys.iter().map(encode_key_info).collect();
            let mut m = MapWriter::new();
            m.put(0, Value::Array(items?));
            m.finish()
        }
        Message::SignRequest(s) => encode_sign_request(s)?,
        Message::SignResponse(SignResponse::Signature { signature }) => {
            let mut m = MapWriter::new();
            m.bytes(0, signature);
            m.finish()
        }
        Message::SignResponse(SignResponse::Failure(f))
        | Message::TotpResponse(TotpResponse::Failure(f))
        | Message::ImportResult(ImportResult::Failure(f))
        | Message::RotateResult(RotateResult::Failure(f))
        | Message::CtapResponse(CtapResponse::Failure(f)) => encode_failure(f),
        Message::CtapRequest(CtapRequest { ctap })
        | Message::CtapResponse(CtapResponse::Ctap { ctap }) => {
            let mut m = MapWriter::new();
            m.bytes(0, ctap);
            m.finish()
        }
        Message::RotateKey(r) => {
            check_len("rotate-key.0", &r.key_id, ID_LEN)?;
            let mut m = MapWriter::new();
            m.bytes(0, &r.key_id);
            if let Some(a) = &r.alg {
                m.text(1, a.as_str());
            }
            if let Some(l) = &r.label {
                m.text(2, l);
            }
            m.finish()
        }
        Message::RotateResult(RotateResult::Rotated { key, hosts }) => {
            let mut m = MapWriter::new();
            m.put(0, encode_key_info(key)?);
            if !hosts.is_empty() {
                m.put(1, texts_value(hosts));
            }
            m.finish()
        }
        Message::TotpRequest(t) => {
            check_len("totp-request.0", &t.account_id, ID_LEN)?;
            check_origin("totp-request.1", &t.origin)?;
            let mut m = MapWriter::new();
            m.bytes(0, &t.account_id).text(1, &t.origin);
            m.finish()
        }
        Message::TotpResponse(TotpResponse::Code { code, valid_for }) => {
            let mut m = MapWriter::new();
            m.text(0, code).uint(1, u64::from(*valid_for));
            m.finish()
        }
        Message::ImportKey(i) => {
            let mut m = MapWriter::new();
            m.text(0, i.purpose.as_str())
                .text(1, i.protection.as_str())
                .text(2, &i.label)
                .bytes(3, &i.pkcs8);
            if let Some(c) = i.created {
                m.uint(4, c);
            }
            m.finish()
        }
        Message::ImportResult(ImportResult::Imported {
            key_id,
            storage,
            protection,
        }) => {
            check_len("import-result.0", key_id, ID_LEN)?;
            let mut m = MapWriter::new();
            m.bytes(0, key_id)
                .text(1, storage.as_str())
                .text(2, protection.as_str());
            m.finish()
        }
    })
}

fn decode_body(type_id: u64, id: &[u8], body: &Value) -> Result<Message> {
    Ok(match type_id {
        1 => {
            let r = MapReader::new("hello", body)?;
            Message::Hello(Hello {
                versions: r.uints(0, r.array(0)?)?,
                name: r.text(1)?,
                capabilities: r.texts(2, r.array(2)?)?,
            })
        }
        2 => {
            let r = MapReader::new("hello-ack", body)?;
            Message::HelloAck(HelloAck {
                version: r.uint(0)?,
                name: r.text(1)?,
                capabilities: r.texts(2, r.array(2)?)?,
                push_endpoint: r.opt_text(3)?,
                push_address: match r.get(4) {
                    None => None,
                    Some(v) => {
                        let p = MapReader::new("push-address", v)?;
                        Some(super::types::PushAddress {
                            kind: p.text(0)?,
                            address: p.text(1)?,
                            relay: p.opt_text(2)?,
                        })
                    }
                },
            })
        }
        3 | 4 => {
            MapReader::new("ping", body)?;
            if type_id == 3 {
                Message::Ping
            } else {
                Message::Pong
            }
        }
        5 => {
            let r = MapReader::new("pair-confirm", body)?;
            let adv_key = r.opt_bytes(1)?.map(SecretBytes::from);
            if let Some(k) = &adv_key {
                check_len("pair-confirm.1", k, LINK_KEY_LEN)?;
            }
            Message::PairConfirm(PairConfirm {
                accepted: r.bool(0)?,
                adv_key,
            })
        }
        16 => {
            let r = MapReader::new("list-keys", body)?;
            Message::ListKeys(ListKeys {
                purpose: r.opt_text(0)?.map(|s| Purpose::from_text(&s)),
            })
        }
        17 => {
            let r = MapReader::new("keys", body)?;
            let keys = r
                .array(0)?
                .iter()
                .map(decode_key_info)
                .collect::<Result<_>>()?;
            Message::Keys(Keys { keys })
        }
        18 => Message::SignRequest(decode_sign_request(body)?),
        19 => {
            let r = MapReader::new("sign-response", body)?;
            if let Some(f) = decode_failure(&r)? {
                Message::SignResponse(SignResponse::Failure(f))
            } else {
                Message::SignResponse(SignResponse::Signature {
                    signature: r.bytes(0)?,
                })
            }
        }
        32 => {
            let r = MapReader::new("totp-request", body)?;
            let origin = r.text(1)?;
            check_origin("totp-request.1", &origin)?;
            Message::TotpRequest(TotpRequest {
                account_id: r.fixed_bytes(0, ID_LEN)?,
                origin,
            })
        }
        33 => {
            let r = MapReader::new("totp-response", body)?;
            if let Some(f) = decode_failure(&r)? {
                Message::TotpResponse(TotpResponse::Failure(f))
            } else {
                let valid_for = u32::try_from(r.uint(1)?).map_err(|_| CodecError::OutOfRange {
                    field: "totp-response.1".into(),
                })?;
                Message::TotpResponse(TotpResponse::Code {
                    code: r.text(0)?,
                    valid_for,
                })
            }
        }
        64 => {
            let r = MapReader::new("ctap-request", body)?;
            Message::CtapRequest(CtapRequest { ctap: r.bytes(0)? })
        }
        65 => {
            let r = MapReader::new("ctap-response", body)?;
            if let Some(f) = decode_failure(&r)? {
                Message::CtapResponse(CtapResponse::Failure(f))
            } else {
                Message::CtapResponse(CtapResponse::Ctap { ctap: r.bytes(0)? })
            }
        }
        48 => {
            let r = MapReader::new("import-key", body)?;
            Message::ImportKey(ImportKey {
                purpose: Purpose::from_text(&r.text(0)?),
                protection: Protection::from_text(&r.text(1)?),
                label: r.text(2)?,
                pkcs8: r.bytes(3)?.into(),
                created: r.opt_uint(4)?,
            })
        }
        49 => {
            let r = MapReader::new("import-result", body)?;
            if let Some(f) = decode_failure(&r)? {
                Message::ImportResult(ImportResult::Failure(f))
            } else {
                Message::ImportResult(ImportResult::Imported {
                    key_id: r.fixed_bytes(0, ID_LEN)?,
                    storage: Storage::from_text(&r.text(1)?),
                    protection: Protection::from_text(&r.text(2)?),
                })
            }
        }
        50 => {
            let r = MapReader::new("rotate-key", body)?;
            Message::RotateKey(RotateKey {
                key_id: r.fixed_bytes(0, ID_LEN)?,
                alg: r.opt_text(1)?.map(|a| Alg::from_text(&a)),
                label: r.opt_text(2)?,
            })
        }
        51 => {
            let r = MapReader::new("rotate-result", body)?;
            if let Some(f) = decode_failure(&r)? {
                Message::RotateResult(RotateResult::Failure(f))
            } else {
                let key = decode_key_info(r.req(0)?)?;
                Message::RotateResult(RotateResult::Rotated {
                    key,
                    hosts: r.texts(1, r.opt_nonempty_array(1)?)?,
                })
            }
        }
        other => {
            return Err(CodecError::UnknownType {
                type_id: other,
                id: id.to_vec(),
            });
        }
    })
}

fn encode_failure(f: &Failure) -> Value {
    let mut m = MapWriter::new();
    m.text(-1, f.status.as_str());
    if let Some(reason) = &f.reason {
        m.text(-2, reason);
    }
    m.finish()
}

/// A body holding key -1 is a failure; otherwise the success fields apply.
fn decode_failure(r: &MapReader<'_>) -> Result<Option<Failure>> {
    if !r.has(-1) {
        return Ok(None);
    }
    Ok(Some(Failure {
        status: FailureStatus::from_text(&r.text(-1)?),
        reason: r.opt_text(-2)?,
    }))
}

fn encode_key_info(k: &KeyInfo) -> Result<Value> {
    check_len("key-info.0", &k.key_id, ID_LEN)?;
    let mut m = MapWriter::new();
    m.bytes(0, &k.key_id)
        .text(1, k.alg.as_str())
        .text(2, k.purpose.as_str())
        .text(3, k.protection.as_str())
        .text(4, k.storage.as_str())
        .text(5, k.origin.as_str())
        .text(6, &k.label)
        .uint(7, k.created);
    if let Some(pk) = &k.public_key {
        m.bytes(8, pk);
    }
    if !k.totp_origins.is_empty() {
        m.put(9, texts_value(&k.totp_origins));
    }
    if k.retiring {
        m.put(10, Value::Bool(true));
    }
    Ok(m.finish())
}

fn decode_key_info(v: &Value) -> Result<KeyInfo> {
    let r = MapReader::new("key-info", v)?;
    let retiring = match r.get(10) {
        None => false,
        Some(Value::Bool(true)) => true,
        Some(Value::Bool(false)) => {
            return Err(not_canonical("key-info.10 is false instead of absent"));
        }
        Some(_) => return Err(r.wrong(10)),
    };
    Ok(KeyInfo {
        key_id: r.fixed_bytes(0, ID_LEN)?,
        alg: Alg::from_text(&r.text(1)?),
        purpose: Purpose::from_text(&r.text(2)?),
        protection: Protection::from_text(&r.text(3)?),
        storage: Storage::from_text(&r.text(4)?),
        origin: KeyOrigin::from_text(&r.text(5)?),
        label: r.text(6)?,
        created: r.uint(7)?,
        public_key: r.opt_bytes(8)?,
        totp_origins: r.texts(9, r.opt_nonempty_array(9)?)?,
        retiring,
    })
}

fn encode_sign_request(s: &SignRequest) -> Result<Value> {
    check_len("sign-request.0", &s.key_id, ID_LEN)?;
    let mut p = MapWriter::new();
    p.text(0, s.payload.kind.as_str()).bytes(1, &s.payload.data);
    if let Some(h) = &s.payload.hash_alg {
        p.text(2, h);
    }
    if let Some(h) = &s.payload.hash_state {
        let mut hm = MapWriter::new();
        hm.bytes(0, &h.state).uint(1, h.hashed).bytes(2, &h.tail);
        p.put(3, hm.finish());
    }
    let mut m = MapWriter::new();
    m.bytes(0, &s.key_id)
        .text(1, s.purpose.as_str())
        .put(2, p.finish());
    if s.flags != 0 {
        m.uint(3, u64::from(s.flags));
    }
    if !s.session_binds.is_empty() {
        let binds = s
            .session_binds
            .iter()
            .map(|b| {
                let mut bm = MapWriter::new();
                bm.bytes(0, &b.host_key)
                    .bytes(1, &b.session_id)
                    .bytes(2, &b.signature)
                    .put(3, Value::Bool(b.forwarded));
                bm.finish()
            })
            .collect();
        m.put(4, Value::Array(binds));
    }
    if !s.reported.is_empty() {
        let mut entries: Vec<(Value, Value)> = s
            .reported
            .iter()
            .map(|f| (Value::Text(f.name.clone()), Value::Text(f.value.clone())))
            .collect();
        sort_entries(&mut entries);
        if let Some(w) = entries.windows(2).find(|w| w[0].0 == w[1].0) {
            let name = match &w[0].0 {
                Value::Text(t) => t.clone(),
                _ => String::new(),
            };
            return Err(CodecError::Duplicate {
                field: "sign-request.5".into(),
                name,
            });
        }
        m.put(5, Value::Map(entries));
    }
    Ok(m.finish())
}

fn decode_sign_request(body: &Value) -> Result<SignRequest> {
    let r = MapReader::new("sign-request", body)?;
    let p = MapReader::new("sign-request.2", r.req(2)?)?;
    let payload = SignPayload {
        kind: PayloadKind::from_text(&p.text(0)?),
        data: p.bytes(1)?,
        hash_alg: p.opt_text(2)?,
        hash_state: match p.get(3) {
            None => None,
            Some(v) => {
                let h = MapReader::new("sign-request.2.3", v)?;
                Some(HashState {
                    state: h.bytes(0)?,
                    hashed: h.uint(1)?,
                    tail: h.bytes(2)?,
                })
            }
        },
    };
    let flags = match r.opt_uint(3)? {
        None => 0,
        Some(0) => return Err(not_canonical("sign-request.3 is 0 instead of absent")),
        Some(f) => u32::try_from(f).map_err(|_| CodecError::OutOfRange {
            field: "sign-request.3".into(),
        })?,
    };
    let session_binds = r
        .opt_nonempty_array(4)?
        .iter()
        .map(|v| {
            let b = MapReader::new("session-bind", v)?;
            Ok(SessionBind {
                host_key: b.bytes(0)?,
                session_id: b.bytes(1)?,
                signature: b.bytes(2)?,
                forwarded: b.bool(3)?,
            })
        })
        .collect::<Result<_>>()?;
    let reported = match r.get(5) {
        None => Vec::new(),
        Some(Value::Map(entries)) if entries.is_empty() => {
            return Err(not_canonical("sign-request.5 is empty instead of absent"));
        }
        Some(Value::Map(entries)) => entries
            .iter()
            .map(|(k, v)| match (k, v) {
                (Value::Text(name), Value::Text(value)) => Ok(ContextField {
                    name: name.clone(),
                    value: value.clone(),
                }),
                _ => Err(r.wrong(5)),
            })
            .collect::<Result<_>>()?,
        Some(_) => return Err(r.wrong(5)),
    };
    Ok(SignRequest {
        key_id: r.fixed_bytes(0, ID_LEN)?,
        purpose: Purpose::from_text(&r.text(1)?),
        payload,
        flags,
        session_binds,
        reported,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_shortest_integer() {
        // {0: 1} with 1 encoded as 0x18 0x01
        assert!(matches!(
            bytes_to_value(&[0xa1, 0x00, 0x18, 0x01]),
            Err(CodecError::NotCanonical { .. })
        ));
    }

    #[test]
    fn rejects_unsorted_keys() {
        assert!(matches!(
            bytes_to_value(&[0xa2, 0x01, 0x00, 0x00, 0x00]),
            Err(CodecError::NotCanonical { .. })
        ));
    }

    #[test]
    fn rejects_indefinite_length() {
        assert!(matches!(
            bytes_to_value(&[0x9f, 0x01, 0xff]),
            Err(CodecError::NotCanonical { .. })
        ));
    }

    #[test]
    fn negative_keys_sort_after_positive() {
        let mut m = MapWriter::new();
        m.uint(-1, 1).uint(0, 2);
        assert_eq!(value_to_bytes(&m.finish()), [0xa2, 0x00, 0x02, 0x20, 0x01]);
    }
}
