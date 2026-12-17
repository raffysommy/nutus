# nutus protocol

This directory is the source of truth for everything the laptop and the
phone exchange. Code follows it, not the other way round.

| File | Content |
|---|---|
| `nutus.cddl` | CBOR schema: envelope, every message body, pairing QR code, handshake payloads |
| `noise.md` | Noise patterns, prologues, PSK derivation, frame layout |
| `ntfy.md` | ntfy transport: `req` and `resp` topics, wake, encoding, freshness and replay checks |
| `vectors/cbor.json` | Encodings of every message type, plus decode-only and error cases |
| `vectors/handshake-pair.json` | Pairing: `Noise_IKpsk2` + ML-KEM-768 |
| `vectors/handshake-session.json` | BLE session: `Noise_KKpsk2` + ML-KEM-768 |
| `vectors/handshake-oneway.json` | ntfy request and response: `Noise_Kpsk0` + ML-KEM-768 |
| `vectors/ntfy.json` | ntfy: `req` and `resp` topic names, freshness and replay decisions, endpoint and attachment URL checks |
| `vectors/import.json` | Imported keys: PKCS#8 → algorithm and public key, refused keys, wrapped Ed25519 signatures |
| `vectors/openpgp.json` | OpenPGP: v4 keys from phone keys, detached signatures and self-certifications (hashed part and paused hash sent to the phone, the digest it finishes, phone input, raw signature, armour), GnuPG secret key exports → PKCS#8; checked against GnuPG |
| `vectors/ble.json` | BLE link layer: fragmentation, reassembly errors, advertising tags (`ble.md`) |
| `vectors/totp.json` | TOTP: HMAC and truncation (RFC 4226/6238), code timing, `otpauth` URIs, origin normalisation |
| `vectors/ssh.json` | SSH (`ssh.md`): keys from SubjectPublicKeyInfo, fingerprints, Keystore signatures in SSH form, `session-bind` verification, user-authentication checks |

## Changing a message

1. Change `nutus.cddl` (and `noise.md` if frames or handshakes change).
2. Add or update the vectors first: edit the inputs in
   `crates/nutus-core/src/vectors.rs`, then regenerate:
   `cargo run -p nutus-core --features test-vectors --example gen_vectors`.
3. Review the vector diff as carefully as the code diff. A changed byte in an
   existing vector is a wire-format change and needs a version bump unless
   the protocol is still unreleased.
4. Make the code pass: `cargo test --workspace --all-features`, then
   `python3 scripts/verify-vectors.py` (independent implementations), then the
   Android tests (`./gradlew :core:testDebugUnitTest`, and on a device
   `:core:connectedDebugAndroidTest`).

CI fails if the vectors on disk differ from what the code generates
(`gen_vectors --check`).

## Encoding rules

- RFC 8949 §4.2.1 core deterministic encoding: shortest integers and
  lengths, definite lengths, map keys sorted bytewise by their encoding and
  unique. No tags, floats, `null` or `undefined`.
- Map keys are small integers; their names are in `nutus.cddl`. Negative keys
  -1 (status) and -2 (reason) mark a failure body in any response.
- Optional fields are absent rather than holding a default (`false`, `0`,
  empty list); decoders reject the default as non-canonical.
- Decoders ignore unknown map keys (forward compatibility) and reject unknown
  message types, unknown envelope versions and non-deterministic encodings.
- Text enumerations (purpose, algorithm, protection, storage, status) are
  open: unknown values decode and are kept, and are refused where they
  matter. A key with a purpose the phone does not know is never used.
- A response carries the `id` of its request. The laptop accepts a response
  only for an outstanding id, and only once.
- An encoded envelope is at most 65 519 bytes (one Noise message minus its tag).

## Vector format

All byte strings are lowercase hex. Fixed inputs are derived as
SHA-256(`"nutus-test-vector:<label>:<i>"`) blocks, so they are reproducible
from the labels in `vectors.rs`.

`cbor.json`: `{format, description, vectors: [...]}`, each vector:

| Field | Meaning |
|---|---|
| `name` | unique name |
| `kind` | `envelope`, `pairing-qr`, `pair-init`, `pair-resp`, `session-init` |
| `value` | canonical JSON of the decoded value (field names as in the Rust types) |
| `diag` | CBOR diagnostic notation (RFC 8949 §8) |
| `cbor` | the encoding |
| `error` | if present, decoding must fail with this code: `malformed`, `not-canonical`, `missing-field`, `wrong-type`, `wrong-length`, `out-of-range`, `unsupported-version`, `unknown-type`, `duplicate`, `too-large` |
| `decode_only` | decodes to `value` but is not its encoding (it has unknown keys) |

A checker must decode `cbor` to `value`, re-encode it to `cbor` (unless
`decode_only`), and encode `value` to `cbor`.

`handshake-*.json`: `{format, description, vectors: [...]}`, each vector:

| Field | Meaning |
|---|---|
| `kind` | `pair`, `session` or `oneway` |
| `protocol_name`, `prologue` | Noise parameters |
| `initiator`, `responder` | `{device, static_private, static_public, kem_seed, kem_public_sha256, ephemeral_private?}`; `kem_seed` is the 64-byte FIPS 203 seed d ‖ z |
| `pairing_secret`, `qr`, `qr_text` | pairing only; `qr_text` is the QR code's text, `NUTUS1:` ‖ base45(`qr`) |
| `kem_encaps_rand` | the 32-byte FIPS 203 encapsulation randomness m |
| `kem_ciphertext`, `kem_shared_secret`, `psk` | ML-KEM results and the Noise PSK |
| `messages` | `{sender, payload, frame}`: handshake messages, then transport messages (pair and session) |
| `handshake_hash` | Noise handshake hash (pair and session) |

A checker plays one or both roles with the fixed ephemeral keys and KEM
randomness and must produce every `frame` byte for byte.

`ble.json`: `{format, description, fragmentation, reassembly_errors,
adv_tags, pairing_adv_tags}`:

| Field | Meaning |
|---|---|
| `fragmentation` | `{name, att_mtu, seq_start, frame, fragments}`: splitting `frame` from sequence `seq_start` gives `fragments`, which reassemble to `frame` |
| `reassembly_errors` | `{name, fragments, error}`: a fresh reassembler accepts every fragment but the last, which fails with `bad-fragment` or `sequence` |
| `adv_tags` | `{adv_key, unix_time, period, tag}` |
| `pairing_adv_tags` | `{pairing_secret, tag}` |

`totp.json`: `{format, description, hotp, code_time, otpauth, origins}`:

| Field | Meaning |
|---|---|
| `hotp` | `{name, alg, secret, counter, digits, hmac, code}`: HMAC of the 8-byte big-endian counter, then dynamic truncation |
| `code_time` | `{unix_time, period, counter, valid_for}`: the code to return at a time; when fewer than 5 s remain, the next one |
| `otpauth` | `{uri, parsed}` or `{uri, error}`; `parsed` is `{issuer, account, secret (hex), alg, digits, period}`, `error` one of `not-totp`, `bad-secret`, `bad-algorithm`, `bad-digits`, `bad-period`, `bad-encoding` |
| `origins` | `{input, origin}`: an origin as typed and its serialised `https` form, or `null` if refused |

The phone computes the HMAC in its Keystore; the vectors check the rest of
the computation on both sides and the parsing it relies on.

`ssh.json`: `{format, description, keys, signatures, session_binds, auth}`;
every result is either the expected value or an `error` code (`ssh.md`):

| Field | Meaning |
|---|---|
| `keys` | `{name, spki, blob, fingerprint, authorized_key}`: a DER SubjectPublicKeyInfo, its SSH wire form, `SHA256:` fingerprint and `authorized_keys` line (comment `nutus`) |
| `signatures` | `{name, alg, flags, raw, key, message, ssh_signature}`: what the Keystore returns (DER ECDSA, raw Ed25519, raw PKCS#1 v1.5) in SSH form, which verifies over `message` with `key` |
| `session_binds` | `{name, bind, fingerprint}`: the host key's fingerprint when the host signature over the session identifier verifies |
| `auth` | `{name, data, key, flags, binds, result}`: an agent sign request checked against its key and the connection's bindings; `result` is `{user, destination, hops}` with fingerprints |

## Who checks the vectors

| Checker | Where |
|---|---|
| `crates/nutus-core/tests/vectors.rs` | Rust, both roles |
| `android/core` JVM tests | Kotlin through UniFFI (host library), phone role, plus the Rust runner |
| `android/core` instrumented tests and the debug app's spike screen | the same, on the phone (arm64-v8a) |
| `scripts/verify-vectors.py` | independent implementations: cbor2, cddl-rs, kyber-py, noiseprotocol, cryptography, Python's hmac/base64/urllib |
