# nutus: working rules

nutus is an Android app plus a laptop daemon that keeps SSH keys, Git
signing keys, TOTP secrets, passkeys and certificate keys in the phone's
Keystore. The design is `docs/DESIGN.md` (overview) and `docs/design/`
(architecture, secure channel, keys and approvals, features, threat model,
roadmap); read the relevant part before changing anything, and update it
with the change.

## Scope

- `docs/design/roadmap.md` lists what is not built. Implement a roadmap
  item only when asked, but avoid choices that would block any of them.
  Keep `Transport` (`TransportKind` is non-exhaustive), key purposes,
  algorithms, protection labels and message types open: open text enums,
  message type numbers 64–127 reserved for roadmap messages, new frame
  types for new suites.
- Implement one item at a time. Stop when it meets its acceptance criteria
  ("Done when") and report each criterion as met or not met. Do not start
  the next one until the previous one is accepted.

## Protocol

- `protocol/` is the source of truth: `nutus.cddl`, `noise.md`,
  `vectors/*.json`. Code follows it.
- Add or update test vectors before changing any message, frame or
  handshake (see `protocol/README.md`). Never edit vector JSON by hand:
  change the inputs in `crates/nutus-core/src/vectors.rs` and regenerate.
- A changed byte in an existing vector is a wire-format change; call it out.
- Deterministic CBOR only; decoders ignore unknown keys and reject unknown
  types and non-canonical encodings.

## Security properties (preserve in every change)

- One purpose per key, fixed at creation and checked on the phone. The
  SSHSIG namespace is checked on the phone.
- Private keys and TOTP secrets never leave the Keystore, except imported
  material in transit over a Noise BLE session and wrapped Ed25519 keys
  briefly in app memory.
- Every request is fresh: Noise nonces over BLE; request id + timestamp
  window + seen-id cache over ntfy.
- Fields reported by the laptop are shown as reported; only cryptographically
  verified fields are shown as verified.
- Security rests on Noise with pinned keys; BLE bonding and TLS are defence
  in depth only.
- Test hooks (fixed ephemerals, fixed KEM randomness) stay behind the
  `test-vectors` cargo feature and Android debug builds; never in release.
- Zeroize secrets in Rust (`zeroize`); redact them in `Debug`.

## Licence and dependencies

- GPL-3.0-or-later. Every source file starts with
  `SPDX-License-Identifier: GPL-3.0-or-later`.
- No Google Play Services and no proprietary SDKs or blobs (F-Droid).
  ZXing for QR, UnifiedPush for push.
- Pin versions exactly (`=x.y.z` in Cargo, version catalog in Gradle,
  exact versions in npm); commit lock files.

## Layout

```
protocol/            schema, Noise parameters, vectors
crates/nutus-core/   protocol, CBOR, hybrid Noise + ML-KEM (shared with Android)
crates/nutus/        laptop binary (daemon, CLI, gpg shim, native host), transports
crates/nutus-ffi/    UniFFI bindings for Android
crates/nutus-pkcs11/ PKCS#11 module (libnutus_pkcs11.so); the only unsafe code
android/             Gradle project: core (bindings) and app
extension/           MV3 browser extension
scripts/             verify-vectors.py (independent vector check)
docs/                design, device notes
```

## Commands

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo run -p nutus-core --features test-vectors --example gen_vectors [-- --check]
python3 scripts/verify-vectors.py      # needs scripts/requirements-vectors.txt and the cddl CLI
cd android && ./gradlew :core:testDebugUnitTest :app:assembleDebug :app:lintFossDebug :app:lintGmsDebug
cd android && ./gradlew :core:connectedDebugAndroidTest   # on a device
cd extension && npm ci && npm run typecheck && npm run build
```

Android needs JDK 17+ (`JAVA_HOME`), the SDK in `ANDROID_HOME`, NDK
30.0.16248370, `cargo-ndk` and the `aarch64-linux-android` Rust target.
