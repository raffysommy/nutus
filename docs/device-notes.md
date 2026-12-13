# Device notes

Results of the Phase 0 device spike (`android/app`, SpikeActivity), which
probes the Keystore features the design relies on and runs the protocol
vectors through the Rust bindings on the phone.

How to run (debug build, phone connected over adb):

```sh
cd android
./gradlew :app:installDebug
adb logcat -c
adb shell am start -n dev.nutus.app/.spike.SpikeActivity
# wait for "spike.done=true" on screen, then:
adb logcat -d -s NutusSpike:I
./gradlew :core:connectedDebugAndroidTest   # vectors as instrumented tests
```

## Pixel 9 (reference phone)

Run 2026-12-13, spike v3 (v2 plus RSA import), debug build.

| | |
|---|---|
| Device | Google Pixel 9 (`tokay`) |
| Android | 17 (API 37), security patch 2026-12-05 |
| Build | `google/tokay/tokay:17/CP4A.261205.008.B2/16937301:user/release-keys` |
| `android.hardware.hardware_keystore` | version 500 (KeyMint 5) |
| `android.hardware.strongbox_keystore` | version 300 (KeyMint 3, Titan M2) |
| `android.software.keystore.app_attest_key` | present |
| `android.hardware.keystore.single_use_key` | absent |

### Results

| Probe | TEE | StrongBox |
|---|---|---|
| ECDSA P-256 generate, sign, verify | (not probed) | **ok**, level STRONGBOX |
| X25519 generate + key agreement with a software peer | **ok**, level TEE, secrets match | refused: `Unsupported StrongBox EC: x25519` |
| Ed25519 generate, sign, verify | **ok**, level TEE | refused: `Unsupported StrongBox EC: ed25519` |
| Ed25519 import (PKCS#8 via `KeyFactory("Ed25519")`), sign, verify | **ok**, level TEE | refused: KeyMint `INVALID_ARGUMENT` |
| RSA-2048 import, SHA256withRSA / SHA512withRSA / NONEwithRSA + DigestInfo | **ok**, level TEE, all three verify | **ok**, level STRONGBOX; SHA-256 and NONE+DigestInfo verify, SHA-512 refused (KeyMint `INVALID_ARGUMENT`) |
| RSA-3072 import, same three modes | **ok**, level TEE, all three verify | (not probed) |
| RSA-4096 import, same three modes | **ok**, level TEE, all three verify | (not probed) |
| HMAC-SHA1 import, RFC 6238 code at T=59 (`94287082`) | **ok**, level TEE, code matches | **ok**, code matches; KeyInfo unreadable (see note) |
| HMAC-SHA256 import, RFC 6238 code at T=59 (`46119246`) | **ok**, level TEE, code matches | **ok**, code matches; KeyInfo unreadable (see note) |
| HMAC-SHA512 import, RFC 6238 code at T=59 (`90693936`) | **ok**, level TEE, code matches | refused: KeyMint `UNSUPPORTED_DIGEST` |
| Protocol vectors through the UniFFI bindings (arm64-v8a) | **pass**: 36 CBOR + 4 handshake vectors, 82 Kotlin checks, Rust runner 40/40 | |

`:core:connectedDebugAndroidTest` (`VectorsDeviceTest`) also passes on this
device: 1 test, 0 failures.

Keystore key algorithm names as reported: X25519 private keys report `XDH`,
Ed25519 keys report the OID `1.3.101.112` (so `KeyFactory` lookups by
`key.algorithm` fail; use `"EC"` or `"Ed25519"`).

Note: for HMAC keys imported into StrongBox, `SecretKeyFactory.getKeySpec(...,
KeyInfo)` throws `ProviderException: Key size not available`, so the security
level could not be read, although import and MAC work.

### Consequences for the design

- **Phone static X25519 key:** Keystore-backed X25519 works (TEE), as the
  design prefers; generate with `KeyPairGenerator("EC", "AndroidKeyStore")` +
  `ECGenParameterSpec("x25519")` and `PURPOSE_AGREE_KEY`, agree with
  `KeyAgreement("XDH", "AndroidKeyStore")`. Not in StrongBox. Noise (snow)
  needs the DH operation through a custom resolver calling the Keystore, or
  the fallback of a key encrypted under a Keystore AES-256-GCM key: decide in
  Phase 1.
- **Ed25519 generation:** available, TEE only, labelled `tee`, never
  `strongbox` (as the design says).
- **Ed25519 import:** works in the TEE, so the "wrapped storage" fallback is
  not needed on this device; keep it for devices without support.
- **TOTP:** HMAC-SHA1/256/512 import into the TEE works and gives correct
  codes, matching the design (`totp` keys, `app-policy`, TEE). StrongBox
  additionally takes SHA1 and SHA256 but not SHA512; not needed.
- **RSA import:** 2048, 3072 and 4096-bit keys import into the TEE and sign
  with `SHA256withRSA`, `SHA512withRSA` (SSH `rsa-sha2-256/512`) and
  `NONEwithRSA` over a prefixed DigestInfo (the OpenPGP path), matching the
  design's `tee` label for imported RSA. StrongBox accepts RSA-2048 but only
  SHA-256 digests; SHA-512 there would need `NONEwithRSA` with a
  SHA-512 DigestInfo computed by the app. Not needed while RSA stays in the TEE.
- **StrongBox:** ECDSA P-256 only among the asymmetric algorithms probed,
  consistent with the design's defaults for `ssh-auth`, `git-ssh`, `openpgp`.

Spike corrections made during the run (v1 → v2): v1 generated X25519 with
`KeyPairGenerator("XDH")` and initialised the software peer with a parameter
spec Conscrypt rejects, and its security-level helper threw on the Ed25519
OID name, which masked successful Ed25519 generation and import. v2 fixes
these. v3 adds the RSA import probes (fixed openssl-generated test keys in
`RsaTestKeys.kt`). The results above are from v3.
