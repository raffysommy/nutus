<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Architecture

[Design overview](../DESIGN.md) · **Architecture** ·
[Secure channel](secure-channel.md) · [Keys and approvals](keys-and-approvals.md) ·
[Features](features.md) · [Threat model](threat-model.md) · [Roadmap](roadmap.md)

The laptop holds no secrets. Every client talks to one local daemon,
`nutus`, which keeps an authenticated, encrypted session with the paired
phone and forwards requests over whichever transport is up. The phone holds
the keys, applies the policy and asks its user.

## Components

```mermaid
flowchart LR
    subgraph laptop["Laptop"]
        direction TB
        ssh["ssh, git, rsync"]
        gitgpg["git (OpenPGP)"]
        ext["Browser extension"]
        browser["Browser / libfido2"]
        p11app["Firefox, cosign,<br/>OpenVPN, …"]
        agent["agent.sock"]
        gpgshim["nutus-gpg"]
        host["nutus-native-host"]
        uhid["Virtual security key<br/>(/dev/uhid)"]
        p11["libnutus_pkcs11.so"]
        api["api.sock"]
        daemon["nutus daemon"]
        ssh --> agent --> daemon
        gitgpg --> gpgshim --> api
        ext --> host --> api
        browser --> uhid --> daemon
        p11app --> p11 --> api
        api --> daemon
    end
    subgraph net["Internet (untrusted)"]
        ntfy[("ntfy server")]
        push["UnifiedPush distributor<br/>or wake relay + Firebase"]
    end
    subgraph phone["Android phone"]
        direction TB
        svc["Foreground service<br/>GATT server, push receiver"]
        core["Rust core<br/>(protocol, policy)"]
        appr["Approval screen<br/>BiometricPrompt"]
        ks[("Keystore")]
        log[("Audit log")]
        svc --> core
        svc --> appr
        svc --> ks
        svc --> log
    end
    daemon == "Bluetooth LE" ==> svc
    daemon -. "publish request" .-> ntfy
    daemon -. "wake" .-> push -.-> svc
    svc -. "poll, answer" .-> ntfy
```

| Component | Where | Language | Role |
| --- | --- | --- | --- |
| `nutus-core` | laptop and phone | Rust library | Protocol messages, deterministic CBOR, hybrid Noise + ML-KEM, approval policy, SSH / SSHSIG, OpenPGP, TOTP, CTAP2 and PKCS#11 rules; used on Android through UniFFI bindings (`nutus-ffi`) |
| `nutus` daemon | laptop | Rust (tokio) | ssh-agent socket, local API socket, virtual FIDO device, sessions, transport selection (Bluetooth first, then ntfy), walk-away lock |
| `nutus` CLI | laptop | Rust, same binary | `pair`, `status`, `keys`, `import`, `rotate`, `git setup`, `gpg …`, `pkcs11 …`, `fido on/off`, `walk-away …`, `setup-browser`, `unpair` |
| `nutus-gpg`, `nutus-ssh-keygen`, `nutus-native-host` | laptop | Rust, same binary chosen by `argv[0]` | Git's `gpg.program` shim; `ssh-keygen` wrapper pointed at the nutus agent; native messaging host for the extension |
| `libnutus_pkcs11.so` | laptop | Rust (`nutus-pkcs11`) | PKCS#11 module; the project's only `unsafe` code |
| Browser extension | laptop | TypeScript, Manifest V3 | Fills TOTP codes on allow-listed origins |
| Android app | phone | Kotlin + `nutus-core` | Foreground service, GATT server, push receiver, approval UI, Keystore operations, audit log |
| ntfy server | internet | third party or self-hosted | Untrusted mailbox for encrypted requests and responses |
| Wake relay | internet | TypeScript (Cloudflare Worker, `relay/`) | Google build only: turns a laptop's wake into an empty Firebase message; stores nothing |

One phone can pair with several laptops. A laptop pairs with one phone for
now; several phones per laptop (a backup phone) are on the
[roadmap](roadmap.md).

## The life of a request

An SSH login over Bluetooth, from `ssh` to the signature:

```mermaid
sequenceDiagram
    autonumber
    participant C as ssh
    participant D as nutus daemon
    participant P as Phone app
    participant U as User
    participant K as Keystore
    C->>D: session-bind (host key, session id, host signature)
    D->>D: verify the host signature
    C->>D: sign request (key, data)
    D->>P: SignRequest over the Noise session
    P->>P: check purpose, verify the binding again,<br/>apply the policy
    alt policy asks
        P->>U: approval screen: laptop, key,<br/>verified host fingerprint
        U->>P: fingerprint or screen lock
    end
    P->>K: sign
    K-->>P: signature
    P->>P: audit log entry, notification
    P-->>D: SignResponse
    D-->>C: signature
```

Every feature follows the same pattern: a local client speaks its own
standard protocol to the daemon, the daemon turns it into one protocol
message, and the phone checks, decides and answers. The other flows are in
[Features](features.md).

## Laptop

- **Daemon.** One process per user (systemd user unit on Linux, launchd
  agent on macOS). It finds the phone by its Bluetooth advertisement,
  keeps the session up with pings and rekeys, and falls back to ntfy when
  no Bluetooth session comes up within 2 s.
- **Sockets.** `agent.sock` (ssh-agent protocol) and `api.sock` (one JSON
  object per line, [`protocol/local-api.md`](../../protocol/local-api.md))
  live in a 0700 directory under `$XDG_RUNTIME_DIR/nutus/` on Linux and
  `~/Library/Application Support/nutus/` on macOS.
- **State.** The laptop's identity and each pairing's secrets are in the OS
  keyring (Secret Service on Linux, Keychain on macOS), or in 0600 files
  when there is none. Public data (pairings, cached public keys, OpenPGP
  certificates, PKCS#11 token objects, settings) are plain files in the
  config directory. Nothing stored on the laptop can sign.
- **Cached keys.** Public keys from the last `Keys` message are cached, so
  `ssh-add -L`, `git` and the PKCS#11 token work while the phone is away;
  only signing needs the phone.

## Phone

- **Foreground service** of type `connectedDevice`: GATT server and
  advertiser, push receiver, the request dispatcher. It restarts on boot
  and runs with the screen off.
- **Threads on the phone.** One thread runs the Bluetooth side (frames,
  sessions, pings, advertising) and nothing on it may block, because the
  laptop drops a link that does not answer within seconds. Signature
  requests have a thread of their own and are decided and signed one at a
  time, so the rate limit counts every earlier signature; one whose link is
  gone when its turn comes is dropped. Reading the ntfy `req` topics and
  publishing answers run on further threads, and wakes that pile up are
  merged into one read (`PhoneWork` in `android/core`).
- **Rules in Rust.** Request parsing, the approval policy and the checks for
  each purpose (SSH bindings, SSHSIG namespaces, OpenPGP digests, CTAP2,
  PKCS#11) come from `nutus-core`, so the laptop and the phone agree by
  construction and the test vectors cover both.
- **Responders** in Kotlin (`android/core`) orchestrate each kind of
  request: they ask the policy, show the approval screen when needed and
  use the Keystore.
- **Keystore** holds every private key and TOTP secret. The **vault**
  (files sealed with a non-exportable Keystore AES-256-GCM key, excluded
  from backups) holds the rest: the ML-KEM seed, the advertising key, each
  pairing's key, and key metadata such as labels, TOTP accounts and passkey
  site and account names.
- **Approval screen**: a full-screen notification, then `BiometricPrompt`.
  Fields the phone verified are shown apart from fields the laptop
  reported.
- **Audit log**: one entry per approval or refusal, shown on the Home tab
  and exportable as JSON.

## Repository layout

```
protocol/            CDDL schema, Noise and ML-KEM parameters, test vectors (source of truth)
crates/nutus-core/   protocol, CBOR, hybrid Noise + ML-KEM, policy, SSH, OpenPGP, TOTP, CTAP2, PKCS#11 rules
crates/nutus/        laptop binary: daemon, CLI, agent, gpg shim, native host, transports, virtual FIDO key
crates/nutus-ffi/    UniFFI bindings of nutus-core for Android
crates/nutus-pkcs11/ PKCS#11 module (libnutus_pkcs11.so); the only unsafe code
android/             Gradle project: core (bindings, responders) and app (service, UI, Keystore)
extension/           MV3 browser extension
relay/               wake relay for the Google build (Cloudflare Worker)
packaging/           systemd, launchd, Linux packages, F-Droid metadata
scripts/             packaging, reproducible builds, independent vector check
docs/                this design, user guide, setup guides, device notes
```

## Stack

| Area | Choice |
| --- | --- |
| Laptop and core | Rust (stable, 2024 edition), `tokio` |
| Noise | `snow`, with its PSK modifiers carrying the ML-KEM shared secret |
| ML-KEM | `libcrux-ml-kem` (formally verified) |
| CBOR | `ciborium`, with deterministic encoding checked on decode |
| Bluetooth on the laptop | `btleplug` (BlueZ on Linux, CoreBluetooth on macOS) |
| SSH | `ssh-key`; the agent protocol subset is implemented in the daemon |
| OpenPGP | `nutus-core::openpgp` on the RustCrypto crates already in use (no Sequoia, whose pure-Rust backend needs experimental flags) |
| Android bridge | UniFFI Kotlin bindings, built with `cargo-ndk` for arm64-v8a |
| Android app | Kotlin, Jetpack Compose, minSdk 31; ZXing for QR codes; UnifiedPush connector |
| Extension | TypeScript, Manifest V3, one build for Chromium and Firefox |
| Wake relay | Cloudflare Worker (TypeScript), free plan |

Every dependency is pinned to an exact version and lock files are
committed.

## Build flavors

The app comes in two flavors with the same application id and signing key,
so a user can switch without losing keys:

- **`foss`** (F-Droid, `nutus.apk`): no Google code. Away from Bluetooth,
  a UnifiedPush distributor such as the ntfy app wakes the phone.
- **`gms`** (`nutus-gms.apk`): adds Firebase Cloud Messaging for the wake,
  so nothing else needs installing. The Firebase library is a `gms`-only
  dependency, linked under a GPL exception (`COPYING.gms`).

## Testing

- **Protocol vectors.** Fixed keys, nonces and KEM randomness produce known
  CBOR and Noise bytes (`protocol/vectors/`). The Rust core checks them
  natively and through its Android bindings on a device;
  `scripts/verify-vectors.py` checks them again with independent Python
  libraries, `cddl` and GnuPG. Test hooks live behind the `test-vectors`
  feature and Android debug builds only.
- **Loopback integration.** The daemon against an in-process fake phone over
  a loopback transport: agent, SSHSIG, OpenPGP, TOTP, import, ntfy.
- **JVM and device tests** on the phone side: responders, policy, key
  generation per purpose and level, refusal across purposes, import per key
  type.
- **Real tools.** `ssh`, `ssh-keygen -Y`, `git verify-commit`, `gpg
  --verify`, Firefox and cosign through the PKCS#11 module, Chrome on
  webauthn.io, `ssh-keygen -t ecdsa-sk`.
- **Reproducible builds.** CI builds the laptop binary and the unsigned APK
  twice and compares hashes, when the build setup changes and every week
  ([reproducible builds](../reproducible-builds.md)).
