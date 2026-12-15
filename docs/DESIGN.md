# Nutus: design doc for a phone authenticator (SSH, Git signing, TOTP)

Dec 13, 2026 · @Raffaele

## Overview

**Nutus** (*Nearby, User-Trusted Unlock and Signing; Latin for "nod", the consent given without a word*) is an Android app plus a laptop daemon. The app holds SSH keys, Git signing keys and TOTP secrets in the hardware-backed Keystore; the daemon forwards every signing or code request to the phone, over Bluetooth LE when the phone is near and over an untrusted ntfy relay when it is not. It is a successor in spirit to Krypton (krypt.co), with no vendor backend. The laptop side and a shared protocol core are written in Rust; the phone app is Kotlin on top of the same Rust core. Commands: `nutus` (CLI and daemon).

Target platforms: Android 12+ (API 31) on the phone; Linux and macOS on the laptop. Windows laptops follow in Phase 9; iOS is future work. Reference phone for development: Pixel 9. Licence: GPL-3.0-or-later.

### Goals

1. **SSH keys on the phone.** Private keys are generated or imported into the Android Keystore (StrongBox when available) and never leave it. The laptop runs an `ssh-agent` that forwards sign requests.
2. **Approval with policy.** Each operation is approved on the phone according to rules: biometric per use, a time window, or automatic over BLE, depending on operation and transport.
3. **Two transports.** BLE is primary and needs no infrastructure. ntfy is the internet fallback; the relay is untrusted and sees only ciphertext.
4. **Import of existing SSH keys** (ECDSA, RSA, Ed25519) as a migration path, with a rotation helper.
5. **Git signing, both ways.** SSH signatures (`gpg.format=ssh`) through the agent, and OpenPGP signatures through a `gpg.program` shim, both showing as Verified on GitHub.
6. **TOTP autofill.** The phone computes TOTP codes; a browser extension fills them on allow-listed origins only, via native messaging and BLE. Typical use: any login that accepts codes from a third-party authenticator app, such as Microsoft Entra ID.
7. **Zero trust toward infrastructure, verifiable trust toward code.** End-to-end encryption with keys pinned at pairing; open source, reproducible builds, F-Droid distribution.
8. **Post-quantum confidentiality, crypto-agile signatures.** Every channel uses a hybrid X25519 + ML-KEM-768 handshake. Signatures stay classical until SSH, GitHub and the Android Keystore support post-quantum ones, and every key carries an algorithm id so they can be added later.

9) **FIDO2/WebAuthn (Phase 10).** The phone acts as a security key and passkey holder for websites, through a virtual authenticator on the laptop, with self attestation only.

### Non-goals

- **Passing enterprise FIDO2 attestation** (for example Entra ID with attestation enforced). A software authenticator cannot produce a vendor attestation and must not try to imitate one.
- Cloud backup or sync of keys and multi-user or enterprise management.

## Architecture

The laptop holds no secrets: every client talks to one local daemon, `nutus`, which holds an authenticated, encrypted session with each paired phone and forwards requests over whichever transport is up.

&#91;embedded content: architecture · laptop, phone and the two transports\]

The solid line is the BLE session used whenever the phone is in range; the dashed path through the ntfy relay carries the same encrypted messages when it is not.

| Component | Where | Language | Role |
| --- | --- | --- | --- |
| `nutus-core` | laptop and phone | Rust library | Protocol, hybrid Noise + ML-KEM, CBOR, policy engine, SSHSIG and OpenPGP parsing; used on Android through UniFFI bindings |
| `nutus` daemon | laptop | Rust (tokio) | ssh-agent socket, local API socket, sessions, transport selection (BLE, then ntfy) |
| `nutus` CLI | laptop | Rust, same binary | `pair`, `keys`, `import`, `rotate`, `git setup`, `gpg init`, `status`, `unpair` |
| `nutus-gpg` | laptop | Rust, same binary via argv\[0\] | `gpg.program` shim: builds OpenPGP signatures, passes verification through to system `gpg` |
| `nutus-native-host` | laptop | Rust, same binary via argv\[0\] | Native messaging host for the browser extension; relays to the daemon |
| Browser extension | laptop | TypeScript, Manifest V3 | Detects OTP fields on allow-listed origins and fills the code |
| Android app | phone | Kotlin + `nutus-core` | Foreground service (BLE GATT server), UnifiedPush receiver, approval UI, Keystore operations, audit log; protocol and policy come from the Rust core |
| ntfy server | internet | third party or self-hosted | Untrusted mailbox for encrypted requests and responses |

One phone can pair with several laptops. A laptop pairs with one phone in the first release; several phones per laptop (for example a backup phone) come in a later release.

## Pairing and secure channel

All security rests on Noise with static keys pinned at pairing; BLE link-layer security and TLS to the relay are defence in depth only, never relied on.

### Identities

- **Phone:** a static X25519 key pair. Use a Keystore-backed X25519 key where the device supports it; otherwise store it encrypted under a Keystore AES-256-GCM key.
- **Laptop:** a static X25519 key pair stored in the OS keychain (macOS Keychain, libsecret on Linux), falling back to a `0600` file.

### Pairing (once per laptop)

1. `nutus pair` shows a QR code containing: protocol version, laptop static public key, a 32-byte pairing secret, laptop display name, ntfy server URL.
2. The phone scans it and connects over BLE (ntfy allowed as a fallback for pairing).
3. They run `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`, phone as initiator, with the pairing secret as PSK. Knowing the PSK proves the phone scanned this QR; the laptop learns the phone's static key.
4. Both sides store the peer's static key and a pairing ID. The laptop shows the phone name, the phone shows the laptop name, and the user confirms on both.
5. The ntfy response topic and the BLE advertising key are derived from the pairing (see Transports).

Unpairing is possible from either side and deletes the peer's key and derived material.

### Sessions

- **BLE (connection-oriented):** `Noise_KK_25519_ChaChaPoly_BLAKE2s` handshake on every connection, then Noise transport messages. Noise nonces give ordering and replay protection. Rekey every 2^16 messages or 1 hour.
- **ntfy (store-and-forward):** each request and each response is a standalone one-way `Noise_K` message, since a round-trip handshake over a mailbox is slow and fragile. Replay protection: a 16-byte random `request_id`, a timestamp checked within ±120 s, and a cache of seen IDs for that window.

### Post-quantum

Every handshake is hybrid, X25519 plus ML-KEM-768 (FIPS 203), so recorded traffic, including imported private keys, stays confidential unless both are broken.

- **Static KEM keys:** each side also holds an ML-KEM-768 key pair. The Keystore has no ML-KEM support, so the phone keeps its private key encrypted under a Keystore AES-256-GCM key; the laptop keeps it beside its X25519 key.
- **Pairing:** the QR code carries the SHA-256 of the laptop's ML-KEM public key, since the 1,184-byte key would make the QR code hard to scan. The laptop sends the full key in its first message and the phone checks the hash; the phone sends its own ML-KEM public key inside the encrypted handshake payload. The pairing PSK becomes HKDF(pairing secret, ML-KEM shared secret), where the laptop encapsulates to the phone's ML-KEM key from message 1 and sends the ciphertext ahead of message 2 (exact layout in `protocol/noise.md`).
- **BLE sessions:** `Noise_KKpsk2_25519_ChaChaPoly_BLAKE2s`. The initiator encapsulates to the responder's static ML-KEM key and sends the 1,088-byte ciphertext in the payload of message 1; both sides use the shared secret as the PSK mixed in at the end of message 2.
- **ntfy messages:** `Noise_Kpsk0`, with a fresh encapsulation per message whose ciphertext precedes the Noise message. Requests still fit under 4 KB.
- **Authentication stays classical** (static X25519). Impersonation would need a quantum computer at handshake time, not afterwards.
- **Signatures stay classical for now.** SSH user authentication, GitHub and the Android Keystore do not offer post-quantum signatures yet. Forging a classical signature needs a quantum computer at signing time, so there is no harvest-now risk. Keys and messages carry an algorithm id, so ML-DSA (FIPS 204) and composite OpenPGP keys can be added without a protocol change.
- **SSH sessions themselves:** recent OpenSSH versions negotiate the hybrid `mlkem768x25519-sha256` key exchange by default; keeping servers updated protects the session traffic too.
- **Library:** `libcrux-ml-kem` (formally verified), with RustCrypto `ml-kem` as an alternative.

### Messages

CBOR-encoded envelope `{v, type, id, ts, body}`, defined once in the shared Rust core and used on both sides.

| Type | Direction | Body |
| --- | --- | --- |
| `Hello` / `HelloAck` | both | versions, device names, capabilities |
| `ListKeys` / `Keys` | laptop → phone / back | public keys with id, type, purpose, protection level, origin |
| `SignRequest` | laptop → phone | key id, purpose, payload (`ssh` data, `sshsig` blob or `openpgp` digest), signature flags, context |
| `SignResponse` | phone → laptop | signature, or `denied` / `timeout` / `error` with reason |
| `TotpRequest` / `TotpResponse` | laptop → phone / back | account id, origin / code, remaining validity |
| `ImportKey` / `ImportResult` | laptop → phone / back | private key material, intended purpose / key id, protection level achieved |
| `RotateKey` / `RotateResult` | laptop → phone / back | key to replace, optional algorithm and label / the new key, hosts the old key was used for |
| `Ping` / `Pong` | both | liveness |

Context fields sent by the laptop are claims of a possibly compromised machine. The phone displays them as "reported by laptop" unless it has verified them cryptographically (see SSH agent).

## Transports

Both transports implement one interface, so the protocol above is identical on each; `nutus` tries BLE first and falls back to ntfy when no BLE session comes up within 2 s.

```rust
#[non_exhaustive]
pub enum TransportKind { Ble, Ntfy, Loopback }

#[async_trait]
pub trait Transport: Send + Sync {
    fn kind(&self) -> TransportKind;
    fn available(&self) -> bool;
    async fn send(&self, frame: Bytes) -> Result<(), TransportError>;
    async fn recv(&self) -> Result<Received, TransportError>; // Received { frame, via: TransportKind }
}
```

Cancellation is by dropping the future and deadlines come from `tokio::time::timeout`.

A loopback implementation exists for tests. Every request carries the transport it arrived on, because approval policy depends on it.

### BLE (primary)

- **Roles:** the phone is the GATT peripheral, the laptop the central. Rationale: Android restricts background scanning, but a foreground service can advertise and serve GATT reliably; Linux (BlueZ) and macOS (CoreBluetooth) both work well as centrals.
- **Advertising:** a fixed 128-bit service UUID for the app plus 8 bytes of service data = HMAC(pairing key, 15-minute time bucket), truncated. Only a paired laptop recognises its phone, and a passive observer cannot track the phone across buckets, though it can see that the app is in use.
- **GATT:** one service with an `rx` characteristic (write without response, laptop → phone) and a `tx` characteristic (notify, phone → laptop). Request MTU 517.
- **Framing:** each Noise message is split into fragments with a 1-byte flags field (first, last) and a 2-byte sequence number; reassembly limit 64 KB.
- **OS bonding:** required, with LE Secure Connections and numeric comparison at pairing time. It adds link-layer encryption and lets the phone accept GATT connections only from bonded laptops; security still does not depend on it.
- **Android lifecycle:** a foreground service of type `connectedDevice` with a persistent notification on its own `status` channel (minimum importance, which Android raises to low for a foreground service). The app offers to turn that channel off: the service runs on regardless, and Android 13+ lists it in the task manager instead. Permissions: `BLUETOOTH_ADVERTISE`, `BLUETOOTH_CONNECT`, `POST_NOTIFICATIONS`, `FOREGROUND_SERVICE_CONNECTED_DEVICE`. Restart on boot (`RECEIVE_BOOT_COMPLETED`). Ask the user to exempt the app from battery optimisation.
- **Advertising interval (battery):** about 100 ms while pairing; 1 s while every paired laptop is connected or when no laptop has been connected for 10 minutes; 250 ms otherwise. The choice is made at connection changes and at each 15-minute tag rotation, so it costs no extra wakeups. Advertising never stops while a laptop is paired: the laptop's Bluetooth stack can keep a link up after its daemon exits, and the daemon finds the phone again only by its advertisement.
- **Connection parameters (battery):** the laptop, as central, picks a short interval with no peripheral latency (45 ms, latency 0 with BlueZ), so the phone's radio wakes about 22 times a second on an idle link. Android lets only a GATT client request other parameters, so the phone opens a client on the existing link just for that: *balanced* while idle (45 ms with peripheral latency 5 on the Pixel 9, about 4 wakeups a second; an idle ping takes ~240 ms instead of ~100 ms) and *high* while requests flow and for 10 s after the last one. Pings do not count as requests. *Low power* (100 ms and more) is not used: Linux refuses peripheral requests above `MaxConnectionInterval` (70 ms by default), and Android does not tell the app about the refusal.
- **Laptop:** reconnect with backoff (1 s up to 30 s), keep the session open while connected, and send `Ping` every 30 s.

### ntfy (fallback over the internet)

- **Server:** configurable, default `https://ntfy.sh`; a self-hosted ntfy (one Go binary) is recommended to keep metadata away from third parties.
- **Requests:** published to the pairing's `req` topic, followed by a content-free *wake* to the phone's push address: the UnifiedPush endpoint the distributor (such as the ntfy app) chose, which the phone reports to the laptop in `HelloAck` in every BLE session. The laptop accepts only `https` endpoints. On a wake, the phone reads the `req` topic and answers (`protocol/ntfy.md`).
- **Topics:** two per pairing on the server from the pairing QR, `req` and `resp`, named base32(HMAC(pairing key, "nutus/1/ntfy-req" or "nutus/1/ntfy-resp")) cut to 32 characters. Names are not secret; security comes from the Noise layer.
- **Laptop:** publishes requests to `req`, wakes the phone, and subscribes to `resp` through the JSON stream endpoint. Key listings use the cached keys while the phone is away, so they cost no push message.
- **Phone:** registers as a UnifiedPush client, one registration per paired laptop, so it is woken without its own always-on connection. On a wake it polls `req` (`poll=1`) and publishes responses with HTTP POST. The service runs with Bluetooth off, and pushes that arrive before it runs are queued for it.
- **Firebase (gms build):** the `gms` flavor also reports a `push-address` of kind `fcm` in `HelloAck` (its FCM token and the relay of its build). The laptop prefers it: `POST <relay>/wake` with the token; the relay (`relay/`, a Cloudflare Worker holding the service-account key as a secret, storing nothing, rate-limited per token and per IP) sends an empty high-priority data message. One token per app, so a Firebase wake makes the phone read the `req` topic of every paired laptop. The `foss` flavor has no Google code; the Firebase dependency is `gmsImplementation` only, and its config is read from `google-services.json` without Google's Gradle plugin. Licence: `COPYING.gms`.
- **Setup and self-hosting:** `docs/ntfy.md`.
- **Size:** the wake carries no data, so the push message limit (4 KB) does not apply. Published frames go up to 48 KiB (64 KiB of base64); bodies over the server's message limit become attachments, read only from the same server.
- **Timeouts:** a request expires after 60 s over ntfy and 30 s over BLE; the phone refuses expired requests.
- **Disabled over ntfy:** TOTP, key import and rotation. They rely on proximity; the daemon never sends them over ntfy, and the phone refuses them there. TOTP accounts are also left out of key lists sent over ntfy, and the laptop refuses TOTP requests without a BLE session rather than send them.

## Android app

Every key has exactly one purpose and one protection level, both fixed at creation, and the phone refuses any request whose purpose does not match the key.

### Key purposes

Purpose separation is a security requirement, not a convenience. An OpenPGP request is a bare digest: if the same key also did SSH authentication, a compromised laptop could submit the hash of an SSH session as an "OpenPGP digest" and log in somewhere.

| Purpose | Default algorithm | Signs |
| --- | --- | --- |
| `ssh-auth` | ECDSA P-256 (StrongBox) | SSH agent sign requests, not SSHSIG blobs |
| `git-ssh` | ECDSA P-256 (StrongBox) | Only SSHSIG blobs with namespace `git` |
| `openpgp` | ECDSA P-256 (StrongBox) | Only OpenPGP digests |
| `totp` | HMAC-SHA1/256/512 per `otpauth` URI | TOTP counters |
| `fido` | ECDSA P-256 (StrongBox), one key per credential | Only CTAP2 authenticator data + client data hash for its own relying party |
| `approve` | ECDSA P-256 (StrongBox) | Only approval receipts built by the phone (command, context, decision, time) |
| `pkcs11` | ECDSA P-256 (StrongBox) or imported RSA | PKCS#11 `C_Sign` requests |

Ed25519 is offered for generation where the device's Keystore supports it, never in StrongBox. RSA is accepted only for imported keys.

### Protection levels

The protection level decides who enforces the approval: the Keystore hardware, or the app.

| Level | Keystore setting | Approval | Suited to |
| --- | --- | --- | --- |
| `per-use` | `setUserAuthenticationParameters(0, BIOMETRIC_STRONG or DEVICE_CREDENTIAL)` | Biometric on every operation, enforced in hardware | High-value `ssh-auth` keys |
| `window` | `setUserAuthenticationParameters(3600, BIOMETRIC_STRONG or DEVICE_CREDENTIAL)` | Usable for 1 hour after the phone was last unlocked or authenticated, enforced in hardware; the app adds prompts by policy | `ssh-auth` (default) |
| `app-policy` | no user authentication on the key | Enforced by the app's policy engine; allows automatic approval and trust-always rules | `git-ssh`, `openpgp`, `totp`, and `ssh-auth` keys used for trust-always hosts |

At generation the app stores the Android key attestation chain and can export it, so an administrator can check that a key is hardware-backed, non-exportable and was generated (not imported) on the device.

### Approval policy

Inputs: purpose, transport, paired laptop, key, verified destination host (SSH), SSHSIG namespace, origin (TOTP). Defaults, all configurable per laptop:

| Operation | Over BLE (phone near) | Over ntfy (phone away) |
| --- | --- | --- |
| SSH auth, known host | Automatic if the phone was unlocked in the last hour; otherwise biometric | Biometric, then a 5-minute window for that host |
| SSH auth, new host or forwarded agent | Biometric + host key fingerprint shown | Biometric + explicit confirmation of the fingerprint |
| SSH auth, host marked trust always | Automatic | Automatic |
| Git SSH signature (namespace `git`) | Automatic if the phone was unlocked in the last hour; otherwise one approval opens a 10-minute window | Biometric, then a 10-minute window |
| OpenPGP signature | Same as Git SSH signature | Same as Git SSH signature |
| TOTP for an allow-listed origin | Automatic if the phone was unlocked in the last hour | Refused |
| Key import | Biometric | Refused |

"Unlocked in the last hour" means the phone recorded a screen unlock (`ACTION_USER_PRESENT`) or a biometric in the past 60 minutes. For `window` keys the Keystore enforces the same hour in hardware; for `app-policy` keys the app enforces it.

**Trust always** is a rule for one key and one verified host key fingerprint, set from the approval screen or in the app, and valid over BLE and ntfy. It needs an `app-policy` key, since hardware-enforced keys always require a recent unlock; use a dedicated key, so that a compromised laptop can silently reach only the trusted hosts. The rule matches only requests whose `session-bind` host signature verifies, never by hostname and never without a binding. Rate limits, silent notifications and the audit log still apply, and one tap revokes it.

Safety rails on top of the rules:

- **Rate limits:** at most 6 TOTP codes per hour and 200 signatures per 10-minute window; anything above asks for biometric.
- **Visibility:** every automatic approval posts a silent notification ("Git signature for laptop-x") and an entry in a local audit log. The Home tab shows the latest entries in words; **Export log** saves the whole log as one JSON array through the system file picker.
- **Prompt:** approval requests use a high-priority notification with a full-screen intent, then `BiometricPrompt`. The screen shows the laptop, the operation, the key, and verified fields separately from fields reported by the laptop.
- **Kill switch:** one tap in the app ("Always ask me") or the persistent notification pauses all automatic approvals. Resuming them from the notification requires an unlocked phone.

## SSH agent

`nutus` speaks the standard ssh-agent protocol, so OpenSSH, git, rsync and any other agent client work unchanged; the phone sees the destination host whenever the client sends `session-bind@openssh.com` (OpenSSH 8.9 and later).

- **Socket:** `$XDG_RUNTIME_DIR/nutus/agent.sock` on Linux, `~/Library/Application Support/nutus/agent.sock` on macOS. The user sets `SSH_AUTH_SOCK` or `IdentityAgent` in `~/.ssh/config`; `nutus status` prints the line to add.
- **Implementation:** the agent protocol subset is implemented directly (`crates/nutus/src/ssh_agent.rs`), with `ssh-key` 0.7 for keys and signatures; `ssh-agent-lib` 0.6 would pull a second, older RustCrypto stack (`ssh-key` 0.6, `rsa` 0.9). `List` and `Sign` are handled, plus the `session-bind@openssh.com` extension; `Add`, `Remove`, `Lock` and `Unlock` return failure. The rules both sides check are in `protocol/ssh.md`.
- **Listing keys:** public keys of purpose `ssh-auth` are cached from the last `Keys` message, so `List` works while the phone is away; a cached key whose phone is unreachable fails at `Sign` time with a clear log line.
- **Signing:** `Sign` builds a `SignRequest` with the data, the flags (`rsa-sha2-256` or `rsa-sha2-512`; SHA-1 `ssh-rsa` is refused) and the binding state of that agent connection, then waits for the response or the timeout and returns `SSH_AGENT_FAILURE` on denial.
- **Session binding:** each client connection to the socket keeps the list of `session-bind` messages received: host key, session identifier, host signature, forwarding flag. `nutus` verifies the host signature over the session identifier, and the phone verifies it again, then shows the host key fingerprint and, for forwarded agents, the chain of hops as **verified**. Requests on a connection with no binding are shown as "destination unknown".
- **Known hosts:** the phone keeps its own list of host key fingerprints approved per key, which drives the "known host" versus "new host" rule.
- **SSHSIG requests:** if the data to sign starts with the `SSHSIG` magic, the request is routed to a `git-ssh` key for namespace `git` and refused for any other namespace unless the user enables it.
- **Upstream agent (optional):** `nutus` can proxy `List` and `Sign` for keys it does not own to another agent socket, so existing keys keep working during migration.

Supported key types: `ecdsa-sha2-nistp256`, `ecdsa-sha2-nistp384`, `ecdsa-sha2-nistp521`, `ssh-ed25519`, `rsa-sha2-256` and `rsa-sha2-512`.

## Importing existing SSH keys

Import is a migration path: existing keys keep working from day one, and the app then nudges toward rotating them into keys generated in hardware.

### Flow

1. `nutus import ~/.ssh/id_ed25519 [--purpose ssh-auth|git-ssh]` parses the key on the laptop: OpenSSH `openssh-key-v1` (with bcrypt-pbkdf passphrase), PEM PKCS#1, PKCS#8 and SEC1. The passphrase is asked on the terminal.
2. `nutus` sends `ImportKey` over an established **BLE** session only; import over ntfy is refused. No clipboard, no files, no QR for key material.
3. The phone checks the PKCS#8 (`protocol/vectors/import.json`), asks for biometric, imports the key and replies with the key id and the protection level it achieved. The Keystore stores each imported key with a certificate; the phone makes a minimal self-signed one with the key itself. Ed25519 goes to the Keystore in the RFC 8410 v1 form, which Android's BoringSSL requires.
4. `nutus` zeroes its copy and offers to delete the file, warning that deletion on SSDs is not reliable and the old copy must be treated as possibly recoverable.

### Storage by key type

| Key type | Storage on the phone | Protection label |
| --- | --- | --- |
| ECDSA P-256 | Keystore import via `KeyProtection`, StrongBox when available | `strongbox` or `tee` |
| ECDSA P-384, P-521 | Keystore import, TEE | `tee` |
| RSA 2048 to 4096 | Keystore import, TEE | `tee` |
| Ed25519 | Keystore import where supported; otherwise wrapped (below) | `tee` or `software` |

**Wrapped storage** (Ed25519 on devices without import support): the private key is encrypted with an AES-256-GCM key in the Keystore that has the same protection level as the key would have. At signing time the app decrypts it, signs in process memory and overwrites the buffer. The key is unusable without the approval, but it does exist in app memory for a moment, so the app shows it as `software`, never as hardware-backed.

### Metadata and rotation

- Every key records `origin` (`generated` or `imported`) and its protection label; `nutus keys` and the app show both. Android key attestation also reports imported keys as imported.
- The app counts, per imported key, the host fingerprints it has been used for.
- `nutus rotate <key>` sends `RotateKey` over BLE only; after a biometric the phone generates a new hardware key (ECDSA P-256 in StrongBox when available, or Ed25519 on request) with the same purpose and protection, and marks the old key as retiring until the user deletes it. `nutus` prints the `authorized_keys` line to add and the hosts the old key was used for. `nutus keys` lists every key with its origin, protection and storage.

## Git signing

Both signature formats are supported with separate keys: SSH signatures come almost free through the agent, and OpenPGP needs a small `gpg.program` shim.

### SSH signatures

`nutus git setup` writes this configuration and an `allowed_signers` file for local verification:

```
git config --global gpg.format ssh
git config --global user.signingkey "key::ecdsa-sha2-nistp256 AAAA…"
git config --global gpg.ssh.allowedSignersFile ~/.config/nutus/allowed_signers
git config --global gpg.ssh.program ~/.local/share/nutus/nutus-ssh-keygen
git config --global commit.gpgsign true
git config --global tag.gpgsign true
```

`nutus-ssh-keygen` is a link to the `nutus` binary that runs `ssh-keygen` with `SSH_AUTH_SOCK` set to the nutus agent, so signing works whichever agent the shell uses for SSH. `--local` writes the settings for the current repository only; `--dry-run` prints them. The agent lists `git-ssh` keys too, because `ssh-keygen -Y sign` checks that the agent holds the key.

Git runs `ssh-keygen -Y sign`, which asks the agent to sign an SSHSIG blob: magic, namespace `git`, hash algorithm, hash of the commit. The phone parses the blob and checks the namespace itself.

The namespace is what makes automatic approval safe: a signature over an SSHSIG blob with namespace `git` cannot serve as an SSH authentication signature, so auto-approving Git signatures over BLE does not open SSH access. On GitHub the same public key is added a second time, as a **Signing key**.

### OpenPGP signatures

`nutus-gpg` is set as `gpg.program` (`git config --global gpg.program nutus-gpg`, git config `--global gpg.format openpgp`).

- **Signing:** git calls `nutus-gpg --status-fd=2 -bsau <keyid>` with the data on stdin. `nutus-gpg` builds a v4 signature packet: type 0x00 (binary document), hash SHA-256, hashed subpackets for creation time (2) and issuer fingerprint (33), unhashed issuer key ID (16). It computes the digest locally, sends it as a `SignRequest` of purpose `openpgp`, and writes the ASCII-armoured detached signature to stdout plus `[GNUPG:] SIG_CREATED` on the status fd.
- **Everything else** (`--verify` and other arguments): exec the system `gpg` with the same arguments, so `git log --show-signature` and `git verify-commit` keep working.
- **Encoding:** `nutus-core::openpgp`, a few hundred lines on the RustCrypto crates already in use, instead of `sequoia-openpgp` (its pure-Rust backend needs its experimental and variable-time crypto flags; its default backend is the Nettle C library). Packets, digests and armour are deterministic and pinned by `protocol/vectors/openpgp.json`, which `scripts/verify-vectors.py` checks with GnuPG itself. Before writing the packet, `nutus-gpg` checks the phone's signature against the key.
- **Hashes:** SHA-256, or SHA-384 / SHA-512 for P-384 / P-521 keys (GnuPG refuses an ECDSA hash shorter than the curve). The phone refuses a digest of another hash or length.
- **Approval:** as Git SSH signatures (same policy); the phone shows that it sees only a digest, and the commit subject and directory as reported by the laptop.
- **Phone side:** ECDSA signs the digest with `NONEwithECDSA`; RSA signs with `NONEwithRSA` and a manually prefixed DigestInfo; EdDSA signs the digest bytes as the message, as OpenPGP EdDSA specifies.

### OpenPGP certificate

- `nutus gpg init --name … --email …` creates a public key packet for an `openpgp` key with a **creation time stored once and never changed**, because it is part of the fingerprint, then a user ID packet and a positive certification (type 0x13) signed on the phone. Key flags: certify (its own user ID) and sign. The creation time is the phone key's `created`. `nutus gpg init` stores the certificate and the fingerprint → phone key mapping in `~/.config/nutus/openpgp/`; `nutus gpg setup` points Git at `nutus-gpg` and imports the certificate into the GnuPG keyring so Git can verify.
- `nutus gpg export` prints the armoured certificate to add to GitHub and to `gpg --import` locally.
- **Importing an existing GPG key:** `nutus gpg import` reads `gpg --export-secret-keys --armor` output (passphrase-protected S2K), keeps the original creation time so the fingerprint and GitHub's Verified history stay the same, and imports the secret through the SSH import flow with purpose `openpgp`. Supported: ECDSA P-256/384/521, EdDSA (Ed25519), RSA 2048–4096; secret key protection none, or S2K (simple, salted, iterated) with AES and a SHA-1 or two-byte checksum, as GnuPG 2.4 exports. After the import `nutus` rebuilds the fingerprint from what the phone holds and refuses a mismatch; the exported public certificate (all user IDs, subkeys and signatures) is kept for `nutus gpg export`.

### Bursts

A `git rebase` over 30 commits produces 30 signatures. With the default policy the first approval opens a 10-minute window for that laptop and purpose, and the rest are approved silently within the rate limit.

## TOTP autofill

The TOTP secret lives only in the phone's Keystore; the browser receives one code at a time, only on allow-listed origins, and only while the phone is connected over BLE.

### Enrolment on the phone

- Scan the `otpauth://totp/…` QR code shown during MFA setup, or type the secret. The app reads algorithm, digits and period from the URI (defaults SHA1, 6, 30 s).
- The secret is imported as a Keystore HMAC key of the matching algorithm, non-exportable, protection level `app-policy`. After import the app cannot read it back.
- Each account has an **origin allow-list**, for example `https://login.microsoftonline.com`. The app proposes it from the issuer and the user confirms it.
- The phone computes the counter as floor(unix time / period), using network time.

### Browser side

1. A Manifest V3 extension (Chromium and Firefox) injects a content script **only** on origins listed in its manifest's host permissions, which are the union of all accounts' allow-lists.
2. The content script finds the OTP field by configurable selectors per origin, falling back to `autocomplete="one-time-code"`, and asks the background script for a code.
3. The background script takes the origin from `sender.origin` (never from the content script's message) and calls `runtime.sendNativeMessage` on `nutus-native-host`.
4. `nutus-native-host` relays a `TotpRequest {account, origin}` to `nutus` over its local API socket; `nutus` sends it over BLE.
5. The phone checks the origin against the account's allow-list, applies the policy and returns the code with its remaining validity. If fewer than 5 s remain, it returns the next code instead.
6. The extension fills the field and fires `input` and `change` events. Auto-submit is off by default.

### Rules

- BLE only: refused over ntfy, because proximity is the point.
- Automatic while the laptop is connected over BLE and the phone was unlocked in the last hour; configurable as "only if the phone was unlocked in the last N minutes".
- At most 6 codes per hour per account, a silent notification for each, and an audit log entry.
- Native messaging manifests are installed by `nutus setup-browser` for Chrome, Chromium, Brave and Firefox on Linux and macOS.

## Threat model

No infrastructure can obtain a signature or a code; the realistic residual risk is a compromised laptop while the phone is in range, which the design limits with hardware-enforced prompts, purpose separation, rate limits and visible notifications.

| Adversary | Can | Outcome |
| --- | --- | --- |
| ntfy operator or network observer | Read ciphertext, timing and sizes; drop or delay messages | Denial of service and metadata only. No signatures, no codes |
| Nearby BLE attacker | See advertisements, attempt connections, jam | Cannot complete a Noise session without pinned keys. Can tell the app is in use; cannot track a phone across 15-minute buckets. Denial of service by jamming |
| Thief of the laptop, phone elsewhere | Run `nutus`, reach the phone over ntfy | `per-use` SSH keys need the owner's biometric; TOTP and import are refused over ntfy; Git signing needs a biometric over ntfy. Trust-always hosts remain reachable until the owner revokes the rule or unpairs the laptop. The owner unpairs the laptop from the phone |
| Malware on the laptop, phone in BLE range | Issue any request through `nutus` | Within an hour of the last phone unlock it can use SSH keys toward known hosts, and trust-always hosts at any time; new hosts still need a biometric. It can obtain Git signatures in an open window and up to 6 TOTP codes an hour, each visible as a notification. Session cookies on that laptop are exposed anyway |
| Thief of the phone | Hold the phone | Cannot talk to the app without a paired laptop's Noise key. `per-use` and `window` keys need the owner's biometric or device credential |
| Phishing page | Ask for a code or a signature | TOTP fills only on allow-listed origins, checked in the extension and again on the phone. SSH shows the verified destination host key |
| Malicious app update | Run arbitrary code in the app | Cannot extract any Keystore key. Cannot use `per-use` keys without a biometric prompt. Can use `app-policy` keys: mitigated by reproducible builds and F-Droid distribution |

### Security properties to preserve in every change

- Private keys and TOTP secrets never leave the Keystore, except imported material in transit over a Noise BLE session and wrapped Ed25519 keys briefly in app memory.
- One purpose per key, checked on the phone. SSHSIG namespace checked on the phone.
- Every request is fresh: Noise nonces over BLE, request id + timestamp window over ntfy.
- Fields the laptop reports are displayed as reported; only cryptographically verified fields are displayed as verified.
- Out of scope: a compromised Android OS, kernel or TEE, hardware side channels, and attacks on the ssh server itself.

## Tech stack, repo layout, testing

One monorepo with a Cargo workspace for the laptop and the shared core, a Gradle project for the phone, a TypeScript extension, and a shared protocol directory whose test vectors both sides must pass.

### Stack

| Area | Choice |
| --- | --- |
| Language | Rust (stable, 2024 edition) for the laptop and the shared core; one binary `nutus`, with `nutus-gpg` and `nutus-native-host` dispatched by argv\[0\] |
| Async runtime | `tokio` |
| Noise | `snow`, using its PSK modifiers for the ML-KEM shared secret |
| ML-KEM | `libcrux-ml-kem` |
| BLE on laptop | `btleplug` (BlueZ on Linux, CoreBluetooth on macOS) |
| SSH | `ssh-agent-lib`, `ssh-key` (OpenSSH key formats, SSHSIG) |
| OpenPGP | `sequoia-openpgp` |
| CBOR | `ciborium` |
| Android bridge | UniFFI Kotlin bindings for `nutus-core`, built with `cargo-ndk` for arm64-v8a |
| Android app | Kotlin, Jetpack Compose, minSdk 31, current targetSdk; ZXing for QR (no Google Play Services, to stay F-Droid compatible); UnifiedPush connector library |
| Extension | TypeScript, Manifest V3, `webextension-polyfill`, one build for Chromium and Firefox |
| Laptop service | systemd user unit on Linux, launchd agent on macOS, installed by `nutus install` |

### Layout

```
nutus/
  protocol/        CDDL schema, Noise and ML-KEM parameters, test vectors (JSON)
  crates/
    nutus-core/   protocol, hybrid Noise + ML-KEM, CBOR, policy engine,
                   SSHSIG and OpenPGP parsing
    nutus/        laptop binary: daemon, CLI, agent, gpg shim, native host,
                   transports {ble, ntfy, loopback}, key import, pairing
    nutus-ffi/    UniFFI bindings of nutus-core for Android
  android/         Gradle project: service/, gatt/, keystore/, ui/, audit/
  extension/       MV3 extension
  docs/            this design, threat model, user guide
  packaging/       systemd, launchd, native messaging manifests, F-Droid metadata
```

### Testing

- **Protocol vectors:** fixed keys and nonces producing known CBOR and Noise bytes; the Rust core runs them natively and through its Android bindings.
- **Loopback integration:** `nutus` against an in-process fake phone implementing the same protocol, for agent, SSHSIG, OpenPGP, TOTP and import paths.
- **SSH end to end:** a local `sshd` in a container; log in through the agent, with and without `session-bind`, and with agent forwarding.
- **Git:** sign commits and tags in both formats; check with `git verify-commit` and `gpg --verify`; manual check of the Verified badge on a GitHub test repository.
- **Android instrumented tests** on a real device with StrongBox: key generation per purpose and level, refusal across purposes, import per key type, wrapped Ed25519 fallback.
- **Fuzzing:** cargo-fuzz on CBOR decoding, BLE reassembly and SSHSIG parsing.
- **Reproducible builds:** pinned toolchains, Gradle reproducible archive settings, a CI job that builds twice and compares hashes. `scripts/reproducible-build.sh` builds the laptop binary and the unsigned APK with local paths remapped and `SOURCE_DATE_EPOCH` from the commit; F-Droid ships the developer-signed APK when its own build matches (`docs/reproducible-builds.md`).

## Implementation phases

Fifteen phases, each ending in something usable and testable; TOTP comes right after the transport because it gives the most day-to-day value for the least code. Estimates are part-time effort with Claude Code doing most of the typing.

Instructions for Claude Code: implement one phase at a time, keep the protocol directory as the source of truth, add test vectors before changing any message, and do not start a phase until the previous one meets its acceptance criteria.

1. **Phase 0 — Scaffolding and spikes (2–3 days).** Monorepo, CI, shared Rust core with UniFFI bindings, CDDL schema, test vectors, loopback transport. Spike on the target phone: StrongBox availability, Keystore X25519, Ed25519 generation and import.
   - Done when: the Rust core passes the vectors natively and through its bindings on the phone; the spike results are written in `docs/device-notes.md`.
2. **Phase 1 — Pairing and BLE (1–2 weeks).** QR pairing, hybrid Noise IKpsk2 and KKpsk2 with ML-KEM-768, GATT service, framing, foreground service, reconnection, `Ping`.
   - Done when: `nutus pair` works on Linux and macOS; ping round trip under 500 ms; the session comes back on its own after 30 minutes with the phone screen off.
3. **Phase 2 — TOTP autofill (3–5 days).** Enrolment, Keystore HMAC, policy and rate limit, native host, extension.
   - Done when: a Microsoft Entra ID login fills the OTP in Chrome and Firefox on Linux and macOS without touching the phone.
4. **Phase 3 — SSH agent (about 1 week).** Key generation per purpose and protection level, agent socket, `session-bind` verification, approval UI with verified and reported fields, known hosts.
   - Done when: `ssh` to a test host succeeds with one biometric, and the phone shows the verified host key fingerprint and the hop chain for a forwarded agent.
5. **Phase 4 — Git SSH signing (1–2 days).** `git-ssh` keys, SSHSIG namespace check, approval window, `nutus git setup`.
   - Done when: rebasing 30 commits needs one approval and GitHub shows Verified.
6. **Phase 5 — ntfy transport (2–4 days).** Topic derivation, `Noise_K` messages, replay cache, UnifiedPush, fallback logic, ntfy-specific policy.
   - Done when: a signature succeeds within 5 s with the phone on mobile data and the laptop on another network, and TOTP and import are refused over ntfy.
7. **Phase 6 — SSH key import and rotation (2–4 days).** Parsers, BLE-only import, per-type storage, wrapped Ed25519, `nutus rotate`.
   - Done when: an existing Ed25519 and an RSA key log in to the test host; labels show the right protection level.
8. **Phase 7 — OpenPGP (about 1 week).** `nutus-gpg` signing and pass-through, `nutus gpg init`, `export`, `import`.
   - Done when: commits signed through `nutus-gpg` verify with `gpg` and show Verified on GitHub; an imported GPG key keeps its fingerprint.
9. **Phase 8 — Hardening and release (1–3 weeks).** Audit log export, kill switch, battery tuning, reproducible builds, F-Droid metadata, user guide, external review of the threat model.
   - Done when: two independent builds produce identical APK and binaries, and a colleague installs and pairs from the user guide alone.

10) **Phase 9 — Windows laptop support (1–2 weeks).** Agent on a named pipe (`\\.\pipe\openssh-ssh-agent` with the Windows ssh-agent service disabled, or a dedicated pipe set through `IdentityAgent`); `btleplug` on WinRT; native messaging hosts registered in the registry; start at login; MSI and winget packaging. `nutus git setup` sets `core.sshCommand` to the system OpenSSH, because the ssh bundled with Git for Windows does not see the pipe. Check that the installed Win32-OpenSSH sends `session-bind`.
    - Done when: SSH, Git signing in both formats and TOTP autofill work on Windows 11.

11. **Phase 10 — FIDO2/WebAuthn authenticator (2–3 weeks, Linux first).** A virtual CTAP 2.1 authenticator: on Linux a `uhid` HID device that browsers and `libfido2` see as a USB security key, relaying CTAP messages to the phone over BLE. The phone keeps credentials under the `fido` purpose, including discoverable credentials (passkeys), checks user verification with a biometric or the "unlocked in the last hour" rule, and supports the `hmac-secret` extension. Attestation is `none` or self attestation. BLE only: refused over ntfy.
    - Done when: a passkey registers and signs in on webauthn.io in Chrome and Firefox on Linux, and `ssh-keygen -t ecdsa-sk` works with the virtual device.
    - As built: CTAP 2.0 (getInfo advertises `FIDO_2_0`), not 2.1: no PIN protocol beyond clientPIN getKeyAgreement (protocol 1) for `hmac-secret`. The laptop's uhid device (FIDO report descriptor, pid.codes test VID/PID 1209:0001) exists only while the phone is connected over BLE and `nutus fido on` is set; it answers CTAPHID itself (channels, keepalive, cancel) and getInfo, and relays every other CTAP2 request as `ctap-request` (type 64) / `ctap-response` (65), never over ntfy. The phone parses with `nutus_core::fido` and keeps per credential a Keystore P-256 key (StrongBox where present) and an HMAC-SHA256 key for `hmac-secret`, app-policy, with site and account names sealed in the vault; every approval takes a biometric or the device credential, so responses carry UP and UV; silent `up=false` probes are answered without a prompt. Attestation is `packed` self attestation (OpenSSH refuses `none`); signature counter 0. Opening `/dev/uhid` is left to an opt-in udev rule (docs/fido.md) until a FIDO-only privileged helper exists.
    - Later: macOS and Windows 11 offer APIs for third-party passkey providers, which avoid a virtual HID driver; each is a separate work item.

12) **Phase 11 — Approvals for AI coding agents (2–3 days).** A Claude Code `PreToolUse` hook calls `nutus approve`, which reads the tool call from stdin and, for commands matching configurable patterns (`rm -rf`, `git push --force`, `kubectl`, `terraform apply`, deploy scripts), sends an `ApprovalRequest` to the phone. The phone shows the exact command, working directory and session, and returns a signed decision (key purpose `approve`); the hook allows or blocks the call and the signed receipt goes to the audit log. Commands that match no pattern pass without a prompt.
    - Done when: a matching command in Claude Code waits for the phone, runs after approval, is blocked after denial, and both leave a verifiable receipt.
13) **Phase 12 — PKCS#11 module (1–2 weeks).** `libnutus-pkcs11.so` exposes keys of purpose `pkcs11` (ECDSA P-256, RSA) as tokens; `C_Sign` is forwarded to the phone under the normal policy; certificates stay on the laptop as public objects. One module serves Firefox client certificates, OpenVPN, OpenSSL providers, ssh `PKCS11Provider`, cosign, Thunderbird S/MIME and AWS IAM Roles Anywhere.
    - Done when: Firefox completes a TLS client-certificate login and `cosign sign` works with a PKCS#11 key URI.
    - As built: crate `nutus-pkcs11`, built as `libnutus_pkcs11.so` (`.dylib` on macOS) and installed in `/usr/lib/nutus/`. The module sends the digest and its hash (`sha256`, `sha384`, `sha512`) as `sign-payload` kind `pkcs11` through the daemon's `pkcs11-sign` request; the phone signs `pkcs11::sign_input` under the same policy as Git signatures and returns DER ECDSA or PKCS#1 v1.5, which the module verifies against the key before converting it. Keys and certificates on the token are files in `<config>/pkcs11/` written by `nutus pkcs11 add`, so the token works with the phone away. No PIN (`CKF_LOGIN_REQUIRED` unset); `C_Login` accepts any. Mechanisms: `CKM_ECDSA`, `CKM_ECDSA_SHA256/384/512`, `CKM_RSA_PKCS`, `CKM_SHA256/384/512_RSA_PKCS`. No RSA-PSS (the Keystore cannot sign a prehashed digest with PSS), so RSA client certificates need TLS 1.2. Snap and Flatpak browsers cannot reach the daemon from their sandbox. The module and its generated stubs are the project's only `unsafe` code.
14) **Phase 13 — Walk-away lock (1–2 days).** When the BLE session to the phone has been lost for a configurable time (30 s by default), the daemon locks the screen: `loginctl lock-session` on Linux, the system lock on macOS and Windows. Convenience only, not a security boundary; unlocking stays with the operating system.
    - Done when: walking away with the phone locks the laptop within the configured time, and a brief BLE dropout does not.
    - As built: off until `nutus walk-away on [--after SECS]` (default 30 s, at least 10 s), stored in `walk-away.json` and read at each link loss, so no restart is needed. The count starts when the session ends (a BLE disconnect ends it at once; a silent phone after the missed pings). It locks once per absence and never before the first session. Linux locks the daemon's own session, or the user's graphical session (`loginctl show-user --property=Display`) when it runs as a systemd user service; macOS uses `pmset displaysleepnow`.
15) **Phase 14 — Wake-up pushes and a Google build (1–2 weeks).** Decided 2026-12-15, ahead of Phases 9–13. Requests over ntfy become two steps: the laptop publishes the frame to the pairing's `req` topic, then sends a content-free wake to the phone's push address; the phone polls the `req` topic and answers as before. The push carries no data, so its size limit (4096 bytes, which large RSA keys or forwarded agents exceed) and Web Push encryption stop mattering. A second build flavor, `gms`, receives the wake through Firebase Cloud Messaging: the phone reports its FCM token over BLE, the laptop asks a small relay (holding the Firebase service-account key; stores nothing; rate-limited per token and per IP) to send an empty high-priority message. The F-Droid flavor `foss` keeps UnifiedPush and has no Google code; the `gms` flavor links Google's library under a GPL exception and ships on GitHub releases. Same application id and signing key, so a user can switch flavors without losing keys.
    - Done when: an SSH login with RSA-4096 keys through a forwarded agent succeeds over ntfy (`foss`); a signature succeeds through Firebase with no ntfy app installed (`gms`); with `gms` and no laptop nearby, the phone shows no persistent push connection in its battery stats.

### Future work: iOS

An iOS phone app is possible on the same Rust core (UniFFI Swift bindings), but it is a separate Swift app of about 4–8 weeks and it weakens several guarantees.

- **Keys:** the Secure Enclave generates only ECDSA P-256 keys and cannot import any. RSA, Ed25519, imported keys and TOTP secrets would live in the Keychain, labelled `software`. There is no per-key attestation comparable to Android's.
- **BLE:** an iPhone advertising in the background is not visible to non-Apple centrals, so the roles flip: the laptop is the GATT peripheral and the phone the central. The `Transport` interface allows it, but it is a second BLE path to maintain.
- **Push:** UnifiedPush does not exist on iOS. Waking the app over the internet needs APNs, so a small push relay holding the developer's APNs key; messages stay end-to-end encrypted, but the design no longer needs zero infrastructure.
- **"Unlocked in the last hour"** has no hardware-enforced equivalent and becomes an app-level rule.
- **Distribution:** an Apple developer account and App Store review, or EU alternative marketplaces. Store binaries cannot be checked against reproducible builds.

## Extensions backlog

Ideas that reuse the same phone-as-approver core, not yet scheduled; ordered by value for effort.

| Extension | What it gives | Effort |
| --- | --- | --- |
| sudo through `pam_ssh_agent_auth` | sudo approved on the phone, locally and on servers reached with agent forwarding | Configuration and documentation |
| Volume and home unlock | After Phase 10, `systemd-cryptenroll --fido2-device` and systemd-homed unlock data volumes and homes with `hmac-secret` | Configuration and documentation |
| Disk unlock at boot (research) | Either an initramfs hook with networking that asks the phone over ntfy (the Clevis/Tang pattern), or BlueZ and firmware inside the initramfs; the first is more portable | 1–2 weeks, hardware-dependent |
| `age-plugin-nutus` | Decrypt age files with a phone-held key (as `age-plugin-yubikey` does); covers sops, chezmoi and passage | 3–5 days |
| SSH certificate authority on the phone | Short-lived user certificates (for example 8 hours) for own servers, replacing `authorized_keys` distribution | About 1 week |
| Wear OS approvals | Approve from the watch; keys stay on the phone | 1–2 weeks |
| Two-person approvals | Critical operations (release signing, production deploys) need approval from two paired phones | 1–2 weeks, after several-phones support |
| Virtual PIV smart card | A PC/SC smart card through `vpcd`, for everything that speaks PIV, including Windows smart-card logon | 2–3 weeks |
| Built-in ntfy connection | Away-from-Bluetooth requests in the `foss` flavor without installing a distributor: the app's foreground service subscribes to the `req` topic itself (one keepalive connection, only while no BLE session, optionally only for some hours). Native FCM moved to Phase 14 | 1–3 days |

## Decisions and open questions

| Topic | Decision |
| --- | --- |
| Reference phone | Pixel 9 (StrongBox on Titan M2); the Phase 0 spike still checks Keystore X25519 and Ed25519 generation and import |
| ntfy server | `ntfy.sh` by default, configurable |
| TOTP in a third-party app | Accepted model for TOTP-protected services |
| Approval windows | 10 minutes for Git and OpenPGP signing, 5 minutes for SSH over ntfy; over BLE, a phone unlock in the last hour is enough |
| Trust always | Offered per key and verified host, over BLE and ntfy |
| BLE bonding | OS-level bonding with LE Secure Connections, required |
| Licence | GPL-3.0-or-later |
| Several phones per laptop | Later release |
| Windows and iOS | Windows laptops in Phase 9; iOS phone app as future work |

- [ ] Reserve the name: crates.io crate, GitHub organisation, Android package name; check the Play Store and F-Droid.
