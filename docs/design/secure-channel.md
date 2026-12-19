<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Secure channel and transports

[Design overview](../DESIGN.md) · [Architecture](architecture.md) ·
**Secure channel** · [Keys and approvals](keys-and-approvals.md) ·
[Features](features.md) · [Threat model](threat-model.md) · [Roadmap](roadmap.md)

All security rests on Noise with static keys pinned at pairing. Bluetooth
link-layer security and TLS to the relay are defence in depth only, never
relied on. The exact byte layouts are in
[`protocol/noise.md`](../../protocol/noise.md),
[`protocol/ble.md`](../../protocol/ble.md) and
[`protocol/ntfy.md`](../../protocol/ntfy.md).

## Identities

| Side | Static keys | Stored in |
| --- | --- | --- |
| Phone | X25519 + ML-KEM-768 | X25519 in the Keystore (TEE) on Android 13+, otherwise sealed in the vault; the ML-KEM seed sealed in the vault (the Keystore has no ML-KEM) |
| Laptop | X25519 + ML-KEM-768 | The OS keyring, or 0600 files |

## Pairing

Pairing happens once per laptop, with both devices in hand.

```mermaid
sequenceDiagram
    autonumber
    participant L as Laptop (nutus pair)
    participant P as Phone
    L->>L: show QR: laptop X25519 key,<br/>hash of its ML-KEM key,<br/>32-byte pairing secret, name, ntfy server
    P->>L: scan the QR, advertise the pairing tag
    L->>P: connect over Bluetooth LE
    P->>L: pair-1: Noise IKpsk2 message 1<br/>(phone static key, phone ML-KEM key)
    L->>P: ML-KEM ciphertext + pair-2: message 2<br/>(laptop ML-KEM key, pairing id, pairing key)
    P->>P: check the ML-KEM key against the QR hash
    Note over L,P: PSK = HKDF(pairing secret, ML-KEM shared secret)
    L->>L: user types the code the phone shows
    P->>P: user confirms the laptop's name<br/>with fingerprint or PIN
    L->>P: PairConfirm (accepted)
    P->>L: PairConfirm (accepted, advertising key)
    Note over L,P: OS bonding (LE Secure Connections)<br/>at the first encrypted access
```

- The handshake is `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`, phone as
  initiator. Knowing the pairing secret proves only that some device saw
  the QR code, which a camera or a screen share can; the laptop learns that
  device's static keys.
- So the phone shows a 6-digit code derived from the handshake hash, and
  the laptop accepts only when its user types the same code. A device that
  won the race with a photographed QR code shows its code on its own screen
  only; the user's phone, never connected, shows none. The QR code is never
  logged.
- The QR code carries only the SHA-256 of the laptop's 1,184-byte ML-KEM
  key, to stay easy to scan; the full key follows in the handshake.
- The phone accepts only after the owner's biometric or screen lock
  (`BiometricPrompt`, strong biometric or device credential), and refuses to
  pair without a screen lock: an unlocked phone in someone else's hand
  cannot add their laptop. It warns when another paired laptop has the same
  name (a laptop chooses its own), and logs each pairing with a
  notification that stays until dismissed.
- Each side keeps the pairing only when both users accept. The phone's
  `PairConfirm` carries its advertising key, from which the laptop
  recognises the phone later.
- Unpairing from either side deletes the peer's keys and derived material.

## Sessions

| Path | Pattern | Freshness |
| --- | --- | --- |
| Bluetooth LE, per connection | `Noise_KKpsk2_25519_ChaChaPoly_BLAKE2s`, then transport messages | Noise nonces; rekey after 1 hour or 2^16 frames |
| ntfy, per message | `Noise_Kpsk0_25519_ChaChaPoly_BLAKE2s`, one-way, a fresh handshake per request and per response | 16-byte random request id, timestamp within ±120 s, a cache of seen ids |

A round-trip handshake over a mailbox would be slow and fragile, hence the
one-way pattern for ntfy.

## Post-quantum

Every handshake is hybrid, X25519 plus ML-KEM-768 (FIPS 203), so recorded
traffic, including imported private keys, stays confidential unless both
are broken, or unless the receiver's static ML-KEM key is later stolen and
X25519 is broken.

- **Bluetooth sessions:** the initiator encapsulates to the responder's
  static ML-KEM key and sends the 1,088-byte ciphertext in message 1; the
  shared secret is the PSK mixed in at the end of message 2.
- **ntfy messages:** a fresh encapsulation per message, its ciphertext in
  front of the Noise message.
- **No post-quantum forward secrecy.** Encapsulation is always to the
  receiver's static ML-KEM key; there is no ephemeral ML-KEM key. Forward
  secrecy is classical only, from the X25519 ephemerals: someone who records
  a Bluetooth session, later extracts the phone's ML-KEM key (kept in the
  app's vault, encrypted under a Keystore key but usable by the app, not
  inside the Keystore) and has a quantum computer reads that
  session, including any key imported in it. An ephemeral ML-KEM key per
  session is on the [roadmap](roadmap.md). ntfy messages have no forward
  secrecy even classically against the receiver's static keys (Noise K).
- **Authentication stays classical** (static X25519): impersonation would
  need a quantum computer at handshake time, not afterwards.
- **Signatures stay classical for now.** SSH, GitHub and the Keystore offer
  no post-quantum signatures yet, and forging a classical signature needs a
  quantum computer at signing time, so there is no harvest-now risk. Keys
  and messages carry an algorithm id, so ML-DSA (FIPS 204) can be added
  without a protocol change.
- **SSH sessions themselves:** current OpenSSH negotiates the hybrid
  `mlkem768x25519-sha256` key exchange by default.

## Messages

Every message is a deterministic-CBOR envelope `{v, type, id, ts, body}`,
defined once in `nutus-core` and in
[`protocol/nutus.cddl`](../../protocol/nutus.cddl). Decoders ignore unknown
keys and reject unknown types and non-canonical encodings.

| Type | Message | Direction | Body |
| --- | --- | --- | --- |
| 1, 2 | `Hello` / `HelloAck` | laptop → phone / back | versions, names, capabilities; the phone's push addresses |
| 3, 4 | `Ping` / `Pong` | either | liveness |
| 5 | `PairConfirm` | both | acceptance; the phone's advertising key |
| 16, 17 | `ListKeys` / `Keys` | laptop → phone / back | public keys with id, algorithm, purpose, protection, storage, origin, label |
| 18, 19 | `SignRequest` / `SignResponse` | laptop → phone / back | key, purpose, payload (`ssh`, `sshsig`, `openpgp-v4` or `pkcs11`; `openpgp` is retired), flags, session bindings, context / signature or failure |
| 32, 33 | `TotpRequest` / `TotpResponse` | laptop → phone / back | account, origin / code, validity |
| 48, 49 | `ImportKey` / `ImportResult` | laptop → phone / back | PKCS#8 key, purpose / key id, protection achieved |
| 50, 51 | `RotateKey` / `RotateResult` | laptop → phone / back | key to replace / new key, hosts the old one served |
| 64, 65 | `CtapRequest` / `CtapResponse` | laptop → phone / back | a CTAP2 request / its response (Bluetooth only) |

Free numbers remain in each range; 64–127 are for roadmap messages and 128
and above for experiments. Context fields sent by the laptop are claims of
a possibly compromised machine: the phone shows them as *reported by the
laptop* unless it verified them.

## Transports

Both transports implement one interface, so every message works the same on
each. Each request carries the transport it arrived on, because the
approval policy depends on it.

```rust
#[non_exhaustive]
pub enum TransportKind { Ble, Ntfy, Loopback }
```

`Loopback` exists for tests. The laptop gives up on a request after 30 s
over Bluetooth and 60 s over ntfy. Over ntfy the phone refuses requests whose
timestamp is more than 120 s from its clock, and answers each request id
once, even across a restart (`protocol/ntfy.md`, "Checks").

### Bluetooth LE (primary)

- **Roles:** the phone is the GATT peripheral and the laptop the central.
  Android restricts background scanning, but a foreground service can
  advertise and serve GATT reliably; BlueZ and CoreBluetooth both work well
  as centrals.
- **Advertising:** a service UUID with an 8-byte tag,
  HMAC(advertising key, 15-minute period). Only a paired laptop recognises
  its phone; a passive observer can tell that the app is in use but cannot
  link advertisements across periods.
- **GATT:** one service, an `rx` characteristic (write without response,
  laptop → phone) and a `tx` characteristic (notify, phone → laptop). Noise
  messages are split into fragments with flags and a sequence number;
  reassembly stops at 64 KB.
- **Bonding:** required, LE Secure Connections with numeric comparison, LE
  only. It adds link encryption and lets the phone accept only bonded
  laptops; security does not depend on it.
- **Session:** the laptop pings every 30 s when idle and reconnects with a
  backoff from 1 s to 30 s. While it looks for a phone it re-reads the
  pairings every 5 s, so a phone paired or unpaired meanwhile is picked up
  without a restart.
- **Battery:** the phone advertises every 250 ms while a paired laptop is
  away, and every 1 s once all are connected or none was seen for 10
  minutes. On a connected link it asks for a balanced connection interval
  while idle (about 4 radio wakeups a second on the Pixel 9) and a fast one
  while requests flow. The persistent notification of the foreground
  service sits on its own channel, which the user may turn off.

### ntfy and wake pushes (away from Bluetooth)

When no Bluetooth session is up, requests wait encrypted on an ntfy server
and the phone is woken to fetch them. The push carries no data, so its size
limit does not matter and it reveals nothing beyond the timing.

```mermaid
sequenceDiagram
    autonumber
    participant D as nutus daemon
    participant N as ntfy server
    participant W as Push: UnifiedPush distributor,<br/>or wake relay + Firebase
    participant P as Phone
    D->>N: publish the encrypted request to the req topic
    D->>W: wake (no content)
    W->>P: push
    P->>N: poll the req topic
    N-->>P: encrypted request
    P->>P: check freshness, policy, approval
    P->>N: publish the encrypted response to the resp topic
    N-->>D: response (subscribed stream)
```

- **Topics:** two per pairing, `req` and `resp`, named from an HMAC of the
  pairing key. The names are not secret; security comes from Noise.
- **Server:** `https://ntfy.sh` by default; self-hosting (one Go binary) is
  recommended to keep metadata away from third parties
  ([ntfy setup](../ntfy.md)).
- **Push addresses:** the phone reports them in `HelloAck` in every
  Bluetooth session. In the `foss` build that is a UnifiedPush endpoint (the
  ntfy app, for example), and the laptop accepts only `https`. In the `gms`
  build it is an FCM token and the URL of the build's wake relay; the laptop
  calls `POST <relay>/wake` and the relay, which holds the Firebase key and
  stores nothing, sends an empty high-priority message. It is rate-limited
  per token and per IP.
- **Size:** frames up to 48 KiB; larger bodies become ntfy attachments, read
  only from the same server.
- **Refused over ntfy:** TOTP codes, key import and rotation, and passkeys.
  They rely on proximity: the daemon never sends them over ntfy and the
  phone refuses them there. TOTP accounts and passkeys are also left out of
  key lists sent over ntfy.
