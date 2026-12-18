<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# nutus design

**nutus** (*Nearby, User-Trusted Unlock and Signing*; Latin for "nod", the
consent given without a word) keeps the keys a developer uses every day in
the hardware-backed Keystore of an Android phone: SSH keys, Git signing keys
(SSH and OpenPGP), two-factor (TOTP) secrets, passkeys and certificate keys.
A daemon on the laptop forwards every request to the phone, over Bluetooth
LE when the phone is near and through an untrusted ntfy relay when it is
not. The phone decides according to its policy, often asking for a
fingerprint, and sends back only a signature or a code.

It is a successor in spirit to Krypton (krypt.co), with no vendor backend.

```mermaid
flowchart LR
    subgraph laptop["Laptop: holds no secrets"]
        clients["ssh, git, gpg, browsers,<br/>PKCS#11 apps"]
        daemon["nutus daemon"]
        clients --> daemon
    end
    subgraph phone["Android phone"]
        app["nutus app<br/>policy and approval"]
        ks[("Keystore<br/>StrongBox / TEE")]
        app --> ks
    end
    daemon == "Bluetooth LE<br/>(phone near)" ==> app
    daemon -. "ntfy relay + wake push<br/>(phone away)" .-> app
```

## Goals

1. **Keys stay on the phone.** Private keys and TOTP secrets are generated
   in, or imported into, the Android Keystore (StrongBox when available)
   and never leave it.
2. **The phone decides.** Each request is approved on the phone by rules:
   a biometric per use, a time window, or automatically while the phone is
   near and was recently unlocked, depending on the operation and transport.
3. **Works with existing tools.** A standard `ssh-agent`, Git's own signing
   hooks, a `gpg.program` shim, a browser extension for TOTP, a virtual
   FIDO2 security key and a PKCS#11 module. Nothing on the server side
   changes.
4. **Two transports, no vendor backend.** Bluetooth LE needs no
   infrastructure. Away from Bluetooth, requests go through an ntfy server
   that sees only ciphertext.
5. **Zero trust toward infrastructure, verifiable trust toward code.**
   End-to-end encryption with keys pinned at pairing; open source,
   reproducible builds, F-Droid distribution.
6. **Post-quantum confidentiality, crypto-agile signatures.** Every channel
   uses a hybrid X25519 + ML-KEM-768 handshake (post-quantum forward secrecy
   is on the roadmap). Signatures stay classical
   until SSH, GitHub and the Keystore support post-quantum ones; every key
   carries an algorithm id so they can be added later.
7. **A migration path.** Existing SSH and GnuPG keys can be imported, then
   rotated into keys generated in hardware.

## Non-goals

- Cloud backup or sync of keys; multi-user or enterprise management.
- Passing enterprise FIDO2 attestation policies. A phone app cannot produce
  a vendor attestation and must not imitate one.
- Protecting against a compromised phone OS, kernel or TEE (see the
  [threat model](design/threat-model.md)).

## Principles

These hold in every part of the design and in every change:

- **The laptop holds no secrets.** It holds pairing keys and public keys
  only; losing it means unpairing it from the phone.
- **One purpose per key**, fixed at creation and checked on the phone, so a
  signature made for one use can never serve another.
- **Reported is not verified.** What the laptop says (the site, the commit,
  the command) is shown as *reported by the laptop*; only what the phone
  checked cryptographically is shown as *verified*.
- **Security rests on Noise with pinned keys.** Bluetooth bonding and TLS
  are defence in depth only.
- **Open enums.** Purposes, algorithms, protection labels, transports and
  message types are open, so new ones never need a protocol break.

## What is built

| Feature | Linux | macOS | Phone away (ntfy) |
| --- | --- | --- | --- |
| SSH agent, with the verified destination host | yes | yes | yes |
| Git signing with SSH keys | yes | yes | yes |
| Git signing with OpenPGP keys (`nutus-gpg`) | yes | yes | yes |
| Importing and rotating SSH and GnuPG keys | yes | yes | no, Bluetooth only |
| TOTP autofill in Chrome and Firefox | yes | yes | no, Bluetooth only |
| PKCS#11 module (client certificates, cosign, …) | yes | yes | yes |
| Passkeys and FIDO2 security key | yes | no | no, Bluetooth only |
| Walk-away screen lock | yes | yes | n/a |

Phone: Android 12 (API 31) or later; reference phone Pixel 9. Windows
laptops, AI-agent approvals and an iOS app are on the
[roadmap](design/roadmap.md). Licence: GPL-3.0-or-later.

## The design documents

| Document | What it covers |
| --- | --- |
| [Architecture](design/architecture.md) | Components on the laptop and the phone, the life of a request, repository layout, stack, build flavors, testing |
| [Secure channel and transports](design/secure-channel.md) | Identities, pairing, Noise sessions, post-quantum handshakes, messages, Bluetooth LE, ntfy and wake pushes |
| [Keys and approvals](design/keys-and-approvals.md) | Key purposes, storage, protection levels, the approval policy, safety rails |
| [Features](design/features.md) | SSH agent, key import and rotation, Git signing, TOTP autofill, passkeys, PKCS#11, walk-away lock |
| [Threat model](design/threat-model.md) | Assets, trust boundaries, adversaries, security properties, residual risks |
| [Roadmap](design/roadmap.md) | What is not built yet: Windows, AI-agent approvals, passkey follow-ups, iOS, extension ideas |

The wire format is defined in [`protocol/`](../protocol/README.md), which is
the source of truth: the CDDL schema, the Noise parameters and the test
vectors. Setup guides for each feature are linked from the
[user guide](user-guide.md).

## Key decisions

| Topic | Decision |
| --- | --- |
| Phone platform | Android first (Keystore with StrongBox, attestation, background Bluetooth); iOS as future work |
| Reference phone | Pixel 9 (StrongBox on Titan M2); results in [device notes](device-notes.md) |
| Bluetooth roles | Phone as GATT peripheral, laptop as central; OS bonding with LE Secure Connections required, LE only |
| Away from Bluetooth | ntfy (`ntfy.sh` by default, self-hosting recommended), woken by UnifiedPush or, in the Google build, Firebase |
| Approval windows | Over Bluetooth, a phone unlock in the last hour is enough for most operations; 10 minutes for Git and OpenPGP signing and 5 minutes for SSH over ntfy |
| Trust always | Offered per key and verified SSH host key, over both transports |
| Passkeys | CTAP 2.0 with built-in user verification and self attestation; Linux first, through a virtual USB HID device |
| Laptops per phone | Several laptops per phone; one phone per laptop for now |
| Licence | GPL-3.0-or-later; the Google build links Firebase under a GPL exception (`COPYING.gms`) |
