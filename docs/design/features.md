<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Features

[Design overview](../DESIGN.md) · [Architecture](architecture.md) ·
[Secure channel](secure-channel.md) · [Keys and approvals](keys-and-approvals.md) ·
**Features** · [Threat model](threat-model.md) · [Roadmap](roadmap.md)

How each feature reaches the phone. The approval rules for each are in
[Keys and approvals](keys-and-approvals.md); setup steps are in the
[user guide](../user-guide.md).

- [SSH agent](#ssh-agent)
- [Importing and rotating keys](#importing-and-rotating-keys)
- [Git signing](#git-signing)
- [TOTP autofill](#totp-autofill)
- [Passkeys and security key](#passkeys-and-security-key)
- [PKCS#11 module](#pkcs11-module)
- [Walk-away lock](#walk-away-lock)

## SSH agent

The daemon speaks the standard ssh-agent protocol, so OpenSSH, Git, rsync
and every other agent client work unchanged. The phone sees the destination
host whenever the client sends `session-bind@openssh.com` (OpenSSH 8.9 and
later). Rules both sides check: [`protocol/ssh.md`](../../protocol/ssh.md).

- **Socket:** `agent.sock` in the daemon's runtime directory; the user sets
  `SSH_AUTH_SOCK` or `IdentityAgent`, and `nutus status` prints the line.
- **Operations:** `List` and `Sign`, plus the `session-bind` extension.
  `Add`, `Remove`, `Lock` and `Unlock` fail. RSA signs with `rsa-sha2-256`
  or `rsa-sha2-512`; SHA-1 `ssh-rsa` is refused.
- **Listing** uses the public keys cached from the last `Keys` message, so it
  works while the phone is away; signing then fails with a clear log line.
- **Session binding:** for each client connection the daemon keeps the
  `session-bind` messages it received (host key, session id, host
  signature, forwarding flag) and checks the host signature. The phone
  checks it again, then shows the host key fingerprint and, for forwarded
  agents, the chain of hops as **verified**. A connection with no binding is
  shown as "destination unknown".
- **Whose bindings count:** only the host signature in a binding is
  verifiable; its forwarding flag and order are the client's word. OpenSSH
  `ssh` 8.9 and later binds every connection, forwarded ones too, before
  anything else can use it; older clients and other programs (paramiko, Go)
  do not, so a server holding the forwarded agent could bind it to a host
  of its choice and pass for a direct login. The daemon therefore believes
  bindings only from a client whose executable is `ssh` and reports
  OpenSSH 8.9 or later (`ssh -V`, cached per binary); others' are ignored
  and the phone sees "destination unknown". As in OpenSSH's own agent, a
  connection bound for authentication is not bound again.
- **Known hosts:** the phone keeps its own list of host keys approved per
  key, which drives the known-host and new-host rules.
- **SSHSIG blobs** (data starting with the `SSHSIG` magic) never reach an
  `ssh-auth` key: they go to a `git-ssh` key and only for namespace `git`.

Key types: `ecdsa-sha2-nistp256/384/521`, `ssh-ed25519`, `rsa-sha2-256`,
`rsa-sha2-512`.

## Importing and rotating keys

Import is a migration path: existing keys keep working from day one, and
the app then nudges toward keys generated in hardware
([moving existing keys](../ssh-import.md)).

```mermaid
sequenceDiagram
    autonumber
    participant U as User
    participant L as nutus import
    participant P as Phone
    participant K as Keystore
    U->>L: key file + passphrase
    L->>L: parse (OpenSSH, PKCS#1, PKCS#8, SEC1),<br/>convert to PKCS#8
    L->>P: ImportKey over Bluetooth only
    P->>U: approval + biometric
    P->>K: import (StrongBox / TEE, or wrapped)
    P-->>L: ImportResult: key id, storage achieved
    L->>L: zero its copy, offer to delete the file
```

| Key type | Storage on the phone | Label |
| --- | --- | --- |
| ECDSA P-256 | Keystore import, StrongBox when available | `strongbox` or `tee` |
| ECDSA P-384, P-521 | Keystore import | `tee` |
| RSA 2048 to 4096 | Keystore import | `tee` |
| Ed25519 | Keystore import where supported, otherwise wrapped | `tee` or `software` |

- **Wrapped storage:** the Ed25519 key is encrypted under a Keystore AES-GCM
  key with the same protection; at signing time the app decrypts it, signs
  in memory and overwrites the buffer. That is why it is labelled
  `software`.
- **Deleting the file** is offered with a warning: on SSDs deletion is not
  reliable, so the old copy must be treated as possibly recoverable.
- **Rotation:** `nutus rotate <key>` (Bluetooth only) makes the phone
  generate a new hardware key with the same purpose and protection and mark
  the old one as retiring. `nutus` prints the new `authorized_keys` line and
  the hosts the old key was used for.
- **GnuPG keys** import the same way (`nutus gpg import`), keeping their
  creation time so the fingerprint does not change.

## Git signing

Both of Git's signature formats work, with separate keys.

### SSH signatures

`nutus git setup` sets `gpg.format=ssh`, the signing key, an
`allowed_signers` file and `gpg.ssh.program` to `nutus-ssh-keygen`, a link to
the `nutus` binary that runs `ssh-keygen` against the nutus agent whatever
agent the shell uses. Git runs `ssh-keygen -Y sign`, which asks the agent to
sign an SSHSIG blob: magic, namespace `git`, hash algorithm, hash of the
commit. The phone parses the blob and checks the namespace itself.

The namespace is what makes automatic approval safe: a signature over an
SSHSIG blob cannot serve as an SSH login signature, so approving Git
signatures automatically does not open SSH access.

### OpenPGP signatures

`nutus-gpg` is Git's `gpg.program` ([OpenPGP signing](../openpgp.md)).

- **Signing:** Git runs `nutus-gpg --status-fd=2 -bsau <keyid>`. The shim
  builds a v4 signature packet (binary document, SHA-256, creation time and
  issuer fingerprint) and sends a `SignRequest` of purpose `openpgp` and
  kind `openpgp-v4`: the packet's hashed part, and the SHA-2 hash of the
  signed data paused before it (chaining value, bytes hashed, tail). It
  checks the phone's signature against the key, and writes the armoured
  signature and `[GNUPG:] SIG_CREATED`.
- **Everything else** (`--verify` and other arguments) runs the system
  `gpg`, so `git log --show-signature` keeps working.
- **Encoding:** `nutus-core::openpgp`, deterministic and pinned by
  `protocol/vectors/openpgp.json`, which `scripts/verify-vectors.py` checks
  with GnuPG.
- **Certificate:** `nutus gpg init` builds the public key packet with a
  creation time stored once (it is part of the fingerprint), a user ID and a
  self-certification signed on the phone. `nutus gpg export` prints it for
  GitHub.
- **The phone** parses the hashed part (version 4, the key's algorithm and
  hash, the subpacket length), appends the v4 trailer and finishes the hash
  itself, so the signature type it reads is the one it signs. A binary or
  text document signature (types 0x00, 0x01) follows the Git policy; any
  other type (a certification, key binding, revocation) changes or vouches
  for keys, and always asks, with the type named on the approval screen and
  a warning. The type and hash are shown as verified; what the data is (the
  commit subject and directory) is reported by the laptop. A bare digest
  (kind `openpgp`, nutus 0.2.0 and earlier) is refused: it could be any
  signature type.

### Bursts

A `git rebase` over 30 commits makes 30 signatures. The first approval opens
a 10-minute window for that laptop and key; the rest go through silently
within the rate limit.

## TOTP autofill

The secret lives only in the phone's Keystore; the browser receives one code
at a time, only on allow-listed origins, and only while the phone is
connected over Bluetooth ([setup](../totp-autofill.md)).

```mermaid
sequenceDiagram
    autonumber
    participant CS as Content script<br/>(allow-listed origin)
    participant BG as Extension background
    participant H as nutus-native-host
    participant D as nutus daemon
    participant P as Phone
    CS->>BG: OTP field found, ask for a code
    BG->>BG: origin from sender.origin,<br/>never from the page
    BG->>H: native message {origin}
    H->>D: totp request (api.sock)
    D->>P: TotpRequest over Bluetooth
    P->>P: origin on the account's allow-list?<br/>policy, rate limit
    P-->>D: code + validity
    D-->>H: code
    H-->>BG: code
    BG-->>CS: fill the field (no auto-submit)
```

- **Enrolment:** scan the `otpauth://totp/…` QR code or type the secret; it
  becomes a non-exportable Keystore HMAC key. Each account has an origin
  allow-list, proposed from the issuer and confirmed by the user.
- **The extension** injects its content script only on origins in its host
  permissions, the union of all allow-lists. The phone checks the origin
  again.
- **Codes** use network time; with fewer than 5 s left, the next code is
  returned instead.
- **Browsers:** `nutus setup-browser` installs the native messaging
  manifests for Chrome, Chromium, Brave and Firefox on Linux and macOS.

## Passkeys and security key

The phone acts as a FIDO2 security key for websites and for
`ssh-keygen -t ecdsa-sk`, through a virtual USB device on the laptop
([setup](../fido.md)).

```mermaid
flowchart LR
    subgraph laptop["Laptop (Linux)"]
        b["Browser / libfido2"] -- "CTAPHID<br/>(hidraw)" --> v["Virtual security key<br/>/dev/uhid"]
        v --> d["nutus daemon"]
    end
    subgraph phone["Phone"]
        r["CTAP2 authenticator<br/>(nutus-core rules)"] --> k[("Keystore key<br/>per credential")]
    end
    d == "CtapRequest / CtapResponse<br/>Bluetooth only" ==> r
```

- **The device:** the daemon creates a USB HID device through `/dev/uhid`
  (FIDO usage page, pid.codes test ID 1209:0001) only while the phone is
  connected over Bluetooth, `nutus fido on` is set and the user's graphical
  session is the active one on its seat (logind `Session.Active`): udev
  gives security keys to the active seat user, who would otherwise be
  another user after a user switch. Removing the device also revokes open
  descriptors. It handles CTAPHID
  itself (channels, keepalives, cancel) and answers `getInfo`; every other
  CTAP2 request goes to the phone as `CtapRequest`, never over ntfy.
- **The phone** parses requests with `nutus_core::fido` and keeps, per
  credential, a Keystore P-256 key (StrongBox where present) and an
  HMAC-SHA256 key for `hmac-secret`. Site and account names are sealed in
  the vault. Discoverable credentials (passkeys) are supported.
- **User verification is built in:** every registration and sign-in asks
  for a biometric or the screen lock, so responses carry both "user
  present" and "user verified"; there is no PIN. Silent probes, which
  browsers send to see whether a credential exists, are answered without a
  prompt and left out of the activity log. They reveal only that the
  credential exists: the phone signs a hash of its own choosing, not the
  laptop's, and refuses `hmac-secret` without user presence (CTAP 2.1
  §12.5), so a probe never yields a usable signature or secret.
- **CTAP 2.0** with `hmac-secret` (PIN protocol 1 key agreement only) and
  `credProtect`; credentials of level 2 and 3 are hidden from silent
  probes as the extension requires.
- **Attestation** is `packed` self attestation: the credential signs its
  own registration (OpenSSH refuses `none`). The signature counter stays 0.
  Sites that demand a vendor attestation refuse it, by design.
- **Access to `/dev/uhid`** comes from an opt-in udev rule for now; a
  FIDO-only privileged helper is on the [roadmap](roadmap.md).

## PKCS#11 module

`libnutus_pkcs11.so` (`.dylib` on macOS) exposes keys of purpose `pkcs11` as
a token, for Firefox client certificates, OpenVPN, OpenSSL providers,
cosign, Thunderbird S/MIME and similar ([setup](../pkcs11.md)).

- The module sends the digest and its hash name as a `sign-payload` of kind
  `pkcs11` through the daemon's API; the phone signs under the same policy
  as Git signatures and returns DER ECDSA or PKCS#1 v1.5, which the module
  verifies before converting it.
- Keys and certificates on the token are public files written by
  `nutus pkcs11 add`, so the token lists them while the phone is away.
- No PIN; mechanisms `CKM_ECDSA`, `CKM_ECDSA_SHA256/384/512`,
  `CKM_RSA_PKCS`, `CKM_SHA256/384/512_RSA_PKCS`. No RSA-PSS (the Keystore
  cannot sign a prehashed digest with PSS), so RSA client certificates need
  TLS 1.2.
- Snap and Flatpak browsers cannot reach the daemon from their sandbox.
- The module and its generated bindings are the project's only `unsafe`
  code.

## Walk-away lock

When the Bluetooth session to the phone has been gone for a set time (30 s
by default, at least 10 s), the daemon locks the screen. It is a
convenience, not a security boundary: unlocking stays with the operating
system.

- Off until `nutus walk-away on [--after SECS]`; the setting is read at each
  link loss, so no restart is needed.
- The count starts when the session ends (a disconnect at once, a silent
  phone after the missed pings). It locks once per absence and never before
  the first session.
- Linux uses `loginctl lock-session` on the daemon's session, or the user's
  graphical session when the daemon runs as a systemd user service; macOS
  uses `pmset displaysleepnow`.
