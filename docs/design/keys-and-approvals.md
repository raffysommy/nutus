<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Keys and approvals

[Design overview](../DESIGN.md) · [Architecture](architecture.md) ·
[Secure channel](secure-channel.md) · **Keys and approvals** ·
[Features](features.md) · [Threat model](threat-model.md) · [Roadmap](roadmap.md)

Every key has exactly one purpose and one protection level, both fixed at
creation. The phone refuses any request whose purpose does not match the
key, and decides every request by a policy that it, not the laptop,
evaluates.

## Key purposes

Purpose separation is a security requirement, not a convenience. The phone
does not see the data behind an OpenPGP or PKCS#11 signature: if the same
key also did SSH authentication, a compromised laptop could submit the hash
of an SSH session as an "OpenPGP digest" and log in somewhere. Within the
`openpgp` purpose, the phone reads the signature type from the hashed part
it finishes hashing, so a commit signature cannot turn into a key
certification or binding.

| Purpose | Default algorithm | Signs only |
| --- | --- | --- |
| `ssh-auth` | ECDSA P-256 | SSH agent sign requests, never SSHSIG blobs |
| `git-ssh` | ECDSA P-256 | SSHSIG blobs with namespace `git` |
| `openpgp` | ECDSA P-256 | OpenPGP v4 signatures (the phone finishes the hash) |
| `pkcs11` | ECDSA P-256, or imported RSA | PKCS#11 digests |
| `fido` | ECDSA P-256, one key per credential | CTAP2 authenticator data and client data hash, for its own site |
| `totp` | HMAC-SHA1/256/512, per `otpauth` URI | TOTP counters |
| `approve` | reserved | Approval receipts for AI coding agents ([roadmap](roadmap.md)) |

Ed25519 is offered for generation where the phone's Keystore supports it,
never in StrongBox. RSA and the larger curves are accepted for imported
keys. The list is open: a purpose a phone does not know is never used.

## Storage

Each key reports where it lives, and the app and `nutus keys` show it as
reported by the Keystore:

| Label | Meaning |
| --- | --- |
| `strongbox` | A separate security chip (Titan M2 on Pixels) |
| `tee` | The processor's trusted execution environment |
| `software` | Usable only after the same approval, but present in app memory while signing (wrapped Ed25519 imports on phones whose Keystore cannot import Ed25519) |

Keys also record their origin, `generated` or `imported`. For generated
keys the app keeps the Android key attestation chain, so an administrator
can check that a key is hardware-backed, non-exportable and generated on
the device.

## Protection levels

The protection level decides who enforces the approval: the Keystore
hardware, or the app.

| Level | Keystore setting | Approval | Suited to |
| --- | --- | --- | --- |
| `per-use` | user authentication for every use | A biometric or screen lock for every operation, enforced in hardware | High-value `ssh-auth` keys |
| `window` | user authentication valid 1 hour | Usable for an hour after the phone was unlocked, enforced in hardware; the app adds prompts by policy | `ssh-auth` (default) |
| `app-policy` | no user authentication on the key | Enforced by the app's policy; allows automatic approvals and trust-always rules | `git-ssh`, `openpgp`, `pkcs11`, `totp`, `fido`, trust-always `ssh-auth` keys |

## The approval policy

The policy is a set of pure functions in `nutus-core` (`policy.rs`). Its
inputs are facts the phone establishes itself: the purpose, the transport
the request came on, the paired laptop, the key, the verified SSH
destination, the SSHSIG namespace, the TOTP origin, when the phone was
last unlocked and what was approved recently.

| Operation | Over Bluetooth (phone near) | Over ntfy (phone away) |
| --- | --- | --- |
| SSH login, known host | Automatic if the phone was unlocked in the last hour; otherwise ask | Ask, then 5 minutes for that key and host |
| SSH login, new host, unknown destination or forwarded agent | Ask, showing the verified host key and hops | Ask, showing the verified host key and hops |
| SSH login, host marked *trust always* | Automatic | Automatic |
| Git signature (SSH, or OpenPGP over a document), PKCS#11 signature | Automatic if the phone was unlocked in the last hour; otherwise one approval opens 10 minutes | Ask, then 10 minutes |
| OpenPGP certification, key binding or revocation | Ask, every time, with a warning | Ask, every time |
| TOTP code for an allow-listed origin | Automatic if the phone was unlocked in the last hour | Refused |
| Passkey registration or sign-in | Ask, every time | Refused |
| Key import or rotation | Ask | Refused |

*Ask* means the approval screen and a biometric or the screen lock. Keys of
level `per-use` always ask, whatever the table says. "Unlocked in the last
hour" means a screen unlock or a biometric in the past 60 minutes; for
`window` keys the Keystore enforces the same hour in hardware. Only a real
unlock counts: the phone is "unlocked now" only with the screen on and no
keyguard showing. A phone kept unlocked by Smart Lock or by the "lock after
timeout" grace period counts from its last unlock, and a phone with no
secure screen lock never approves automatically (the app warns about it).

```mermaid
flowchart TD
    req["Signature request"] --> purpose{"Purpose matches<br/>the key?"}
    purpose -- no --> refuse["Refuse"]
    purpose -- yes --> paused{"Automatic approvals paused,<br/>or over the rate limit?"}
    paused -- yes --> ask["Ask: approval screen<br/>+ biometric or screen lock"]
    paused -- no --> peruse{"per-use key?"}
    peruse -- yes --> ask
    peruse -- no --> rule{"Trust-always host,<br/>or inside an open window?"}
    rule -- yes --> auto["Approve silently:<br/>notification + audit log"]
    rule -- no --> near{"Over Bluetooth and<br/>unlocked in the last hour?"}
    near -- "yes (known host, Git, PKCS#11)" --> auto
    near -- no --> ask
    ask -- approved --> sign["Sign; open the window"]
    auto --> sign
```

### Requests that wait together

A burst (Ansible, `git fetch` in many repositories) can put several
requests on the screen at once. After an unlock or an approval the phone
decides the waiting ones again, with the same policy as for a new request:
those that would now pass are signed, logged as automatic, and their
prompts go away. So one fingerprint answers a burst of logins to known
hosts, while a different new host, a forwarded agent, a `per-use` key and
"Always ask me" still ask each time.

### Known hosts are per laptop

A host approved for a key counts for the laptop it was approved from (by
the laptop's static key): a request from another laptop for the same host
is a new host and asks, and pairing a new laptop inherits no known hosts
and no trust-always rules. Hosts approved before 0.2.1 carry no laptop and
count for the laptops already paired when they were approved. Forgetting a
laptop forgets its hosts.

### Trust always

A rule for one key, one laptop and one verified SSH host key, set from the approval
screen or in the app, valid over both transports. It needs an `app-policy`
key, since hardware-enforced keys always need a recent unlock; a dedicated
key keeps a compromised laptop limited to the trusted hosts. The rule
matches only requests whose `session-bind` host signature verifies, never a
hostname, never a request without a binding and never a forwarded agent.
Rate limits, notifications and the audit log still apply, and one tap
revokes it.

## Safety rails

- **Rate limits:** at most 6 TOTP codes per account and hour and 200
  signatures per 10 minutes; anything above asks.
- **Visibility:** every automatic approval adds to one silent notification
  that counts everything given since it was last dismissed and lists the
  newest, so a later signature cannot hide an earlier one, and writes an
  audit log entry. The Home tab shows recent activity in words; *Export
  log* saves the whole log as JSON.
- **Log integrity:** strings a laptop chooses (origins, sites, reasons) are
  logged capped at 256 characters without control characters, and a TOTP
  origin is at most 512 bytes on the wire. When the log reaches 1 MB it
  drops refusals first, then the oldest entries, and records that it did:
  a flood of refused requests cannot erase what was signed.
- **The prompt:** a high-priority notification with a full-screen intent,
  then `BiometricPrompt`. It shows the laptop, the operation and the key,
  with verified fields apart from fields the laptop reported.
- **Kill switch:** one tap in the app or on the persistent notification
  ("Always ask me") pauses every automatic approval. Resuming from the
  notification needs an unlocked phone.
