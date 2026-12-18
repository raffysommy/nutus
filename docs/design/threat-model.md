<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Threat model

[Design overview](../DESIGN.md) · [Architecture](architecture.md) ·
[Secure channel](secure-channel.md) · [Keys and approvals](keys-and-approvals.md) ·
[Features](features.md) · **Threat model** · [Roadmap](roadmap.md)

No infrastructure can obtain a signature or a code. The realistic residual
risk is a compromised laptop while the phone is in range, which the design
limits with hardware-enforced prompts, purpose separation, rate limits and
visible notifications.

This threat model has not yet had an external review.

## Assets

| Asset | Where it lives | Protected by |
| --- | --- | --- |
| Private keys (SSH, Git, OpenPGP, PKCS#11, passkeys) | Phone Keystore (StrongBox or TEE); wrapped Ed25519 imports sealed under a Keystore key | Non-exportable keys, purpose checks, the approval policy |
| TOTP secrets | Phone Keystore, as HMAC keys | Origin allow-lists, Bluetooth only, rate limit |
| Pairing keys | Phone (Keystore or vault) and laptop (OS keyring or 0600 files) | Device security; unpairing revokes |
| Imported private keys in transit | Laptop memory, then a Noise Bluetooth session | Hybrid X25519 + ML-KEM encryption (post-quantum only while the phone's static ML-KEM key stays secret), Bluetooth only, zeroized after use |
| Approvals and the audit log | Phone | Only the phone's user can approve; the log is on the phone |
| Metadata (when requests happen, which phone) | ntfy server, push services, Bluetooth air | Minimised: content-free wakes, rotating advertising tags, self-hosting option |

## Trust boundaries

```mermaid
flowchart LR
    subgraph trusted["Trusted: the phone"]
        app["nutus app<br/>(policy, approval)"]
        ks[("Keystore")]
        user(("User:<br/>biometric"))
        user --> app --> ks
    end
    subgraph partial["Partly trusted: the laptop"]
        daemon["nutus daemon"]
        clients["ssh, git, browser, …"]
        clients --> daemon
    end
    subgraph untrusted["Untrusted: the network"]
        air["Bluetooth air"]
        ntfy[("ntfy server")]
        push["Push services<br/>(distributor, wake relay, Firebase)"]
    end
    daemon -- "Noise, pinned keys" --- air --- app
    daemon -- "Noise, pinned keys" --- ntfy --- app
    daemon -- "content-free wake" --- push --- app
```

- **The phone** is trusted: its OS, Keystore and the nutus app decide.
- **The laptop** is trusted only to forward requests. Everything it
  reports (site, commit subject, command, working directory) is shown as
  *reported*; the phone verifies what it can (SSH host keys through
  `session-bind`, SSHSIG namespaces, TOTP origins against allow-lists,
  passkey sites against the credential).
- **The network**, including the ntfy server and every push service, sees
  only ciphertext, sizes and timing.

## Adversaries

| Adversary | Can | Outcome |
| --- | --- | --- |
| ntfy operator or network observer | Read ciphertext, timing and sizes; drop or delay messages | Denial of service and metadata only. No signatures, no codes |
| Push operator (UnifiedPush distributor, wake relay, Firebase) | See when a phone is woken; drop wakes | Timing metadata and denial of service. Wakes carry no content |
| Nearby Bluetooth attacker | See advertisements, try to connect, jam | Cannot complete a Noise session without pinned keys. Can tell the app is in use; cannot track the phone across 15-minute periods. Denial of service by jamming |
| Thief of the laptop, phone elsewhere | Run `nutus`, reach the phone over ntfy | Every operation over ntfy asks, except trust-always hosts and open windows; TOTP, passkeys and import are refused over ntfy. The owner unpairs the laptop from the phone |
| Malware on the laptop, phone in Bluetooth range | Send any request through `nutus` | Within an hour of the last phone unlock: SSH logins to known hosts, Git and PKCS#11 signatures, up to 6 TOTP codes per account and hour, each visible as a notification; trust-always hosts at any time. New hosts, `per-use` keys, OpenPGP certifications, key bindings and revocations, and every passkey use still need a biometric. It can see which sites have a passkey through silent probes, which return no usable signature and no `hmac-secret` output. Session cookies on that laptop are exposed anyway |
| Another user of the same computer (fast user switching) | Become the active seat user, which udev gives security keys to | The virtual FIDO key exists only while the owner's session is active, and its removal revokes open descriptors: the other user never holds it |
| Local user or program with access to `/dev/uhid` | Create virtual input devices | Only where the user installed the opt-in udev rule for passkeys; it widens what programs running as that user can do (virtual keyboards). Not a path to the phone's keys |
| Thief of the phone | Hold the phone | Cannot talk to the app without a paired laptop's keys. `per-use` and `window` keys need the owner's biometric or screen lock |
| Someone with the owner's phone unlocked for a moment | Pair their own laptop | Pairing needs the owner's biometric or screen lock, and none is possible without a screen lock. A new laptop inherits no known hosts or trust-always rules, and each pairing is logged with a notification |
| Server reached with a forwarded agent (`ssh -A`) | Use the agent for as long as the connection lasts | Every request shows the hop and asks; never trust-always. Bindings count only from OpenSSH `ssh` 8.9 or later, which binds each forwarded connection first; with other clients the destination is unknown and the phone asks |
| Phishing page | Ask for a code, a signature or a passkey | TOTP fills only on allow-listed origins, checked in the extension and again on the phone. SSH shows the verified destination host key. Passkeys are bound to the site the browser reports |
| Malicious app update | Run arbitrary code in the app | Cannot extract any Keystore key or use `per-use` keys without a prompt. Can use `app-policy` keys: mitigated by reproducible builds and F-Droid distribution |

## Security properties

These hold in every change:

- Private keys and TOTP secrets never leave the Keystore, except imported
  material in transit over a Noise Bluetooth session and wrapped Ed25519
  keys briefly in app memory.
- One purpose per key, fixed at creation and checked on the phone. The
  SSHSIG namespace is checked on the phone.
- Every request is fresh: Noise nonces over Bluetooth; request id,
  timestamp window and a seen-id cache over ntfy.
- Fields reported by the laptop are shown as reported; only
  cryptographically verified fields are shown as verified.
- Security rests on Noise with pinned keys; Bluetooth bonding and TLS are
  defence in depth only.
- Proximity features (TOTP, passkeys, import, rotation) never travel over
  ntfy.
- Test hooks (fixed ephemerals, fixed KEM randomness) exist only in the
  `test-vectors` cargo feature and Android debug builds.
- Secrets are zeroized in Rust and redacted in `Debug` output: imported
  keys and pairing secrets in protocol messages, the CBOR values and buffers
  that carry them, and the plaintext of each Bluetooth message. Two gaps
  remain: the Noise library (snow) does not wipe its own key state, and the
  Android app can only overwrite its copy of an imported key once imported;
  the JVM may already have moved it, leaving older copies on the heap. The daemon's service files turn off core
  dumps (`LimitCORE=0`, and a core limit of 0 under launchd).

## Residual risks and limits

- **A compromised laptop near an unlocked phone** can use the automatic
  approvals above. The defences are visibility (a notification for each),
  rate limits, the kill switch, `per-use` keys for high-value hosts and
  dedicated keys for trust-always rules.
- **Wrapped Ed25519 imports** exist in app memory while signing; they are
  labelled `software` for that reason.
- **Self attestation only:** sites cannot tell a nutus passkey from any
  other software authenticator, and those that require vendor attestation
  refuse it.
- **Metadata:** a third-party ntfy server and push services learn when the
  phone is used away from Bluetooth; self-hosting ntfy reduces this.
- **Walk-away lock** is a convenience, not a security boundary.
- **Harvest now, decrypt later** needs more than a quantum computer: also
  the phone's static ML-KEM key, because every session encapsulates to it.
  With both, recorded Bluetooth sessions (and imported keys) can be read;
  there is no post-quantum forward secrecy yet
  ([secure-channel.md](secure-channel.md#post-quantum)).
- **Noise key state is not wiped.** The Noise library (snow 0.10) does not
  zeroize its keys: the laptop's static X25519 key as handed to it, the
  ephemerals, the PSK and the transport keys can stay in freed memory or on
  the stack after a session. Reading them needs root, a core dump, swap or
  hibernation, and it weakens forward secrecy for sessions whose keys are
  still there.

## Out of scope

- A compromised Android OS, kernel, TEE or StrongBox chip.
- Hardware side channels.
- Attacks on SSH servers, websites or Git hosts themselves.
- A compromised build environment, beyond what reproducible builds detect.
