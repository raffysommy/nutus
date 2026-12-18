<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Roadmap

[Design overview](../DESIGN.md) · [Architecture](architecture.md) ·
[Secure channel](secure-channel.md) · [Keys and approvals](keys-and-approvals.md) ·
[Features](features.md) · [Threat model](threat-model.md) · **Roadmap**

What is not built yet. Nothing here is scheduled; the design keeps room for
each item (open enums, reserved message numbers, the `Transport`
interface), so none needs a protocol break. Items with a *Done when* are
specified well enough to implement.

## Next

### Windows laptops

The agent on a named pipe (`\\.\pipe\openssh-ssh-agent` with the Windows
ssh-agent service disabled, or a dedicated pipe set through
`IdentityAgent`); `btleplug` on WinRT; native messaging hosts registered in
the registry; start at login; MSI and winget packages. `nutus git setup`
sets `core.sshCommand` to the system OpenSSH, because the ssh bundled with
Git for Windows does not see the pipe. Check that the installed
Win32-OpenSSH sends `session-bind`.

- *Done when:* SSH, Git signing in both formats and TOTP autofill work on
  Windows 11.

### Approvals for AI coding agents

A Claude Code `PreToolUse` hook calls `nutus approve`, which reads the tool
call from stdin and, for commands matching configurable patterns
(`rm -rf`, `git push --force`, `kubectl`, `terraform apply`, deploy
scripts), sends an approval request to the phone. The phone shows the exact
command, working directory and session, and returns a decision signed with
a key of purpose `approve`; the hook allows or blocks the call, and the
signed receipt goes to the audit log. Commands matching no pattern pass
without a prompt.

- *Done when:* a matching command in Claude Code waits for the phone, runs
  after approval, is blocked after denial, and both leave a verifiable
  receipt.

### Release 1 leftovers

- An external review of the [threat model](threat-model.md).
- A first-time user installs and pairs from the user guide alone.

## Passkey follow-ups

- **A FIDO-only privileged helper** that creates the virtual security key,
  so `/dev/uhid` no longer needs opening to the user's programs.
- **An end-to-end test of `hmac-secret`**, for example with
  `systemd-cryptenroll --fido2-device`.
- **CTAP 2.1:** credential management (list and delete passkeys from the
  browser), PIN/UV auth protocol 2.
- **Passkey providers on macOS and Windows 11**, through their system APIs
  instead of a virtual USB device; each is a separate piece of work.
- **Optional hardware attestation** (`android-key` format): genuine proof
  from the phone's Keystore that a credential is hardware-backed. It does
  not replace a FIDO-certified vendor attestation.

## Later

- **Post-quantum forward secrecy:** an ephemeral ML-KEM key per Bluetooth
  session (sent in session-1, encapsulated to in session-2, with the PSK
  derived from both shared secrets). New frame types and vectors.
- **Zeroizing Noise state:** a zeroizing X25519 and cipher resolver for
  snow, or a patched snow, so session keys leave no copies in memory.
- **Several phones per laptop**, for example a backup phone.
- **Fuzzing** of CBOR decoding, Bluetooth reassembly, SSHSIG and CTAP2
  parsing with `cargo-fuzz`.
- **A built-in ntfy connection** for the `foss` flavor: the foreground
  service subscribes to the `req` topic itself while no Bluetooth session is
  up, so no distributor app is needed (one keepalive connection, optionally
  only at some hours).

## iOS

An iOS app is possible on the same Rust core (UniFFI Swift bindings), but it
is a separate Swift app of about 4–8 weeks and it weakens several
guarantees.

- **Keys:** the Secure Enclave generates only ECDSA P-256 keys and imports
  none. RSA, Ed25519, imported keys and TOTP secrets would live in the
  Keychain, labelled `software`. There is no per-key attestation like
  Android's.
- **Bluetooth:** an iPhone advertising in the background is invisible to
  non-Apple centrals, so the roles flip: the laptop becomes the GATT
  peripheral and the phone the central. The `Transport` interface allows
  it, but it is a second Bluetooth path to maintain.
- **Push:** no UnifiedPush on iOS; waking the app needs APNs through a relay
  holding the developer's APNs key, as the `gms` wake relay does for
  Firebase.
- **"Unlocked in the last hour"** has no hardware-enforced equivalent and
  becomes an app rule.
- **Distribution:** an Apple developer account and App Store review, or EU
  alternative marketplaces; store binaries cannot be checked against
  reproducible builds.

## Extension ideas

Ideas that reuse the phone-as-approver core, ordered by value for effort.

| Extension | What it gives | Effort |
| --- | --- | --- |
| sudo through `pam_ssh_agent_auth` | sudo approved on the phone, locally and on servers reached with agent forwarding | Configuration and documentation |
| Volume and home unlock | `systemd-cryptenroll --fido2-device` and systemd-homed unlock data volumes and homes with `hmac-secret` | Configuration and documentation, after the `hmac-secret` test |
| Disk unlock at boot (research) | An initramfs hook with networking that asks the phone over ntfy (the Clevis/Tang pattern), or BlueZ and firmware inside the initramfs | 1–2 weeks, hardware-dependent |
| `age-plugin-nutus` | Decrypt age files with a phone-held key, as `age-plugin-yubikey` does; covers sops, chezmoi and passage | 3–5 days |
| SSH certificate authority on the phone | Short-lived user certificates for one's own servers, replacing `authorized_keys` distribution | About 1 week |
| Wear OS approvals | Approve from the watch; keys stay on the phone | 1–2 weeks |
| Two-person approvals | Critical operations need approval from two paired phones | 1–2 weeks, after several phones per laptop |
| Virtual PIV smart card | A PC/SC card through `vpcd`, for everything that speaks PIV, including Windows smart-card logon | 2–3 weeks |

## Phase numbers

Commits, pull requests and older notes refer to the original phases:

| Phase | Feature | Status |
| --- | --- | --- |
| 0 | Scaffolding, protocol vectors, device spike | Built |
| 1 | Pairing and Bluetooth LE | Built |
| 2 | TOTP autofill | Built |
| 3 | SSH agent | Built |
| 4 | Git SSH signing | Built |
| 5 | ntfy transport | Built |
| 6 | SSH key import and rotation | Built |
| 7 | OpenPGP signing | Built |
| 8 | Hardening and release | Built, except the external review and the first-time user test |
| 9 | Windows laptops | Roadmap |
| 10 | Passkeys and FIDO2 security key | Built (Linux) |
| 11 | Approvals for AI coding agents | Roadmap |
| 12 | PKCS#11 module | Built |
| 13 | Walk-away lock | Built |
| 14 | Wake-up pushes and the Google build | Built |
