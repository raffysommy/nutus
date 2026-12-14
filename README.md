# nutus

*Nearby, User-Trusted Unlock and Signing.* An Android app and a laptop
daemon: SSH keys, Git signing keys and TOTP secrets live in the phone's
hardware-backed Keystore, and the laptop forwards each signing or code
request to the phone over Bluetooth LE or, when the phone is away, an
untrusted ntfy relay. Every channel uses a hybrid X25519 + ML-KEM-768
Noise handshake.

**Start here: the [user guide](docs/user-guide.md)** (install, pair, SSH,
Git signing, sign-in codes).

Status: release 1 in preparation (Phase 8, hardening). See
[docs/DESIGN.md](docs/DESIGN.md) for the design and the phase plan, and
[protocol/](protocol/) for the wire format.
More guides: [TOTP autofill](docs/totp-autofill.md), [moving SSH keys to
the phone](docs/ssh-import.md), [OpenPGP
signing for Git](docs/openpgp.md), [away from
Bluetooth (ntfy, self-hosting)](docs/ntfy.md), [Linux Bluetooth
(LE-only pairing)](docs/linux-bluetooth.md), [reproducible
builds](docs/reproducible-builds.md).

Licence: GPL-3.0-or-later.
