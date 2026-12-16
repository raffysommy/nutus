<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<p align="center">
  <img src="extension/icons/icon-128.png" width="96" alt="nutus icon">
</p>

<h1 align="center">nutus</h1>

<p align="center"><b>Your Android phone as the security key for your laptop.</b><br>
SSH logins, Git commit signing and two-factor codes, with the keys locked inside your phone.</p>

<p align="center"><a href="https://github.com/raffysommy/nutus/releases/latest"><img src="https://img.shields.io/github/v/release/raffysommy/nutus" alt="Latest release"></a></p>

<p align="center"><img src="docs/images/demo.gif" width="800" alt="A terminal runs ssh demo-server; the phone asks to approve the login, showing the verified host key; after a fingerprint the server says welcome."></p>

---

*nutus* is Latin for "nod": the consent you give without a word. That is
what the phone does for your laptop. It is also an acronym: **N**earby,
**U**ser-**T**rusted **U**nlock and **S**igning.

nutus is inspired by [Krypton](https://krypt.co), which turned a phone into
a security key for SSH and Git. nutus is an independent project: it shares
no code with Krypton and is not affiliated with krypt.co or Akamai.

**Released:** the Android app and the laptop program for Linux and macOS
are available as ready-made downloads, with checksums and reproducible
builds; see [Install](#install).

## What it does

Keys for SSH, Git signing and two-factor sign-in usually sit in files on
your laptop, where any malware or a stolen backup can copy them. nutus moves
them into your phone's secure hardware (the same chip that protects your
fingerprint and payments). The keys never leave the phone.

When your laptop needs a key, it asks the phone over Bluetooth. If you
unlocked the phone recently and it's nearby, the phone answers by itself, so
day to day you don't notice it. Anything unusual (a new server, a phone left
locked for a while) needs a tap and your fingerprint first.

- 🔑 **SSH logins**: `ssh`, `git push` and `scp` work as usual. The phone
  shows which server you're logging in to, verified, and asks the first
  time.
- ✍️ **Git signing**: your commits and tags show as **Verified** on GitHub
  and GitLab, with SSH or OpenPGP (GnuPG-compatible) keys.
- 🔢 **Two-factor codes**: scan a site's authenticator QR code into the
  app; the browser extension (Chrome, Firefox) fills in the code on the
  sites you allowed, without you typing it.
- 🪪 **Certificates and other apps**: client certificates in Firefox,
  VPNs and cosign can use a phone key through the PKCS#11 module.
- 🔐 **Passkeys** (Linux): the phone acts as a FIDO2 security key for
  websites and for `ssh-keygen -t ecdsa-sk`; every sign-in is approved on
  the phone.
- 📦 **Bring your keys**: move an existing SSH or GnuPG key onto the phone;
  it keeps its fingerprint, so nothing changes on your servers or GitHub.
- 📡 **Away from Bluetooth** (optional): when the phone isn't nearby, SSH
  and Git requests can reach it through a push server (ntfy), woken by
  UnifiedPush or, in the Google build, by Firebase.

## Why trust it

- **Keys live in hardware.** They're created or stored in the phone's
  security chip (StrongBox) or secure area (TEE) and can't be copied out,
  not even by nutus itself. (One exception: an imported Ed25519 key, which
  the hardware can't hold, is kept encrypted by it and decrypted only
  briefly in memory to sign.)
- **One key, one job.** A key made for SSH logins can't sign Git commits,
  and a Git key can't log in anywhere. The phone checks this on every
  request.
- **End-to-end encrypted.** The laptop and phone pair once with a QR code
  and then talk over an encrypted channel with pinned keys and a
  post-quantum key exchange. No accounts, no cloud: a push server, if you
  use one, only ever sees encrypted data.
- **You see everything.** Every request shows a notification and goes into
  an activity log on the phone. "Always ask me" turns off all automatic
  approvals with one tap.
- **Open and verifiable.** Free software (GPL-3.0-or-later), no trackers;
  the F-Droid build has no Google Play Services at all. Builds are reproducible: anyone can check that the
  app matches this source code.

## What you need

- An Android phone with Android 12 or later (best with a security chip,
  like a Pixel 6 or newer).
- A Linux or macOS laptop with Bluetooth. (Windows is planned.)

## Install

Everything is on the **[releases page](https://github.com/raffysommy/nutus/releases/latest)**.
In short: install the app on the phone, install the package on the laptop,
turn the daemon on, then run `nutus pair` and scan the QR code with the
app. The [user guide](docs/user-guide.md) has every step.

**Phone** (pick one; both keep your keys if you switch later):

- `nutus.apk`: no Google code; also coming to F-Droid. To reach the phone
  away from Bluetooth it uses a UnifiedPush app such as ntfy.
- `nutus-gms.apk`: the same app plus Firebase, so away-from-Bluetooth
  works without installing anything else.

**Laptop:**

| System | File | Install |
| --- | --- | --- |
| Debian, Ubuntu | `nutus_<version>-1_amd64.deb` | `sudo apt install ./nutus_*_amd64.deb` |
| Fedora, RHEL, openSUSE | `nutus-<version>-1.x86_64.rpm` | `sudo dnf install ./nutus-*.x86_64.rpm` |
| Other Linux (x86_64) | `nutus-<version>-x86_64-linux.tar.gz` | see `INSTALL.txt` inside |
| macOS (Apple silicon) | `nutus-<version>-aarch64-macos.tar.gz` | see `INSTALL.txt` inside |

On Linux, start the daemon with `systemctl --user enable --now nutus`.

**Browser** (optional, for two-factor codes): `nutus-extension.zip`; see
[two-factor codes in the browser](docs/totp-autofill.md).

`SHA256SUMS` lists the checksums, and every file can be rebuilt from source
to check it ([reproducible builds](docs/reproducible-builds.md)).

## Getting started

The **[user guide](docs/user-guide.md)** walks through installing, pairing
the phone, and setting up SSH, Git signing and two-factor codes in about 15
minutes.

More guides: [two-factor codes in the browser](docs/totp-autofill.md) ·
[moving SSH keys to the phone](docs/ssh-import.md) ·
[OpenPGP signing](docs/openpgp.md) ·
[certificates and PKCS#11](docs/pkcs11.md) ·
[passkeys and security key](docs/fido.md) ·
[away from Bluetooth](docs/ntfy.md) ·
[Linux Bluetooth tips](docs/linux-bluetooth.md)

## For developers

nutus is a Rust core shared by a laptop daemon and an Android app (Kotlin,
Jetpack Compose), plus an MV3 browser extension.

- [Design](docs/DESIGN.md) and [threat model](docs/design/threat-model.md)
- [Wire protocol and test vectors](protocol/)
- [Reproducible builds](docs/reproducible-builds.md)

```sh
cargo test --workspace --all-features
cd android && ./gradlew :app:assembleDebug
cd extension && npm ci && npm run build
```

## Security

Found a vulnerability? Please report it privately; see
[SECURITY.md](SECURITY.md).

## Licence

GPL-3.0-or-later.
