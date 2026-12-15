<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<p align="center">
  <img src="extension/icons/icon-128.png" width="96" alt="nutus icon">
</p>

<h1 align="center">nutus</h1>

<p align="center"><b>Your Android phone as the security key for your laptop.</b><br>
SSH logins, Git commit signing and two-factor codes, with the keys locked inside your phone.</p>

---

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
- **Open and verifiable.** Free software (GPL-3.0-or-later), no Google Play
  Services, no trackers. Builds are reproducible: anyone can check that the
  app matches this source code.

## What you need

- An Android phone with Android 12 or later (best with a security chip,
  like a Pixel 6 or newer).
- A Linux or macOS laptop with Bluetooth. (Windows is planned.)

## Getting started

Releases are coming soon. Until then, see the
**[user guide](docs/user-guide.md)**: it walks through installing,
pairing the phone, and setting up SSH, Git signing and two-factor codes in
about 15 minutes.

More guides: [two-factor codes in the browser](docs/totp-autofill.md) ·
[moving SSH keys to the phone](docs/ssh-import.md) ·
[OpenPGP signing](docs/openpgp.md) ·
[away from Bluetooth](docs/ntfy.md) ·
[Linux Bluetooth tips](docs/linux-bluetooth.md)

## For developers

nutus is a Rust core shared by a laptop daemon and an Android app (Kotlin,
Jetpack Compose), plus an MV3 browser extension.

- [Design and threat model](docs/DESIGN.md)
- [Wire protocol and test vectors](protocol/)
- [Reproducible builds](docs/reproducible-builds.md)
- [Releasing](docs/releasing.md)

```sh
cargo test --workspace --all-features
cd android && ./gradlew :app:assembleDebug
cd extension && npm ci && npm run build
```

## Licence

GPL-3.0-or-later.
