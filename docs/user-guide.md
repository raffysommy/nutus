<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# nutus user guide

nutus keeps your SSH keys, Git signing keys and two-factor sign-in codes in
your Android phone's secure hardware. Your laptop asks the phone over
Bluetooth whenever it needs one; the phone answers by itself when that is
safe (you unlocked it recently and the laptop is nearby) and asks for your
fingerprint otherwise. The keys never leave the phone.

This guide takes you from nothing to a working setup in about 15 minutes.

## What you need

- An Android phone with Android 12 or later. Phones with a security chip
  (StrongBox, such as Pixel 6 and later) give the best protection.
- A laptop with Linux or macOS and Bluetooth.
- On the laptop: [Rust](https://rustup.rs) (to build nutus) and Git.
- For the browser part: Chrome, Chromium, Brave or Firefox, and Node.js.

## 1. Install the app on the phone

Install nutus from F-Droid, or download it from the project's GitHub
releases and open it on the phone (allow installing from your browser when
Android asks). GitHub has two builds:

- `nutus.apk`, the same as F-Droid: no Google code.
- `nutus-gms.apk`: also uses Firebase, so the phone can be reached when
  it's away from the laptop without installing anything else (see step 8).

Both keep your keys if you switch from one to the other.

Open nutus. The **Home** tab shows a short checklist:

1. **Allow Bluetooth and notifications**: tap **Allow** and accept both.
2. **Let nutus run in the background**: tap **Allow**. Without this,
   Android puts nutus to sleep and your laptop cannot reach it.

## 2. Install nutus on the laptop

From the project's GitHub releases:

- **Debian, Ubuntu:** `sudo apt install ./nutus_<version>-1_amd64.deb`
- **Fedora, RHEL, openSUSE:** `sudo dnf install ./nutus-<version>-1.x86_64.rpm`
- **Other Linux (x86_64, glibc 2.28 or later):** unpack
  `nutus-<version>-x86_64-linux.tar.gz` and follow its `INSTALL.txt`.
- **macOS (Apple silicon):** unpack `nutus-<version>-aarch64-macos.tar.gz`
  and follow its `INSTALL.txt`.

Then turn the daemon on (Linux packages):

```sh
systemctl --user enable --now nutus
```

Or build it from source:

```sh
git clone https://github.com/raffysommy/nutus.git
cd nutus
cargo install --locked --path crates/nutus
```

On Linux, building needs the D-Bus headers: `sudo apt install
libdbus-1-dev pkg-config` (Debian, Ubuntu) or `sudo dnf install
dbus-devel` (Fedora).

Start the daemon now and at every login:

- **Linux**:

  ```sh
  mkdir -p ~/.config/systemd/user
  cp packaging/systemd/nutus.service ~/.config/systemd/user/
  systemctl --user daemon-reload
  systemctl --user enable --now nutus
  ```

- **macOS**: edit `packaging/launchd/dev.nutus.daemon.plist` and replace
  `USER` with your user name, then:

  ```sh
  cp packaging/launchd/dev.nutus.daemon.plist ~/Library/LaunchAgents/
  launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/dev.nutus.daemon.plist
  ```

  The first time, macOS asks whether nutus may use Bluetooth: allow it.

## 3. Pair the laptop and the phone

On Linux, do the Bluetooth step in [linux-bluetooth.md](linux-bluetooth.md)
first if your laptop also uses classic Bluetooth devices (headphones,
mice): it avoids a BlueZ problem that can break the pairing later. On
macOS, skip this.

On the laptop:

```sh
nutus pair
```

It shows a QR code. On the phone, tap **Pair a laptop** (Home or the
**Laptops** tab) and scan it. Keep the phone close to the laptop:

- The phone asks **Pair with this laptop?** and shows the laptop's name
  and a 6-digit code. Type that code where the laptop asks for it, then tap
  **Pair** on the phone. If the laptop asks for a code but your phone shows
  none, another device answered the QR code: press Enter to refuse, and
  pair again where no one can see the screen.
- Android may also show a Bluetooth pairing request with a number: accept
  it if the laptop shows the same number.

Check it:

```sh
nutus status     # "connected to <your phone>"
nutus ping       # a round trip in well under a second
```

From now on the laptop reconnects by itself whenever the phone is in range.

## 4. SSH logins

In the app, open **Keys**, tap **Create key**, choose **SSH logins**, give
it a name (for example "work laptop") and keep the recommended setting.

Tell SSH to use nutus for every host:

```sh
nutus ssh setup
```

It adds an `IdentityAgent` line for the nutus agent in a marked block at
the top of `~/.ssh/config`, so it wins over any agent set further down (for
example a password manager's), and keeps the previous file as
`~/.ssh/config.nutus-backup`. `nutus ssh setup --remove` takes the block out
again.

To do it by hand instead, or only for some hosts, add the line for your
system at the top of `~/.ssh/config` or inside a `Host` block (`nutus
status` prints the same path):

```
# Linux
IdentityAgent ${XDG_RUNTIME_DIR}/nutus/agent.sock
# macOS
IdentityAgent "~/Library/Application Support/nutus/agent.sock"
```

Alternatively set `SSH_AUTH_SOCK` to that path in your shell profile.

Put the public key on the servers you use: tap **Copy public key** on the
key in the app, or run `nutus ssh keys` on the laptop, and add the line to
`~/.ssh/authorized_keys` on the server, or to GitHub (Settings → SSH and
GPG keys → New SSH key, type "Authentication").

Now `ssh yourserver` works. The first login to each server asks on the
phone, showing the server's verified fingerprint; later logins within an
hour of unlocking the phone go through by themselves.

## 5. Signing Git commits

Two ways; pick one.

**With an SSH key (simplest).** In the app create a key for **Git
signing**, then on the laptop:

```sh
nutus git setup
```

Add the public key (`nutus ssh keys` lists it) to GitHub as a key of type
"Signing". Your commits and tags are signed from now on; GitHub shows them
as Verified.

**With OpenPGP (GnuPG-compatible).** In the app create a key for
**OpenPGP signing**, then:

```sh
nutus gpg init --name "Your Name" --email you@example.com
nutus gpg setup
nutus gpg export      # paste this into GitHub: Settings → SSH and GPG keys → New GPG key
```

The email must be one that GitHub has verified for your account. To keep
an existing GnuPG key (and its fingerprint) instead, see
[openpgp.md](openpgp.md).

Signing is automatic within an hour of unlocking the phone; otherwise one
fingerprint covers ten minutes of signing (a whole rebase, for example).

## 6. Two-factor sign-in codes in the browser

On a site's security settings, choose to add an **authenticator app**. In
nutus, open **Codes**, tap **Add**, then **Scan QR code** and scan the code
the site shows. Check the name and the sites listed under "Sites that may
receive the code" (the address of the page where you type the code), and
save. To finish the site's setup it asks for a code: run
`nutus totp code https://that.site` on the laptop.

Then install the browser part once:

```sh
nutus setup-browser
cd extension && npm ci && npm run build
```

- **Chrome, Chromium, Brave**: open `chrome://extensions`, turn on
  **Developer mode**, **Load unpacked**, choose `extension/dist`.
- **Firefox**: open `about:debugging#/runtime/this-firefox`, **Load
  Temporary Add-on**, choose `extension/dist/manifest.json`.

Click the nutus button in the toolbar and **Allow** it on your sites. The
next time a site asks for the code, the field fills by itself.

Codes are given only to the sites you listed, only over Bluetooth, and at
most six an hour per account without asking you.

## 7. Moving existing keys to the phone

```sh
nutus import ~/.ssh/id_ed25519             # SSH login key
nutus import --purpose git-ssh ~/.ssh/git  # SSH signing key
gpg --export-secret-keys --armor KEYID > key.asc   # GnuPG key
nutus gpg import key.asc && rm key.asc
```

Imports happen only over Bluetooth, and the phone asks you first. Once the
key is on the phone, nutus offers to delete the file from the laptop. See
[ssh-import.md](ssh-import.md) for which keys go into which hardware.

## 8. When the phone is not nearby (optional)

Out of Bluetooth range, the laptop can still reach the phone through an
[ntfy](https://ntfy.sh) server for SSH logins and Git signing (never for
sign-in codes or imports). With `nutus-gms.apk` this works by itself
after the next Bluetooth connection. Otherwise, install the **ntfy** app
on the phone, then in nutus open **Laptops** and tap **Set up push**.
Details and the choice of server: [ntfy.md](ntfy.md).

## 9. Lock the laptop when you walk away (optional)

```sh
nutus walk-away on              # lock 30 s after the phone leaves
nutus walk-away on --after 60   # or another delay (10 s or more)
nutus walk-away off
```

When the Bluetooth connection to the phone has been gone for that long,
the laptop locks its screen; if the phone comes back sooner, nothing
happens. It locks once per absence and never just because the daemon
started without the phone. Turning the phone's Bluetooth off, or the phone
switching off, counts as leaving. It's a convenience, not a security
feature: unlocking is your usual password.

- **Linux:** locks through `loginctl lock-session`, which GNOME, KDE and
  most desktops follow; with a bare window manager, run a locker that
  listens for it, such as `xss-lock`.
- **macOS:** puts the display to sleep. Set System Settings → Lock Screen
  → "Require password after screen saver begins or display is turned off"
  to **Immediately**.

## 10. Certificates and other apps (optional)

Client certificates in Firefox, VPNs and cosign can use a phone key through
the PKCS#11 module: make a key with purpose **Certificates and other apps**
in the app, then `nutus pkcs11 add "LABEL" --cert CERT.pem`. Details:
[pkcs11.md](pkcs11.md).

## 11. Passkeys and the phone as a security key (optional, Linux)

The phone can act as a FIDO2 security key: websites register passkeys on
it, and `ssh-keygen -t ecdsa-sk` keeps an SSH key on it. Give the daemon
access to `/dev/uhid`, run `nutus fido on`, and choose a USB security key
when the browser asks. Each registration and sign-in is approved on the
phone. Details and the trade-off of the `/dev/uhid` rule: [fido.md](fido.md).

## Everyday use

- **Approvals**: when the phone needs you, a full-screen request shows what
  the laptop asks, separating what the phone verified from what the laptop
  only reports. Approve with your fingerprint or PIN, or decline.
- **Always ask me** (Home tab, or the button in the nutus notification):
  stops all automatic approvals; every request then needs your fingerprint.
  Use it if you think your laptop may be compromised.
- **Recent activity** (Home tab) lists what your laptops asked for. **Export
  log** saves the whole history as a JSON file.
- **The status notification**: Android requires apps running in the
  background to show one. Home has a **Turn it off** button; nutus keeps
  working without it.

## Removing things

- **A key**: in the app, **Remove** on the key. It is deleted from the
  phone's hardware and cannot be recovered; replace it on your servers and
  on GitHub first. `nutus rotate` replaces a key with a new one.
- **A laptop**: **Forget** in the **Laptops** tab, then on the laptop run
  `nutus unpair <phone>`, and remove the phone from the laptop's Bluetooth
  devices.

## Troubleshooting

| Problem | What to do |
| --- | --- |
| `nutus status` says not connected | Bluetooth on at both ends? Phone within a few metres? Open the nutus app once: if the checklist shows open steps, do them. |
| It stops working when the phone screen is off | Allow nutus to run in the background (Home checklist). Some phone makers add their own battery savers: exclude nutus there too. |
| Linux: it worked, then the phone shows as "Not paired" | The BlueZ problem in [linux-bluetooth.md](linux-bluetooth.md): remove the phone in `bluetoothctl`, forget the laptop in the app, and pair again over LE only. |
| `ssh` does not ask the phone | Check `IdentityAgent` or `SSH_AUTH_SOCK` against the path `nutus status` prints. |
| GitHub does not show Verified | The signing key must be added as a *Signing* key (SSH) or as a GPG key whose email GitHub verified for you. |
| The code field is not filled | Click the nutus toolbar button: is the site allowed? Is it listed under the account in the **Codes** tab? |
| Daemon logs | Linux: `journalctl --user -u nutus`. Any system: stop the service and run `NUTUS_LOG=debug nutus daemon`. |
