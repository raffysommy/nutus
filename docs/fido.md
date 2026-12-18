<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Passkeys and the phone as a security key (Linux)

nutus can make your phone act as a FIDO2 security key for the laptop:
websites register **passkeys** on it, and OpenSSH can use it for
`ecdsa-sk` keys. Every registration and every sign-in is approved on the
phone with your fingerprint or screen lock.

## How it works

While the phone is connected over Bluetooth and the feature is on, the
nutus daemon creates a virtual USB security key called **nutus phone
security key**. Browsers, `libfido2` and OpenSSH see it like any other key.
Each request goes to the phone, which keeps the credentials (one hardware
key per site, in StrongBox where the phone has it) and asks you. When the
phone goes away, the virtual key disappears, so nothing waits on a key that
cannot answer. Requests never go over ntfy.

## Set up

1. **Let the daemon create the virtual key.** It needs read and write access
   to `/dev/uhid`, which on most systems only root has. The simplest way is
   a udev rule for a group you are in:

   ```sh
   sudo groupadd --system uhid
   sudo usermod -aG uhid "$USER"
   echo 'KERNEL=="uhid", SUBSYSTEM=="misc", GROUP="uhid", MODE="0660"' |
     sudo tee /etc/udev/rules.d/70-nutus-uhid.rules
   sudo udevadm control --reload && sudo udevadm trigger --name-match=uhid
   ```

   Log out and back in for the group to apply. **Know what this allows:**
   any program running as you can then create virtual input devices,
   keyboards included, which on Wayland and on text consoles it otherwise
   could not. nutus itself only ever creates a FIDO device (no keyboard
   report descriptor). A small privileged helper that can make nothing but
   FIDO devices is planned, to remove this trade-off.

2. **Turn it on:** `nutus fido on`. Running `nutus fido` shows the setting
   and warns if `/dev/uhid` is not accessible. `nutus fido off` turns it off.

Browsers reach the virtual key through the standard udev rules for
security keys (`60-fido-id.rules`, present on systemd distributions): the
device is tagged `ID_FIDO_TOKEN` and given to the **active seat user**,
whoever that is. So the key exists only while your own graphical session
is the active one: switch to another user and nutus removes it, which also
cuts off anything that had it open; switch back and it returns. A
systemd user service finds your graphical session through logind. On
shared computers, `nutus fido off` still keeps the key off entirely.

## Use

- **Websites:** register a passkey or a security key as usual; when the
  browser asks, choose a USB security key. The phone shows **Create a
  passkey for SITE?**; later sign-ins show **Sign in to SITE?**. Tested on
  webauthn.io with Google Chrome.
- **OpenSSH:** `ssh-keygen -t ecdsa-sk` makes a key whose private half is
  on the phone; add `-O resident` for a key you can recover with
  `ssh-keygen -K`. Each use asks on the phone.
- **The app:** Keys → **Passkeys and security key** lists the credentials;
  **Remove** deletes one for good. `nutus keys` lists them too (not over
  ntfy, where site and account names stay private).

## What it does and does not do

- CTAP 2.0 with built-in user verification: no PIN. Every approval asks for
  your fingerprint or screen lock, so sites see both "user present" and
  "user verified".
- ES256 (ECDSA P-256) only, which every site accepts.
- `hmac-secret` is supported (for example `systemd-cryptenroll
  --fido2-device`); not yet tested end to end. It always needs your
  approval: setups that ask for the secret without user presence (such as
  `--fido2-with-user-presence=no`) are refused.
- Every use needs your approval, so `no-touch-required` SSH keys and
  `pam_u2f` with `userpresence=0` do not work silently with nutus.
- Attestation is **self attestation**: the credential signs its own
  registration. A phone app cannot prove it is a particular hardware model,
  so sites that require a vendor attestation (some enterprise policies)
  will refuse it. nutus does not imitate one.
- The signature counter stays at 0, as for most passkey providers.
- Browsers check silently, without asking you, whether the key holds a
  credential for the site; the phone answers those checks without a prompt
  and leaves them out of the activity log. Such a check reveals only that
  the credential exists, never a usable signature or secret.
- Linux only for now. macOS and Windows have their own passkey-provider
  APIs; each is a separate piece of work.
