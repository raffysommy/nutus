<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# TOTP autofill: setup and test

The phone keeps each TOTP secret in a Keystore HMAC key; the browser gets
one code at a time, only on sites you allowed, only while the phone is
connected over Bluetooth.

## On the phone

1. In the site's MFA settings, add an authenticator app. For Microsoft
   Entra ID: My Sign-Ins → Security info → Add sign-in method →
   Authenticator app → "I want to use a different authenticator app", then
   "Can't scan image?" if you want to type the key instead.
2. In nutus, **Scan a setup code** (or **Enter a key**). Check the name and
   the sites allowed to receive codes; for Entra ID the app proposes
   `https://login.microsoftonline.com` when the issuer is Microsoft;
   otherwise type it.
3. Finish the site's setup with a code: until the browser part is set up,
   `nutus totp code https://login.microsoftonline.com` prints one.

## On the laptop

1. `nutus daemon` running and connected (`nutus status`).
2. `nutus setup-browser` installs the native messaging host for the
   browsers it finds.
3. Get the extension: unzip `nutus-extension.zip` from the releases page
   into a folder of its own, or build it (`cd extension && npm ci && npm
   run build`, giving `extension/dist`).
   - Chrome: `chrome://extensions` → Developer mode → Load unpacked → that
     folder. The id must be `dhfcfkmefdolopadbbmgaapipoojlbpg`.
   - Firefox: `about:debugging#/runtime/this-firefox` → Load Temporary
     Add-on → `manifest.json` in that folder.
4. Click the nutus toolbar button: it lists the phone's accounts; **Allow
   nutus on N sites** grants access to the allow-listed sites only.

## Acceptance test (Phase 2)

Sign in at `https://login.microsoftonline.com` in Chrome and in Firefox
without touching the phone (phone unlocked within the last hour, Bluetooth
link up): the code field fills by itself; submit it.

Expected otherwise:

| Situation | Result |
|---|---|
| Phone not unlocked in the last hour, or more than 6 codes in an hour, or automatic approvals paused | The phone asks (fingerprint or PIN); the field fills after approval |
| A site not on the account's allow-list | Nothing is filled; the phone refuses even if asked |
| Phone away (no Bluetooth link) | "no phone connected"; TOTP is never sent over ntfy |

Every code given posts a silent notification on the phone and an entry in
its audit log.
