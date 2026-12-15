<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Laptop-local interfaces

These never leave the laptop and are not part of the phone protocol; they
are documented here because three programs (daemon, native host, browser
extension) must agree on them.

## Daemon API

A Unix socket, `$XDG_RUNTIME_DIR/nutus/api.sock` on Linux and
`~/Library/Application Support/nutus/api.sock` on macOS, in a 0700
directory (`NUTUS_RUNTIME_DIR` overrides the directory). One JSON object per
line in each direction; each request gets one response line.

Requests (`cmd` selects the command):

| Request | Response fields when `ok` |
|---|---|
| `{"cmd":"ping"}` | `rtt_us` |
| `{"cmd":"status"}` | `status`: `{connected, phone?, phone_reported_name?, session_since?, rekeys, last_rtt_ms?}` |
| `{"cmd":"totp-accounts"}` | `accounts`: `[{id, label, origins}]` (`id` hex) |
| `{"cmd":"totp","origin":"https://…","account":"<hex id>"?}` | `code`, `valid_for` (seconds) |

Every response has `ok` (bool) and, when not ok, `error` (text for the
user). A `totp` request whose origin is allowed by several accounts and
names none fails with `accounts` listing them; the caller repeats it with
`account`.

The daemon normalises `origin` (`https`, lower-case host, no default port,
no path), picks the account whose allow-list contains it, and sends
`TotpRequest`; the phone checks the allow-list again and applies its policy
(`docs/design/features.md`, "TOTP autofill"). A TOTP request waits up to 60 s, since the
phone may ask its user.

## Native messaging host

Host name `dev.nutus.native_host`, executable `nutus-native-host` (a link to
`nutus`, dispatched by argv[0]), installed by `nutus setup-browser` for
Chrome, Chromium, Brave and Firefox. Allowed callers: the Chromium extension
id `dhfcfkmefdolopadbbmgaapipoojlbpg` (fixed by the `key` in
`extension/manifest.json`; `--chrome-extension-id` adds others) and the
Firefox add-on `nutus@nutus.dev`.

Messages are the daemon API's request and response objects, framed as
native messaging requires (a 32-bit length in native byte order, then the
UTF-8 JSON). Only `status`, `totp-accounts` and `totp` pass; requests above
64 KiB end the host.

## Extension

The background script alone talks to the host. It takes the origin of a fill
request from the browser (`sender.origin` / the sender tab's URL), never
from the content script's message. Content scripts run only on origins that
are both on some account's allow-list and granted by the user through the
extension's toolbar popup (optional host permissions); they find the OTP
field by per-site selectors, then `autocomplete="one-time-code"`.

Content script → background: `{"type":"fill"}`; reply
`{"ok":true,"code":"123456","valid_for":24}` or
`{"ok":false,"error":"…","accounts":[…]?}`, and
`{"type":"fill","account":"<hex id>"}` after the user picks an account.
