<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Away from Bluetooth: ntfy setup

When the laptop cannot reach the phone over Bluetooth, `nutus` leaves the
request on an ntfy server and wakes the phone with a push message that
says only "wake"; the phone then fetches the request and answers through
the same server. The server is untrusted: it relays Noise-encrypted
messages and sees only their size and timing (the protocol is in
`protocol/ntfy.md`).

There are two ways to wake the phone, one per build of the app:

- **F-Droid build (`nutus.apk`):** through a UnifiedPush app such as ntfy
  (setup below).
- **Google build (`nutus-gms.apk`, GitHub releases):** through Firebase,
  like most Android apps. Nothing to install or set up: the laptop learns
  the phone's Firebase address in the next Bluetooth session. The wake goes
  through a small relay that holds the Firebase key (`relay/`); it sees
  which phone is woken and when, nothing else. This build includes
  Google's non-free Firebase library (see `COPYING.gms`).

Over ntfy the phone serves SSH logins and Git signatures, with stricter
approval rules ([keys and approvals](design/keys-and-approvals.md)). TOTP codes and key import are
Bluetooth-only: the phone refuses them over ntfy, and the laptop does not
send them.

## Setup (F-Droid build)

1. Install a UnifiedPush distributor on the phone. The usual one is the
   **ntfy** app:
   - **From Google Play:** on ntfy.sh it receives pushes through Firebase,
     so it keeps no connection of its own. This uses the least battery.
     It may ask to turn off battery optimization; that is only needed for
     its "instant delivery" mode.
   - **From F-Droid:** it keeps its own connection to the server, with a
     keepalive. That uses a little more battery and needs battery
     optimization turned off for ntfy.
2. In nutus, tap **Set up away-from-Bluetooth requests**. If you have
   several distributors, pick one.
3. The laptop card shows **Away from Bluetooth: ready**. The laptop learns
   the push address the next time the phone connects over Bluetooth.
   `nutus list` on the laptop shows `away from Bluetooth: through …` once
   it has it.

When Bluetooth does not connect within 2 seconds, the daemon uses ntfy. A
request over ntfy usually takes 1 to 4 seconds, plus your approval when
one is needed.

## Limits on ntfy.sh

The public server is free. Its limits are per IP address, roughly (the
current figures are on <https://ntfy.sh/#pricing>):

- a burst of 60 requests, then one every 5 seconds;
- 250 messages a day;
- messages up to 4 KB; larger requests (RSA keys, forwarded agents) are
  sent as attachments, which ntfy.sh also allows;
- messages cached for 12 hours.

Each request costs three messages: the request, the wake (with the
F-Droid build) and the answer. SSH key listings
use the laptop's cache while the phone is away, so they cost nothing.

## Self-hosting

A self-hosted server keeps the metadata (when you log in or sign) away
from third parties. ntfy is a single Go binary; see
<https://docs.ntfy.sh/install/>.

1. Run ntfy behind HTTPS. nutus refuses plain `http` push addresses,
   except on `localhost`.
2. Topics: nutus needs anonymous read and write to its request and
   response topics (32 characters each) and to the phone's UnifiedPush
   topic, the same as ntfy.sh. If you enable `auth-default-access:
   deny-all`, allow `up*` topics (UnifiedPush) and the 32-character
   topics, or give access per topic. Allow attachments for large
   requests.
3. On the laptop, pair with `nutus pair --ntfy https://ntfy.example.org`.
   Responses go to that server.
4. In the ntfy app, set the default server to the same address
   (Settings → Default server) **before** tapping "Set up
   away-from-Bluetooth requests" in nutus. Requests go to the server the
   app registered with.

An existing pairing keeps its server. To change it, forget the laptop on
the phone, run `nutus unpair` on the laptop, and pair again with
`--ntfy`.
