<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# ntfy transport (protocol version 1)

The fallback when no BLE session comes up: each request and each response
is one standalone `oneway` frame (`noise.md`, "ntfy messages"), carried by
an ntfy server. The server is untrusted: it sees sizes, timing and topic
names, never contents, and can only drop or delay messages. TLS to it is
defence in depth.

## Where messages go

- **Requests (laptop → phone)** go to the phone's UnifiedPush endpoint for
  this pairing. A UnifiedPush distributor (the ntfy app) chooses its own
  topic, so the phone reports the endpoint to the laptop: `hello-ack` key 3,
  in every BLE session while it has one. The laptop keeps the last endpoint
  per pairing. The endpoint must be an `https` URL (`http` only for a
  loopback host, for tests).
- **Responses (phone → laptop)** go to the pairing's `resp` topic on the
  ntfy server from the pairing QR code (`pairing-qr` key 5):

  ```
  resp topic = first 32 characters of
               base32(HMAC-SHA256(pairing key, "nutus/1/ntfy-resp"))
  ```

  base32 is RFC 4648 with the lowercase alphabet `a`–`z`, `2`–`7` and no
  padding. The pairing key is the 32-byte key from `pair-resp`. The name is
  not secret; it only keeps pairings apart.

An earlier draft also derived a `req` topic. A distributor picks its own
topic, so the endpoint replaces it.

## Encoding on the wire

- **Request:** HTTP `POST` of the raw frame bytes (`0x06 ‖ ML-KEM ciphertext
  ‖ Noise message`) to the endpoint, at most 4096 bytes (the UnifiedPush
  message limit). The distributor hands the same bytes to the app.
- **Response:** HTTP `POST` to `<server>/<resp topic>` whose body is the
  frame in base64 (RFC 4648 §4, padded). Bodies over the server's message
  limit (4096 on ntfy.sh) become an attachment; the laptop reads the frame
  from the attachment then.
- **Subscription:** the laptop reads `GET <server>/<resp topic>/json` with
  `since=` a few seconds before its request, so a response published before
  the stream opens is still delivered from the server's cache.

## Checks

The receiver of a `oneway` frame (`noise.md`) knows the sender: the phone
from the endpoint's UnifiedPush instance (one per pairing), the laptop from
the topic. Then, on the decoded envelope:

1. `ts` within ±120 s of the receiver's clock, else `stale`.
2. The phone: `id` not seen in the past 240 s (twice the window), else
   `replay`; ids are remembered for 240 s.
3. The laptop: the response's `id` is that of a request still waiting, and
   is accepted once; anything else is dropped.

A request is answered within 60 s or the laptop gives up; the phone refuses
requests outside the window above, so an old request cannot be replayed
later through the server's cache.

## What the phone does over ntfy

- `ping`, `list-keys` and `sign-request` are answered.
- `totp-request` and `import-key` are refused ("not over ntfy"): both rely
  on proximity.
- The approval policy gets `via = ntfy` (`policy.rs`): SSH asks for a
  biometric, then allows the same key and verified host for 300 s; a new
  host or a forwarded agent asks every time, with the host key fingerprint
  to confirm. Git signatures ask, then allow the same key for 600 s.
