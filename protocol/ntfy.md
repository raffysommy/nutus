<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# ntfy transport (protocol version 1)

The fallback when no BLE session comes up: each request and each response
is one standalone `oneway` frame (`noise.md`, "ntfy messages"), carried by
an ntfy server. The server is untrusted: it sees sizes, timing and topic
names, never contents, and can only drop or delay messages. TLS to it is
defence in depth.

## Where messages go

Both directions use topics on the ntfy server from the pairing QR code
(`pairing-qr` key 5), named from the pairing key:

```
req topic  = first 32 characters of
             base32(HMAC-SHA256(pairing key, "nutus/1/ntfy-req"))
resp topic = first 32 characters of
             base32(HMAC-SHA256(pairing key, "nutus/1/ntfy-resp"))
```

base32 is RFC 4648 with the lowercase alphabet `a`–`z`, `2`–`7` and no
padding. The pairing key is the 32-byte key from `pair-resp`. The names are
not secret; they only keep pairings apart.

- **Requests (laptop → phone)** take two steps:
  1. The laptop publishes the frame to the `req` topic.
  2. It then sends a **wake** to the phone's push address for this pairing.
     The wake carries no data: the phone treats any push message on that
     pairing's registration as a wake and ignores its content. The laptop
     sends the 4 ASCII bytes `wake`.

  On a wake, the phone reads the `req` topic (below) and answers every
  request it has not answered yet. A server may make a message readable
  only a moment after accepting it (ntfy.sh: about a second), and a wake
  can arrive sooner, so while a read finds nothing new the phone reads
  again, after 1, 2 and 3 more seconds. Wakes that arrive during a read may
  be served by one later read, which then reads again while it has found
  fewer new requests than those wakes. The replay cache (below) makes reading
  the same request twice harmless.
- **Responses (phone → laptop)** go to the `resp` topic.

The push address is a UnifiedPush endpoint, which the phone reports to the
laptop in `hello-ack` key 3, in every BLE session while it has one. The
laptop keeps the last one per pairing. It must be an `https` URL (`http`
only for a loopback host, for tests).

### Other push addresses

A phone build without a UnifiedPush distributor reports a `push-address`
in `hello-ack` key 4 instead (or as well). Its `kind` is open text; a
laptop ignores kinds it does not know. Known kinds:

- `"fcm"`: `address` is a Firebase Cloud Messaging registration token, and
  `relay` the `https` base URL of the wake relay that holds the Firebase
  key of the phone's build (a laptop may fall back to a relay it is
  configured with). The wake is `POST <relay>/wake` with the JSON body
  `{"token": "<address>"}`. The relay sends the token an FCM data message
  `{"nutus": "wake"}` at high priority with a 120 s time to live, and
  answers 204 when sent, 410 when Firebase no longer knows the token (the
  laptop drops it), 429 when rate-limited, and 400, 502 or 503 otherwise.
  The relay sees which tokens are woken and when, and nothing else.

When a pairing has both, the laptop wakes through key 4 if it knows the
kind, and through key 3 otherwise. A `hello-ack` that carries key 3 or
key 4 replaces both for that pairing (an absent one is forgotten, so
switching between builds works); one with neither changes nothing, since
the phone may not have its address yet.

Before protocol version 1 was released, requests were posted whole to the
push address. That limited them to 4096 bytes (the UnifiedPush message
limit), which an SSH request with RSA-4096 keys through a forwarded agent
exceeds; the wake has no such limit.

## Encoding on the wire

- **Publishing** a frame (request or response): HTTP `POST` to
  `<server>/<topic>` whose body is the frame in base64 (RFC 4648 §4,
  padded), at most 64 KiB of base64. Bodies over the server's message limit
  (4096 on ntfy.sh) become an attachment.
- **Wake:** HTTP `POST` of the body `wake` to the push address.
- **Reading** a topic: `GET <server>/<topic>/json` with `since=` a few
  seconds before the request (the laptop, streaming, for responses) or the
  start of the freshness window (the phone, with `poll=1`, for requests), so
  messages published before the read are still delivered from the server's
  cache. Each line is a JSON object; only lines with `"event": "message"`
  count. The frame is the base64 in `message`, or, when the line has an
  `attachment`, the base64 body at `attachment.url`. An attachment URL must
  start with `<server>/` (same scheme, host and port as the server):
  anything else is ignored, so the server cannot send the reader elsewhere.
  Bodies over 64 KiB are ignored.

## Checks

The receiver of a `oneway` frame (`noise.md`) knows the sender from the
topic it read the frame from: each topic belongs to one pairing. Then, on the decoded envelope:

1. `ts` within ±120 s of the receiver's clock, else `stale`.
2. The phone: `id` not seen while a frame with it could still be fresh,
   else `replay`. An id is remembered until its `ts` leaves the window
   (`ts` + 120 s on the receiver's clock), and the phone keeps the list
   across restarts.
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
