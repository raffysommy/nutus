# BLE link (protocol version 1)

The phone is the GATT server and advertiser; the laptop is the GATT central.
The BLE link carries the frames of `noise.md`. Security rests on Noise with
pinned keys; BLE bonding and link encryption are defence in depth.

Vectors: `vectors/ble.json` (fragmentation, reassembly errors, advertising
tags).

## GATT

| | UUID | Properties | Permissions |
|---|---|---|---|
| service | `f3acde1a-5c98-4ba4-a878-e0fb10987b78` | | |
| `rx` (laptop → phone) | `f2996749-6c24-490c-bddd-555e1a22b497` | write without response | encrypted write |
| `tx` (phone → laptop) | `64a3235b-b48d-4518-836c-f673e21ee22f` | notify | CCCD: encrypted write |

- Both characteristics require an encrypted link, so the first access
  triggers OS bonding (LE Secure Connections, numeric comparison on both
  screens). The phone refuses connections from devices it has not bonded
  with, except while a pairing screen is open.
- The laptop requests an ATT MTU of 517 after connecting. Until the exchange
  completes both sides use 23.
- One link carries one Noise session at a time.

## Fragments

Every frame is split into fragments, each one ATT value (a write to `rx` or
a notification on `tx`):

```
fragment = flags (1 byte) ‖ seq (2 bytes, big-endian) ‖ data (≥ 1 byte)
flags    = 0x01 first fragment of a frame | 0x02 last fragment of a frame
```

- A fragment carries at most `min(ATT_MTU − 3, 512) − 3` bytes of data: 17 at
  the minimum MTU, 509 at 517.
- `seq` counts fragments in one direction of one link, starting at 0
  and wrapping at 2^16. It detects lost or reordered values (a full
  notification queue drops silently on some stacks).
- Other flag bits are reserved and must be 0. A frame ends at the fragment
  with flag 0x02 and is at most 66624 bytes (type byte, ML-KEM ciphertext,
  one Noise message).
- Any reassembly error (sequence gap, reserved flag, empty data, a first
  fragment inside a frame or a continuation outside one, too long) is fatal:
  the receiver disconnects and both sides start over with a new session.

A link starts when the laptop enables notifications on `tx` (CCCD write
0x0001). Enabling them again on the same connection starts a new link: the
phone drops all reassembly, handshake and session state of the old one and
both sides count `seq` from 0 again. Disabling them, or disconnecting, ends
the link. (A Bluetooth stack may keep a connection up after the laptop's
process exits; the next process's subscription then still gets a clean
link.)

A bonded laptop may hold a GATT cache taken while the phone's service was
not registered (the app was stopped). If a laptop connects and does not
subscribe within 5 s, and no other laptop is subscribed, the phone
registers the service again; the stack then sends Service Changed. A
laptop that does not find the service after discovery waits up to 12 s
for it to appear before disconnecting.

## Advertising

The phone advertises only while the app holds at least one pairing:

```
flags (3 bytes) ‖ service data, 128-bit UUID (AD type 0x21):
    service UUID (16 bytes) ‖ tag (8 bytes)            → 29 of 31 bytes
tag    = HMAC-SHA256(adv-key, "nutus/1/adv" ‖ period as u64 big-endian)[0..8]
period = floor(unix time / 900)
```

- `adv-key` is 32 random bytes per phone, created with the phone's identity
  and given to each laptop in the phone's `PairConfirm` (`nutus.cddl`),
  which travels over the hybrid-protected pairing session.
- The advertisement carries no name and no service UUID list. The tag
  changes every 15 minutes, as does the random resolvable address Android
  uses, so a passive observer cannot link advertisements across periods
  without the key.
- The laptop accepts tags for the current period and the periods next to it
  (clock skew, a rotation during a scan), then connects.

### Pairing

During pairing the laptop knows no adv key yet. The phone advertises the
service data with the tag

```
pairing tag = SHA-256("nutus/1/pair-adv" ‖ pairing secret)[0..8]
```

for the pairing secret of the QR code it just scanned, until pairing ends or
2 minutes pass. The laptop showing that QR code looks for this tag, connects
and subscribes to `tx`; the phone sends `pair-1` as a notification, the
laptop writes `pair-2` to `rx`, and both send `PairConfirm` over the new
session. Bonding happens at the first encrypted access, while the user is
at both devices.

## Session lifetime

1. The laptop connects, subscribes to `tx` and writes `session-1` to `rx`;
   the phone answers `session-2` on `tx` (`noise.md`). With several pairings
   the phone tries each paired laptop's key until `session-1` decrypts.
2. The laptop sends `Hello`; the phone answers `HelloAck`.
3. The laptop sends `Ping` every 30 seconds when idle; three unanswered
   pings, or a disconnect, end the session. Once a ping is unanswered, the
   next ones follow 10 seconds apart; when a request goes unanswered, the
   laptop pings at once. (The phone's Bluetooth stack can keep the
   connection up after the app stops; the pings notice that.)
4. Rekeying: after an hour or 2^16 frames in either direction, the laptop
   waits until no request is outstanding and writes a new `session-1` on the
   same link. The phone answers `session-2` and switches to the new session;
   the laptop switches when it reads `session-2`. The link is ordered, so
   frames before `session-2` use the old keys and frames after it the new
   ones. A failed rekey ends the link.
5. Reconnecting: the laptop scans again, backing off from 1 s to 30 s.
