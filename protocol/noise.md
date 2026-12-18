# Noise and ML-KEM parameters (protocol version 1)

Every channel is a Noise handshake (X25519, ChaChaPoly, BLAKE2s) whose PSK
comes from an ML-KEM-768 (FIPS 203) shared secret. Authentication is
classical: static X25519 keys pinned at pairing.

Recorded traffic stays confidential unless both X25519 and ML-KEM-768 are
broken, as long as the static ML-KEM private keys stay secret. Every
encapsulation is to the receiver's *static* ML-KEM key; there is no
ephemeral ML-KEM key. The X25519 ephemerals give classical forward secrecy,
but the post-quantum part has none: an attacker who records a session, later
obtains the receiver's ML-KEM key and can break X25519 reads the session.

Each side holds a static X25519 key pair and a static ML-KEM-768 key pair,
stored as its 64-byte seed (d ‖ z).

## Frames

Every message on a transport is one frame: a type byte, then the body.

| Type | Name | Direction | Body |
|---|---|---|---|
| 0x01 | pair-1 | phone → laptop | Noise IKpsk2 message 1 |
| 0x02 | pair-2 | laptop → phone | ML-KEM ciphertext (1088 B) ‖ Noise IKpsk2 message 2 |
| 0x03 | session-1 | initiator → responder | Noise KKpsk2 message 1 |
| 0x04 | session-2 | responder → initiator | Noise KKpsk2 message 2 |
| 0x05 | transport | both | Noise transport message |
| 0x06 | oneway | sender → receiver | ML-KEM ciphertext (1088 B) ‖ Noise Kpsk0 message |

0x00 and 0x80–0xff are reserved. A different KEM or suite gets new frame
types; there are no flags. BLE fragments frames below this layer.

## Pairing: `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`

Prologue `"nutus/1/pair"`. The phone is the initiator; it knows the laptop's
static X25519 key from the QR code (`pairing-qr` in `nutus.cddl`), which
also carries SHA-256 of the laptop's ML-KEM public key and a 32-byte
pairing secret.

```
pair-1  phone → laptop   -> e, es, s, ss       payload: pair-init {kem-alg, phone ML-KEM pk, phone name}
        laptop: ct, ss = ML-KEM.Encaps(phone ML-KEM pk)
        psk = HKDF-SHA256(salt = pairing secret, ikm = ss, info = "nutus/1/pair-psk"), 32 bytes
pair-2  laptop → phone   ct ‖ <- e, ee, se, psk   payload: pair-resp {laptop ML-KEM pk, laptop name, pairing id, pairing key}
        phone: ss = ML-KEM.Decaps(ct); same psk; checks SHA-256(laptop ML-KEM pk) against the QR code
```

- Knowing the pairing secret proves only that some device saw this QR code
  (a camera, a screen share, a shoulder): it may not be the user's phone.
  The laptop learns the answering device's static keys from pair-1.
- Pairing code: after pair-2 both sides compute
  `HKDF-SHA256(salt = none, ikm = h, info = "nutus/1/pair-code")`, where `h`
  is the final handshake hash; the first 4 bytes, big-endian, modulo 10^6,
  as 6 digits. The phone shows it and the user types it on the laptop,
  which accepts only on a match. `h` covers both static keys, both
  ephemerals and the PSK, so a different device that answered the QR code
  shows its code on its own screen only. `handshake-pair.json` carries it
  as `pairing_code`.
- The pair-1 payload is protected by X25519 only; it holds the phone's ML-KEM
  public key and name, neither of them secret. Everything from pair-2 on
  depends on the ML-KEM secret too.
- The ciphertext travels outside the Noise message. Tampering with it changes
  the PSK and pair-2 fails to decrypt.
- The QR code holds only the hash of the laptop's ML-KEM key because the
  1184-byte key would make the code hard to scan; the full key arrives
  encrypted in pair-2.
- The QR code's text is `NUTUS1:` followed by the `pairing-qr` CBOR in
  base45 (RFC 9285), so the code uses QR alphanumeric mode.
- The pairing key (32 random bytes from the laptop) is a secret shared by
  this pairing; later phases derive per-pairing keys (ntfy topics) from it.
  It travels in pair-2, which depends on the ML-KEM secret.
- After pair-2 both sides hold a transport session. Each shows the other's
  name and asks its user; each then sends `PairConfirm` (`nutus.cddl`). The
  pairing is stored only when both sent `accepted: true`. The phone's
  acceptance carries its BLE advertising key (`ble.md`), so that secret is
  never protected by X25519 alone.

## BLE sessions: `Noise_KKpsk2_25519_ChaChaPoly_BLAKE2s`

Prologue `"nutus/1/kk"`. The laptop (GATT central) is the initiator.

```
session-1  laptop → phone   -> e, es, ss        payload: session-init {kem-alg, ct}
           ct, ss = ML-KEM.Encaps(phone's static ML-KEM pk); psk = ss
session-2  phone → laptop   <- e, ee, se, psk   payload: empty
```

Then transport frames. Nonces give ordering and replay protection.

Rekeying is a new KK handshake on the same link (every hour or 2^16 frames;
`ble.md`), not Noise's in-place rekey: both sides need no shared message
count, and every period gets fresh ephemerals and a fresh ML-KEM
encapsulation (to the same static key, so no post-quantum forward secrecy).

KK needs the responder to know which laptop is connecting. A phone paired
with several laptops tries each pinned laptop key on session-1 until one
decrypts; a failed attempt costs one X25519 operation and one ML-KEM
decapsulation.

## ntfy messages: `Noise_Kpsk0_25519_ChaChaPoly_BLAKE2s`

Prologue `"nutus/1/k"`. Each request and each response is a standalone
one-way message from sender to receiver, both static keys known.

```
oneway  sender → receiver   ct ‖ -> psk, e, es, ss   payload: envelope
        ct, ss = ML-KEM.Encaps(receiver's static ML-KEM pk); psk = ss
```

Replay protection is in the envelope: random 16-byte `id`, `ts` within
±120 s, and a cache of ids seen in that window. A response carries its
request's id and is accepted once.

## Implementation notes

- The phone's static X25519 key is a Keystore key that never leaves the
  TEE. nutus-core reaches it through `StaticDh`: snow is given a random
  per-identity marker as the "private key", and a resolver routes DH with
  that marker to the Keystore. Only the static key's DH (es/ss/se as the
  pattern requires) goes to the Keystore; ephemerals stay in software.

- `snow` 0.10 with PSKs set mid-handshake (`set_psk`) for psk2.
- `libcrux-ml-kem` 0.0.13: seeded key generation and encapsulation. Received
  ML-KEM public keys pass the FIPS 203 modulus check before use.
- Deterministic ephemeral keys and KEM randomness exist only behind the
  `test-vectors` cargo feature, which release builds never enable.
