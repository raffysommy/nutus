#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Independent check of protocol/vectors/ against other implementations.

The Rust generator and the Rust checker share code, so on their own the
vectors prove only that nutus-core is deterministic. This script re-derives
them with unrelated libraries:

  - CBOR: cbor2 (decoding, deterministic re-encoding, diagnostic notation)
  - schema: the cddl-rs CLI (`cargo install --locked cddl@0.10.7`) against
    protocol/nutus.cddl; set CDDL to its path if it is not on PATH
  - ML-KEM-768: kyber-py (pure-Python FIPS 203)
  - Noise: noiseprotocol (pure-Python Noise, BLAKE2s/ChaChaPoly/25519)
  - HKDF-SHA256, HMAC-SHA256, base45 and BLE fragmentation: the standard
    library and code written here from the specs (RFC 9285, protocol/ble.md)
  - TOTP: hmac/hashlib, base64.b32decode and urllib.parse, with truncation,
    timing and origin rules written here from RFC 4226/6238 and DESIGN.md

Usage: python3 scripts/verify-vectors.py [protocol-dir]
Requirements: scripts/requirements-vectors.txt
"""

import base64
import hashlib
import hmac
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.parse
from pathlib import Path

import cbor2
from kyber_py.ml_kem import ML_KEM_768
from noise.connection import Keypair, NoiseConnection

FAILURES = []
CHECKED = 0


def check(cond, msg):
    global CHECKED
    CHECKED += 1
    if not cond:
        FAILURES.append(msg)
        print("FAIL", msg)


def h(s):
    return bytes.fromhex(s)


# --- CBOR -----------------------------------------------------------------

def diag(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, bytes):
        return "h'" + v.hex() + "'"
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False)
    if isinstance(v, list):
        return "[" + ", ".join(diag(x) for x in v) + "]"
    if isinstance(v, dict):
        return "{" + ", ".join(f"{diag(k)}: {diag(x)}" for k, x in v.items()) + "}"
    raise TypeError(type(v))


def deterministic(data):
    """True if data is the RFC 8949 §4.2.1 deterministic encoding of its value."""
    try:
        value = cbor2.loads(data)
    except Exception:
        return False
    if not ok_types(value):
        return False
    # cbor2 keeps wire order in dicts and canonical=True sorts keys, so
    # equality also proves sorted, unique keys and shortest forms.
    return cbor2.dumps(value, canonical=True) == data


def ok_types(v):
    if isinstance(v, (bool, int, bytes, str)):
        return True
    if isinstance(v, list):
        return all(ok_types(x) for x in v)
    if isinstance(v, dict):
        return all(isinstance(k, (int, str)) and ok_types(x) for k, x in v.items())
    return False  # floats, tags, None


# Message type number -> CDDL rule. Envelopes are validated against the rule
# for their own type: cddl-rs 0.10.7 panics when it tries a byte string
# against the text literals of other alternatives of `envelope`.
TYPE_RULE = {
    1: "hello-msg", 2: "hello-ack-msg", 3: "ping-msg", 4: "pong-msg", 5: "pair-confirm-msg",
    16: "list-keys-msg", 17: "keys-msg", 18: "sign-request-msg", 19: "sign-response-msg",
    32: "totp-request-msg", 33: "totp-response-msg", 48: "import-key-msg",
    49: "import-result-msg",
}

# Error vectors that are schema violations rather than encoding errors.
SCHEMA_ERRORS = {"unknown-type", "unsupported-version", "wrong-length", "missing-field"}

ANSI = re.compile(r"\x1b\[[0-9;]*m")


class Cddl:
    """Runs the cddl-rs CLI. Its exit status does not reflect validation
    failures, so success is read from its output."""

    def __init__(self, cddl_text):
        self.text = cddl_text
        self.bin = os.environ.get("CDDL", "cddl")
        self.tmp = tempfile.TemporaryDirectory()

    def rule_for(self, kind, raw):
        if kind != "envelope":
            return kind
        try:
            return TYPE_RULE.get(cbor2.loads(raw).get(1), "envelope")
        except Exception:
            return "envelope"

    def validates(self, kind, raw):
        rule = self.rule_for(kind, raw)
        schema = Path(self.tmp.name) / "schema.cddl"
        data = Path(self.tmp.name) / "data.cbor"
        schema.write_text(f"nutus-root = {rule}\n" + self.text)
        data.write_bytes(raw)
        r = subprocess.run([self.bin, "validate", "--cddl", str(schema), "--cbor", str(data)],
                           capture_output=True, text=True, check=False)
        out = ANSI.sub("", r.stdout + r.stderr)
        if "panicked" in out:
            raise RuntimeError(f"cddl panicked on rule {rule}: {out.strip()[:300]}")
        return r.returncode == 0 and "is successful" in out and "error validating" not in out


def verify_cbor(protocol):
    cddl = Cddl((protocol / "nutus.cddl").read_text())
    data = json.loads((protocol / "vectors" / "cbor.json").read_text())
    for v in data["vectors"]:
        name, raw, kind = v["name"], h(v["cbor"]), v["kind"]
        err = v.get("error")
        if err is None:
            if not v.get("decode_only"):
                check(deterministic(raw), f"{name}: not deterministic CBOR")
                check(cddl.validates(kind, raw), f"{name}: does not match nutus.cddl")
            if "diag" in v:
                check(diag(cbor2.loads(raw)) == v["diag"], f"{name}: diag differs")
        elif err in ("not-canonical", "malformed"):
            # Either the encoding is not deterministic, or (for a default
            # value that must be absent) the schema rejects it.
            check(not deterministic(raw) or not cddl.validates(kind, raw),
                  f"{name}: expected a non-deterministic or non-conforming encoding")
        elif err in SCHEMA_ERRORS:
            check(deterministic(raw), f"{name}: should be well-formed CBOR")
            check(not cddl.validates(kind, raw), f"{name}: schema should reject it")
        else:
            check(False, f"{name}: unknown error code {err}")


# --- ML-KEM, HKDF, Noise --------------------------------------------------

def kem_keys(party):
    seed = h(party["kem_seed"])
    ek, dk = ML_KEM_768._keygen_internal(seed[:32], seed[32:])
    check(hashlib.sha256(ek).hexdigest() == party["kem_public_sha256"],
          f"{party['device']}: ML-KEM public key hash")
    return ek, dk


def hkdf_sha256(salt, ikm, info, length=32):
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:length]


def noise(protocol_name, prologue, me, peer_public, initiator, psk, ephemeral):
    n = NoiseConnection.from_name(protocol_name.encode())
    if initiator:
        n.set_as_initiator()
    else:
        n.set_as_responder()
    n.set_prologue(prologue)
    n.set_keypair_from_private_bytes(Keypair.STATIC, h(me["static_private"]))
    if peer_public is not None:
        n.set_keypair_from_public_bytes(Keypair.REMOTE_STATIC, peer_public)
    if ephemeral:
        n.set_keypair_from_private_bytes(Keypair.EPHEMERAL, h(ephemeral))
    n.set_psks(psk=psk)
    n.start_handshake()
    return n


def verify_kem(v, receiver_ek, receiver_dk):
    ss, ct = ML_KEM_768._encaps_internal(receiver_ek, h(v["kem_encaps_rand"]))
    check(ct.hex() == v["kem_ciphertext"], f"{v['name']}: ML-KEM ciphertext")
    check(ss.hex() == v["kem_shared_secret"], f"{v['name']}: ML-KEM shared secret")
    check(ML_KEM_768.decaps(receiver_dk, ct) == ss, f"{v['name']}: ML-KEM decapsulation")
    return ct, ss


def verify_transport(v, init, resp):
    for i, m in enumerate(v["messages"][2:], start=2):
        tx, rx = (init, resp) if m["sender"] == "initiator" else (resp, init)
        frame = h(m["frame"])
        check(frame[0] == 0x05, f"{v['name']}: message {i} frame type")
        check(tx.encrypt(h(m["payload"])) == frame[1:], f"{v['name']}: message {i} ciphertext")
        check(rx.decrypt(frame[1:]) == h(m["payload"]), f"{v['name']}: message {i} plaintext")


def verify_pair(v):
    name, msgs = v["name"], v["messages"]
    phone, laptop = v["initiator"], v["responder"]
    phone_ek, phone_dk = kem_keys(phone)
    laptop_ek, _ = kem_keys(laptop)
    ct, ss = verify_kem(v, phone_ek, phone_dk)
    psk = hkdf_sha256(h(v["pairing_secret"]), ss, b"nutus/1/pair-psk")
    check(psk.hex() == v["psk"], f"{name}: psk")
    qr = cbor2.loads(h(v["qr"]))
    check(qr[1] == h(laptop["static_public"]), f"{name}: QR laptop key")
    check(qr[2] == hashlib.sha256(laptop_ek).digest(), f"{name}: QR ML-KEM hash")
    check(qr[3] == h(v["pairing_secret"]), f"{name}: QR secret")
    check(v["qr_text"] == "NUTUS1:" + base45(h(v["qr"])), f"{name}: QR text")
    check(len(cbor2.loads(h(msgs[1]["payload"]))[3]) == 32, f"{name}: pairing key")
    prologue = h(v["prologue"])
    check(prologue == b"nutus/1/pair", f"{name}: prologue")

    ini = noise(v["protocol_name"], prologue, phone, h(laptop["static_public"]), True, psk,
                phone["ephemeral_private"])
    res = noise(v["protocol_name"], prologue, laptop, None, False, psk,
                laptop["ephemeral_private"])
    f1, f2 = h(msgs[0]["frame"]), h(msgs[1]["frame"])
    init_payload = cbor2.loads(h(msgs[0]["payload"]))
    check(init_payload[1] == phone_ek, f"{name}: pair-init carries the phone ML-KEM key")
    resp_payload = cbor2.loads(h(msgs[1]["payload"]))
    check(resp_payload[0] == laptop_ek, f"{name}: pair-resp carries the laptop ML-KEM key")

    check(f1[0] == 0x01 and ini.write_message(h(msgs[0]["payload"])) == f1[1:], f"{name}: pair-1")
    check(res.read_message(f1[1:]) == h(msgs[0]["payload"]), f"{name}: pair-1 read")
    check(f2[0] == 0x02 and f2[1:1089] == ct, f"{name}: pair-2 ciphertext prefix")
    check(res.write_message(h(msgs[1]["payload"])) == f2[1089:], f"{name}: pair-2")
    check(ini.read_message(f2[1089:]) == h(msgs[1]["payload"]), f"{name}: pair-2 read")
    check(ini.get_handshake_hash().hex() == v["handshake_hash"], f"{name}: handshake hash")
    verify_transport(v, ini, res)


def verify_session(v):
    name, msgs = v["name"], v["messages"]
    laptop, phone = v["initiator"], v["responder"]
    kem_keys(laptop)
    phone_ek, phone_dk = kem_keys(phone)
    ct, ss = verify_kem(v, phone_ek, phone_dk)
    check(ss.hex() == v["psk"], f"{name}: psk is the ML-KEM shared secret")
    prologue = h(v["prologue"])
    check(prologue == b"nutus/1/kk", f"{name}: prologue")
    ini = noise(v["protocol_name"], prologue, laptop, h(phone["static_public"]), True, ss,
                laptop["ephemeral_private"])
    res = noise(v["protocol_name"], prologue, phone, h(laptop["static_public"]), False, ss,
                phone["ephemeral_private"])
    f1, f2 = h(msgs[0]["frame"]), h(msgs[1]["frame"])
    payload = cbor2.loads(h(msgs[0]["payload"]))
    check(payload == {0: 1, 1: ct}, f"{name}: session-init payload")
    check(f1[0] == 0x03 and ini.write_message(h(msgs[0]["payload"])) == f1[1:], f"{name}: session-1")
    check(res.read_message(f1[1:]) == h(msgs[0]["payload"]), f"{name}: session-1 read")
    check(f2[0] == 0x04 and res.write_message(b"") == f2[1:], f"{name}: session-2")
    check(ini.read_message(f2[1:]) == b"", f"{name}: session-2 read")
    check(ini.get_handshake_hash().hex() == v["handshake_hash"], f"{name}: handshake hash")
    verify_transport(v, ini, res)


def verify_oneway(v):
    name, m = v["name"], v["messages"][0]
    sender, receiver = v["initiator"], v["responder"]
    kem_keys(sender)
    ek, dk = kem_keys(receiver)
    ct, ss = verify_kem(v, ek, dk)
    check(ss.hex() == v["psk"], f"{name}: psk is the ML-KEM shared secret")
    prologue = h(v["prologue"])
    check(prologue == b"nutus/1/k", f"{name}: prologue")
    frame = h(m["frame"])
    check(frame[0] == 0x06 and frame[1:1089] == ct, f"{name}: ciphertext prefix")
    s = noise(v["protocol_name"], prologue, sender, h(receiver["static_public"]), True, ss,
              sender["ephemeral_private"])
    check(s.write_message(h(m["payload"])) == frame[1089:], f"{name}: Noise message")
    r = noise(v["protocol_name"], prologue, receiver, h(sender["static_public"]), False, ss, None)
    check(r.read_message(frame[1089:]) == h(m["payload"]), f"{name}: Noise read")


B45 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"


def base45(data):
    out = []
    for i in range(0, len(data), 2):
        if i + 1 < len(data):
            n = data[i] * 256 + data[i + 1]
            out += [n % 45, n // 45 % 45, n // 2025]
        else:
            out += [data[i] % 45, data[i] // 45]
    return "".join(B45[d] for d in out)


def fragments(frame, mtu, seq):
    size = min(mtu - 3, 512) - 3
    chunks = [frame[i:i + size] for i in range(0, len(frame), size)]
    out = []
    for i, c in enumerate(chunks):
        flags = (1 if i == 0 else 0) | (2 if i == len(chunks) - 1 else 0)
        out.append(bytes([flags]) + ((seq + i) % 65536).to_bytes(2, "big") + c)
    return out


def reassemble(frags):
    """Feeds fragments to a fresh reassembler; returns (frame, error)."""
    seq, buf = 0, None
    for f in frags:
        if len(f) < 4:
            return None, "bad-fragment"
        flags, s, data = f[0], int.from_bytes(f[1:3], "big"), f[3:]
        if flags & ~3:
            return None, "bad-fragment"
        if s != seq:
            return None, "sequence"
        seq = (seq + 1) % 65536
        if flags & 1:
            if buf is not None:
                return None, "bad-fragment"
            buf = b""
        elif buf is None:
            return None, "bad-fragment"
        buf += data
        if flags & 2:
            frame, buf = buf, None
    return frame, None


def verify_ble(protocol):
    data = json.loads((protocol / "vectors" / "ble.json").read_text())
    for v in data["fragmentation"]:
        frags = fragments(h(v["frame"]), v["att_mtu"], v["seq_start"])
        check([f.hex() for f in frags] == v["fragments"], f"ble: {v['name']}")
        check(all(len(f) <= v["att_mtu"] - 3 for f in frags), f"ble: {v['name']}: ATT size")
    for v in data["reassembly_errors"]:
        _, err = reassemble([h(f) for f in v["fragments"]])
        check(err == v["error"], f"ble: {v['name']}: got {err}")
    for v in data["adv_tags"]:
        check(v["period"] == v["unix_time"] // 900, f"ble: period of {v['unix_time']}")
        tag = hmac.new(h(v["adv_key"]), b"nutus/1/adv" + v["period"].to_bytes(8, "big"),
                       hashlib.sha256).digest()[:8]
        check(tag.hex() == v["tag"], f"ble: adv tag at {v['unix_time']}")
    for v in data["pairing_adv_tags"]:
        tag = hashlib.sha256(b"nutus/1/pair-adv" + h(v["pairing_secret"])).digest()[:8]
        check(tag.hex() == v["tag"], "ble: pairing adv tag")


# --- TOTP -----------------------------------------------------------------

HASHES = {"hmac-sha1": hashlib.sha1, "hmac-sha256": hashlib.sha256, "hmac-sha512": hashlib.sha512}


def hotp(key, alg, counter, digits):
    mac = hmac.new(key, counter.to_bytes(8, "big"), HASHES[alg]).digest()
    off = mac[-1] & 0x0F
    value = int.from_bytes(mac[off:off + 4], "big") & 0x7FFFFFFF
    return mac, str(value % 10 ** digits).zfill(digits)


def otpauth(uri):
    """Parses an otpauth URI (Key Uri Format); returns (fields, error)."""
    parts = urllib.parse.urlsplit(uri.strip())
    if parts.scheme.lower() != "otpauth" or parts.netloc.lower() != "totp":
        return None, "not-totp"
    raw_label = parts.path[1:]
    if re.search(r"%(?![0-9A-Fa-f]{2})", raw_label + "&" + parts.query):
        return None, "bad-encoding"
    label = urllib.parse.unquote_plus(raw_label, errors="strict")
    issuer, account = label.split(":", 1) if ":" in label else ("", label)
    q = {k.lower(): v for k, v in urllib.parse.parse_qsl(parts.query, keep_blank_values=True)}
    fields = {"issuer": q.get("issuer", issuer).strip(), "account": account.strip(),
              "alg": "hmac-sha1", "digits": 6, "period": 30}
    secret = q.get("secret")
    if secret is not None:
        cleaned = re.sub(r"[ =-]", "", secret).upper()
        if not re.fullmatch(r"[A-Z2-7]*", cleaned):
            return None, "bad-secret"
        decoded = base64.b32decode(cleaned + "=" * (-len(cleaned) % 8))
        if len(decoded) < 10:
            return None, "bad-secret"
        fields["secret"] = decoded.hex()
    if "algorithm" in q:
        alg = {"SHA1": "hmac-sha1", "SHA256": "hmac-sha256", "SHA512": "hmac-sha512"}.get(q["algorithm"].upper())
        if alg is None:
            return None, "bad-algorithm"
        fields["alg"] = alg
    if "digits" in q:
        if not q["digits"].isdigit() or not 6 <= int(q["digits"]) <= 8:
            return None, "bad-digits"
        fields["digits"] = int(q["digits"])
    if "period" in q:
        if not q["period"].isdigit() or not 1 <= int(q["period"]) <= 300:
            return None, "bad-period"
        fields["period"] = int(q["period"])
    if "secret" not in fields:
        return None, "bad-secret"
    return fields, None


def origin(text):
    """Serialised https origin (lower-case host, no default port), or None."""
    t = text.strip()
    if "://" in t:
        scheme, _, t = t.partition("://")
        if scheme.lower() != "https":
            return None
    t = t[:-1] if t.endswith("/") else t
    if not t or any(c in t for c in "/?#@\\"):
        return None
    host, port = t, None
    if ":" in t:
        host, p = t.rsplit(":", 1)
        if not p.isdigit() or int(p) > 65535:
            return None
        port = None if int(p) == 443 else int(p)
    host = host.lower()
    label = re.compile(r"(?!-)[a-z0-9-]{1,63}(?<!-)")
    if len(host) > 253 or "." not in host or not all(label.fullmatch(x) for x in host.split(".")):
        return None
    return f"https://{host}" + (f":{port}" if port else "")


def verify_totp(protocol):
    data = json.loads((protocol / "vectors" / "totp.json").read_text())
    for v in data["hotp"]:
        mac, code = hotp(h(v["secret"]), v["alg"], v["counter"], v["digits"])
        check(mac.hex() == v["hmac"] and code == v["code"], f"totp: {v['name']}")
    for v in data["code_time"]:
        p, t = v["period"], v["unix_time"]
        counter, left = t // p, p - t % p
        if left < 5:
            counter, left = counter + 1, left + p
        check((counter, left) == (v["counter"], v["valid_for"]), f"totp: code time at {t}")
    for v in data["otpauth"]:
        fields, err = otpauth(v["uri"])
        check(fields == v.get("parsed") and err == v.get("error"), f"totp: {v['uri']}: {fields} {err}")
    for v in data["origins"]:
        check(origin(v["input"]) == v["origin"], f"totp: origin {v['input']}")


def main():
    protocol = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).parent.parent / "protocol"
    verify_cbor(protocol)
    for f, fn in [("handshake-pair.json", verify_pair), ("handshake-session.json", verify_session),
                  ("handshake-oneway.json", verify_oneway)]:
        for v in json.loads((protocol / "vectors" / f).read_text())["vectors"]:
            fn(v)
    verify_ble(protocol)
    verify_totp(protocol)
    print(f"{CHECKED} checks, {len(FAILURES)} failures")
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())
