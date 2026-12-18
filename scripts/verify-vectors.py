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
    timing and origin rules written here from RFC 4226/6238 and docs/design/features.md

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
    49: "import-result-msg", 50: "rotate-key-msg", 51: "rotate-result-msg",
    64: "ctap-request-msg", 65: "ctap-response-msg",
}

# Error vectors that are schema violations rather than encoding errors.
SCHEMA_ERRORS = {"unknown-type", "unsupported-version", "wrong-length", "missing-field", "out-of-range"}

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
    code = int.from_bytes(hkdf_sha256(bytes(32), ini.get_handshake_hash(), b"nutus/1/pair-code", 4), "big") % 1_000_000
    check(f"{code:06d}" == v["pairing_code"], f"{name}: pairing code")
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


def endpoint_ok(url):
    """protocol/ntfy.md: https, or http to a loopback host; no userinfo or spaces."""
    from urllib.parse import urlsplit
    if any(c.isspace() or ord(c) < 32 for c in url) or len(url) > 2048:
        return False
    try:
        u = urlsplit(url)
    except ValueError:
        return False
    if "@" in u.netloc or not u.hostname:
        return False
    if u.scheme == "https":
        return True
    return u.scheme == "http" and u.hostname in ("localhost", "127.0.0.1", "::1")


def verify_ntfy(protocol):
    data = json.loads((protocol / "vectors" / "ntfy.json").read_text())
    for v in data["topics"]:
        for label, field in ((b"nutus/1/ntfy-req", "req_topic"), (b"nutus/1/ntfy-resp", "resp_topic")):
            mac = hmac.new(h(v["pairing_key"]), label, hashlib.sha256).digest()
            topic = base64.b32encode(mac).decode().lower().rstrip("=")[:32]
            check(topic == v[field], f"ntfy: {field} {v[field]}")
    seen = {}
    for i, v in enumerate(data["replay"]):
        if abs(v["ts"] - v["now"]) > 120:
            got = "stale"
        else:
            # An id is remembered while a frame with its ts is still fresh.
            seen = {k: exp for k, exp in seen.items() if v["now"] <= exp}
            if v["id"] in seen:
                got = "replay"
            else:
                seen[v["id"]] = v["ts"] + 120
                got = None
        check(got == v.get("error"), f"ntfy: replay step {i}: got {got}")
    for v in data["endpoints"]:
        check(endpoint_ok(v["url"]) == v["ok"], f"ntfy: endpoint {v['url']}")
    for v in data["attachments"]:
        check(attachment_ok(v["url"], v["server"]) == v["ok"], f"ntfy: attachment {v['url']}")


def attachment_ok(url, server):
    """An attachment must be on the server itself: same scheme, host and port, a real path."""
    from urllib.parse import urlsplit
    if any(c.isspace() or ord(c) < 32 for c in url):
        return False
    u, s = urlsplit(url), urlsplit(server)
    return u.scheme == s.scheme and u.netloc == s.netloc and len(u.path) > 1



IMPORT_ALGS = {"secp256r1": "ecdsa-p256", "secp384r1": "ecdsa-p384", "secp521r1": "ecdsa-p521"}


def import_alg(key):
    """The nutus alg name for a private key, or None if nutus refuses it."""
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
    if isinstance(key, ed25519.Ed25519PrivateKey):
        return "ed25519"
    if isinstance(key, ec.EllipticCurvePrivateKey):
        return IMPORT_ALGS.get(key.curve.name)
    if isinstance(key, rsa.RSAPrivateKey):
        return "rsa" if 2048 <= key.key_size <= 4096 else None
    return None


def certificate_ok(der, spki):
    """The Keystore certificate: the key's own public key, self-signed."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    try:
        cert = x509.load_der_x509_certificate(der)
        pub = cert.public_key()
        same = pub.public_bytes(serialization.Encoding.DER,
                                serialization.PublicFormat.SubjectPublicKeyInfo) == spki
        cert.verify_directly_issued_by(cert)
        return same
    except Exception as e:  # noqa: BLE001 - any failure is a mismatch
        print(f"  certificate: {e}")
        return False


def verify_import(protocol):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519
    data = json.loads((protocol / "vectors" / "import.json").read_text())
    for v in data["keys"]:
        key = serialization.load_der_private_key(h(v["pkcs8"]), password=None)
        check(import_alg(key) == v["alg"], f"import: {v['name']}: alg")
        pub = key.public_key()
        spki = pub.public_bytes(serialization.Encoding.DER,
                                serialization.PublicFormat.SubjectPublicKeyInfo)
        check(spki.hex() == v["public_key"], f"import: {v['name']}: public key")
        check(v["bits"] == (key.key_size if v["alg"] == "rsa" else 0), f"import: {v['name']}: bits")
        blob = base64.b64decode(pub.public_bytes(serialization.Encoding.OpenSSH,
                                                 serialization.PublicFormat.OpenSSH).split()[1])
        fp = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
        check(fp == v["fingerprint"], f"import: {v['name']}: fingerprint")
        check(certificate_ok(h(v["certificate"]), spki), f"import: {v['name']}: certificate")
        # What the Keystore gets: Ed25519 as RFC 8410 v1 (what cryptography writes), else as sent.
        want = (key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption())
                if v["alg"] == "ed25519" else h(v["pkcs8"]))
        check(h(v["keystore_pkcs8"]) == want, f"import: {v['name']}: keystore pkcs8")
    for v in data["errors"]:
        try:
            key = serialization.load_der_private_key(h(v["pkcs8"]), password=None)
            refused = import_alg(key) is None
        except Exception:
            refused = True
        check(refused, f"import: {v['name']} must be refused")
    for v in data["ed25519_sign"]:
        key = serialization.load_der_private_key(h(v["pkcs8"]), password=None)
        check(isinstance(key, ed25519.Ed25519PrivateKey), "import: ed25519 sign key type")
        check(key.sign(h(v["message"])).hex() == v["signature"], "import: wrapped ed25519 signature")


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


# --- SSH (protocol/ssh.md), checked with the `cryptography` package -----------

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, utils


class SshError(Exception):
    pass


def ssh_read(b, i):
    if i + 4 > len(b):
        raise SshError("malformed")
    n = int.from_bytes(b[i:i + 4], "big")
    if i + 4 + n > len(b):
        raise SshError("malformed")
    return b[i + 4:i + 4 + n], i + 4 + n


def ssh_string(b):
    return len(b).to_bytes(4, "big") + b


def ssh_mpint(n):
    if n == 0:
        return ssh_string(b"")
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    if raw[0] & 0x80:
        raw = b"\0" + raw
    return ssh_string(raw)


CURVES = {"nistp256": (ec.SECP256R1(), hashes.SHA256()), "nistp384": (ec.SECP384R1(), hashes.SHA384()),
          "nistp521": (ec.SECP521R1(), hashes.SHA512())}


def ssh_key(blob):
    """An SSH wire-format key as a cryptography public key."""
    try:
        name, i = ssh_read(blob, 0)
    except SshError:
        raise SshError("unsupported-key")
    name = name.decode(errors="replace")
    if name == "ssh-ed25519":
        k, i = ssh_read(blob, i)
        key = ed25519.Ed25519PublicKey.from_public_bytes(k)
    elif name.startswith("ecdsa-sha2-") and name[11:] in CURVES:
        curve, i = ssh_read(blob, i)
        point, i = ssh_read(blob, i)
        if curve.decode() != name[11:]:
            raise SshError("unsupported-key")
        key = ec.EllipticCurvePublicKey.from_encoded_point(CURVES[name[11:]][0], point)
    elif name == "ssh-rsa":
        e, i = ssh_read(blob, i)
        n, i = ssh_read(blob, i)
        key = rsa.RSAPublicNumbers(int.from_bytes(e, "big"), int.from_bytes(n, "big")).public_key()
    else:
        raise SshError("unsupported-key")
    if i != len(blob):
        raise SshError("malformed")
    return name, key


def ssh_fingerprint(blob):
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def ssh_verify(blob, msg, sig):
    name, key = ssh_key(blob)
    alg, i = ssh_read(sig, 0)
    body, i = ssh_read(sig, i)
    alg = alg.decode(errors="replace")
    if i != len(sig):
        raise SshError("malformed")
    ok = alg in ("rsa-sha2-256", "rsa-sha2-512") if name == "ssh-rsa" else alg == name
    if not ok:
        raise SshError("bad-signature-alg")
    try:
        if name == "ssh-ed25519":
            key.verify(body, msg)
        elif name == "ssh-rsa":
            key.verify(body, msg, padding.PKCS1v15(), hashes.SHA256() if alg == "rsa-sha2-256" else hashes.SHA512())
        else:
            r, j = ssh_read(body, 0)
            s, j = ssh_read(body, j)
            der = utils.encode_dss_signature(int.from_bytes(r, "big"), int.from_bytes(s, "big"))
            key.verify(der, msg, ec.ECDSA(CURVES[name[11:]][1]))
    except InvalidSignature:
        raise SshError("bad-host-signature")


def ssh_signature(alg, raw, flags):
    if alg in ("ecdsa-p256", "ecdsa-p384", "ecdsa-p521"):
        size = {"ecdsa-p256": 32, "ecdsa-p384": 48, "ecdsa-p521": 66}[alg]
        try:
            r, s = utils.decode_dss_signature(raw)
        except ValueError:
            raise SshError("bad-signature")
        if not (0 < r < 256 ** size and 0 < s < 256 ** size):
            raise SshError("bad-signature")
        name = "ecdsa-sha2-nistp" + alg[7:]
        return ssh_string(name.encode()) + ssh_string(ssh_mpint(r) + ssh_mpint(s))
    if alg == "ed25519":
        if len(raw) != 64:
            raise SshError("bad-signature")
        return ssh_string(b"ssh-ed25519") + ssh_string(raw)
    if alg == "rsa":
        if flags & 4:
            name = b"rsa-sha2-512"
        elif flags & 2:
            name = b"rsa-sha2-256"
        else:
            raise SshError("bad-signature-alg")
        return ssh_string(name) + ssh_string(raw)
    raise SshError("bad-signature-alg")


def bind_of(b):
    return h(b["host_key"]), h(b["session_id"]), h(b["signature"]), b["forwarded"]


def verify_bind(b):
    host, sid, sig, _ = bind_of(b)
    ssh_verify(host, sid, sig)
    return ssh_fingerprint(host)


def ssh_auth(data, key, flags, binds):
    if data.startswith(b"SSHSIG"):
        raise SshError("sshsig")
    try:
        sid, i = ssh_read(data, 0)
        if data[i] != 50:
            raise SshError("not-userauth")
        user, i = ssh_read(data, i + 1)
        _service, i = ssh_read(data, i)
        method, i = ssh_read(data, i)
        if method not in (b"publickey", b"publickey-hostbound-v00@openssh.com") or data[i] == 0:
            raise SshError("not-userauth")
        alg, i = ssh_read(data, i + 1)
        kblob, i = ssh_read(data, i)
        named_host = None
        if method != b"publickey":
            named_host, i = ssh_read(data, i)
            if not named_host:
                raise SshError("not-userauth")
        if i != len(data) or not sid:
            raise SshError("not-userauth")
    except (SshError, IndexError):
        raise SshError("not-userauth")
    if kblob != key:
        raise SshError("key-mismatch")
    name, _ = ssh_key(key)
    want = ("rsa-sha2-512" if flags & 4 else "rsa-sha2-256" if flags & 2 else None) if name == "ssh-rsa" else name
    if alg.decode(errors="replace") != want:
        raise SshError("alg-mismatch")
    hosts = [verify_bind(b) for b in binds]
    if not binds:
        return {"user": user.decode(), "destination": None, "hops": []}
    if any(not b["forwarded"] for b in binds[:-1]):
        raise SshError("bad-chain")
    if binds[-1]["forwarded"]:
        return {"user": user.decode(), "destination": None, "hops": hosts}
    if h(binds[-1]["session_id"]) != sid:
        raise SshError("session-mismatch")
    if named_host is not None and named_host != h(binds[-1]["host_key"]):
        raise SshError("host-mismatch")
    return {"user": user.decode(), "destination": hosts[-1], "hops": hosts[:-1]}


def sshsig_check(data, key, flags, namespaces):
    """OpenSSH PROTOCOL.sshsig signed data, checked as protocol/ssh.md says."""
    if not data.startswith(b"SSHSIG"):
        raise SshError("not-sshsig")
    try:
        ns, i = ssh_read(data, 6)
        reserved, i = ssh_read(data, i)
        hash_alg, i = ssh_read(data, i)
        digest, i = ssh_read(data, i)
        ns, hash_alg = ns.decode(), hash_alg.decode()
    except (SshError, UnicodeDecodeError):
        raise SshError("not-sshsig")
    if i != len(data) or not ns or reserved:
        raise SshError("not-sshsig")
    if (hash_alg, len(digest)) not in (("sha256", 32), ("sha512", 64)):
        raise SshError("bad-hash")
    if ns not in namespaces:
        raise SshError("namespace")
    name, _ = ssh_key(key)
    ok = bool(flags & 6) if name == "ssh-rsa" else not flags & 6
    if not ok:
        raise SshError("alg-mismatch")
    return {"namespace": ns, "hash_alg": hash_alg}


def outcome(fn, *args):
    try:
        return fn(*args), None
    except SshError as e:
        return None, str(e)


def verify_ssh(protocol):
    data = json.loads((protocol / "vectors" / "ssh.json").read_text())
    for v in data["keys"]:
        try:
            key = serialization.load_der_public_key(h(v["spki"]))
            line = key.public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
            blob = base64.b64decode(line.split()[1])
            got = (blob.hex(), ssh_fingerprint(blob), line + " nutus", None)
        except (ValueError, TypeError, IndexError, UnsupportedAlgorithm):
            got = (None, None, None, "bad-spki")
        want = (v.get("blob"), v.get("fingerprint"), v.get("authorized_key"), v.get("error"))
        check(got == want, f"ssh: key {v['name']}")
    for v in data["signatures"]:
        sig, err = outcome(ssh_signature, v["alg"], h(v["raw"]), v["flags"])
        ok = (sig.hex() if sig else None, err) == (v.get("ssh_signature"), v.get("error"))
        if ok and sig:
            ok = outcome(ssh_verify, h(v["key"]), h(v["message"]), sig)[1] is None
        check(ok, f"ssh: signature {v['name']}")
    for v in data["session_binds"]:
        check(outcome(verify_bind, v["bind"]) == (v.get("fingerprint"), v.get("error")),
              f"ssh: session-bind {v['name']}")
    for v in data["auth"]:
        got = outcome(ssh_auth, h(v["data"]), h(v["key"]), v["flags"], v["binds"])
        check(got == (v.get("result"), v.get("error")), f"ssh: auth {v['name']}")
    for v in data["sshsig"]:
        got = outcome(sshsig_check, h(v["data"]), h(v["key"]), v["flags"], v["namespaces"])
        want = ({"namespace": v["namespace"], "hash_alg": v["hash_alg"]} if "namespace" in v else None, v.get("error"))
        check(got == want, f"ssh: sshsig {v['name']}")


# --- OpenPGP (openpgp.json): an independent encoder, plus GnuPG itself ---

PGP_OIDS = {"secp256r1": "2a8648ce3d030107", "secp384r1": "2b81040022", "secp521r1": "2b81040023"}


def pgp_mpi(b):
    b = b.lstrip(b"\0")
    bits = (len(b) - 1) * 8 + b[0].bit_length() if b else 0
    return bits.to_bytes(2, "big") + b


def pgp_key_body(spki, created):
    pub = serialization.load_der_public_key(spki)
    body = b"\x04" + created.to_bytes(4, "big")
    if isinstance(pub, ed25519.Ed25519PublicKey):
        oid = bytes.fromhex("2b06010401da470f01")
        raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return body + bytes([22, len(oid)]) + oid + pgp_mpi(b"\x40" + raw)
    if isinstance(pub, ec.EllipticCurvePublicKey):
        oid = bytes.fromhex(PGP_OIDS[pub.curve.name])
        point = pub.public_bytes(serialization.Encoding.X962,
                                 serialization.PublicFormat.UncompressedPoint)
        return body + bytes([19, len(oid)]) + oid + pgp_mpi(point)
    n = pub.public_numbers()
    return (body + bytes([1]) + pgp_mpi(n.n.to_bytes((n.n.bit_length() + 7) // 8, "big"))
            + pgp_mpi(n.e.to_bytes((n.e.bit_length() + 7) // 8, "big")))


def pgp_packet(tag, body):
    n = len(body)
    if n < 192:
        hdr = bytes([n])
    elif n < 8384:
        hdr = bytes([((n - 192) >> 8) + 192, (n - 192) & 0xff])
    else:
        hdr = b"\xff" + n.to_bytes(4, "big")
    return bytes([0xc0 | tag]) + hdr + body


def pgp_fingerprint(body):
    return hashlib.sha1(b"\x99" + len(body).to_bytes(2, "big") + body).hexdigest().upper()


PGP_HASH = {"ecdsa-p384": "sha384", "ecdsa-p521": "sha512"}
DIGEST_INFO = {"sha256": "3031300d060960864801650304020105000420"}


def pgp_sign_input(alg, hash_name, digest):
    """What the phone signs; None when it must refuse."""
    if alg not in ("ed25519", "ecdsa-p256", "ecdsa-p384", "ecdsa-p521", "rsa"):
        return None
    want = PGP_HASH.get(alg, "sha256")
    if hash_name != want or len(digest) != hashlib.new(want).digest_size:
        return None
    return bytes.fromhex(DIGEST_INFO[want]) + digest if alg == "rsa" else digest


def pgp_raw_ok(spki, sign_input, raw):
    pub = serialization.load_der_public_key(spki)
    try:
        if isinstance(pub, ed25519.Ed25519PublicKey):
            pub.verify(raw, sign_input)
        elif isinstance(pub, ec.EllipticCurvePublicKey):
            algo = {32: hashes.SHA256(), 48: hashes.SHA384(), 64: hashes.SHA512()}[len(sign_input)]
            pub.verify(raw, sign_input, ec.ECDSA(utils.Prehashed(algo)))
        else:
            return pub.recover_data_from_signature(raw, padding.PKCS1v15(), None) == sign_input
        return True
    except InvalidSignature:
        return False


def gpg(home, *args, data=None):
    return subprocess.run(["gpg", "--batch", "--no-tty", "--homedir", home, *args],
                          input=data, capture_output=True)


def gpg_colons(home, *args, data=None):
    r = gpg(home, "--with-colons", *args, data=data)
    return [l.split(":") for l in r.stdout.decode().splitlines()]



# The phone finishes the hash from the laptop's paused state: an independent
# SHA-2 compression (FIPS 180-4), checked against hashlib below.
def _sha2_k(n, bits):
    primes = [p for p in range(2, 410) if all(p % d for d in range(2, int(p ** 0.5) + 1))][:n]
    def root(p, e):
        lo, hi = 0, p << (bits * e)  # integer cube root of p * 2^(3*bits)
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if mid ** 3 <= p << (3 * bits):
                lo = mid
            else:
                hi = mid - 1
        return lo
    return [root(p, 1) & ((1 << bits) - 1) for p in primes]


SHA2 = {
    "sha256": dict(w=32, block=64, rounds=64, lenb=8, out=32,
                   s=((2, 13, 22), (6, 11, 25), (7, 18, 3), (17, 19, 10))),
    "sha384": dict(w=64, block=128, rounds=80, lenb=16, out=48,
                   s=((28, 34, 39), (14, 18, 41), (1, 8, 7), (19, 61, 6))),
    "sha512": dict(w=64, block=128, rounds=80, lenb=16, out=64,
                   s=((28, 34, 39), (14, 18, 41), (1, 8, 7), (19, 61, 6))),
}
for _p in SHA2.values():
    _p["k"] = _sha2_k(_p["rounds"], _p["w"])


def sha2_compress(name, state, blocks):
    p = SHA2[name]
    w, mask, (S0, S1, s0, s1) = p["w"], (1 << p["w"]) - 1, p["s"]
    rotr = lambda x, n: ((x >> n) | (x << (w - n))) & mask
    ws = w // 8
    h = [int.from_bytes(state[i:i + ws], "big") for i in range(0, len(state), ws)]
    for off in range(0, len(blocks), p["block"]):
        blk = blocks[off:off + p["block"]]
        m = [int.from_bytes(blk[i:i + ws], "big") for i in range(0, p["block"], ws)]
        for t in range(16, p["rounds"]):
            a = rotr(m[t - 15], s0[0]) ^ rotr(m[t - 15], s0[1]) ^ (m[t - 15] >> s0[2])
            b = rotr(m[t - 2], s1[0]) ^ rotr(m[t - 2], s1[1]) ^ (m[t - 2] >> s1[2])
            m.append((m[t - 16] + a + m[t - 7] + b) & mask)
        a, b, c, d, e, f, g, hh = h
        for t in range(p["rounds"]):
            t1 = (hh + (rotr(e, S1[0]) ^ rotr(e, S1[1]) ^ rotr(e, S1[2])) + ((e & f) ^ (~e & g))
                  + p["k"][t] + m[t]) & mask
            t2 = ((rotr(a, S0[0]) ^ rotr(a, S0[1]) ^ rotr(a, S0[2])) + ((a & b) ^ (a & c) ^ (b & c))) & mask
            a, b, c, d, e, f, g, hh = (t1 + t2) & mask, a, b, c, (d + t1) & mask, e, f, g
        h = [(x + y) & mask for x, y in zip(h, (a, b, c, d, e, f, g, hh))]
    return b"".join(x.to_bytes(ws, "big") for x in h)


def sha2_finish(name, state, hashed, tail, rest):
    p = SHA2[name]
    data = tail + rest
    total = hashed + len(data)
    data += b"\x80" + b"\0" * ((p["block"] - p["lenb"] - 1 - len(data)) % p["block"])
    data += (total * 8).to_bytes(p["lenb"], "big")
    return sha2_compress(name, state, data)[:p["out"]]


SHA2_IV = {
    "sha256": bytes.fromhex("6a09e667bb67ae853c6ef372a54ff53a510e527f9b05688c1f83d9ab5be0cd19"),
    "sha384": bytes.fromhex("cbbb9d5dc1059ed8629a292a367cd5079159015a3070dd17152fecd8f70e5939"
                            "67332667ffc00b318eb44a8768581511db0c2e0d64f98fa747b5481dbefa4fa4"),
    "sha512": bytes.fromhex("6a09e667f3bcc908bb67ae8584caa73b3c6ef372fe94f82ba54ff53a5f1d36f1"
                            "510e527fade682d19b05688c2b3e6c1f1f83d9abfb41bd6b5be0cd19137e2179"),
}


def pgp_paused(name, prefix):
    """The laptop's paused hash of `prefix`: whole blocks compressed, the rest kept."""
    block = SHA2[name]["block"]
    whole = len(prefix) // block * block
    return sha2_compress(name, SHA2_IV[name], prefix[:whole]), whole, prefix[whole:]


def verify_openpgp(protocol):
    data = json.loads((protocol / "vectors" / "openpgp.json").read_text())
    keys = {}
    for k in data["keys"]:
        body = pgp_key_body(h(k["spki"]), k["created"])
        check(h(k["public_key_packet"]) == pgp_packet(6, body),
              f"openpgp: {k['name']}: public key packet")
        check(pgp_fingerprint(body) == k["fingerprint"], f"openpgp: {k['name']}: fingerprint")
        priv = serialization.load_der_private_key(h(k["pkcs8"]), password=None)
        spki = priv.public_key().public_bytes(serialization.Encoding.DER,
                                              serialization.PublicFormat.SubjectPublicKeyInfo)
        check(spki == h(k["spki"]), f"openpgp: {k['name']}: pkcs8 matches spki")
        keys[k["name"]] = k
    for name in SHA2:
        for n in (0, 55, 56, 64, 111, 112, 128, 300):
            msg = bytes(range(256)) * 2
            st, hashed, tail = pgp_paused(name, msg[:n // 2])
            check(sha2_finish(name, st, hashed, tail, msg[n // 2:n]) == hashlib.new(name, msg[:n]).digest(),
                  f"openpgp: independent {name} over {n} bytes")
    for group in ("certificates", "signatures"):
        for v in data[group]:
            k = keys[v["key"]]
            hash_name = v.get("hash", PGP_HASH.get(k["alg"], "sha256"))
            # What the phone gets: the hashed part (v4, the signature type) and
            # the data's hash paused before it. It finishes the hash itself.
            part, hs = h(v["hashed_part"]), v["hash_state"]
            if group == "signatures":
                prefix = h(v["data"])
            else:
                body = pgp_key_body(h(k["spki"]), k["created"])
                uid = v["user_id"].encode()
                prefix = (b"\x99" + len(body).to_bytes(2, "big") + body + b"\xb4"
                          + len(uid).to_bytes(4, "big") + uid)
            check(pgp_paused(hash_name, prefix) == (h(hs["state"]), hs["hashed"], h(hs["tail"])),
                  f"openpgp: {group} {v['key']}: paused hash")
            check(part[0] == 4 and part[1] == (0x13 if group == "certificates" else 0x00)
                  and int.from_bytes(part[4:6], "big") == len(part) - 6,
                  f"openpgp: {group} {v['key']}: hashed part and signature type")
            trailer = b"\x04\xff" + len(part).to_bytes(4, "big")
            check(sha2_finish(hash_name, h(hs["state"]), hs["hashed"], h(hs["tail"]), part + trailer)
                  == h(v["digest"]), f"openpgp: {group} {v['key']}: phone-side digest")
            si = pgp_sign_input(k["alg"], hash_name, h(v["digest"]))
            check(si is not None and si.hex() == v.get("sign_input", si.hex()),
                  f"openpgp: {group} {v['key']}: sign input")
            check(pgp_raw_ok(h(k["spki"]), si, h(v["raw"])), f"openpgp: {group} {v['key']}: raw signature")
    for e in data["sign_input_errors"]:
        check(pgp_sign_input(e["alg"], e["hash"], h(e["digest"])) is None,
              f"openpgp: sign input {e['alg']}/{e['hash']} refused")
    with tempfile.TemporaryDirectory() as home:
        for c in data["certificates"]:
            r = gpg(home, "--import", data=c["armored"].encode())
            check(r.returncode == 0, f"openpgp: gpg imports certificate {c['key']}")
        rows = gpg_colons(home, "--check-sigs")
        fprs = [r[9] for r in rows if r[0] == "fpr"]
        check(sorted(fprs) == sorted(k["fingerprint"] for k in data["keys"]),
              "openpgp: gpg sees the vector fingerprints")
        sigs = [r for r in rows if r[0] == "sig"]
        check(len(sigs) == len(data["certificates"]) and all(r[1] == "!" for r in sigs),
              "openpgp: gpg checks every self-certification")
        uids = [r[9] for r in rows if r[0] == "uid"]
        check(sorted(uids) == sorted(c["user_id"] for c in data["certificates"]), "openpgp: user IDs")
        for s in data["signatures"]:
            sig = Path(home) / "sig.asc"
            doc = Path(home) / "doc"
            sig.write_text(s["armored"])
            doc.write_bytes(h(s["data"]))
            r = gpg(home, "--status-fd=1", "--verify", str(sig), str(doc))
            valid = [l.split() for l in r.stdout.decode().splitlines() if l.startswith("[GNUPG:] VALIDSIG")]
            check(r.returncode == 0 and valid and valid[0][2] == keys[s["key"]]["fingerprint"],
                  f"openpgp: gpg verifies signature {s['key']}")
    for v in data["secret_keys"]:
        with tempfile.TemporaryDirectory() as home:
            rows = gpg_colons(home, "--show-keys", data=v["armored"].encode())
            check([r[9] for r in rows if r[0] == "fpr"][0] == v["fingerprint"],
                  f"openpgp: secret {v['name']}: fingerprint (gpg)")
            check([r[9] for r in rows if r[0] == "uid"] == v["user_ids"], f"openpgp: secret {v['name']}: user IDs")
            created = [int(r[5]) for r in rows if r[0] in ("pub", "sec")][0]
            check(created == v["created"], f"openpgp: secret {v['name']}: creation time")
            pub = gpg_colons(home, "--show-keys", data=h(v["public_cert"]))
            check([r[0] for r in pub if r[0] in ("pub", "sec")] == ["pub"]
                  and [r[9] for r in pub if r[0] == "fpr"] == [r[9] for r in rows if r[0] == "fpr"],
                  f"openpgp: secret {v['name']}: public certificate")
        priv = serialization.load_der_private_key(h(v["pkcs8"]), password=None)
        check(import_alg(priv) == v["alg"], f"openpgp: secret {v['name']}: alg")
        spki = priv.public_key().public_bytes(serialization.Encoding.DER,
                                              serialization.PublicFormat.SubjectPublicKeyInfo)
        check(pgp_fingerprint(pgp_key_body(spki, v["created"])) == v["fingerprint"],
              f"openpgp: secret {v['name']}: the PKCS#8 keeps the fingerprint")
    for e in data["secret_key_errors"]:
        check(e["error"] in ("passphrase", "armor", "packet", "unsupported"),
              f"openpgp: secret error {e['name']}")


def main():
    protocol = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).parent.parent / "protocol"
    verify_cbor(protocol)
    for f, fn in [("handshake-pair.json", verify_pair), ("handshake-session.json", verify_session),
                  ("handshake-oneway.json", verify_oneway)]:
        for v in json.loads((protocol / "vectors" / f).read_text())["vectors"]:
            fn(v)
    verify_ble(protocol)
    verify_ntfy(protocol)
    verify_import(protocol)
    verify_openpgp(protocol)
    verify_totp(protocol)
    verify_ssh(protocol)
    print(f"{CHECKED} checks, {len(FAILURES)} failures")
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())
