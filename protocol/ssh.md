<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# SSH (protocol version 1)

How an `ssh` sign request is built by the laptop and checked by the phone.
`crates/nutus-core/src/ssh.rs` implements it; `vectors/ssh.json` pins it.

## Keys

`KeyInfo` carries a key's DER SubjectPublicKeyInfo (key 8). The laptop turns
it into the SSH wire form (RFC 4253, 6.6; RFC 5656; RFC 8709) to list it in
the agent and print `authorized_keys` lines. Supported: ECDSA P-256, P-384,
P-521, Ed25519, RSA. Fingerprints are OpenSSH's: `SHA256:` and the
unpadded base64 SHA-256 of the wire form.

## Sign request

`sign-request` for an `ssh-auth` key, payload kind `ssh`:

- `data`: the bytes the agent client asked to sign, unchanged.
- `flags`: the ssh-agent flags (2 = `rsa-sha2-256`, 4 = `rsa-sha2-512`).
- `session-binds`: every `session-bind@openssh.com` the client sent on that
  agent connection, in order, each `{host key, session identifier, host
  signature, forwarded}`. The laptop drops a connection's request if one of
  its bindings did not verify (the agent answered the extension with
  failure); the phone verifies them again.
- context (reported, shown as such): the agent client's process name.

## Checks on the phone

In this order; the first failure is the error code.

1. `data` starting with `SSHSIG` → `sshsig` (SSHSIG blobs go to `git-ssh`
   keys only).
2. `data` must be exactly a publickey user-authentication request (RFC
   4252, 7): `string session-id, byte 50, string user, string service,
   string "publickey", bool TRUE, string alg, string key` with a non-empty
   session id, or the same with method
   `"publickey-hostbound-v00@openssh.com"` followed by a non-empty `string
   host-key` (OpenSSH 8.9+, `PROTOCOL` 2.5: the server refuses the
   signature unless that is its own host key) → else `not-userauth`.
3. `key` must be the request's key → `key-mismatch`.
4. `alg` must be the key's signature algorithm: its type for ECDSA and
   Ed25519; for RSA `rsa-sha2-512` with flag 4, else `rsa-sha2-256` with
   flag 2; SHA-1 `ssh-rsa` is refused → `alg-mismatch`.
5. Each binding's host signature must verify over its session identifier
   with its host key; RSA host signatures must be `rsa-sha2-256` or
   `rsa-sha2-512` → `bad-host-signature`, `bad-signature-alg`,
   `unsupported-key`.
6. Every binding but the last must be marked forwarded → `bad-chain`.
7. If the last binding is not forwarded, its session identifier must equal
   the request's → `session-mismatch`. That host is the **verified
   destination**; the earlier ones are the **hops** the agent was forwarded
   through, in order from the laptop. A host key named in the request
   (hostbound method) must be the verified destination's →
   `host-mismatch`.
8. If the last binding is forwarded, the request is for a host beyond it:
   the destination is **unknown**, the hops are all the bindings. With no
   bindings the destination is unknown and there are no hops.

The user name, service and anything in the context are reported by the
laptop and shown as such.

## Signature

The Keystore returns DER `ECDSA-Sig-Value` (ECDSA), 64 raw bytes (Ed25519)
or a raw PKCS#1 v1.5 signature (RSA). The phone answers with the SSH
signature `string alg, string blob`: for ECDSA the blob is `mpint r, mpint
s` (RFC 5656, 3.1.2); RSA uses the algorithm the flags chose. The laptop
verifies it against the key before answering the agent client.
