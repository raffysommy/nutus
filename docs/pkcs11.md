<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Certificates and other apps (PKCS#11)

Many programs use keys through PKCS#11, the standard interface for smart cards
and security keys: Firefox and Thunderbird client certificates, OpenVPN,
OpenSSL, `ssh` with `PKCS11Provider`, cosign. nutus has a PKCS#11 module,
`libnutus_pkcs11.so`, that shows them a token called **nutus** holding phone
keys. When a program signs, the phone asks you (or not, under the key's
protection), signs, and the module checks the signature before handing it
back.

The key never leaves the phone. Its certificate does not need to be secret
and stays on the laptop.

## 1. A key on the phone

In the app, **Keys** → **New key** → **Certificates and other apps
(PKCS#11)**. That makes an ECDSA P-256 key in the phone's security chip.

Or move an existing key there (ECDSA P-256 or RSA, over Bluetooth only):

```sh
nutus import --purpose pkcs11 my-key.pem
```

## 2. Put it on the token

```sh
nutus pkcs11 add "my key" --cert my-cert.pem
```

`--cert` is optional (cosign, for example, needs none) and must be the
certificate for that key; run `add` again to replace it. `nutus pkcs11 list`
shows the keys on the token, their PKCS#11 URIs and where the module is;
`nutus pkcs11 remove "my key"` takes one off (it stays on the phone).

Programs read the token when they load the module: restart them after a
change.

To get a certificate, make a certificate request (CSR) with the key through
the module, for example with OpenSSL's PKCS#11 provider, and send it to your
certificate authority.

## 3. Load the module

The module is `/usr/lib/nutus/libnutus_pkcs11.so` with the `.deb` and `.rpm`
packages (`nutus pkcs11 list` prints its path).

- **Firefox, Thunderbird:** Settings → Privacy & Security → Security Devices →
  Load, then pick the module. A site that asks for a client certificate now
  offers the phone key's certificate.
- **cosign:**
  `cosign sign --key "pkcs11:token=nutus;object=my%20key?module-path=/usr/lib/nutus/libnutus_pkcs11.so" IMAGE`
  (cosign's builds with PKCS#11 support are named `…-pivkey-pkcs11key-…`).
- **OpenVPN:** `pkcs11-providers /usr/lib/nutus/libnutus_pkcs11.so` and
  `pkcs11-id` from `openvpn --show-pkcs11-ids /usr/lib/nutus/libnutus_pkcs11.so`.
- **ssh:** `ssh -I /usr/lib/nutus/libnutus_pkcs11.so host` works, but for SSH
  the nutus agent is simpler and the phone checks more (the server, the
  forwarding hops).

No PIN: if a program asks for one, any value works. The phone is what
approves.

## Limits

- **Firefox from Snap or Flatpak** cannot use the module: the sandbox hides
  the daemon from it. Use Firefox from Mozilla's APT repository or tarball.
- **RSA keys and TLS 1.3:** TLS 1.3 signs with RSA-PSS, which the phone's
  Keystore cannot do over a digest computed on the laptop. RSA keys work for
  TLS 1.2, OpenVPN and signatures with PKCS#1 v1.5; for TLS 1.3 client
  certificates use an ECDSA key.
- **SHA-1** signatures are refused.
- What the phone shows about the request (which program, which mechanism)
  is reported by the laptop, so it is marked as reported, not verified.
