<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Moving existing SSH keys to the phone

`nutus import` moves an SSH key you already use onto the phone, so hosts
that trust it keep working. `nutus rotate` then replaces it with a key that
was generated in the phone's hardware and never existed anywhere else.

## Import

With the phone connected over Bluetooth (`nutus status`):

```sh
nutus import ~/.ssh/id_ed25519                    # a login key
nutus import ~/.ssh/id_signing --purpose git-ssh  # a Git signing key
```

- Formats: OpenSSH (with or without a passphrase; it is asked on the
  terminal), and PEM PKCS#1, PKCS#8 and SEC1. Old encrypted PEM files are
  refused: `ssh-keygen -p -f FILE` rewrites them in the OpenSSH format.
- Types: Ed25519, ECDSA P-256, P-384 and P-521, RSA 2048 to 4096 bits.
- `--protection per-use|window|app-policy` (default `window` for logins,
  `app-policy` for Git signing) and `--label`.
- The phone asks for your fingerprint, then reports where the key went:
  `strongbox` or `tee` (secure hardware), or `software` on phones that
  cannot import Ed25519: there the key is encrypted by a hardware key and
  exists in app memory while it signs.
- The key travels only inside the Bluetooth session's encryption; nutus
  never sends it over ntfy.
- Afterwards nutus offers to delete the file (`--keep` skips the
  question). On SSDs deletion is not reliable, so treat the old file as
  possibly recoverable and plan to rotate the key.

## Rotate

```sh
nutus keys                 # labels, origin, protection, storage
nutus rotate "old laptop"  # a label or an id prefix
```

The phone asks for your fingerprint and creates a new key (ECDSA P-256, in
StrongBox when the phone has it; `--alg ed25519` for Ed25519) with the same
purpose and protection. nutus prints the new `authorized_keys` line and the
host key fingerprints the old key logged in to. The old key keeps working,
marked `retiring`, until you delete it in the app once every host has the
new one. For a Git signing key, add the new key to your forge and run
`nutus git setup`.
