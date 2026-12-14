<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# OpenPGP signing for Git

`nutus-gpg` stands in for `gpg` when Git signs: it computes the signature's
digest, the phone signs it with an `openpgp` key, and the signature verifies
with any OpenPGP tool and shows as Verified on GitHub. Everything else Git
asks of `gpg` (verification, key listing) goes to the real `gpg`.

## A new key

1. In the app, create a key with the purpose **OpenPGP signing**.
2. Make its certificate (the user ID is certified on the phone; use an email
   GitHub knows, such as your `users.noreply.github.com` address):

   ```sh
   nutus gpg init --name "Your Name" --email you@example.org
   ```

3. `nutus gpg setup` sets `gpg.format`, `gpg.program`, `user.signingkey`,
   `commit.gpgsign` and `tag.gpgsign` (`--local` for one repository, `--dry-run`
   to see them) and imports the certificate into your GnuPG keyring.
4. Add the key to GitHub: `nutus gpg export | gh gpg-key add -`, or paste
   `nutus gpg export` in Settings, SSH and GPG keys.

## An existing GnuPG key

```sh
gpg --export-secret-keys --armor KEYID > key.asc
nutus gpg import key.asc        # Bluetooth only; approve on the phone
shred -u key.asc
nutus gpg setup
```

The key keeps its creation time, so its fingerprint and the signatures
GitHub already shows as Verified stay as they are; `nutus` checks the
fingerprint after the import. `--key FINGERPRINT` picks a signing subkey
instead of the primary key. Once signing works, remove the secret from GnuPG
with `gpg --delete-secret-keys FINGERPRINT`.

## Approval

OpenPGP keys follow the Git signing policy: with `app-policy` the phone
signs automatically over Bluetooth while it was unlocked recently, and asks
otherwise (always over ntfy, or with `per-use`). The phone sees only a
digest; the commit subject it shows is reported by the laptop.
