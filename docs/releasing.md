<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Releasing

A release is a `vX.Y.Z` tag. `.github/workflows/release.yml` then builds
everything, waits for a maintainer to approve the signing, and publishes a
GitHub release with:

| File | What |
| --- | --- |
| `nutus-x86_64-unknown-linux-gnu` | laptop binary for Linux (reproducible) |
| `nutus-aarch64-apple-darwin` | laptop binary for macOS on Apple silicon |
| `nutus.apk` | Android app, F-Droid build (`foss`), signed |
| `nutus-gms.apk` | Android app with Firebase (`gms`), signed |
| `nutus-extension.zip` | browser extension |
| `SHA256SUMS` | checksums of the above |

Both APKs are signed with the same key, so users can switch between them
without losing keys or pairings. F-Droid builds `foss` itself and ships our
signed `nutus.apk` once its build matches (`packaging/fdroid/`).

## The signing key

Android installs an update only if it is signed with the same key as the
installed app, forever. Whoever has the key can ship an update to every
user, and a lost key means users must uninstall (and lose their keys) to
move on. So:

- The key exists in two places only: the GitHub environment `release`
  (secrets cannot be read back) and the maintainer's copy in `.secrets/`
  of their checkout (ignored by git, mode 600), which is the backup: keep
  another copy offline, since losing both means no more updates.
- Only the `sign` job of the release workflow can read it. That job checks
  out no code, runs no third-party action, and starts only after a required
  reviewer approves it in the `release` environment.
- Only maintainers can push `v*` tags (repository ruleset).
- Before publishing, a job without secrets checks that each signed APK is
  exactly the reproducible build plus a signature (`apksigcopier compare`).

### One-time setup

1. Create the key on a trusted machine (keytool comes with the JDK), with a
   random password kept in a file next to it:

   ```sh
   mkdir -m 700 -p .secrets && cd .secrets && umask 077
   openssl rand -base64 33 | tr -d '\n' > nutus-release.password
   keytool -genkeypair -keystore nutus-release.jks -storetype PKCS12 -alias nutus \
     -keyalg RSA -keysize 4096 -validity 18250 -dname "CN=nutus" \
     -storepass:file nutus-release.password
   ```

   With a PKCS12 keystore (the default) the key password is the keystore
   password.

2. Put it in the environment's secrets (`gh` reads the values from stdin, so
   they stay out of the shell history):

   ```sh
   base64 -w0 nutus-release.jks | gh secret set RELEASE_KEYSTORE_B64 --env release
   gh secret set RELEASE_KEYSTORE_PASSWORD --env release < nutus-release.password
   printf nutus | gh secret set RELEASE_KEY_ALIAS --env release
   ```

3. Record the certificate's SHA-256 in `packaging/fdroid/dev.nutus.app.yml`
   (`AllowedAPKSigningKeys`, lowercase, no colons). It is public; the
   first release's `sign` log prints it too.

## Each release

1. On a branch: set the version in `Cargo.toml` (workspace),
   `android/app/build.gradle.kts` (`versionName`, and `versionCode` + 1),
   `extension/manifest.json`, `extension/package.json` and
   `packaging/fdroid/dev.nutus.app.yml`; write
   `fastlane/metadata/android/en-US/changelogs/<versionCode>.txt`. Merge it
   once CI passes.
2. Tag `main` and push the tag:

   ```sh
   git tag -s v0.1.0 -m "nutus 0.1.0" && git push origin v0.1.0
   ```

   The workflow refuses a tag that does not match `Cargo.toml`, the app and
   the extension.
3. Approve the `sign` job when GitHub asks (Actions → the run → Review
   deployments).
4. Check the release page and, optionally, rebuild and compare
   (`docs/reproducible-builds.md`).

If the key ever leaks: release an update that rotates to a new key
(`apksigner rotate`, APK signature scheme v3), update F-Droid's
`AllowedAPKSigningKeys`, and say so in the release notes.
