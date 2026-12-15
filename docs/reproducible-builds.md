<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Reproducible builds

Anyone can check that a released Linux `nutus` binary, `nutus.apk` or
`nutus-gms.apk` was built from the published source: build the same commit and compare.

```sh
git checkout v<version>
scripts/reproducible-build.sh /tmp/out     # add --no-apk for the laptop binary only
cat /tmp/out/SHA256SUMS
```

The script builds the laptop binary for the host (`nutus-<target>`) and the
unsigned release APKs: `nutus-unsigned.apk` (the F-Droid build, flavor
`foss`) and `nutus-gms-unsigned.apk` (with Firebase). Same commit and same
toolchains give the same bytes, whatever the directory or the user:

- **Rust:** the toolchain is pinned by `rust-toolchain.toml` and the crates
  by `Cargo.lock` (`--locked`). `--remap-path-prefix` maps the checkout,
  `~/.cargo` and the home directory to fixed names, so no local path
  reaches the binaries; incremental compilation is off.
- **Android:** JDK 17 or later, compile SDK, build tools and NDK as in
  `android/gradle/libs.versions.toml` and `.github/workflows/ci.yml`,
  `cargo-ndk` 4.1.2. The release build has no minification and no
  dependency metadata blob (F-Droid).
- **Timestamps:** `SOURCE_DATE_EPOCH` is the commit time; `TZ=UTC`,
  `LC_ALL=C`.

## Checking a signed APK

The released APK is signed; the build gives an unsigned one. Copy the
signature over and compare, as F-Droid does:

```sh
apksigcopier compare nutus.apk --unsigned /tmp/out/nutus-unsigned.apk && echo same
apksigcopier compare nutus-gms.apk --unsigned /tmp/out/nutus-gms-unsigned.apk && echo same
```

The release workflow (`.github/workflows/release.yml`) signs exactly the
files this script produced: signing adds only the APK signing block.

F-Droid builds each release itself and publishes the developer's signed
APK only when its build matches (`packaging/fdroid/dev.nutus.app.yml`).

## In CI

The `reproducible` job checks out the commit twice in different
directories, builds both with no shared cache and fails if `SHA256SUMS`
differ.

Checked on 2026-12-14 (Linux x86_64, two clones in different directories):
identical APK and binary.
