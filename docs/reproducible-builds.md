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
  by `Cargo.lock` (`--locked`). On Linux x86_64 the binary is linked
  against glibc 2.28 with `cargo-zigbuild` 0.25.0 and zig 0.15.2
  (`pip install ziglang==0.15.2`), so it runs on older distributions. `--remap-path-prefix` maps the checkout,
  `~/.cargo` and the home directory to fixed names, so no local path
  reaches the binaries; incremental compilation is off.
- **Android:** JDK 17 or later, compile SDK, build tools and NDK as in
  `android/gradle/libs.versions.toml` and `.github/workflows/ci.yml`,
  `cargo-ndk` 4.1.2. The release build has no minification and no
  dependency metadata blob (F-Droid).
- **Timestamps:** `SOURCE_DATE_EPOCH` is the commit time; `TZ=UTC`,
  `LC_ALL=C`.

## Linux packages

`scripts/package.sh /tmp/out`, after the build, wraps that same binary,
unchanged, into `nutus_<v>-1_amd64.deb`, `nutus-<v>-1.x86_64.rpm` and
`nutus-<v>-x86_64-linux.tar.gz` (needs `cargo-deb` 3.8.0 and
`cargo-generate-rpm` 0.21.1). They are reproducible too; CI compares them.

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

The `reproducible` workflow checks out the commit twice in different
directories, builds both with no shared cache and fails if `SHA256SUMS`
differ. It takes about 20 minutes, so it runs only for pull requests that
change dependencies, toolchains, Gradle files, packaging or the build
scripts, once a week on `main`, and by hand. Every release pull request
changes the version in `Cargo.toml`, so it is checked before its tag.

Checked on 2026-12-14 (Linux x86_64, two clones in different directories):
identical APK and binary.
