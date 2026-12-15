#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Release build meant to be bit-for-bit reproducible: the laptop binary and
# the unsigned release APK, written to OUT (default: dist/) with SHA256SUMS.
# Two builds of the same commit, in any directory and by any user, give the
# same files given the same toolchains: Rust from rust-toolchain.toml, JDK 17+,
# the Android SDK and NDK versions in the Gradle files, and on Linux x86_64
# cargo-zigbuild 0.25.0 with zig 0.15.2.
#
#   scripts/reproducible-build.sh [OUT] [--no-apk]
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd -P)
out=$root/dist
apk=1
for arg in "$@"; do
    case $arg in
        --no-apk) apk=0 ;;
        /*) out=$arg ;;
        *) out=$PWD/$arg ;;
    esac
done
cd "$root"

cargo_home=${CARGO_HOME:-$HOME/.cargo}
# No absolute path of this machine may reach the binaries: the checkout, the
# crate sources and the home directory are mapped to fixed names.
export RUSTFLAGS="--remap-path-prefix=$root=/nutus --remap-path-prefix=$cargo_home=/cargo --remap-path-prefix=$HOME=/home"
export CARGO_INCREMENTAL=0
# Any timestamp a tool embeds is the commit's.
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
export SOURCE_DATE_EPOCH
export TZ=UTC LC_ALL=C

mkdir -p "$out"
target=$(rustc -vV | sed -n 's/^host: //p')
if [[ $target == x86_64-unknown-linux-gnu ]]; then
    # Linked against glibc 2.28 with zig, so the binary runs on older
    # distributions too (RHEL 8, Debian 11, Ubuntu 20.04 and later).
    # Needs cargo-zigbuild 0.25.0 and zig 0.15.2 (`pip install ziglang==0.15.2`).
    command -v cargo-zigbuild >/dev/null || { echo "cargo-zigbuild is missing (cargo install --locked cargo-zigbuild@0.25.0)" >&2; exit 1; }
    cargo zigbuild --release --locked -p nutus -p nutus-pkcs11 --target "$target.2.28"
    cp "target/$target/release/nutus" "$out/nutus-$target"
    cp "target/$target/release/libnutus_pkcs11.so" "$out/nutus-pkcs11-$target.so"
else
    cargo build --release --locked -p nutus -p nutus-pkcs11
    cp target/release/nutus "$out/nutus-$target"
    for lib in target/release/libnutus_pkcs11.{so,dylib}; do
        [[ -e $lib ]] && cp "$lib" "$out/nutus-pkcs11-$target.${lib##*.}"
    done
fi

if [[ $apk == 1 ]]; then
    # foss: the F-Droid build (nutus.apk); gms: with Firebase (nutus-gms.apk).
    (cd android && ./gradlew --no-daemon --quiet :app:assembleFossRelease :app:assembleGmsRelease)
    cp android/app/build/outputs/apk/foss/release/app-foss-release-unsigned.apk "$out/nutus-unsigned.apk"
    cp android/app/build/outputs/apk/gms/release/app-gms-release-unsigned.apk "$out/nutus-gms-unsigned.apk"
fi

(cd "$out" && sha256sum -- nutus-* > SHA256SUMS && cat SHA256SUMS)
