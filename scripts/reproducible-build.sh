#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Release build meant to be bit-for-bit reproducible: the laptop binary and
# the unsigned release APK, written to OUT (default: dist/) with SHA256SUMS.
# Two builds of the same commit, in any directory and by any user, give the
# same files given the same toolchains: Rust from rust-toolchain.toml, JDK 17+,
# the Android SDK and NDK versions in the Gradle files.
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
cargo build --release --locked -p nutus
cp target/release/nutus "$out/nutus-$target"

if [[ $apk == 1 ]]; then
    # foss: the F-Droid build (nutus.apk); gms: with Firebase (nutus-gms.apk).
    (cd android && ./gradlew --no-daemon --quiet :app:assembleFossRelease :app:assembleGmsRelease)
    cp android/app/build/outputs/apk/foss/release/app-foss-release-unsigned.apk "$out/nutus-unsigned.apk"
    cp android/app/build/outputs/apk/gms/release/app-gms-release-unsigned.apk "$out/nutus-gms-unsigned.apk"
fi

(cd "$out" && sha256sum -- nutus-* > SHA256SUMS && cat SHA256SUMS)
