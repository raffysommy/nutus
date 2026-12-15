#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Linux packages of the laptop binary, written to OUT next to what
# scripts/reproducible-build.sh produced there (run that first, on Linux
# x86_64): nutus_<v>-1_amd64.deb, nutus-<v>-1.x86_64.rpm and
# nutus-<v>-x86_64-linux.tar.gz. All three hold that same binary, unchanged.
# Needs cargo-deb 3.8.0 and cargo-generate-rpm 0.21.1.
#
#   scripts/package.sh [OUT]
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd -P)
out=${1:-$root/dist}
[[ $out == /* ]] || out=$PWD/$out
cd "$root"

target=x86_64-unknown-linux-gnu
bin=target/$target/release/nutus
lib=target/$target/release/libnutus_pkcs11.so
for pair in "$bin:$out/nutus-$target" "$lib:$out/nutus-pkcs11-$target.so"; do
    cmp "${pair%%:*}" "${pair#*:}" || { echo "build with scripts/reproducible-build.sh first" >&2; exit 1; }
done
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -1)
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
export SOURCE_DATE_EPOCH
export TZ=UTC LC_ALL=C

cargo deb -p nutus --no-build --no-strip --target "$target" --output "$out/nutus_${version}-1_amd64.deb"
cargo generate-rpm -p crates/nutus --target "$target" --source-date "$SOURCE_DATE_EPOCH" \
    --output "$out/nutus-${version}-1.x86_64.rpm"

# The tarball: same files, installed by hand (INSTALL.txt).
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
name=nutus-$version-x86_64-linux
mkdir "$dir/$name"
install -m 755 "$bin" "$dir/$name/nutus"
install -m 644 "$lib" "$dir/$name/libnutus_pkcs11.so"
install -m 644 packaging/linux/nutus.service README.md LICENSE "$dir/$name/"
cat > "$dir/$name/INSTALL.txt" <<'TXT'
nutus for Linux (x86_64, glibc 2.28 or later; needs libdbus and BlueZ)

  sudo install -m 755 nutus /usr/local/bin/
  sudo install -D -m 644 libnutus_pkcs11.so /usr/local/lib/nutus/libnutus_pkcs11.so
  sudo install -m 644 nutus.service /usr/lib/systemd/user/
  systemctl --user daemon-reload
  systemctl --user enable --now nutus
  nutus pair

Debian, Ubuntu, Fedora and RHEL users can install the .deb or .rpm
instead. Guide: https://github.com/raffysommy/nutus/blob/main/docs/user-guide.md
TXT
chmod 644 "$dir/$name/INSTALL.txt"
chmod 755 "$dir/$name"
touch -d "@$SOURCE_DATE_EPOCH" "$dir/$name" "$dir/$name"/*
tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner \
    -C "$dir" -cf - "$name" | gzip -n -9 > "$out/$name.tar.gz"

ls -l "$out"
