#!/bin/sh
set -eu
cd "$(dirname "$0")"
dest=${1:-"$PWD/app/build/generated/mypassJni"}/arm64-v8a
cd ../core
export PATH="${ANDROID_NDK_HOME:?Set ANDROID_NDK_HOME}/toolchains/llvm/prebuilt/linux-x86_64/bin:$PATH"
export CC_aarch64_linux_android=aarch64-linux-android34-clang
export AR_aarch64_linux_android=llvm-ar
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$CC_aarch64_linux_android"
cargo build --locked --release --features centeral --bin mypass-sync --target aarch64-linux-android
mkdir -p "$dest"
tmp=$(mktemp "$dest/.mypass.XXXXXX")
trap 'rm -f "$tmp"' EXIT
llvm-strip "${CARGO_TARGET_DIR:-target}/aarch64-linux-android/release/mypass-sync" -o "$tmp"
test -s "$tmp"
mv "$tmp" "$dest/libmypass.so"
