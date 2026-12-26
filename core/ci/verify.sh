#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
export CARGO_NET_OFFLINE=true CARGO_TERM_COLOR=never RUSTUP_AUTO_INSTALL=0
for tool in rustc cargo; do
    command -v "$tool" >/dev/null || { echo "Missing required tool: $tool" >&2; exit 127; }
done
rustc -vV
cargo --version
if [[ ! -s Cargo.lock ]]; then
    echo "Missing reviewed Cargo.lock. Supply the reviewed offline lock before verification." >&2
    exit 2
fi
cargo tree --locked --offline --edges normal,build,dev
cargo test --locked --offline --all-targets -- --test-threads=1
cargo test --locked --offline --doc
# Linux CPU gate for actual C linkage. The Java header gate is separate.
export CARGO_TARGET_DIR="$PWD/target"
cargo build --lib --locked --offline
cc -std=c11 -Wall -Wextra -Werror -pedantic bindings/lifecycle.c \
   -Ltarget/debug -lmypass_core -Wl,-rpath,'$ORIGIN/debug' -o target/lifecycle
target/lifecycle
echo "PASS linked C lifecycle"
cc -std=c11 -Wall -Wextra -Werror -pedantic bindings/vault.c \
   -Ltarget/debug -lmypass_core -Wl,-rpath,'$ORIGIN/debug' -o target/vault
target/vault
echo "PASS linked C vault persistence and restore"
