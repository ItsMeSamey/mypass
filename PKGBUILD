# Maintainer: ItsMeSamey
pkgname=itsmesamey.mypass
pkgver=0.1.0
pkgrel=45
pkgdesc='Local personal password manager with encrypted Rust vault and Qt desktop'
arch=('x86_64')
url='https://github.com/ItsMeSamey/mypass'
license=('MIT')
depends=('qt6-base' 'qt6-svg' 'glibc' 'libgcc' 'libstdc++' 'hicolor-icon-theme' 'zint' 'libpsl' 'systemd' 'libmysync' 'mysync-client-vault=1')
makedepends=('rust' 'gcc' 'cmake' 'make' 'binutils' 'python' 'pkgconf' 'openssl')
checkdepends=('openssh')
_ui_pin=5d9b8af6405a592a9c62171fe0d4de390cd4a2a3
# Immutable public UI source; verify the official archive before building.
source=("smallthingz-ui-${_ui_pin}.tar.gz::https://codeload.github.com/SmallThingz/ui/tar.gz/${_ui_pin}")
sha256sums=('542de0bcdc7b09ff351cbd3e822cdf5f6417fbd50d09057f01aff3f43efa0eda')
# Strip non-runtime symbols while preserving dynamic ABI and unwind metadata.
options=('!debug' '!lto' 'strip')

_mypass_approved(){
    [[ ${MYPASS_PEER_APPROVED:-0} == 1 ]] ||
        { echo 'MyPass desktop release is not approved' >&2; return 1; }
}

# Generate a complete fresh tree from the current resolved graph. Warm builds
# reuse an identical owned tree only after exact contents and modes agree;
# never delete or replace an unexpected existing notice directory.
_mypass_collect_notices() (
    set -o pipefail
    local destination="$srcdir/mypass-notices" stage stamp owner previous generated unsafe foreign
    [[ -d "$srcdir" && ! -L "$srcdir" && -O "$srcdir" ]] || return 1
    stage=$(mktemp -d "$srcdir/.mypass-notices.XXXXXXXX") || return 1
    stamp=$(stat -c '%d:%i:%u' "$stage") || return 1
    trap 'if [[ -d "$stage" && ! -L "$stage" && $(stat -c "%d:%i:%u" "$stage") == "$stamp" ]]; then rm -rf --one-file-system -- "$stage"; fi' EXIT
    python3 -I -B packaging/rust-notices.py "$srcdir/mypass-metadata.json" "${CARGO_HOME:-$HOME/.cargo}" "$(rustc --print sysroot)" "$stage/tree" || return 1
    owner=$(id -u) || return 1
    if [[ -e "$destination" || -L "$destination" ]]; then
        [[ -d "$destination" && ! -L "$destination" && -O "$destination" ]] || return 1
        previous=$(stat -c '%d:%i:%u' "$destination") || return 1
        local device=${previous%%:*}
        # No symlinks, special files, unexpected owners or other mounted
        # devices in a tree eligible for verified reuse.
        unsafe=$(find -P "$destination" -xdev \( ! -uid "$owner" -o \( ! -type d -a ! -type f \) \) -print -quit) || return 1
        [[ -z "$unsafe" ]] || return 1
        foreign=$(find -P "$destination" -xdev -printf '%D\n' | awk -v dev="$device" '$0 != dev {print; exit}') || return 1
        [[ -z "$foreign" ]] || return 1
        find -P "$destination" -xdev -printf '%P\t%y\t%m\t%U\t%G\0' | LC_ALL=C sort -z >"$stage/prior.inventory" || return 1
        find -P "$stage/tree" -xdev -printf '%P\t%y\t%m\t%U\t%G\0' | LC_ALL=C sort -z >"$stage/current.inventory" || return 1
        if ! cmp -s "$stage/prior.inventory" "$stage/current.inventory" ||
           ! diff -qr --no-dereference -- "$destination" "$stage/tree" >/dev/null; then
            echo 'Existing MyPass notice tree differs; retain it and use a fresh package build directory.' >&2
            return 1
        fi
        [[ $(stat -c '%d:%i:%u' "$destination") == "$previous" ]] || return 1
    else
        generated=$(stat -c '%d:%i:%u' "$stage/tree") || return 1
        mv -T -n -- "$stage/tree" "$destination" || return 1
        [[ ! -e "$stage/tree" && ! -L "$destination" &&
           $(stat -c '%d:%i:%u' "$destination") == "$generated" ]] || return 1
    fi
)

build(){
    _mypass_approved || return 1
    cd "$startdir" || return 1
    export CARGO_TARGET_DIR="$srcdir/target" CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0
    export MAKEFLAGS=-j1
    # Resolve the exact locked public graph once, before any compilation.
    cargo metadata --features mysync-api --manifest-path core/Cargo.toml --locked --offline --filter-platform x86_64-unknown-linux-gnu --format-version=1 >"$srcdir/mypass-metadata.json" || return 1
    cargo rustc --features mysync-api --manifest-path core/Cargo.toml --release --lib --crate-type staticlib --locked --offline || return 1
    local lib="$CARGO_TARGET_DIR/release/libmypass_core.a" digest
    digest=$(sha256sum "$lib"|cut -d ' ' -f1) || return 1
    [[ "$digest" =~ ^[0-9a-f]{64}$ ]] || return 1
    cmake -S desktop/qt -B "$srcdir/qt" -G 'Unix Makefiles' -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_INSTALL_PREFIX=/usr \
      -DCMAKE_CXX_FLAGS='-fstack-protector-strong -D_FORTIFY_SOURCE=3 -fPIE' -DCMAKE_EXE_LINKER_FLAGS='-Wl,-z,relro,-z,now -pie' \
      -DMYPASS_CORE_INCLUDE="$startdir/core/bindings" -DMYPASS_CORE_LIBRARY="$lib" -DMYPASS_CORE_SHA256="$digest" \
      -DUI_INCLUDE="$srcdir/ui-$_ui_pin/qt/include" \
      -DMYPASS_TEST_REGISTRY="$srcdir/qt/bin/mypass" \
      -DMYPASS_MYSYNC_API=ON -DBUILD_TESTING=ON -DMYPASS_PEER_APPROVED=ON -DMYPASS_QT_SYNTHETIC_ONLY=OFF || return 1
    cmake --build "$srcdir/qt" --parallel 1 || return 1
    # Collect licenses from the actual locked normal/build dependency graph.
    _mypass_collect_notices || return 1
}

check(){
    _mypass_approved || return 1
    local fixture registry_fixture
    local cargo_bin rustup_bin active_toolchain
    cargo_bin=$(command -v cargo) || return 1
    rustup_bin=$(command -v rustup || :)
    # Arch's rustup proxies are hardlinks. Preserve the exact already-active
    # toolchain before replacing HOME for tests; a direct system cargo needs
    # no rustup environment and no global toolchain setting changes.
    if [[ -n "$rustup_bin" && "$cargo_bin" -ef "$rustup_bin" ]]; then
        export RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}"
        active_toolchain=$("$rustup_bin" show active-toolchain) || return 1
        active_toolchain=${active_toolchain%% *}
        [[ -n "$active_toolchain" ]] || return 1
        export RUSTUP_TOOLCHAIN="$active_toolchain"
    fi
    # Preserve the already-authorized offline dependency cache when HOME becomes synthetic.
    export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
    export CARGO_TARGET_DIR="$srcdir/target" CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0
    # The linked product-path test itself rejects an untrusted ancestor.
    # Use a user-owned private runtime directory, never /tmp by default.
    fixture=$(mktemp -d "${MYPASS_TEST_TMPDIR:-${XDG_RUNTIME_DIR:?Set a trusted private test directory}}/mypass-check.XXXXXXXX") || return 1
    registry_fixture=$(mktemp -d "${MYPASS_TEST_TMPDIR:-${XDG_RUNTIME_DIR:?Set a trusted private test directory}}/mypass-check.XXXXXXXX") || return 1
    chmod 700 "$fixture" "$registry_fixture"
    # Never expose the linked UI tests to the registry fixture's fake vaults.
    mkdir -m700 "$registry_fixture"/{runtime,data}
    mkdir -m700 "$fixture"/{home,tmp,runtime,data,config,cache,state}
    export HOME="$fixture/home" TMPDIR="$fixture/tmp" XDG_RUNTIME_DIR="$fixture/runtime" XDG_DATA_HOME="$fixture/data" XDG_CONFIG_HOME="$fixture/config" XDG_CACHE_HOME="$fixture/cache" XDG_STATE_HOME="$fixture/state"
    export QT_QPA_PLATFORM=offscreen DBUS_SESSION_BUS_ADDRESS="unix:path=$fixture/no-session-bus" DBUS_SYSTEM_BUS_ADDRESS="unix:path=$fixture/no-system-bus"
    unset DISPLAY WAYLAND_DISPLAY WAYLAND_SOCKET QT_QPA_PLATFORMTHEME QT_STYLE_OVERRIDE XAUTHORITY WAYLAND_DEBUG
    # The TOTP release touches the local actor, persistent history, wire framing
    # and locator. Exercise the actual lib + integration + daemon tests in one
    # release-profile invocation, reusing the same dependency target.
    # Match the desktop entry point when creating private subprocess fixtures.
    (umask 077; MYPASS_TEST_SSH_UI="$srcdir/qt/bin/mypass-qt-check" cargo test --features mysync-api --manifest-path "$startdir/core/Cargo.toml" --release --lib --test local --locked --offline -- --test-threads=1) || return 1
    XDG_RUNTIME_DIR="$registry_fixture/runtime" XDG_DATA_HOME="$registry_fixture/data" \
      python3 -I -B "$startdir/packaging/test-registry.py" "$srcdir/qt/bin/mypass" "$registry_fixture" || return 1
    python3 -I -B "$startdir/browser/tests/unified-native-host.py" "$srcdir/qt/bin/mypass" || return 1
    ctest --test-dir "$srcdir/qt" --output-on-failure --no-tests=error --parallel 1
}

_mypass_crypto_dependency(){
    # Arch ships OpenSSL 3 and 4 separately. Require the ABI this ELF imports.
    local crypto
    crypto=$(LC_ALL=C readelf -dW "$pkgdir/usr/bin/mypass" |
        sed -n 's/.*(NEEDED).*\[libcrypto\.so\.\([0-9]*\)\].*/\1/p')
    [[ $crypto == 3 || $crypto == 4 ]] || return 1
    depends+=("libcrypto.so=${crypto}-64")
}

package(){
    make -C "$startdir/browser" -f Companion.mk stage DESTDIR="$pkgdir" || return 1
    _mypass_approved || return 1
    DESTDIR="$pkgdir" cmake --install "$srcdir/qt" || return 1
    _mypass_crypto_dependency || return 1
    python3 -I -B "$startdir/packaging/check-companion.py" "$pkgdir" || return 1
    # Desktop artwork can be updated without rebuilding the tested Qt binary.
    install -Dm644 "$startdir/desktop/qt/org.smallthingz.MyPass.svg" "$pkgdir/usr/share/icons/hicolor/scalable/apps/org.smallthingz.MyPass.svg" || return 1
    install -Dm644 "$startdir/desktop/service/mypass.socket" "$pkgdir/usr/lib/systemd/user/mypass.socket" || return 1
    install -Dm644 "$startdir/desktop/service/mypass.service" "$pkgdir/usr/lib/systemd/user/mypass.service" || return 1
    install -Dm644 "$startdir/desktop/service/mypass-ui.service" "$pkgdir/usr/lib/systemd/user/mypass-ui.service" || return 1
    # Only private self-use may omit our own MIT texts; shared and dependency notices stay.
    if [[ ${MY_LOCAL_PACKAGE:-0} != 1 ]]; then
        install -Dm644 "$startdir/LICENSE" "$pkgdir/usr/share/licenses/$pkgname/LICENSE" || return 1
        install -Dm644 "$startdir/core/LICENSE" "$pkgdir/usr/share/licenses/$pkgname/Core-MIT.txt" || return 1
    fi
    install -Dm644 "$srcdir/ui-$_ui_pin/LICENSE.txt" "$pkgdir/usr/share/licenses/$pkgname/Shared-UI-Apache-2.0.txt" || return 1
    install -Dm644 "$srcdir/ui-$_ui_pin/qt/include/smallthingz/LICENSE-myted" "$pkgdir/usr/share/licenses/$pkgname/Shared-UI-MyTed-MIT.txt" || return 1
    install -Dm644 "$srcdir/ui-$_ui_pin/qt/applications/myvid/LICENSE.txt" "$pkgdir/usr/share/licenses/$pkgname/MyVid-MIT.txt" || return 1
    [[ -s "$srcdir/mypass-notices/RUST-STDLIB-COPYRIGHT.html.gz" && -d "$srcdir/mypass-notices/rust-crates" ]] || return 1
    cp -r "$srcdir/mypass-notices/." "$pkgdir/usr/share/licenses/$pkgname/" || return 1
    # Export retained notices only with an explicit private, durable store.
    if [[ ${MY_LOCAL_PACKAGE:-0} == 1 && -n ${MY_LOCAL_NOTICE_DIR:-} ]]; then
        python3 -I -B "$startdir/packaging/local_notice_store.py" \
            --stage-root "$pkgdir" --notice-root "$pkgdir/usr/share/licenses/$pkgname" \
            --external "$MY_LOCAL_NOTICE_DIR" --package "$pkgname" --exclude-root "$srcdir" --exclude-root "$HOME/.tmp" --exclude-root "$PWD/.tmp" || return 1
    fi
}
