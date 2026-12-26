# Maintainer: ItsMeSamey
pkgname=itsmesamey.mypass
pkgver=0.3.0
pkgrel=1
pkgdesc='Local personal password manager with encrypted Rust vault and Qt desktop'
arch=('x86_64')
url='https://github.com/ItsMeSamey/mypass'
license=('MIT')
depends=('qt6-base' 'glibc' 'libgcc' 'libstdc++' 'hicolor-icon-theme')
makedepends=('rust' 'gcc' 'cmake' 'make' 'binutils' 'python' 'pkgconf')
# Keep the exact tested executable and private shared library.
options=('!debug' '!lto' '!strip')

_mypass_approved(){
    [[ ${MYPASS_PEER_APPROVED:-0} == 1 ]] ||
        { echo 'MyPass desktop release is not approved' >&2; return 1; }
}

build(){
    _mypass_approved || return 1
    cd "$startdir" || return 1
    export CARGO_TARGET_DIR="$srcdir/target" CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0
    export MAKEFLAGS=-j1
    cargo rustc --manifest-path core/Cargo.toml --release --lib --crate-type cdylib --locked --offline || return 1
    local lib="$CARGO_TARGET_DIR/release/libmypass_core.so" digest
    digest=$(sha256sum "$lib"|cut -d ' ' -f1) || return 1
    [[ "$digest" =~ ^[0-9a-f]{64}$ ]] || return 1
    cmake -S desktop/qt -B "$srcdir/qt" -G 'Unix Makefiles' -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_INSTALL_PREFIX=/usr \
      -DCMAKE_CXX_FLAGS='-fstack-protector-strong -D_FORTIFY_SOURCE=3 -fPIE' -DCMAKE_EXE_LINKER_FLAGS='-Wl,-z,relro,-z,now -pie' \
      -DMYPASS_CORE_INCLUDE="$startdir/core/bindings" -DMYPASS_CORE_LIBRARY="$lib" -DMYPASS_CORE_SHA256="$digest" \
      -DBUILD_TESTING=ON -DMYPASS_PEER_APPROVED=ON -DMYPASS_QT_SYNTHETIC_ONLY=OFF || return 1
    cmake --build "$srcdir/qt" --parallel 1 || return 1
    # Collect licenses from the actual locked normal/build dependency graph.
    cargo metadata --manifest-path core/Cargo.toml --locked --offline --filter-platform x86_64-unknown-linux-gnu --format-version=1 >"$srcdir/mypass-metadata.json" || return 1
    python3 -I -B packaging/rust-notices.py "$srcdir/mypass-metadata.json" "${CARGO_HOME:-$HOME/.cargo}" "$(rustc --print sysroot)" "$srcdir/mypass-notices" || return 1
}

check(){
    _mypass_approved || return 1
    local fixture
    # The linked product-path test itself rejects an untrusted ancestor.
    # Use a user-owned private runtime directory, never /tmp by default.
    fixture=$(mktemp -d "${MYPASS_TEST_TMPDIR:-${XDG_RUNTIME_DIR:?Set a trusted private test directory}}/mypass-check.XXXXXXXX") || return 1
    chmod 700 "$fixture"
    mkdir -m700 "$fixture"/{home,tmp,runtime,data,config,cache,state}
    export HOME="$fixture/home" TMPDIR="$fixture/tmp" XDG_RUNTIME_DIR="$fixture/runtime" XDG_DATA_HOME="$fixture/data" XDG_CONFIG_HOME="$fixture/config" XDG_CACHE_HOME="$fixture/cache" XDG_STATE_HOME="$fixture/state"
    export QT_QPA_PLATFORM=offscreen DBUS_SESSION_BUS_ADDRESS="unix:path=$fixture/no-session-bus" DBUS_SYSTEM_BUS_ADDRESS="unix:path=$fixture/no-system-bus"
    unset DISPLAY WAYLAND_DISPLAY WAYLAND_SOCKET QT_QPA_PLATFORMTHEME QT_STYLE_OVERRIDE XAUTHORITY WAYLAND_DEBUG
    ctest --test-dir "$srcdir/qt" --output-on-failure --no-tests=error --parallel 1
}

package(){
    _mypass_approved || return 1
    DESTDIR="$pkgdir" cmake --install "$srcdir/qt" || return 1
    install -Dm644 "$startdir/LICENSE" "$pkgdir/usr/share/licenses/$pkgname/LICENSE" || return 1
    install -Dm644 "$startdir/core/LICENSE" "$pkgdir/usr/share/licenses/$pkgname/Core-MIT.txt" || return 1
    [[ -s "$srcdir/mypass-notices/RUST-STDLIB-COPYRIGHT.html.gz" && -d "$srcdir/mypass-notices/rust-crates" ]] || return 1
    cp -r "$srcdir/mypass-notices/." "$pkgdir/usr/share/licenses/$pkgname/"
}
