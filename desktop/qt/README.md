# MyPass for Linux

The Qt Widgets client uses the shared SmallThingz desktop theme. On first use it offers explicit vault creation and existing-vault discovery; it never creates a vault as a side effect of launch. An existing vault opens to the centered master-password prompt, and the last successfully authenticated selection is remembered. Additional vaults are created only deliberately. The local locator service lists structurally valid private slots; the Rust core still must authenticate the selected vault and its original creation receipt. An unavailable remembered vault does not silently fall back to another.

The unlocked client has item/title/site/username search, type filters, a list and details, independent same-site logins, notes, cards and identities, Trash and restore. Only explicitly requested details load sensitive content; secrets are masked by default. Password generation uses Qt's system random generator. Explicit password Copy uses the standard clipboard only and clears the owned marked copy after 30 seconds or orderly application exit; this cannot erase external clipboard history. Qt UI memory wiping is best-effort. No browser credential delivery, automatic unlock, external-format import, favorites, passkey/SSH/TOTP functionality or Central synchronization is enabled.

Storage is under `$XDG_DATA_HOME/mypass/`, falling back to `$HOME/.local/share/mypass/`. Preserve each complete private vault directory. The origin and pending records identify durable operations; do not remove those records to bypass a failed receipt check. The private nonsecret selection record is not authentication authority. The on-demand `mypassd` exits after each CLI operation; the optional systemd user socket service idles out after 15 seconds and never stores unlock secrets. No service is enabled automatically.

Build from the repository root using the reviewed core v2 header, exact shared library and independently verified SHA-256. The default configuration refuses an unapproved release.

```sh
cmake -S desktop/qt -B build/qt -DCMAKE_INSTALL_PREFIX=/usr \
  -DMYPASS_CORE_INCLUDE="$PWD/core/bindings" \
  -DMYPASS_CORE_LIBRARY="$CORE_LIBRARY" -DMYPASS_CORE_SHA256="$CORE_SHA256" \
  -DUI_INCLUDE="$SHARED_UI/qt/include" -DMYPASS_TEST_REGISTRY="$MYPASSD" \
  -DBUILD_TESTING=ON
cmake --build build/qt --parallel 1
ctest --test-dir build/qt --output-on-failure
```

Tests use only synthetic data. Run linked tests with TMPDIR inside a private, trusted directory tree (not a world-writable ancestor); the product-path fixture uses a new temporary directory there and validates the actual same-slot coordinator and core. The UI coordination lock is a separate private regular inode; the core retains exclusive ownership of each storage transaction lock. A proven rejected submit or exact prepublication denial clears only its own pending-operation record; unknown outcomes still require a receipt and are never automatically replayed. The isolated tests use a separate executable with simulated ABI replies. The root Arch recipe packages the same local product candidate and its license notices. It refuses default build and packaging without explicit maintainer approval (`MYPASS_PEER_APPROVED=1`), uses the locked offline Rust cache, builds the cdylib and Qt product/test targets once, and runs the existing three native tests. Set `MYPASS_TEST_TMPDIR` to a trusted private directory if the normal XDG runtime directory is unavailable. Run in a separately reviewed isolated build/test environment; use only synthetic fixtures. Once the exact candidate is independently qualified, `makepkg --repackage` in the same build environment can package the tested outputs without another compilation. This does not approve installation, provider registration, Central sync or real vault use. The shared UI include and the exact fixture daemon path are required for linked workflow tests. First-use/relaunch tests run the actual locator and core with a fresh synthetic private data root; they do not touch a user vault.

Authors: ItsMeSamey and Codex.
