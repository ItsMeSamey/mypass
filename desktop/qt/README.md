# MyPass for Linux

Unlock opens local data first. Centeral transfers encrypted login history while MyPass is closed. MyPass merges it on unlock.

The default session locks after one hour of inactivity. **Stay unlocked until I lock** saves the master password in the Linux session keyring from the next unlock until manual lock or keyring expiry. Other programs with that keyring can read it. Use **Lock** or Ctrl+L to revoke it. No root privileges are required.

The Qt Widgets client uses the shared SmallThingz desktop theme. First use opens the Personal vault form with the master password focused. Create vault initializes new storage. Unlock can restore an existing synced vault. An existing vault opens to the centered master-password prompt, and the last successfully authenticated selection is remembered. Additional vaults are created only deliberately. The local locator service lists structurally valid private slots; the Rust core still must authenticate the selected vault and its original creation receipt. An unavailable remembered vault does not silently fall back to another.

The unlocked client has item/title/site/username search, type filters, a list and details, independent same-site logins, notes, cards and identities, Trash and restore. Only explicitly requested details load sensitive content; secrets are masked by default. Password generation uses Qt's system random generator. Explicit password Copy uses the standard clipboard only and clears the owned marked copy after 30 seconds or orderly application exit; this cannot erase external clipboard history. Qt UI memory wiping is best-effort. No browser credential delivery, external-format import, favorites, or passkey/SSH functionality is enabled. The desktop includes an authenticator form, explicit seed replacement (never seed revelation), metadata-only list rows, and explicit code view/copy. The code expires at its time step; copying expires the app-owned marked clipboard copy at the earlier of that step or 30 seconds, without erasing replacement content or external clipboard history. Input-only setup keys are masked and rejected without silent overlength truncation. Application-owned key buffers are wiped best-effort; Qt internals and upstream cryptographic stack temporaries cannot be guaranteed scrubbed. The exact local desktop implementation passed the locked native Rust and Qt synthetic acceptance suite, including the RFC 6238 vectors, masked setup-key overflow rejection, code expiry/copy, replacement, lock and reopen. The local C capability is 1. No real-account or synchronization qualification is implied. Android/browser TOTP remains unavailable.

A new Personal vault detects the account’s encrypted history. Use **Unlock** with the same master password. To link an existing vault, use **Settings → Sync with Centeral** inside the vault and check the account ID. Confirming locks the vault. On the next unlock MyPass syncs login history, including Trash. Disable the same setting to disconnect.

One vault per account per device. Install `centeral-passwords` and `mypass-sync` beside the app. While unlocked, MyPass listens for changes to `$XDG_RUNTIME_DIR/centeral/passwords-changed` and checks the account and encrypted snapshots before merging.

Build the Linux core and helper with `cargo build --manifest-path core/Cargo.toml --locked --release --features centeral --lib --bin mypass-sync --bin mypassd`. Set `MYPASS_TEST_CENTERAL=1` when running the linked Qt tests to check activation, wake and lock behavior with a synthetic account.

Storage is under `$XDG_DATA_HOME/mypass/`, falling back to `$HOME/.local/share/mypass/`. Preserve each complete private vault directory. The origin and pending records identify durable operations; do not remove those records to bypass a failed receipt check. The private nonsecret selection record is not authentication authority. The on-demand `mypassd` exits after each CLI operation; the optional systemd user socket service idles out after 15 seconds and never stores unlock secrets. No service is enabled automatically.

Build from the repository root using the reviewed core v2 header, exact shared library and independently verified SHA-256. The default configuration refuses an unapproved release.

```sh
cmake -S desktop/qt -B build/qt -DCMAKE_INSTALL_PREFIX=/usr \
  -DMYPASS_CORE_INCLUDE="$PWD/core/bindings" \
  -DMYPASS_CORE_LIBRARY="$CORE_LIBRARY" -DMYPASS_CORE_SHA256="$CORE_SHA256" \
  -DUI_INCLUDE="$SHARED_UI/qt/include" -DMYPASS_TEST_REGISTRY="$MYPASSD" \
  -DMYPASS_PEER_APPROVED=ON -DBUILD_TESTING=ON
cmake --build build/qt --parallel 1
ctest --test-dir build/qt --output-on-failure
```

Tests use only synthetic data. Run linked tests with TMPDIR inside a private, trusted directory tree (not a world-writable ancestor); the product-path fixture uses a new temporary directory there and validates the actual same-slot coordinator and core. The UI coordination lock is a separate private regular inode; the core retains exclusive ownership of each storage transaction lock. A proven rejected submit or exact prepublication denial clears only its own pending-operation record; unknown outcomes still require a receipt and are never automatically replayed. The isolated tests use a separate executable with simulated ABI replies. The root Arch recipe packages the same local product candidate and its license notices. It refuses default build and packaging without explicit maintainer approval (`MYPASS_PEER_APPROVED=1`), uses the locked offline Rust cache, builds the cdylib and Qt product/test targets once, runs Rust lib/local/daemon release-profile tests and the three native Qt tests (including synthetic authenticator input, code expiry/copy, replacement, lock/reopen, and legacy preview compatibility). Set `MYPASS_TEST_TMPDIR` to a trusted private directory if the normal XDG runtime directory is unavailable. Run in a separately reviewed isolated build/test environment; use only synthetic fixtures. Once the exact candidate is independently qualified, `makepkg --repackage` in the same build environment can package the tested outputs without another compilation. This does not approve installation, provider registration, Central sync or real vault use. The shared Qt source tree (including `surfaces.cpp` beside `include/`) and the exact fixture daemon path are required for linked workflow tests. First-use/relaunch tests run the actual locator and core with a fresh synthetic private data root; they do not touch a user vault.

Authors: ItsMeSamey and Codex.
