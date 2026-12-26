# MyPass for Linux

The Qt Widgets client supports local secure notes and independent login entries (including multiple logins for the same site), explicit masked password reveal, ID search, Trash and restore. Site and username are descriptive only; nothing is autofilled, copied automatically, or contacted. Unlock and explicitly open an ID to edit its current revision. Passwords are masked by default, reveal only while held and for at most five seconds, and are cleared on dialog closure or lock. Qt UI memory wiping is best-effort; do not use the unqualified client with real credentials. Choose Personal or Work, then explicitly create or unlock the selected vault. No file arguments, browser integration, credential providers or synchronization are enabled.

Storage is under `$XDG_DATA_HOME/mypass/{personal,work}/`, falling back to `$HOME/.local/share/mypass/`. Keep the entire private directory together. The origin and pending records identify durable operations. Never remove those records to bypass a failed receipt check. If a receipt is missing, keep the original vault and resolve the failure before editing.

Build from the repository root using the reviewed core v2 header, exact shared library and independently verified SHA-256. The default configuration refuses an unapproved release.

```sh
cmake -S desktop/qt -B build/qt -DCMAKE_INSTALL_PREFIX=/usr \
  -DMYPASS_CORE_INCLUDE="$PWD/core/bindings" \
  -DMYPASS_CORE_LIBRARY="$CORE_LIBRARY" -DMYPASS_CORE_SHA256="$CORE_SHA256" \
  -DBUILD_TESTING=ON
cmake --build build/qt --parallel 1
ctest --test-dir build/qt --output-on-failure
```

Tests use only synthetic data. Run linked tests with TMPDIR inside a private, trusted directory tree (not a world-writable ancestor); the product-path fixture uses a new temporary directory there and validates the actual same-slot coordinator and core. The UI coordination lock is a separate private regular inode; the core retains exclusive ownership of each storage transaction lock. A proven rejected submit or exact prepublication denial clears only its own pending-operation record; unknown outcomes still require a receipt and are never automatically replayed. The isolated tests use a separate executable with simulated ABI replies. After independent release approval, configure a clean packaging build with the same paths and hash, `-DBUILD_TESTING=OFF -DMYPASS_PEER_APPROVED=ON`. Build target `mypass` and stage with `DESTDIR="$pkgdir" cmake --install build/package` for the Arch package. Only the executable, private shared library, launcher and icon install. Optional UI_INCLUDE selects the shared SmallThingz Qt header directory.

Authors: ItsMeSamey and Codex.
