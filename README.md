# MyPass

**Work-in-progress source checkpoint — not a usable password manager. Do not install, load the extension, enable an Android provider, or use it with real credentials.**

A personal vault project intended to use a shared Rust core, Qt desktop UI, Kotlin Android UI, browser/native credential adapters, and Central for explicitly enrolled own-device synchronization. The core and desktop source are not in this checkpoint. This repository deliberately contains only the currently available reviewed-source browser/Android prototypes. Their proposed interfaces must be reconciled with the single Rust actor contract before any production enablement.

- browser/: status-only synthetic browser preview and offline credential-adapter reference fixtures. The native host has no production backend; no real website, fill, reveal, key signing or OTP release is enabled. The development extension identity is public and disposable, not distribution identity. The tests are synthetic, not a live browser/vault qualification. Python fixtures are interoperability oracles; the intended shipped adapter is Rust.
- android/: lean UI, revision-aware indefinite trash policy, proposed actor/JNI and fail-closed provider/reference code. RustCore.open remains unavailable and the manifest registers no credential/autofill service. The JVM/XML fixtures do not qualify an Android build. No APK was built, signed or installed.
- No native vault unlock, real login/password data, passkey creation/signing, SSH agent, TOTP generation, production providers, Central enrollment or real sync is implemented here. All production capability gates are disabled. Neither this checkpoint nor prior fixture results is a security certification.

The authoritative product integration direction is in INTEGRATION.md. Retain full encrypted revisions and tombstones indefinitely, with trash retained at least 30 days on every peer including offline devices. No production purge, hidden-after-30 behavior or automatic hard deletion.

## License and repository scope

This repository tracks first-party source, build inputs, essential test sources and integration contracts. Build outputs, generated manifests and test reports are not tracked.

First-party code is MIT (LICENSE), attribution ItsMeSamey with Codex assistance. External dependencies retain their own licenses and notices; browser/CONTRACT.md records reference dependencies. No bundled third-party implementation packages, binary output, live credentials, private keys, vault files, backups, signing secrets or dependency caches.
