# MyPass

**Work-in-progress source checkpoint — not a usable password manager. Do not install, load the extension, enable an Android provider, or use it with real credentials.**

MyPass includes a local Rust vault core, a gated Qt desktop client source contribution, and Android and browser prototypes. No production client is release-qualified or connects to Central.

- core/ contains the encrypted local store, Rust actor, C ABI v2 and JNI bridge source. Review5 passed 40 Rust tests, both linked C tests, and a JNI host smoke test on synthetic Linux data. To verify the core with the locked dependencies cached, run `bash core/ci/verify.sh`. Actual Android integration remains unverified.
- desktop/qt/: local secure-note, independent login-entry, card and identity editing, explicit masked password/card reveal, vault creation and unlock, retained Trash and restore, and receipt-recovery client source. Its release target is disabled by default and native linked Qt tests have not yet qualified this contribution. Do not enable this target for real use.
- browser/: status-only synthetic browser preview and offline credential-adapter reference fixtures. The native host has no production backend; no real website, fill, reveal, key signing or OTP release is enabled. The development extension identity is public and disposable, not distribution identity. The tests are synthetic, not a live browser/vault qualification. Python fixtures are interoperability oracles; the intended shipped adapter is Rust.
- android/: lean UI, revision-aware indefinite trash policy, proposed actor/JNI and fail-closed provider/reference code. RustCore.open remains unavailable and the manifest registers no credential/autofill service. The JVM/XML fixtures do not qualify an Android build. No APK was built, signed or installed.
- Production release approval, credential delivery, passkey signing, SSH, TOTP generation and Central synchronization remain unavailable. The local tests do not establish release readiness.

See INTEGRATION.md for retention and platform requirements. Local history has finite capacity. A mutation, including a repeated delete after a restore, can return `MYPASS_TOO_LARGE` without changing the vault. Existing revisions remain available.

## License and repository scope

This repository tracks first-party source, build inputs, essential test sources and integration contracts. Build outputs, generated manifests and test reports are not tracked.

First-party code is MIT (LICENSE), attribution ItsMeSamey with Codex assistance. External dependencies retain their own licenses and notices; browser/CONTRACT.md records reference dependencies. No bundled third-party implementation packages, binary output, live credentials, private keys, vault files, backups, signing secrets or dependency caches.
