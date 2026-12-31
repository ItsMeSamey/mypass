# MyPass

MyPass is a local password manager for Linux and Android. Both apps use a Rust vault core. Optional [MySync](Centeral.md) replication carries encrypted vault history between paired devices.

| Component | What it does |
| --- | --- |
| [Linux](desktop/qt/README.md) | Qt vault, inline editors, password generation, Bitwarden import and native host for the browser companion |
| [Android](android/) | Vault, biometric unlock, scanning, native app autofill and [Credential Manager passkeys](android/passkeys/README.md) |
| [Chromium companion](browser/COMPANION.md) | User-initiated login fill, password generation and optional passkey creation and sign-in through desktop MyPass |
| [Rust core](INTEGRATION.md) | Encrypted storage, revision checks, authenticator codes, import and sync |

See [vault controls](VAULT_WORKFLOWS.md) for logins, cards, identities, notes, attachments, authenticators, barcodes, duplicate review, Archive and Trash.

**Keep a separate backup.** Sync includes deletions and cannot replace a backup. History has finite capacity. A write can return `MYPASS_TOO_LARGE` while preserving the previous vault. Keep the original source until you have checked imported records and tested access.

Use synthetic data to qualify each build and its dependencies. Repository tests alone cannot establish compatibility with a particular device, account, website or provider. Review the [companion identity and permissions](browser/COMPANION.md) before deployment.

## License and repository scope

This repository tracks first-party source, build inputs, essential test sources and integration contracts. Build outputs, generated manifests and test reports are not tracked.

First-party code is MIT (LICENSE), attribution ItsMeSamey with Codex assistance. External dependencies retain their own licenses and notices; browser/CONTRACT.md records reference dependencies. No bundled third-party implementation packages, binary output, live credentials, private keys, vault files, backups, signing secrets or dependency caches.
