# MyPass integration boundaries

| Client | Entry point |
| --- | --- |
| Linux Qt | Rust actor through the [local v2 C ABI](core/bindings/mypass_local_v2.h) |
| Android | `LoginSession` starts the app's bundled `libmypass.so --mobile` worker in private storage. The app registers native autofill. The [passkeys module](android/passkeys/README.md) registers a separate Android Credential Manager provider. |
| Chromium | [Companion](browser/COMPANION.md) through native messaging to the installed `mypass` executable and the desktop approval UI |
| MySync | [Encrypted snapshot exchange](Centeral.md) through the desktop library or Android client |

## Storage and recovery

The current field format uses Argon2id and XChaCha20-Poly1305. The core encrypts field values, structural metadata and an index that binds offsets and lengths. Some values, including lists, are encrypted together. File headers and total size remain visible. Unlock authenticates and loads history. Search uses unlocked previews. The public inbox key only permits queuing new logins.

- Keep generic vault operations and storage paths private to the trusted app. Browser and autofill requests receive only approved results. Never log secrets or include them in general status messages.
- The actor serializes writes against expected revisions. Use the originating session and admission ID for poll and cancel. Copy and release each reply once. Lock revokes delivery. Wait for completion before assuming the backend has cleared state.
- If a write may have committed, keep its pending record. Unlock and reconcile the original durable operation ID before retrying. Verify backups separately. Backup has no durable operation ID.
- Trash and restore append revisions. History has no automatic pruning. A capacity failure leaves the prior vault intact. Preserve the complete private directory, including receipt and pending files. Independent rollback detection after total local loss is unavailable.

Run `bash core/ci/verify.sh` with the locked dependencies cached. Use the [Linux build guide](desktop/qt/README.md) for linked checks. Test provider and browser integrations separately with synthetic data.
