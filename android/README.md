# MyPass Android source

Personal vault presentation only. The launcher opens locked and cannot accept credentials.
No Android build, sign-in, installation, network sync or device test was performed.

## Build prerequisites

Place https://github.com/SmallThingz/ui at commit 53419439208d52aed6eb5d182354055a84bdff72 in ../ui beside this folder.
The app uses its NativeUiAppearance palette with native retained Android Views.
With JDK 21, Python 3, SDK platform 37 and Gradle 9.7.1, run
`gradle :app:compileDebugKotlin` here. Minimum Android 14 matches the credential provider API.
No Gradle wrapper or external library source is bundled.

## Verification

Run `bash tests/run.sh` with kotlinc on PATH and `python3 tests/test_providers.py`.
These cover synthetic controller behavior and static XML checks only.

## Integration boundaries

* `V2Wire.kt` is the first binary adapter for the actual local v2 Rust/JNI contract.
  It uses the repository's existing `LocalV2.java` declaration, holds only
  bounded correlation metadata after submitting and distinguishes an empty
  successful creation receipt from a missing receipt. The included pure
  `V2WireTest` uses synthetic bytes and never loads JNI. This does not yet
  connect the old synchronous UI or enable any provider. The Android actor,
  app-private storage ownership, durable pending receipts and linked JNI
  lifecycle must be qualified before `RustCore.open` can become available.


* State.kt handles vault selection, separate account rows by stable item ID, search, edit, temporary disclosure and Trash. Cards and identities use a single masked private field. Keep private details out of title and account metadata.
* RustCore.kt describes the proposed JNI surface. No native implementation is linked. Before enabling it, register and version-check every method, dispatch requests on a serial worker, drop late responses after lock, and ensure session revocation takes priority. Rust must authenticate, encrypt metadata and secrets, validate ownership, retain encrypted revisions and tombstones indefinitely, and restore by causal revision. Never log JNI inputs or persist screen snapshots.
* The UI locks on pause and after 90 seconds of inactivity. Explicit reveal uses a 10-second buffer. Clipboard copying creates an immutable system copy with a sensitive flag. The 30-second clear only runs while focused if the tag still matches. Android, keyboards and other apps may retain copies. Memory erasure of framework copies cannot be guaranteed.
* Central, SSH operations, passkeys and TOTP generation are unavailable. See PROVIDERS.md for gates before OS integration. providers.xml is reference material outside the application manifest.

## Integration checks

See JNI.md and the test sources for proposed method descriptors, session tests, provider policy, cancellation and static manifest checks. Run bash tests/android-check.sh to compile the actual sibling library and app and process manifests and resources using cached dependencies. The check deliberately does not sign or install. The check reports any missing prerequisites.

ProviderPolicy accepts only exact, verified tuples within its restricted HTTPS subset. It cannot establish platform trust. Both service implementations use RequestGate for synchronous rejection only. At most 16 outstanding tickets per service expire after 30 seconds measured with elapsedRealtime. Shutdown and cancellation suppress callbacks still pending, but cannot recall a claimed callback.
