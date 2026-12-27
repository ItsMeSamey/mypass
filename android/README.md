# MyPass on Android

Use synthetic logins only. The debug app uses its own private Personal vault. On first launch, enter and confirm the master password. On later launches, enter it to unlock.

## Build on Linux

Place SmallThingz/ui beside MyPass. Use JDK 21, Gradle 9.7.1, Python 3, SDK 37 and NDK r28c. Set ANDROID_NDK_HOME to the NDK directory.

```sh
rustup target add aarch64-linux-android
gradle :app:assembleDebug
```

Gradle builds and strips the ARM64 Rust helper. Use `gradle :app:packageRelease` for the unsigned release candidate. Each variant requires the matching Centeral package and signing identity.

Install the debug APK on an ARM64 device running Android 14 or later. For login sync, install Centeral from centeral/android/account signed with the same debug key. Join the same account and use the same test master password on both devices. See [sync limits](../Centeral.md).

On the lock screen, enter your password and select **Sync passwords via Centeral**. Check the account ID. Choose **Sync once** or **Enable automatic sync**. Use **Turn off automatic sync** on the lock screen to stop.

Automatic sync runs on unlock and after saving, deleting or restoring a login. A signed Centeral change signal refreshes an open login list. While editing or viewing details, refresh waits until you return to the list. While locked, MyPass records only a pending flag. It runs no background service. Unlock also catches up after missed signals or interrupted publication.

The app launches the bundled Rust helper for local storage and sync. Centeral receives encrypted login history. The JNI prototype and system credential providers are separate and disabled. See [provider policy](PROVIDERS.md).

## Recovery checks

Run from this directory on Linux with a private TMPDIR.

```sh
cargo build --manifest-path ../core/Cargo.toml --locked --features centeral --release --bin mypass-sync
python3 tests/sync_recovery.py
```
