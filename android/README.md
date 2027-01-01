# MyPass on Android

Use synthetic logins for tests. The debug app uses a separate private vault. On first launch, enter and confirm the master password. Keep the master password. MyPass cannot recover it.

- Strong biometric unlock starts on when available. A successful master password unlock or vault creation saves an encrypted copy automatically. MyPass uses AES-GCM and wraps its random key with an Android Keystore RSA-OAEP public key. Only a strong biometric can authorize the private key.
- MyPass tries session restore first. Otherwise it offers biometrics once when you open a locked vault. Cancel to type the password or tap the fingerprint to retry. Password unlock never asks for a second factor.
- Turn off **Settings → Biometric unlock** to remove the key and saved copy. Re-enable it to set up again on your next password unlock.
- **Lock** closes the vault immediately and suppresses the automatic prompt until you return to MyPass. Leaving MyPass hides it and masks passwords. The session expires after one hour of inactivity. Returning before expiry or using the vault resets the hour. Closing the activity normally locks it.
- **Settings → Until screen lock** replaces the one-hour timeout on the next master password unlock. It requires a secure screen lock and a signed provider with session support. The toggle is disabled if the provider lacks session support. MyPass can reopen after Android kills its process while your phone stays unlocked. Anyone holding your unlocked phone can open it in this mode.
- MyPass encrypts the master password with a random secret held only in MySync memory and seals that ciphertext with an Android Keystore key that requires an unlocked device. Screen off or MySync restart invalidates restore. **Lock** deletes the saved session. Turn the switch off in **Settings** to return to the default timeout.

## Home

- The vault and lock controls are on the left. Search and the password generator are on the right.
- Tap **+** and choose a login, secure note, card, identity, authenticator, file or barcode. A file belongs to a note. The limit is 1 MiB per file.
- Open an item list to group by domain, site or username. Long-press to select multiple items.
- Edit an item in one form. Leaving a protected field unchanged preserves its stored value. A Bitwarden item that requires password verification keeps that requirement.
- Archive and Trash keep items until you move or restore them. The optional 30-day Trash filter hides old items without deleting them.

## Authenticator

Open **Home → + → Authenticator** or use **+** in the Authenticator list. Scan a QR code, read an image, enter a setup key, or choose **Add to existing login**. In the login editor, use the scanner beside the setup key. Use the Authenticator list for account transfers.

Open a standalone authenticator and tap **Edit** to rename the service or account. Leave **Setup key** blank to keep the existing key. Enter a new key only when replacing it.

The default is SHA-1 with six digits and a 30-second period. The manual editor also supports SHA-256, SHA-512, eight digits and custom periods. Keep a separate recovery method. The list and login details show the current code, remaining time and copy action. Codes hide on focus loss. Items requiring verification need a password before disclosure.

## Build on Linux

Place SmallThingz/ui at b70dfc474b8cca1abb09a919369a6d102a83270f beside MyPass. Use JDK 21, Gradle 9.7.1, Python 3, SDK 37 and NDK r28c. Set ANDROID_NDK_HOME to the NDK directory.

```sh
rustup target add aarch64-linux-android
gradle :app:assembleDebug
```

Gradle builds and strips the ARM64 Rust helper. Use `gradle :app:packageRelease` for `app.itsmesamey.mypass`. Gradle signs releases when `~/.gradle/release.env` supplies the signing settings. The default store is `~/.gradle/release.key`. Each variant requires the matching MySync package and signing identity.

Install the debug APK on an ARM64 device running Android 14 or later. For sync, install MySync from mysync/android/account signed with the same debug key. Join the same account and use the same test master password on both devices. See [sync limits](../Centeral.md).

Link a verified account in **Home → Settings → Sync with MySync**. MySync can transfer encrypted snapshots while My Pass is locked. My Pass applies incoming changes to its open view on unlock or refresh. The app defers a refresh during editing and retries when the provider is unavailable.

Native autofill is opt-in. Android Credential Manager must enable My Pass for [vault and device passkeys](passkeys/README.md).

## UI and passkey checks

Run the tests from the Android directory with a host build of the Rust actor. Set `MYPASS_RENDER_DIR` to an existing private directory to capture the synthetic screens.

```sh
cargo build --manifest-path ../core/Cargo.toml --locked --features centeral --release --bin mypass-sync
export MYPASS_TEST_ACTOR="$(realpath ../core/target/release/mypass-sync)"
gradle :app:testDebugUnitTest :passkeys:testDebugUnitTest
```

## Recovery checks

Run from this directory on Linux with a private TMPDIR.

```sh
cargo build --manifest-path ../core/Cargo.toml --locked --features centeral --release --bin mypass-sync
python3 tests/sync_recovery.py
python3 tests/test_authenticator.py
```
