# MyPass on Android

Use synthetic logins only. The debug app uses its own private Personal vault. On first launch, enter and confirm the master password. Keep the master password. MyPass cannot recover it.

- Strong biometric unlock starts on when available. A successful master password unlock or vault creation saves an encrypted copy automatically. MyPass uses AES-GCM and wraps its random key with an Android Keystore RSA-OAEP public key. Only a strong biometric can authorize the private key.
- MyPass tries session restore first. Otherwise it offers biometrics once when you open a locked vault. Cancel to type the password or tap the fingerprint to retry. Password unlock never asks for a second factor.
- Turn off **Settings → Biometric unlock** to remove the key and saved copy. Re-enable it to set up again on your next password unlock.
- **Lock** closes the vault immediately and suppresses the automatic prompt until you return to MyPass. Leaving MyPass hides it and masks passwords. The session expires after one hour of inactivity. Returning before expiry or using the vault resets the hour. Closing the activity normally locks it.
- **Settings → Until screen lock** replaces the one-hour timeout on the next master password unlock. It requires a secure screen lock and an active, signed Centeral provider. MyPass can reopen after Android kills its process while your phone stays unlocked. Anyone holding your unlocked phone can open it in this mode.
- MyPass encrypts the master password with a random secret held only in Centeral memory and seals that ciphertext with an Android Keystore key that requires an unlocked device. Screen off or Centeral restart invalidates restore. **Lock** deletes the saved session. Turn the switch off in **Settings** to return to the default timeout.

## Authenticator

Select **Authenticator → Add code**. Enter the service, account and Base32 setup key. Use a synthetic TOTP key with SHA-1, six digits and a 30-second period. The setup key stays in the local vault. Keep a separate recovery method.

Tap an account to reveal or copy a current code. The eye hides the code on focus loss, after ten seconds or at expiry, whichever comes first. Restore deleted entries from the trash icon in Authenticator.

## Build on Linux

Place SmallThingz/ui beside MyPass. Use JDK 21, Gradle 9.7.1, Python 3, SDK 37 and NDK r28c. Set ANDROID_NDK_HOME to the NDK directory.

```sh
rustup target add aarch64-linux-android
gradle :app:assembleDebug
```

Gradle builds and strips the ARM64 Rust helper. Use `gradle :app:packageRelease` for the unsigned release candidate. Each variant requires the matching Centeral package and signing identity.

Install the debug APK on an ARM64 device running Android 14 or later. For login sync, install Centeral from centeral/android/account signed with the same debug key. Join the same account and use the same test master password on both devices. See [sync limits](../Centeral.md).

MyPass enables sync with a verified paired Centeral account by default. It checks for a first pairing in the background. If the account arrives after unlock, sync starts on the next unlock. **Settings → Sync with Centeral** turns it off. Turning it back on applies at the next unlock. MyPass displays local logins first and refreshes them in place. Sync includes login history and Trash. A changed account needs explicit selection in Settings.

Automatic sync runs on unlock and after saving, deleting or restoring a login. A signed Centeral change signal refreshes an open login list. While editing or viewing details, refresh waits until you return to the list. While locked, MyPass records only a pending flag. It runs no background service. Unlock also catches up after missed signals or interrupted publication.

The app launches the bundled Rust helper for local storage and sync. Centeral receives encrypted login history. Native autofill is opt-in. [Device passkeys](passkeys/README.md) require Android Credential Manager opt-in. See [provider policy](PROVIDERS.md).

## Recovery checks

Run from this directory on Linux with a private TMPDIR.

```sh
cargo build --manifest-path ../core/Cargo.toml --locked --features centeral --release --bin mypass-sync
python3 tests/sync_recovery.py
python3 tests/test_authenticator.py
```
