# Android autofill

Choose MyPass in Android's autofill settings from the unlocked vault. For native apps, save a login with a username and no website. MyPass offers a single-use prompt for a focused, explicitly tagged username and password pair. Unlock with an enrolled biometric or the master password, select a login, verify the app and confirm.

The first fill binds the login to the package and pins the app's signing certificate on this device. MyPass rejects ambiguous forms, changed signers, web content, conflicted entries and deleted logins. Automatic saving is disabled. For native apps, [passkeys](passkeys/README.md) use Android Credential Manager and Android Keystore.

## Web and credential provider requirements

- Keep the system binding permissions and require the owner to choose the service in Android settings. Never request accessibility, screen capture, notification access or a replacement keyboard.
- Resolve the exact package from the framework request and verify its current signing certificates against the stored binding. Refuse missing, ambiguous, changed or untrusted identities. Keep native app and web bindings separate. A title, icon, claimed domain, field hint or package string alone proves nothing.
- For a web request, allow only verified browser delegates, match the full trusted HTTPS origin including effective port, and reject missing or ambiguous origins. Verify app-to-site authorization using Digital Asset Links before sharing a site credential with a native app. No substring matching, fallback to another origin, or arbitrary WebView trust.
- Use the selected vault only. Recheck the binding, lock state and item availability after explicit account selection and user verification. Cancel on lock, expiry, removal, Trash or a changed target. Never pass secrets in entry labels, logs or clipboard. Do not expose SSH keys, notes or TOTP seeds through these services.

## Android-specific work still open

Autofill requires a validated focused partition and a separate authenticated release step. Do not offer a dataset or save prompt for unrelated fields. Credential Manager must distinguish initial discovery from the final system request. Reject absent caller identity and validate the final caller again. Bind any future one-shot selection to its original request. For passkeys, require verified relying-party authorization, challenge, origin and user verification before authorizing an Android Keystore operation. The private key stays inside that boundary.

Run `python3 tests/test_providers.py -v` for source manifest checks. These checks do not inspect a merged APK, compile Kotlin, verify callers or exercise system services. Before release, test permission enforcement, cancellation, a changed signer, wrong origin, wrong vault, stale selection and lock races on an isolated Android test fixture.

References include [Android AutofillService](https://developer.android.com/reference/android/service/autofill/AutofillService), [platform CredentialProviderService](https://developer.android.com/reference/kotlin/android/service/credentials/CredentialProviderService) and [the provider integration guide](https://developer.android.com/identity/sign-in/credential-provider). The service classes here use the platform API, whose callback names differ from AndroidX.

## Offline binding policy

`ProviderPolicy.kt` compares a stored binding with evidence for the same package, single signer, HTTPS origin and relying-party ID. It accepts a strict subset of sites with an exact host and no explicit port. The evidence flags default to false. They represent prerequisites for a future trusted Android adapter, never fields from an external caller. The predicate does not establish trust, validate a public suffix, or authorize credential release. Neither service calls it.

To run the separate JVM fixture with a local Kotlin installation, compile `app/src/main/java/dev/mypass/ProviderPolicy.kt` and `tests/PolicyTest.kt` together, then run `dev.mypass.PolicyTestKt`. The fixture only compares synthetic tuples. See `tests/policy-output.txt` for captured results.
