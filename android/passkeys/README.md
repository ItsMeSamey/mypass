# Native Android passkeys

On Android 14 or newer, unlock MyPass and choose **Settings → Set up passkeys**. Select MyPass in Android Credential Manager. Android controls which providers are active. The standard build includes Internet permission for Digital Asset Links.

Run `gradle :passkeys:testDebugUnitTest :app:assembleRelease` from the Android project.

- The system selector shows a generic MyPass entry. A one-use selection expires after 90 seconds. The private approval activity checks the final AndroidX request, calling app and installed signing certificate.
- After confirmation, the provider checks the exact relying party's `/.well-known/assetlinks.json` over HTTPS. The app package and current signing certificate must appear together in a direct `delegate_permission/common.get_login_creds` grant. It sends no credential data or app identity to that endpoint.
- Strong biometric verification authorizes a fresh Android Keystore signature for each registration and assertion. WebAuthn4J encodes the authenticator data and COSE public key. Private keys stay on this device. Local AES-GCM protects the credential ID and user handle.
- MyPass supports ES256, no attestation, one credential per package, signer and RP. It rejects browser delegation, extensions, ambiguous options, redirects and sites that have no public IPv4 address. Android package visibility failures also stop the request.
- Passkeys have no backup, sync, in-app management or recovery. Clearing app data, uninstalling the app, or changing enrolled biometrics can make them unusable.

The cloud tests cover synthetic registration and assertion interoperability, caller selection, input validation, association parsing and cancellation. They do not prove system callback routing, device-specific Keystore behavior or a live relying-party ceremony. Keep an independent sign-in method.
