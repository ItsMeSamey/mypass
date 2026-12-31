# MySync Android client

The MIT client and tests in `src/main/kotlin` and `src/test/kotlin`, manifest and
license are pinned to MySync `clients/android` at
`0d8def114bc8235fa0276a191132aeef2859c531`. The Groovy build uses the host's AGP.

MyPass adds `ReviewedWriter.kt` in `src/main/java` for the provider's documented
Android ORE2 mode 1. This uses the SDK identity, signer validation and exact
pass check. Only the provider chooses the existing reviewed app, device writer
and account-private KV resource. Generic mode 2 is unavailable to MyPass.
The approved change receiver is `dev.mypass.ResourceChanged` and the provider
registers interest automatically for that reviewed grant.

Providers without the Android own-data endpoint retain their original signed
MyPass exchange. The app never retries a failed reviewed operation using the
legacy endpoint. Settings binds the account and device, never a provider epoch.

The local LegacyVault adapter supports provider build 17. It checks the
signed package and both provider authorities in release builds before each
connection. The isolated syncqa package requires the matching QA signer.
VaultChannel handles bounded snapshots and publication acknowledgements for
both transports. Neither transport chooses a new vault resource.
