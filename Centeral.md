# Centeral login sync for Linux

This development build uses synthetic data. Build the linked Qt test targets as described in desktop/qt/README.md. Build the helper with `cargo build --manifest-path core/Cargo.toml --locked --release --features centeral --bin mypass-sync`. Put mypass-sync and Centeral's centeral-passwords beside mypass-sync-test. The test client uses ~/.local/share/mypass-sync-test as its data root and the installed /usr/lib/mypass/mypassd locator.

1. Pair the devices in Centeral. Start the provider on both.
2. Create a test vault on each device with the same unique test master password. Use one vault per device and account.
3. Lock MyPass, enter the password, select **Sync passwords via Centeral** and verify the account ID. Repeat on the other device after replication.

The helper authenticates the local creation receipt. It derives a separate account-scoped key with Argon2id and seals only login revisions with XChaCha20-Poly1305. The account, writer and vault ID are authenticated inside each snapshot. Notes, cards, identities, and TOTP seeds never enter it. Deletes retain history, including prior passwords. Concurrent edits remain separate conflict heads.

Sync is manual. The local merge can finish before a publish failure. Retry to publish. Each encrypted snapshot is limited to 3 MiB and a round to 32 MiB, with at most 128 roster entries. A mismatched password or a different vault in the same device slot blocks sync. Changing the password, resetting a slot and independent rollback detection after total local loss are unsupported. Device revocation cannot erase copies already received. Use synthetic accounts until independently qualified.
