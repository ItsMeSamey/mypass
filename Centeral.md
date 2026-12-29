# MySync login sync for Linux

This development build uses synthetic data. Build the linked Qt test targets as described in desktop/qt/README.md. The same unified executable owns the `sync` and `registry` subcommands. Put MySync's `centeral-passwords` beside the private `mypass-sync-test` fixture. Use a private synthetic data root and configure its registry fixture path.

1. Pair the devices in MySync. Start the provider on both.
2. Create a test vault on each device with the same unique test master password. Use one vault per device and account.
3. Lock MyPass, enter the password, select **Sync passwords via MySync** and verify the account ID. Repeat on the other device after replication.

The helper authenticates the local creation receipt. It derives a separate account-scoped key with Argon2id and seals only login revisions with XChaCha20-Poly1305. The account, writer and vault ID are authenticated inside each snapshot. Notes, cards, identities, and TOTP seeds never enter it. Deletes retain history, including prior passwords. Concurrent edits remain separate conflict heads.

Sync is manual. The local merge can finish before a publish failure. Retry to publish. Each encrypted snapshot is limited to 3 MiB and a round to 32 MiB, with at most 128 roster entries. A mismatched password or a different vault in the same device slot blocks sync. Changing the password, resetting a slot and independent rollback detection after total local loss are unsupported. Device revocation cannot erase copies already received. Use synthetic accounts until independently qualified.
