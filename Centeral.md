# MySync vault sync

1. Pair the devices in MySync and make sure the provider is available on each one. Use one linked vault per MySync account on each device.
2. Use the same master password for that vault on every device. If MyPass detects existing history, choose **Unlock** to restore it. If the Personal vault screen still shows **Create vault**, leave both password fields empty and select **Check MySync** after the provider connects. Wait for **Unlock from MySync** before entering the password. **Create vault** starts separate local storage.
3. For an existing local vault, check **Settings > Sync with MySync**. Verify the account before enabling the link. Confirmation locks the desktop vault. Android applies changes on the next unlock. Unlock each device to publish its first snapshot.

After setup, MySync can replicate published ciphertext while MyPass is locked or closed. MyPass authenticates and merges incoming revisions on unlock and checks for changes while active. Opening a vault or saving a local change does not prove that another device received it. For a linked, unlocked desktop vault, use **Settings > Sync now** to retry without changing the link. If sync is pending, check the account and provider, then unlock again. The desktop registry socket locates local vaults. It does not unlock or merge them. A local merge can succeed before publication fails.

## What travels

- Encrypted vault history includes logins, notes, cards, identities, authenticator data, supported imported records, vault passkeys, attachments, Archive and Trash. Pending locked logins enter history on unlock. Android Keystore passkeys, local session state, device preferences and the Bitwarden retry file stay local.
- Concurrent edits to different fields can combine. Competing changes to the same field use revision depth and then revision ID, independent of device clocks. Lists can change as a unit. A concurrent deletion stays in Trash until restored.
- The field exchange accepts at most 3 MiB per encoded snapshot, 32 MiB per round and 128 sources. History and encoding consume space. A different password, a changed vault in an existing device slot or an ambiguous account link can block sync.
- Disable **Sync with MySync** to disconnect. Revoking a device cannot erase copies already delivered. Keep independent backups. Do not reset a linked slot or change its password as a sync repair.

## Clients

The packaged Linux client links `libmysync.so.1` for identity and vault exchange. It uses the account's normal key-value store. No separate password-sync executable is required. Android uses the bundled MySync client with verified providers and retains a compatibility route for older providers. Historical names such as `centeral` remain in local markers and change notifications. Leave them intact.
