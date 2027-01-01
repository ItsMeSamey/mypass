# Two-device MyPass release qualification

Reserve an exclusive device window. Use a fresh disposable Android user on a dedicated QA device and a fresh Linux VM or disposable user session with its own MySync daemon and runtime directory. Use only a newly created, empty MySync test account paired to exactly those two instances. Changing a data directory alone does not isolate the Linux provider. Stop if the devices, account, previous app state or pairing cannot be positively identified. Never reuse an existing user's account, vault, profile or password.

## Production entry points

Use the signed release app `app.itsmesamey.mypass` and its approved MySync provider. Verify the application signing certificate against the authorized release receipt, the version and the provider's reviewed own-data grant before starting. The exact release receiver is `app.itsmesamey.mypass/dev.mypass.ProbeControl` with action `dev.mypass.KV_STATUS`, gated by Android's DUMP permission. It reads encrypted frames without publishing. The debug variant `app.itsmesamey.mypass.syncqa` uses a different provider and cannot qualify this route. Do not change package IDs, signer pins or grants to make a test pass.

On Linux verify the packaged MyPass executable, versioned libmysync.so.1 and the paired provider. Run `/usr/bin/mypass registry list >/dev/null` as the test user. It must succeed before setup. Run the Python diagnostic in the same session so it resolves the same library and provider. Use the application UI on both devices for all mutations. Keep any temporary master password unique to this disposable fixture. Never put it on a command line or capture it in logs.

## Receipt collection

From the MyPass repository in the isolated Linux session, set QA_SERIAL and QA_USER to the reserved Android transport and its new secondary user ID. The authorized device operator must verify this assignment first. Never use the primary user's ID. Use an authorized adb transport with no profile switching during the run. Do not capture screen contents.

```sh
umask 077
receipts=$(mktemp -d)
capture_pair() (
    set -eu
    case "$1" in baseline|android|linux|reopen) ;; *) exit 2 ;; esac
    case "${QA_USER:?}" in ''|*[!0-9]*) exit 2 ;; esac
    test "$QA_USER" -ge 10
    test "$(adb -s "${QA_SERIAL:?}" shell am get-current-user | tr -d '\r')" = "$QA_USER"
    adb -s "$QA_SERIAL" shell am broadcast --user "$QA_USER" \
        -a dev.mypass.KV_STATUS -n app.itsmesamey.mypass/dev.mypass.ProbeControl >"$receipts/$1.android"
    python3 -IB android/tests/kv_status.py >"$receipts/$1.linux"
)
```

1. Create an isolated Personal vault on Android, link the QA account, unlock and wait for publication. In the fresh Linux session choose **Check MySync** with the fields empty. Wait for **Unlock from MySync**. Unlock with the same fixture password. Do not create an unrelated desktop vault. Wait until both peers show one local and one remote writer, then run `capture_pair baseline`.
2. On Android add one synthetic login with title `MyPass transfer A`, origin `https://pair.example.test`, username `fixture` and a disposable generated value. Wait for the desktop to merge it. Verify the title, origin and username without revealing the value. Lock and reopen Linux, verify the row still exists exactly once, then run `capture_pair android`.
3. Edit only its title on Linux to `MyPass transfer B` and sync. Verify Android shows one updated row. Run `capture_pair linux` once both sides settle.
4. Lock and reopen both, verify the B row on each, perform one no-edit sync and run `capture_pair reopen`. Run `python3 -IB android/tests/paired_receipt.py "$receipts"`. Never accept an old tag as proof of a new edit. If transfer is pending, recapture only the current stage before advancing. Stop on an identity change or a failed merge.

The expected record resource is `account-only-v1:mypass.logins.v1` under `org.smallthingz.mypass`. Each side should report `KV_OK local=1 remote=1 tag=<24 lowercase hex>`. Each tag is the first 12 bytes of SHA-256 over the concatenated binary SHA-256 digests of encrypted frame payloads in ascending writer-ID order. Exclude framing and writer prefixes. Fresh encrypted records have run-specific tags. Require equal tags on both devices per phase, three distinct tags across baseline and the two edits, and no change on reopen. Matching tags prove ciphertext convergence only. Record the independent UI checks for the actual merges and reopens.

## Teardown

Keep only the four anonymous tags, QA build identifiers, elapsed times and pass/fail stages. Sign out and retire only the two synthetic peers and disposable account through the test provider. Discard the dedicated test user or VM under the operator's cleanup procedure. Never uninstall an app globally, clear existing app data or delete the primary profile. Remove the eight receipt files from the private test directory and discard the fixture password.
