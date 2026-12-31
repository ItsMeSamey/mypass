# MyPass for Linux

Open an existing vault with **Unlock**, or choose **Create vault** for a new one. MyPass remembers the last authenticated vault. The registry tracks private slots and creation identity. It cannot unlock the vault. See [MySync setup](../../Centeral.md) and [vault controls](../../VAULT_WORKFLOWS.md).

Search by title, site or username. Add or edit entries in the detail pane. Save commits the changes together. Cancel discards the draft. Sensitive fields are masked by default. **Edit authenticator** keeps the current key when you rename an account or change its settings. Choose **Replace setup key** to enter a new one. MyPass can show or copy a current code without displaying the seed.

## Sessions and storage

- **Lock** or Ctrl+L ends the session. The default timeout is one hour of inactivity. **Stay unlocked until I lock** removes the timer. Check any warning about saved sessions before leaving the computer.
- **Resume after closing** uses the login keyring for a reference and wrapped password. A socket-activated helper checks the installed executable and user and keeps the wrapping key in the root kernel keyring. To enable the system socket, run `sudo systemctl enable --now mypass-resume.socket`. Without a working keyring and helper, expect to unlock again. Turn resume off to avoid saving new sessions. Trust is still required for software running as your user.
- After enrollment, **Save a login while locked** queues up to 128 new logins locally using ML-KEM-768 and XChaCha20-Poly1305. The next successful unlock processes them for sync.
- Keep each complete vault directory under `$XDG_DATA_HOME/mypass/` or `~/.local/share/mypass/`. Preserve the origin, pending receipts and inbox files. See [recovery rules](../../INTEGRATION.md).
- MyPass clears its own marked password copy after 30 seconds or orderly exit. Codes expire at the earlier of 30 seconds or the end of the time step. External clipboard history can retain copies. Clearing Qt memory is best effort.

## Bitwarden import

1. Select the destination vault and close MyPass. Run `mypass import bitwarden` directly in a terminal.
2. Enter the **MyPass vault password** first. A fresh read then opens a separate official CLI profile. Use your **Bitwarden email, master password and any required verification** at those prompts. It cannot reuse a browser unlock.
3. Review accepted and rejected items and the returned and accepted passkey counts before confirming. Supported records include logins and notes, cards, identities and SSH keys. Organization items and records with attachments are rejected. Other unsupported data can also prevent an item from importing. MyPass cannot recover data the CLI withholds. Linked import requires compatible snapshots from active peers.

The first read requires a separately verified CLI at `/usr/lib/mypass/bitwarden/bw` and its root-owned digest at `/usr/share/mypass/bitwarden-cli.sha256`. After a consistent read, MyPass saves the encrypted responses beside the vault as `vault.mypass.bitwarden-import`. This local file includes rejected records and survives cancellation at review.

Use **Settings > Retry Bitwarden import** to add supported new items from that copy, or rerun the command for offline review. Existing entries are kept. For a fresh read, close MyPass and move the retry file to private storage first.

## Chromium companion

The Linux package installs the native messaging manifests for Chromium, Chrome and Brave. In a trusted development installation, use **Load unpacked** on `/usr/share/mypass/companion`. The extension uses the same `/usr/bin/mypass` binary as the app. Its fixed development ID cannot establish code provenance. Use a controlled signing identity for distribution.

- Choose **Fill login**, check the exact HTTPS site in MyPass, approve one login and return to the same tab within ten seconds. Submit the form yourself. Page scripts can read filled values.
- For passkeys, enable **Create and use passkeys**, grant HTTPS access and reload the page. Verify the site and account in MyPass and enter the vault password. Wait for the site to confirm registration.
- The [companion guide](../../browser/COMPANION.md) covers ES256 support, permissions and fallback. Cross-frame requests, conditional UI and identifying attestation are unsupported.

## Build and test

Install the MySync desktop client library and its `mysync` pkg-config metadata first. MyPass requires the `mysync-client-vault=1` capability. It covers both `mysync_v1_vault_identity` and `mysync_v1_vault_exchange`. Check `ldd -r /usr/bin/mypass` after a library upgrade. Use Qt 6.4 or newer, OpenSSL, the matching SmallThingz Qt source tree and the locked Rust dependencies. The [Arch recipe](../../PKGBUILD) lists package dependencies.

For an approved desktop and core pair, run from the repository root with `SHARED_UI` set to the UI checkout and `CORE_SHA256` set to the independently verified static archive digest.

```sh
cargo rustc --manifest-path core/Cargo.toml --features mysync-api --locked --release --lib --crate-type staticlib
cmake -S desktop/qt -B build/qt -DCMAKE_INSTALL_PREFIX=/usr \
  -DMYPASS_CORE_INCLUDE="$PWD/core/bindings" \
  -DMYPASS_CORE_LIBRARY="${CARGO_TARGET_DIR:-$PWD/core/target}/release/libmypass_core.a" \
  -DMYPASS_CORE_SHA256="$CORE_SHA256" -DUI_INCLUDE="$SHARED_UI/qt/include" \
  -DMYPASS_TEST_REGISTRY="$PWD/build/qt/bin/mypass" -DMYPASS_MYSYNC_API=ON \
  -DMYPASS_PEER_APPROVED=ON -DBUILD_TESTING=ON
cmake --build build/qt --parallel 1
ctest --test-dir build/qt --output-on-failure
```

Use a private, trusted `TMPDIR` and a working session keyring for linked tests. Set `MYPASS_RENDER_DIR` to a private output directory for synthetic editor screenshots. The Arch recipe requires explicit maintainer approval with `MYPASS_PEER_APPROVED=1` and an offline Rust cache. Tests use synthetic fixtures. They do not certify live sync, credentials or websites.

Authors: ItsMeSamey and Codex.

### Verify local vault discovery after a package update

Run `/usr/bin/mypass registry list >/dev/null` as the desktop user in the same session. This checks the locator without printing the catalog or unlocking a vault. An active socket alone does not prove the locator is reachable.

If the command fails and the user journal for `mypass.socket` reports that the unit has no open socket file descriptors after a configuration change, wait for the on-demand `mypass.service` to be inactive. Run `systemctl --user restart mypass.socket` and repeat the catalog check. Choose **Check for vaults** in an already-open error window. A successful check verifies local discovery only. Do not create a replacement vault to resolve a locator failure.

For a disposable regression test, run `bash packaging/test-registry-uml.sh /absolute/path/to/staged/mypass` from the checkout as an unprivileged user. Use a trusted executable with resolvable dependencies on Debian 13 x86_64 with systemd 257, dbus-daemon, user-mode-linux, busybox-static and cpio. The guest exercises cold activation, identical unit replacements and idle reloads. It also changes and restores the listen address to test recovery if the manager loses the listener. Never run the inner guest script directly. Identical unit replacements preserved the listener in this test, so a routine package refresh needs no unconditional socket restart.

## SSH agent

Unlock the vault that contains your imported keys. In vault settings, turn on **SSH agent**. The setting is off by default and remembered separately for each vault. Keep MyPass open. To list public keys for one command, run

```sh
SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/mypass-ssh-agent.socket" ssh-add -L
```

Use the same prefix with your SSH client. MyPass leaves your existing shell and agent settings alone. The agent supports unencrypted OpenSSH-format Ed25519 and RSA keys (2048 to 8192 bits, SHA-2 signatures). The vault remains encrypted on disk. Use MyPass to manage keys. Agent commands to add, remove or export private keys are unavailable.

Processes running as your user can list public keys while the agent is enabled and the vault is unlocked. For every signature, verify the requesting local process ID and public key fingerprint, enter your vault password and select **Sign once**. Cancel unexpected requests. The local process ID cannot authenticate the destination. Avoid agent forwarding. Requests expire after one minute. Locking, switching vaults or turning off the agent cancels pending requests.
