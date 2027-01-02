# MyPass for Chromium on Linux

Use **companion/** as the extension root. The earlier site-specific preview under **extension/** remains a separate fixture.

## Enable the packaged companion

The Linux package installs the files and native host manifests. Enable the extension in each browser profile where you want to use it.

The **favicon** permission reads the active site’s icon from the browser’s local cache. The popup sends only the HTTPS origin to that cache. It keeps a letter when the site has no eligible icon. After a package update, reload the unpacked extension and review its permissions.

1. Open `brave://extensions` in Brave or `chrome://extensions` in Chromium or Chrome.
2. Turn on **Developer mode**, choose **Load unpacked** and select `/usr/share/mypass/companion`.
3. Check that the extension ID is `oheopgkmpamjmcmembcoineijcmpblhc`. If it differs, check the package and directory before continuing. Keep the native host origin restriction intact.
4. Choose **Open vault** in the extension popup and check that desktop MyPass opens.

### Verify the Linux installation

Brave reads `/etc/brave/native-messaging-hosts/dev.itsmesamey.mypass.json`. Chromium uses `/etc/chromium/native-messaging-hosts/` and Google Chrome uses `/etc/opt/chrome/native-messaging-hosts/` with the same filename. Each manifest names `dev.itsmesamey.mypass`, uses stdio, targets `/usr/bin/mypass`, and allows only `chrome-extension://oheopgkmpamjmcmembcoineijcmpblhc/`. The packaged files must be root-owned and protected against group and other writes.

From this directory in the **matching source revision**, run `python3 -IB ../packaging/check-companion.py /` to check the installed files without opening a profile. A package upgrade updates files on disk. Reload MyPass in `brave://extensions` and then reload any open login tabs. If organizational policy forbids unpacked extensions, stop and use an approved distribution channel.

**Open vault** tests launch only. For acceptance testing use an isolated profile and disposable vault. Verify the desktop shows the intended HTTPS origin before approving a synthetic fill. Test a passkey registration, lock and reopen the vault, then verify both discoverable and explicitly selected sign-ins. A passkey toggle marked **Incomplete** means registration is inconsistent. Turn it off, enable it again and reload the test tab. Never broaden the native host allowlist or disable parent verification. Supported Brave executables are the root-owned `/opt/brave.com/brave/brave` and `/opt/brave-bin/brave`.

## Using the companion

- On a sign-in page, click **Fill login** beside the site name. Check the exact HTTPS site in desktop MyPass. Unlock, select a matching login and approve. Return to the same tab within ten seconds. Submit the form yourself.
- When prompted in Settings, allow HTTPS site access and reload open sign-in pages. Passkeys work automatically under the browser's grant. Check the site and account in desktop MyPass before approving with your vault password. MyPass can register a new ES256 passkey or sign in with an existing one. The website finishes enrollment, so wait for its confirmation.
- New passkeys are discoverable. MyPass reports this when a site requests the `credProps` extension at registration. The browser handles other extensions, conditional UI, cross-frame requests, cross-platform security keys and requests for identifying attestation. MyPass requires an active top-level HTTPS page and a user interaction. A canceled desktop request stops the operation.
- **Open vault** launches MyPass. The Generator tab uses Web Crypto in the popup. Length, character classes and lookalike exclusion share the desktop app's non-secret generator preferences through the authenticated native host. It keeps no history. Copying puts the generated value on the system clipboard, which may retain it.
- Only fill sites you trust. The site and its scripts can read filled fields and may respond to input events.

## Package

Run from this directory with Qt 6 Core, C++17, pkg-config, Node 22+ and GNU Make. The host uses the desktop parser in `../desktop/qt/browser_request.hpp`.

```sh
make -f Companion.mk check HOST=/path/to/mypass
make -f Companion.mk stage DESTDIR="$PWD/build/package"
```

Optional synthetic browser tests without installing an extension or accessing websites. Run the C++ layout fixture only in a private network/mount namespace with a fresh `HOME`, isolated temporary output and browser profile; never point it at an existing browser profile. The fixture uses actual Chromium/Brave DOM and a simulated extension API, not the native actor.

```sh
python3 tests/companion_forms.py
c++ -std=c++17 -O2 -fPIC tests/popup_layout.cpp $(pkg-config --cflags --libs Qt6Core) -o popup-layout-test
# Inside an isolated namespace, with fresh empty output/profile directories:
./popup-layout-test /opt/brave-bin/brave "$PWD/companion" "$PRIVATE_OUTPUT" "$PRIVATE_PROFILE"
```

The C++ baseline covers 800 × 560 fixed light/dark tab layout, contextual login detection, trusted keyboard Fill, generator tab and eye, real DOM mutation, unsafe forms and explicit synthetic fill without submission. Separate follow-up visual cases remain: real native permission and generator preference bridge, favicon size and unrelated-origin fallback, long-domain overflow and tab-loading transition. These are not part of the baseline result. Native bridge and optional permission UI require separate real tests.

To test two accounts on the same site, install Python Playwright, cryptography and Chromium at `/usr/bin/chromium`. The test registers both passkeys, locks and reopens the Rust vault after each registration, and verifies six signatures in a temporary browser profile. It checks both discoverable and explicitly requested credentials, including the selected user handle. It simulates the extension transport and the approval screen.

```sh
cargo build --manifest-path ../core/Cargo.toml --locked --release --features centeral --lib
MYPASS_TEST_LIB="$PWD/../core/target/release/libmypass_core.so" python3 tests/passkey_page.py
```

Package the staged tree alongside the desktop app at `/usr/bin/mypass`. The executable and manifests must be root-owned and protected from user writes. Brave, Chrome and Chromium each get a native messaging manifest. The installed extension root is `/usr/share/mypass/companion`.

The fixed development ID is `oheopgkmpamjmcmembcoineijcmpblhc`. For distribution, use a controlled signing identity and update the extension key, native allowlist and launcher origin together. The development private key was discarded.

## Boundary

Login fill uses temporary active-tab access after a trusted click. It checks the top-level form and sends the exact HTTPS origin, document URL and a fresh request ID to the native host.

Passkeys use a separate, optional HTTPS permission that persists across restarts. Enabling it registers scripts at document start. The extension worker derives the origin from the browser's sender metadata. The native host receives the RP ID, challenge and credential ID list. Registration also sends the account name and opaque user handle. Private keys stay in MyPass. To withdraw site access, use the browser’s extension permissions. MyPass never revokes browser-managed grants itself.

The host verifies the caller ID and checks the browser parent for fill requests. It connects through the private runtime socket. If the listener is missing or refuses a connection after a crash, the host starts MyPass at most once within a five-second connection window. Only the desktop holding the lock can replace its socket. Requests are never replayed after delivery. Desktop MyPass verifies the installed host, requires explicit approval, and returns one matching login. No vault listing or stored credentials are exposed to the popup. The worker holds a single pending request in memory. It rechecks the URL, focused window, tab, original document ID and form before delivery. A denied request, timeout, ambiguous form or unexpected response stops the operation. The extension never submits a form.

This relies on trusted browser and desktop binaries and the local user session. A development ID is not proof of trusted code. Browsers whose parent executable cannot be verified will fail closed.

Automatic sign-in detection uses the same isolated structural classifier as
explicit Fill, without reading field values, starting MyPass, or requesting
credentials. The popup detects its current active document on open. Persistent
detection defaults on only where the browser has already granted HTTPS access;
the separate optional setting uses the browser's normal permission prompt.
The worker maintains independent durable detector/passkey ownership and never
re-enables an incomplete passkey script pair from a detection-only grant.
Disabling a feature retires its scripts and native requests, not the browser's
site permission. Manage or remove site access in the browser's extension settings.
A badge is advisory for the exact current document; actual credential delivery
still needs the independently verified explicit Fill or passkey approval.
