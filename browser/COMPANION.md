# MyPass for Chromium on Linux

Use **companion/** as the extension root. The earlier site-specific preview under **extension/** remains a separate fixture.

- On a sign-in page, click **Fill login** beside the site name. Check the exact HTTPS site in desktop MyPass. Unlock, select a matching login and approve. Return to the same tab within ten seconds. Submit the form yourself.
- **Open vault** launches MyPass. The generator uses Web Crypto in the popup. It keeps no history. Copying puts the generated value on the system clipboard, which may retain it.
- Only fill sites you trust. The site and its scripts can read filled fields and may respond to input events.

## Package

Run from this directory with Qt 6 Core, C++17, pkg-config, Node 22+ and GNU Make. The host uses the desktop parser in `../desktop/qt/browser_request.hpp`.

```sh
make -f Companion.mk check
make -f Companion.mk stage DESTDIR="$PWD/build/package"
```

Optional synthetic browser test with Playwright and Chromium, without installing an extension or accessing websites.

```sh
python3 tests/companion_forms.py
```

Package the staged tree alongside the desktop app at `/usr/bin/mypass`. The executable and manifests must be root-owned and protected from user writes. Brave, Chrome and Chromium each get a native messaging manifest. The installed extension root is `/usr/share/mypass/companion`.

The fixed development ID is `oheopgkmpamjmcmembcoineijcmpblhc`. For distribution, use a controlled signing identity and update the extension key, native allowlist and launcher origin together. The development private key was discarded.

## Boundary

The popup accepts a trusted click. The extension uses temporary active-tab access and the scripting API. It has no persistent host permissions or automatic content scripts. It checks for one visible, empty username and password pair in a same-origin POST form, in the main document. It sends the exact HTTPS origin and a fresh request ID to the native host. No path, title or existing field value crosses that channel.

The host verifies the caller ID and checks the browser parent for fill requests. It uses the private runtime socket and launches the desktop only if the socket is absent. Desktop MyPass verifies the installed host, requires explicit approval, and returns one matching login. No vault listing or stored credentials are exposed to the popup. The worker holds a single pending request in memory. It rechecks the URL, focused window, tab, original document ID and form before delivery. A denied request, timeout, ambiguous form or unexpected response stops the operation. The extension never submits a form.

This relies on trusted browser and desktop binaries and the local user session. A development ID is not proof of trusted code. Browsers whose parent executable cannot be verified will fail closed.
