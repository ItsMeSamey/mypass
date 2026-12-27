# MyPass for Chromium on Linux

Use **companion/** as the extension root. The old preview under **extension/** is a separate test fixture. Its site and native host are unused.

- Click **Open vault** to launch the installed desktop app. Unlock and manage entries there.
- The generator uses Web Crypto in the popup. It keeps no history. Copying puts the generated value on the system clipboard, which may retain it.
- The extension cannot read tabs, fill a page, or access vault entries.

## Package

Run from this directory with Node 22+, Python 3 and GNU Make.

```sh
make -f Companion.mk check
make -f Companion.mk stage DESTDIR="$PWD/build/package"
```

Install the staged tree with the system package manager alongside the desktop app at `/usr/bin/mypass`. The executable and manifests must be root-owned and protected from user writes. Brave, Chrome and Chromium each get a native messaging manifest. For local testing, load `/usr/share/mypass/companion` as an unpacked extension in the browser.

The fixed development ID is `oheopgkmpamjmcmembcoineijcmpblhc`. For distribution, use a controlled signing identity and update the extension key, native allowlist and launcher origin together. The development private key was discarded.

## Boundary

The popup accepts an explicit click and sends only the JSON string `"open-desktop"` to `dev.itsmesamey.mypass`. The native launcher checks the caller ID, the exact frame length and the request bytes. It runs a fixed executable without arguments and returns a Boolean for process creation. This does not confirm that the app is ready or unlocked. A local process can imitate the caller, so the launcher never authorizes vault actions.
