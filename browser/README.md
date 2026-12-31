# MyPass legacy browser preview · Linux

For the packaged extension, use the [MyPass companion setup guide](COMPANION.md).

Run `make test` with GNU Make, a C11 compiler, /usr/bin/python3 (tested 3.13) and Node 24. No downloaded packages. The build embeds native/host.py in build/mypass-native, an ELF launcher using isolated system Python without site imports. The repository tracks reproducible source and test inputs, not build products, raw test reports or signing keys. Tests use synthetic JS API objects, Python streams and a real child process. Browser installation, popup rendering, actual Chrome invocation and the separate Rust desktop are untested.

## Packaging contract

Target Chrome or Chromium MV3 106+ on Linux only. Package extension/ as the extension root. The sole allowed caller is `chrome-extension://kleafgiamhpmmoejihnhfcplbombijjp/`. The manifest key fixes a disposable development identity. Its private half was discarded. Use a separately controlled signed identity for distribution and update both caller checks, the manifest and tests together. Never accept arbitrary unpacked IDs.

A future system package would own the executable at /opt/mypass/bin/mypass-native and native/org.mypass.local.json under /etc/opt/chrome/native-messaging-hosts/ or /etc/chromium/native-messaging-hosts/ with trusted, non-user-writable files and ancestors. No installer or profile changes are included. See [Chrome native messaging](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging) and [frame metadata](https://developer.chrome.com/docs/extensions/reference/api/webNavigation).

## Browser → host v1

Only the synthetic HTTPS origin https://login.example.invalid is eligible. No deployed sites. Matching uses the browser canonical origin including effective port. The popup checks focused normal window, active complete tab and active outermost frame 0 with matching URL. It snapshots the document, rechecks on a single trusted popup click with transient activation and rechecks before accepting a reply. webNavigation grants broad visibility for document identity. There are no listeners, content scripts, persistent site grants, password fields, clipboard operations, logs, storage, network requests or credential payloads. Only origin leaves the URL. A compromised page cannot send a request through a page bridge.

One sendNativeMessage per process. One native-endian uint32 byte count then 1–1024 UTF-8 JSON bytes per direction. Invalid input closes without response. Additional frames are never processed. Exact keys, integer types, UUIDv4 lowercase request ID, positive signed 32-bit tab/window IDs, document token 1–64 ASCII letters/digits/underscore/hyphen, epoch milliseconds age 0–5000, gesture true, op fill or reveal. Example with synthetic time:

    {"v":1,"id":"01234567-89ab-4def-8012-3456789abcde","op":"fill","origin":"https://login.example.invalid","tab":3,"window":2,"frame":0,"document":"D1","gesture":true,"issued":9000}
    {"v":1,"id":"01234567-89ab-4def-8012-3456789abcde","state":"disabled"}

Only disabled, expired, locked, denied or pending can be returned. The shipped host returns disabled or expired. Pending means prompt queued only. JS rejects extra keys, changed IDs and unknown states. Browser JSON deserialization precedes JS validation, so the trusted host must enforce the raw reply cap. A popup timeout discards late results and cannot revoke a request already sent.

## Rust and desktop handoff

No core contract was present. The in-process request_prompt(request) test seam has no production binding, flags or environment override. It models a status-only prompt request. Never interpret argv, the gesture bit, browser IDs, wall clock or the development extension key as proof of authorization. A local program can imitate these. Trust the browser, OS, packaged binaries and desktop UI. Same-user compromise, focus races and navigation after dispatch remain risks. A future desktop broker must authenticate local IPC, deduplicate across host processes, bind origin, action, account, document and a short-lived challenge, require an unlocked vault and fresh explicit desktop approval, and recheck expiry, revocation and lock atomically. Reveal only in trusted desktop UI. Fill requires a separately reviewed delivery mechanism with live document checks and cancellation. V1 cannot release secrets or fill a page. Even same-origin page scripts could read a filled field.

Keep discoverable passkeys in a platform WebAuthn authenticator under browser RP and user-verification rules. Keep SSH signing behind a dedicated established agent implementation with per-use consent. Generate RFC 6238 codes only through an audited core library with desktop approval. None of those operations, keys, seeds or codes are part of this protocol. No registration, signing or OTP generation is simulated here.

## Revision 2 · offline adapters

The production restrictions above still apply. See [CONTRACT.md](CONTRACT.md) for the isolated test providers and integration requirements. Run `make interop` for all 17 tests. Only this extra target requires the Python packages in requirements.txt. The six native and four JS tests still run with `make test` without those packages.
