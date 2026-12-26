# Internal credential adapters v1

The source of truth is CoreV1 in adapters/contract.py. This is a proposed synchronous, in-process trait for the Rust desktop team. No wire transport, agent service, real provider, device access or change to the browser protocol is included. The sole implementation is a synthetic fixture in interop/. Bind it only in tests. The browser host still has no production core, never imports these modules and cannot invoke them.

## Authorization and capability negotiation

A future trusted composition root supplies a provider bound to an authenticated desktop session. Version must be integer 1 and capabilities a frozen subset of the four strings below. Missing, unknown, malformed and unavailable capabilities fail closed. No implicit enablement. A capability advertises implementation only. Before each operation the core must verify ownership, unlock, and fresh one-shot confirmation bound to the session, lock epoch, operation, selected record and exact immutable input. It must recheck lock, expiry, cancellation and consent atomically before use and release. Revoke on lock or disconnect. Never infer an SSH destination from arbitrary sign bytes. A real IPC design would additionally require an authenticated peer, bounded deadlines, unique correlated IDs and replay protection. None are supplied by the trait. Synthetic consent tests do not model concurrency.

| Capability | CoreV1 projection | Denial |
|---|---|---|
| ssh.list | list_ed25519() returns up to 32 distinct 32-byte public keys | None |
| ssh.sign | sign_ed25519(public32, exact_data) returns a 64-byte Ed25519 signature | None |
| webauthn.get | discover(rp, origin, challenge, "required") returns Assertion containing credential ID, user handle, client data JSON, authenticator data and signature bytes | None |
| totp.display | display_totp(opaque_record16) renders locally and returns exactly True | False |

Only immutable bytes cross these interfaces for binary data. No arbitrary result dictionaries, caller-selected display functions, secret exports or exception strings. The trusted provider is responsible for key isolation, selecting valid keys and profiles, local UI lifetime, secure time and keeping dependency logs disabled. Python cannot guarantee memory erasure. Do not put production secrets in this harness.

## Interoperability and limits

* SSH follows [RFC 9987](https://www.rfc-editor.org/rfc/rfc9987.html) and [RFC 8709](https://www.rfc-editor.org/rfc/rfc8709.html). One complete big-endian length-prefixed frame, 16 KiB payload limit. Only messages 11 and 13, Ed25519, empty comment, zero flags, 1–8192 data bytes. Failures return message 5. A future stream reader must enforce length before allocation. Python cryptography signs inside the synthetic provider. The adapter checks the signature and an independent Node crypto test verifies the literal response layout, signed data and changed-data rejection. No socket, forwarding, key management, connection to an existing agent or destination binding.
* [WebAuthn](https://www.w3.org/TR/webauthn-3/#sctn-verifying-assertion) is an offline synthetic RP verification exercise using python-fido2. Node generates an ephemeral P-256 fixture, exports only its public key and signs independent ES256 assertions. No registration. The RP requires a new challenge, no credential allowlist, exact synthetic HTTPS origin, RP hash, matching credential and user, UP and UV, no extensions, zero counter and a 30-second acceptance window. Negative tests include replay, wrong bindings, missing flags and changed signature. This restricted profile cannot establish resident storage, device provenance or browser mediation. Real flows must use browser WebAuthn and an authorized authenticator. The existing browser popup cannot proxy them.
* TOTP uses PyOTP internally in the fixture, 30-second periods, six or eight digits and SHA-1/256/512. Only the trusted internal view receives the code and next rollover. Tests use all 18 [RFC 6238 Appendix B](https://www.rfc-editor.org/rfc/rfc6238.html#appendix-B) cases and two six-digit rollover cases. There is no seed import/export, provisioning URI, clipboard or actual desktop display.

## Reproduction

Tested with Python 3.12 for interop, system Python 3.13 for the host, Node 24 and cc. Use an environment with requirements.txt available. Here cryptography was pre-existing. The PyOTP and python-fido2 pure Python wheels were downloaded and extracted into a private scratch directory on PYTHONPATH without installation. No third-party binaries or wheels are in this archive. PyOTP is MIT. python-fido2 is BSD-2-Clause with Apache-2.0 HID components and an MPL-2.0 public suffix data file. cryptography offers Apache-2.0 or BSD. Respect dependency notices if distributing separately.

The review covered browser origin/gesture and framing, SSH wire behavior and private-key architecture. It informed the checks and tests. No production audit or live interoperability certification has been performed.
