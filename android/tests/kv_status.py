"""Compare the desktop MySync inbox with Android KV_STATUS. No vault unlock."""
import ctypes as c
from concurrent.futures import ThreadPoolExecutor
import hashlib
import re
import socket


class Identity(c.Structure):
    _fields_ = [("account", c.c_char * 64), ("device", c.c_char * 64)]


class Slice(c.Structure):
    _fields_ = [("data", c.c_char_p), ("length", c.c_size_t)]


def fingerprint(stream, owner):
    def read(size):
        data = stream.read(size)
        if len(data) != size:
            raise ValueError("Short MySync frame")
        return data

    if read(64) != owner:
        raise ValueError("MySync writer changed")
    parts = {}
    total = 0
    while size := int.from_bytes(read(4), "big"):
        total += size
        if size > 3 * 1024**2 or total > 32 * 1024**2 or len(parts) >= 128:
            raise ValueError("MySync inbox exceeds limits")
        device = read(64)
        if not re.fullmatch(b"[a-f0-9]{64}", device) or device in parts:
            raise ValueError("Invalid MySync writer")
        parts[device] = hashlib.sha256(read(size)).digest()
    if stream.read(1):
        raise ValueError("Unexpected MySync frame")
    digest = hashlib.sha256(b"".join(parts[k] for k in sorted(parts))).hexdigest()[:24]
    own = int(owner in parts)
    return f"KV_OK local={own} remote={len(parts)-own} tag={digest}"


def status():
    api = c.CDLL("libmysync.so.1")
    api.mysync_v1_vault_identity.argtypes = [c.POINTER(Identity)]
    api.mysync_v1_vault_exchange.argtypes = [Slice, c.c_int, c.c_uint32]
    who = Identity()
    if api.mysync_v1_abi_version() != 1 or api.mysync_v1_vault_identity(c.byref(who)):
        raise SystemExit("MySync identity unavailable")
    if not all(re.fullmatch(b"[a-f0-9]{64}", value) for value in (who.account, who.device)):
        raise SystemExit("Invalid MySync identity")
    app, provider = socket.socketpair()
    with ThreadPoolExecutor(1) as pool, app, provider:
        app.settimeout(65)
        app.shutdown(socket.SHUT_WR)  # No candidate can be published.
        reply = pool.submit(api.mysync_v1_vault_exchange, Slice(who.account, 64), provider.detach(), 0)
        with app.makefile("rb") as stream:
            result = fingerprint(stream, who.device)
        if reply.result() != 6:  # MYSYNC_CANCELLED terminates read-only discovery.
            raise SystemExit("Unexpected MySync completion")
        return result


if __name__ == "__main__":
    print(status())
