"""RFC 9987 offline one-frame codec, RFC 8709 Ed25519 only."""
from struct import Struct
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from .contract import CoreV1, enabled

U32 = Struct('>I')


def string(data):
    return U32.pack(len(data)) + data


FAIL = string(bytes([5]))
ALG = string(b'ssh-ed25519')


def blob(public):
    if type(public) is not bytes or len(public) != 32:
        raise ValueError()
    return ALG + string(public)


def handle(packet: bytes, core: CoreV1 | None = None) -> bytes:
    try:
        if type(packet) is not bytes or not 5 <= len(packet) <= 4 + 16384:
            return FAIL
        if U32.unpack_from(packet)[0] != len(packet)-4:
            return FAIL
        if packet[4:] == bytes([11]) and enabled(core, 'ssh.list'):
            keys = core.list_ed25519()
            if type(keys) is not tuple or len(keys) > 32 or len(set(keys)) != len(keys):
                return FAIL
            entries = b''.join(string(blob(k)) + string(b'') for k in keys)
            return string(bytes([12]) + U32.pack(len(keys)) + entries)
        if packet[4] != 13 or not enabled(core, 'ssh.sign'):
            return FAIL
        key_start = 5 + 4 + len(ALG) + 4
        key_end = key_start + 32
        public = packet[key_start:key_end]
        if packet[5:key_end] != string(blob(public)):
            return FAIL
        size = U32.unpack_from(packet, key_end)[0]
        data = packet[key_end+4:-4]
        if not 0 < size == len(data) <= 8192 or packet[-4:] != U32.pack(0):
            return FAIL
        signature = core.sign_ed25519(public, data)
        if type(signature) is not bytes or len(signature) != 64:
            return FAIL
        Ed25519PublicKey.from_public_bytes(public).verify(signature, data)
        return string(bytes([14]) + string(ALG + string(signature)))
    except Exception:
        return FAIL
