"""Internal only. No service discovery, transport or untrusted provider selection."""
from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True, slots=True)
class Assertion:
    credential_id: bytes
    user_handle: bytes
    client_data: bytes
    authenticator_data: bytes
    signature: bytes


class CoreV1(Protocol):
    version: int
    capabilities: frozenset[str]

    # Core owns per-call atomic authorization and selection. None means denied.
    def list_ed25519(self) -> tuple[bytes, ...] | None: ...
    def sign_ed25519(self, public: bytes, data: bytes) -> bytes | None: ...
    def display_totp(self, record: bytes) -> bool: ...
    def discover(self, rp: str, origin: str, challenge: bytes,
                 user_verification: str) -> Assertion | None: ...


KNOWN = frozenset({'ssh.list', 'ssh.sign', 'totp.display', 'webauthn.get'})


def enabled(core, op):
    if core is None:
        return False
    version, caps = core.version, core.capabilities
    return (type(version) is int and version == 1 and type(caps) is frozenset
            and caps <= KNOWN and op in caps)
