"""Trusted desktop display only."""
import hashlib
import pyotp
from .contract import CoreV1, enabled


def display(record: bytes, core: CoreV1 | None = None) -> bool:
    try:
        return (type(record) is bytes and len(record) == 16
                and enabled(core, 'totp.display') and core.display_totp(record) is True)
    except Exception:
        return False


def _render_inside_core(generator: pyotp.TOTP, epoch_seconds: int, trusted_view) -> bool:
    # Called only inside an authorized provider. No code or generator in CoreV1.
    try:
        if (type(generator) is not pyotp.TOTP or generator.interval != 30 or
                generator.digest not in (hashlib.sha1, hashlib.sha256, hashlib.sha512)
                or generator.digits not in (6, 8) or type(epoch_seconds) is not int
                or epoch_seconds < 0):
            return False
        return trusted_view(generator.at(epoch_seconds), (epoch_seconds // 30 + 1)*30) is True
    except Exception:
        return False
