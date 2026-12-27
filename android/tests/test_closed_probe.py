"""Exercise both probe directions using synthetic data and the real local mobile helper."""
import tempfile
import unittest
from pathlib import Path

import closed_probe as probe

EXE = Path(__file__).resolve().parents[2] / "core/target/release/mypass-sync"
ACCOUNT = "a"*64
LEFT, RIGHT = b"b"*64, b"c"*64


class ClosedProbeTests(unittest.TestCase):
    def test_repeat_rejects_stale_response(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            previous = None
            for index in range(2):
                sender, phone, receiver, stale = [base/f"{index}-{name}" for name in
                    ("sender", "phone", "receiver", "stale")]
                for directory in (sender, phone, receiver, stale):
                    directory.mkdir(mode=0o700)
                marker = probe.secrets.token_hex(24)
                sent = probe.publish(EXE, sender, ACCOUNT, LEFT+probe.END, marker)
                self.assertNotIn(marker.encode(),sent)
                probe.mobile(EXE, phone, probe.CREATE)
                received = probe.mobile(EXE, phone, dict(op="sync",password=probe.KEY,account=ACCOUNT),
                    frames=RIGHT+sent[:4]+LEFT+sent[4:]+probe.END)
                reply = LEFT+received[:4]+RIGHT+received[4:]+probe.END
                probe.verify(EXE, receiver, ACCOUNT, reply, marker)
                if previous is not None:
                    with self.assertRaises(RuntimeError):
                        probe.verify(EXE, stale, ACCOUNT, previous, marker)
                previous = reply


if __name__ == "__main__":
    unittest.main()
