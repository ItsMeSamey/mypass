"""Exercise the mobile protocol with the RFC 6238 SHA-1 test key."""
import base64
import hmac
import json
from pathlib import Path
import subprocess
import tempfile
import time
import unittest

BINARY = Path(__file__).resolve().parents[2] / "core/target/release/mypass-sync"
KEY = b"12345678901234567890"


class Authenticator(unittest.TestCase):
    def test_local_codes(self):
        with tempfile.TemporaryDirectory() as vault:
            for op in ("create", "unlock"):
                with subprocess.Popen([BINARY, "--mobile"], cwd=vault, stdin=subprocess.PIPE,
                                      stdout=subprocess.PIPE, text=True) as helper:
                    def request(action, **args):
                        print(json.dumps(dict(op=action, **args)), file=helper.stdin, flush=True)
                        return json.loads(helper.stdout.readline())

                    self.assertEqual(request(op, password="local fixture password"), [])
                    if op == "create":
                        fields = dict(title="Sample", issuer="Example", user="fixture")
                        self.assertEqual(request("enroll", seed="!", **fields), [{"error": "invalid"}])
                        row, = request("enroll", seed=base64.b32encode(KEY).decode(), **fields)
                        self.assertTrue(request("trashCode", id=row["id"])[0]["deleted"])
                        row, = request("authenticators")
                        request("restoreCode", id=row["id"])
                    row, = request("authenticators")
                    self.assertEqual(set(row), {"title", "account", "issuer", "id", "deleted", "conflict"})
                    self.assertFalse(row["deleted"])
                    start = int(time.time()) // 30
                    result, = request("code", id=row["id"])
                    self.assertIn(result["remaining"], range(1, 31))
                    expected = []
                    for tick in range(start, int(time.time()) // 30 + 1):
                        mac = hmac.digest(KEY, tick.to_bytes(8, "big"), "sha1")
                        offset = mac[-1] & 15
                        number = int.from_bytes(mac[offset:offset+4], "big") & 0x7fffffff
                        expected.append(f"{number % 1000000:06d}")
                    self.assertIn(result["code"], expected)
                    helper.stdin.close()
                    self.assertEqual(helper.wait(timeout=10), 0)


if __name__ == "__main__":
    unittest.main()
