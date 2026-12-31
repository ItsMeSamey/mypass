import io
import unittest

from kv_status import fingerprint
from paired_receipt import STAGES, verify


class Pair(unittest.TestCase):
    def setUp(self):
        self.receipts = {}
        mobile, desktop = b"a"*64, b"b"*64
        for i, phase in enumerate(STAGES):
            records = [(mobile, bytes([int(i >= 1)])), (desktop, bytes([int(i >= 2)]))]
            for owner, platform in ((desktop, "linux"), (mobile, "android")):
                frames = b"".join(len(b).to_bytes(4, "big")+key+b for key, b in records)
                status = fingerprint(io.BytesIO(owner+frames+bytes(4)), owner)
                if platform == "android":
                    status = 'Broadcasting: Intent { act=dev.mypass.KV_STATUS }\r\nBroadcast completed: result=0, data="'+status+'"'
                self.receipts[phase, platform] = status
                records.reverse()

    def check(self):
        return verify(lambda stage, platform: self.receipts[stage, platform])

    def test_order_independent_pair(self):
        tags = self.check()
        self.assertEqual(len(set(tags)), 3)
        self.assertEqual(tags[2], tags[3])

    def test_replayed_pair_or_changed_reopen(self):
        for phase, stale in (("android", "baseline"), ("linux", "baseline"), ("reopen", "android")):
            with self.subTest(phase=phase):
                original = self.receipts.copy()
                for platform in ("android", "linux"):
                    self.receipts[phase, platform] = self.receipts[stale, platform]
                with self.assertRaises(ValueError):
                    self.check()
                self.receipts = original

    def test_mismatch_partial_or_failed(self):
        good = self.receipts["linux", "android"]
        for bad in (self.receipts["baseline", "android"], good.replace("remote=1", "remote=0"),
                    good.replace("result=0", "result=1"), good+good, "", "NOT_LINKED"):
            self.receipts["linux", "android"] = bad
            with self.assertRaises(ValueError):
                self.check()


if __name__ == "__main__":
    unittest.main()
