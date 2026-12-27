"""Exercise the mobile helper in two new private directories. Synthetic data only."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

EXE = Path(__file__).resolve().parents[2] / "core/target/release/mypass-sync"
KEY = "local test only"
OPEN = dict(op="unlock", password=KEY)
CREATE = dict(op="create", password=KEY)
SYNC = dict(op="sync", password=KEY, account="a"*64)
LEFT, RIGHT = b"b"*64, b"c"*64
END = bytes(4)


def size(data):
    return len(data).to_bytes(4,"big")


class Recovery(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.left, self.right = [Path(temp.name)/name for name in ("left","right")]
        for d in (self.left, self.right):
            d.mkdir(mode=0o700)
            self.assertEqual(self.call(d, CREATE), b"[]\n")

    def call(self, folder, *commands, stream=b"", reject=False):
        request = b"".join(json.dumps(c).encode()+b"\n" for c in commands)
        p = subprocess.run([EXE,"--mobile"],input=request+stream,cwd=folder,
                           capture_output=True,timeout=30)
        self.assertEqual(p.returncode, int(reject))
        self.assertEqual(p.stderr,b"")
        if reject:
            self.assertEqual(p.stdout,b"")
        return p.stdout

    def test_retry_after_interrupted_receive_and_publish(self):
        secret="synthetic-login-2042"
        response=self.call(self.left, OPEN, dict(op="save",title="Fixture",password=secret))
        self.assertNotIn(secret.encode(),response)
        wrapped=self.call(self.left,SYNC,stream=LEFT+END)
        self.assertEqual(wrapped[:4],size(wrapped[4:]))
        self.assertNotIn(secret.encode(),wrapped)
        entry=wrapped[:4]+LEFT+wrapped[4:]
        path=self.right/"personal.mypass"
        before=path.read_bytes()
        for tail in (entry[:12], entry[:-1], entry, entry+entry+END):
            self.call(self.right,SYNC,stream=RIGHT+tail,reject=True)
            self.assertEqual(path.read_bytes(),before)
        self.call(self.right,dict(SYNC,account="d"*64),stream=RIGHT+entry+END,reject=True)
        self.assertEqual(path.read_bytes(),before)
        # Drop the first outbound reply, as on disconnect after the local merge.
        self.call(self.right,SYNC,stream=RIGHT+entry+END)
        self.call(self.right,SYNC,stream=RIGHT+entry+END)
        row,=json.loads(self.call(self.right,OPEN))
        self.assertFalse(row["conflict"])
        reveal=self.call(self.right,OPEN,dict(op="reveal",id=row["id"]))
        self.assertEqual(json.loads(reveal.splitlines()[-1]),[secret])

    def test_unlocked_exchange_after_edits_and_account_binding(self):
        linked = dict(OPEN, account=SYNC["account"])
        exchange = dict(op="exchange", account=SYNC["account"])
        save = dict(op="save", title="Fixture", password="synthetic-123")
        result = self.call(self.left, linked, save, exchange, stream=LEFT+END)
        initial, rows, reply = result.split(b"\n", 2)
        self.assertEqual(initial, b"[]")
        length = int.from_bytes(reply[:4], "big")
        entry = reply[:4] + LEFT + reply[4:4+length]
        self.assertEqual(json.loads(rows), json.loads(reply[4+length:]))
        self.assertNotIn(b"synthetic-123", entry)
        # The receiver remains editable and publishes a deletion in the same session.
        delete = dict(op="trash", id=json.loads(rows)[0]["id"])
        second = b"".join(json.dumps(c).encode()+b"\n" for c in (delete, exchange))
        result = self.call(self.right, linked, exchange,
                           stream=RIGHT+entry+END+second+RIGHT+entry+END)
        data = result[3:]
        merged, deleted, reply = data[4+int.from_bytes(data[:4], "big"):].split(b"\n", 2)
        self.assertEqual(json.loads(merged), json.loads(rows))
        self.assertTrue(json.loads(deleted)[0]["deleted"])
        length = int.from_bytes(reply[:4], "big")
        self.call(self.left, SYNC, stream=LEFT+reply[:4]+RIGHT+reply[4:4+length]+END)
        self.assertTrue(json.loads(self.call(self.left, OPEN))[0]["deleted"])
        for opening, request in ((OPEN, exchange), (linked, dict(exchange, account="d"*64))):
            commands = b"".join(json.dumps(c).encode()+b"\n" for c in (opening, request))
            p = subprocess.run([EXE,"--mobile"],input=commands+LEFT+END,cwd=self.left,
                               capture_output=True, timeout=30)
            self.assertEqual(p.returncode, 1)
            self.assertEqual(p.stdout, self.call(self.left, OPEN))

    def test_duplicate_creation_and_failed_unlock_preserve_storage(self):
        path=self.left/"personal.mypass"
        before=path.read_bytes()
        for cmd in (CREATE,dict(OPEN,password="wrong test password")):
            self.call(self.left,cmd,reject=True)
            self.assertEqual(path.read_bytes(),before)
        self.assertEqual(self.call(self.left,OPEN),b"[]\n")


if __name__=="__main__":
    unittest.main()
