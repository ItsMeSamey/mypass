#!/usr/bin/env python3
"""Linux closed-app challenge. Arguments are absolute paths to the two installed binaries."""
import json
import re
import secrets
import subprocess
import sys
import tempfile
import time
from pathlib import Path

KEY = "MyPass probe fixture only"
CREATE = dict(op="create", password=KEY)
OPEN = dict(op="unlock", password=KEY)
END = bytes(4)

def check(condition):
    if not condition:
        raise RuntimeError("probe failed")

def mobile(exe, folder, *commands, frames=b""):
    data = b"".join(json.dumps(cmd).encode() + b"\n" for cmd in commands)
    return subprocess.run([exe, "--mobile"], input=data + frames, cwd=folder,
                          timeout=25, capture_output=True, check=True).stdout

def publish(exe, folder, account, prefix, marker):
    check(len(prefix) == 68 and prefix.endswith(END))
    check(mobile(exe, folder, CREATE) == b"[]\n")
    mobile(exe, folder, OPEN, dict(op="save", title="Probe", origin="https://probe.invalid",
                                   user="closed", password=marker))
    return mobile(exe, folder, dict(op="sync", account=account, password=KEY), frames=prefix)

def verify(exe, folder, account, frames, marker):
    check(mobile(exe, folder, CREATE) == b"[]\n")
    mobile(exe, folder, dict(op="sync", account=account, password=KEY), frames=frames)
    row, = json.loads(mobile(exe, folder, OPEN))
    check(row["title"] == "Probe" and not row["deleted"] and not row["conflict"])
    reply = mobile(exe, folder, OPEN, dict(op="reveal", id=row["id"])).splitlines()
    check(json.loads(reply[-1]) == [marker])

def main(helper, exe):
    check(Path(helper).is_absolute() and Path(helper).name == "mysync")
    check(Path(exe).is_absolute() and Path(exe).name == "mypass-sync")
    with tempfile.TemporaryDirectory(prefix="mypass-probe-") as temp:
        root = Path(temp)
        account = subprocess.run([helper, "passwords", "--identity"], capture_output=True,
                                 timeout=15, check=True).stdout.decode().strip()
        check(re.fullmatch("[0-9a-f]{64}", account))
        def probe(mode, required=True):
            return subprocess.run([helper, "passwords", "--probe-" + mode, account], input=b"", cwd=root,
                                  timeout=35, capture_output=True, check=required)
        marker = secrets.token_hex(24)
        sender, receiver = root/"sender", root/"receiver"
        sender.mkdir(mode=0o700)
        receiver.mkdir(mode=0o700)
        probe("clear")
        try:
            probe("arm")
            with subprocess.Popen([helper, "passwords", "--probe-send", account], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, cwd=root) as child:
                try:
                    payload = publish(exe, sender, account, child.stdout.read(68), marker)
                    child.communicate(payload, timeout=40)
                    check(child.returncode == 0)
                finally:
                    if child.poll() is None:
                        child.kill()
            print("PUBLISHED", flush=True)
            until = time.monotonic() + 180
            while probe("fired", False).returncode:
                check(time.monotonic() < until)
                time.sleep(2)
            print("WATCHER_RECEIVED", flush=True)
            verify(exe, receiver, account, probe("read").stdout, marker)
        finally:
            probe("clear")
        print("ROUND_TRIP_VERIFIED")

if __name__ == "__main__":
    try:
        main(*sys.argv[1:])
    except Exception:
        sys.exit("PROBE_FAILED")
