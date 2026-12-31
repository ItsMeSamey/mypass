#!/usr/bin/env python3
"""Real unified command dispatch and untrusted parent denials; no user vault."""
import json, os, struct, subprocess, sys, tempfile
from pathlib import Path
binary=Path(sys.argv[1]).resolve(strict=True)
assert binary.is_file() and os.getuid()!=0
origin="chrome-extension://oheopgkmpamjmcmembcoineijcmpblhc/"
request={"v":1,"origin":"https://login.example.test","request":"01234567-89ab-4def-8012-3456789abcde"}
wire=json.dumps(request,separators=(",",":")).encode()
def run(args, data):
 return subprocess.run([binary,*args],input=data,capture_output=True,timeout=4)
def frame(data): return struct.pack("<I",len(data))+data
for message in (wire,b"{}",b'"open-invalid"'):
 child=run([origin],frame(message))
 assert child.returncode==0 and child.stdout==frame(b"false") and not child.stderr
for data in (b"",frame(wire)[:-1],struct.pack("<I",65537)):
 child=run([origin],data)
 assert child.returncode!=0 and not child.stdout
for args in ([origin,"extra"],["resume"],["other"],["sync","--unexpected"]):
 child=run(args,frame(wire));assert child.returncode!=0 and not child.stdout
# The developer's registry may already contain vaults. Always query an empty
# private directory, even when this test is run outside the packaging script.
with tempfile.TemporaryDirectory(prefix="mypass-registry-",dir=os.getenv("MYPASS_TEST_TMPDIR") or Path.home()) as directory:
 env=dict(os.environ, HOME=directory, XDG_RUNTIME_DIR=directory, XDG_DATA_HOME=directory)
 child=subprocess.run([binary,"registry","list"],input=b"",capture_output=True,timeout=4,env=env)
 assert child.returncode==0 and json.loads(child.stdout)["vaults"]==[]
tags=subprocess.check_output(["readelf","-dW",binary])
assert b"libmypass_" not in tags and b"RUNPATH" not in tags and b"RPATH" not in tags
print("PASS real unified native framing and untrusted caller/command denials")
