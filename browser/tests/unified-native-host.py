#!/usr/bin/env python3
"""Real unified command dispatch and untrusted parent denials; no user vault."""
import json, os, struct, subprocess, sys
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
# Dynamic loader trace from this exact owned synthetic command, not a
# /proc read of a user's running process. No Qt or UI mapping for registry.
local_env=os.environ|{"LD_DEBUG":"libs"}
child=subprocess.run([binary,"registry","list"],capture_output=True,env=local_env,timeout=4)
assert child.returncode==0 and json.loads(child.stdout)["vaults"]==[]
assert b"libmypass_core.so" in child.stderr
for module in (b"libQt6",b"libmypass_ui.so",b"libGLX",b"libOpenGL"):
 assert module not in child.stderr
child=subprocess.run([binary,"resume"],capture_output=True,env=local_env,timeout=4)
assert child.returncode!=0 and not child.stdout
assert b"libmypass_core.so" not in child.stderr and b"libQt6" not in child.stderr
print("PASS real unified native framing and untrusted caller/command denials")
