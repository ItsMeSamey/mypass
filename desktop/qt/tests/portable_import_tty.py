#!/usr/bin/env python3
"""Private fixture orchestrator: actual unified binary and exact TTY import.
Must run in an isolated namespace with synthetic verified CLI/package paths.
No real user vault, official account, browser profile or network."""
import hashlib, os, pathlib, pty, select, subprocess, sys, time
root=pathlib.Path(os.environ['XDG_DATA_HOME']).resolve(strict=True).parent
assert os.getuid()!=0 and root.name.startswith('mypass-check.')
assert pathlib.Path(os.environ['XDG_RUNTIME_DIR']).resolve(strict=True)==root/'runtime'
assert os.environ['MYPASS_TEST_PORTABLE_NATIVE']=='1'
assert pathlib.Path('/usr/share/mypass/bitwarden-fixture-items.json').is_file()
binary='/usr/bin/mypass'; check=sys.argv[1]
vault=root/'data/mypass/personal/vault.mypass'
subprocess.run([check,'--portable-seed','-platform','offscreen'],check=True,timeout=45)
before=vault.read_bytes()
def import_once(accept,offline=True):
 master,slave=pty.openpty()
 child=subprocess.Popen([binary,'import','bitwarden'],stdin=slave,stdout=slave,stderr=slave,close_fds=True)
 os.close(slave);buffer=b'';seen=b''
 def expect(marker,send):
  nonlocal buffer,seen
  deadline=time.monotonic()+35
  while marker not in buffer:
   assert time.monotonic()<deadline,'synthetic TTY prompt timeout'
   ready,_,_=select.select([master],[],[],max(0,deadline-time.monotonic()))
   assert ready,'synthetic TTY timeout'
   chunk=os.read(master,4096);assert chunk,'synthetic TTY closed early';buffer+=chunk
   assert len(buffer)<=65536
  _,buffer=buffer.split(marker,1);seen+=marker
  os.write(master,send+b'\n')
 try:
  expect(b'MyPass vault password: ',b'synthetic-native-import-password')
  if not offline:expect(b'Synthetic Bitwarden input: ',b'synthetic-source-confirmation')
  expect(b'Import 1 supported items into the selected vault? [y/N] ',b'y' if accept else b'n')
  assert child.wait(timeout=45)==0
 finally:
  if child.poll() is None:child.terminate();child.wait(timeout=5)
  os.close(master)
 # Never print terminal contents or synthetic credentials.
 return seen
import_once(False,False);assert vault.read_bytes()==before
import_once(True);after=vault.read_bytes();assert after!=before
for synthetic in (b'imported-secret',b'ordinary-secret',b'synthetic private note'):
 assert synthetic not in after
import_once(True);assert vault.read_bytes()==after
(root/"portable-tty-import.receipt").write_text(hashlib.sha256(after).hexdigest()+"\n")
subprocess.run([check,'--portable-verify','-platform','offscreen'],check=True,timeout=60)
print('PASS actual foreground local TTY cancel/import/replay and native ordinary/imported chooser')
