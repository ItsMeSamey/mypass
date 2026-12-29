#!/usr/bin/env python3
"""Private root-mode wrong-executable socket denial; never reaches keyctl."""
import os,pathlib,socket,subprocess,sys
assert os.geteuid()==0 and os.environ.get('MYPASS_PRIVATE_ROOT_TEST')=='1'
root=pathlib.Path(sys.argv[1]);assert root.name.startswith('mypass-check.')
address='/run/mypass-resume-negative.sock'
with socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET) as server:
 server.bind(address);os.chmod(address,0o666);server.listen(1)
 pid=os.fork()
 if pid==0:
  try:
   os.setgroups([]);os.setgid(1000);os.setuid(1000)
   client=socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET);client.connect(address)
   # Do not send even an invalid operation: wrong executable must be
   # denied before any request read, keyring lookup or secret.
   client.settimeout(4)
   try: assert client.recv(64)==b''
   except ConnectionResetError: pass
   os._exit(0)
  except BaseException as e:
   os.write(2,("Synthetic root denial child: "+type(e).__name__+"\n").encode());os._exit(1)
 connection,_=server.accept()
 with connection:
  result=subprocess.run(['/usr/bin/mypass','resume'],stdin=connection,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=4)
  assert result.returncode==1 and not result.stdout
 _,status=os.waitpid(pid,0);assert status==0
os.unlink(address)
print('PASS isolated root resume rejects actual unprivileged wrong executable socket peer before keyring')
