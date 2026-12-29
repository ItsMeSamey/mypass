#!/usr/bin/env python3
"""Private actual Chromium/Brave document + native messaging + synthetic RP.

Fixture-only native host signs with an ephemeral owned key, not MyPass core.
Exact packaged extension scripts are used under a private manifest that grants
only a synthetic test origin; production optional permission UX is separate.
No real browser profile, user device credentials, Bitwarden account or vault.
"""
import base64, json, os, pathlib, select, shutil, socket, ssl, struct, subprocess, sys, tempfile, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = pathlib.Path(__file__).resolve().parent
EXT = HERE.parent / "companion"
ACTUAL = "--actual-host" in sys.argv
HOST = "login.example.test" if ACTUAL else "login.rp.invalid"
RP = "example.test" if ACTUAL else "rp.invalid"
CHALLENGE = bytes([41]) * 32
CRED = bytes([1, 2, 3, 4])
HANDLE = bytes([5, 6, 7])
def b64(x): return base64.urlsafe_b64encode(x).rstrip(b"=").decode()
def unb64(x): return base64.urlsafe_b64decode(x + "="*((-len(x))%4))
def run(*args, **kw): return subprocess.run(args, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kw).stdout

NATIVE = r'''
import base64, hashlib, json, pathlib, struct, subprocess, sys
root=pathlib.Path(__file__).resolve().parent
def b64(x):return base64.urlsafe_b64encode(x).rstrip(b"=").decode()
def unb64(x):return base64.urlsafe_b64decode(x+"="*((-len(x))%4))
n=struct.unpack("<I",sys.stdin.buffer.read(4))[0]
if not 1<=n<=65536:raise SystemExit(2)
r=json.loads(sys.stdin.buffer.read(n))
origin=(root/"origin").read_text()
assert r["v"]==2 and r["origin"]==origin and r["rpId"]=="rp.invalid"
assert r["allowCredentialIds"]==["AQIDBA"]
with (root/"requests").open("a") as out:out.write("request\n")
mode=(root/"mode").read_text()
reply={k:r[k] for k in ("v","request","origin","rpId")}
if mode=="unavailable":
 reply["status"]="unavailable"
else:
 challenge=r["challenge"] if mode!="wrong" else b64(b"wrong synthetic challenge")
 data=json.dumps({"type":"webauthn.get","challenge":challenge,"origin":origin,"crossOrigin":False},separators=(",",":")).encode()
 auth=hashlib.sha256(b"rp.invalid").digest()+bytes([0x1d,0,0,0,0])
 sig=subprocess.run(["openssl","dgst","-sha256","-sign",str(root/"passkey.pem")],input=auth+hashlib.sha256(data).digest(),stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,check=True).stdout
 reply["assertion"]={"credentialId":"AQIDBA","userHandle":"BQYH","authenticatorData":b64(auth),"signature":b64(sig),"clientDataJSON":b64(data)}
out=json.dumps(reply,separators=(",",":")).encode()
sys.stdout.buffer.write(struct.pack("<I",len(out))+out);sys.stdout.buffer.flush()
'''

class Pipe:
    def __init__(self, browser, args, env):
        # Chrome DevTools pipe uses fd3 input/fd4 output, NUL JSON frames.
        to_r,to_w=os.pipe();from_r,from_w=os.pipe()
        # Duplicates at high fds avoid overwriting another required endpoint.
        import fcntl
        r=fcntl.fcntl(to_r,fcntl.F_DUPFD,20);w=fcntl.fcntl(from_w,fcntl.F_DUPFD,20)
        os.close(to_r);os.close(from_w)
        # Python closes unlisted low fds after preexec; duplicate inherited
        # descriptors in an exec-only shell instead (verified local fixture).
        self.child=subprocess.Popen(["/usr/bin/bash","-c",'exec 3<&"$1" 4>&"$2"; shift 2; exec "$@"',
            "cdp",str(r),str(w),browser,*args,"--remote-debugging-pipe"],env=env,
            stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,pass_fds=(r,w))
        os.close(r);os.close(w);self.out=to_w;self.inp=from_r;self.buf=b"";self.n=0
    def call(self,method,params=None,session=None,timeout=10):
        self.n+=1;request={"id":self.n,"method":method,"params":params or {}}
        if session:request["sessionId"]=session
        os.write(self.out,json.dumps(request,separators=(",",":")).encode()+b"\0")
        end=time.monotonic()+timeout
        while time.monotonic()<end:
            while b"\0" in self.buf:
                line,self.buf=self.buf.split(b"\0",1)
                if not line:continue
                message=json.loads(line)
                if message.get("id")==self.n:
                    if "error" in message:raise RuntimeError("private CDP command failed: "+method)
                    return message.get("result",{})
            ready,_,_=select.select([self.inp],[],[],max(0,end-time.monotonic()))
            if not ready:break
            part=os.read(self.inp,65536)
            if not part:break
            self.buf+=part
        raise RuntimeError("private CDP timeout: "+method)
    def close(self):
        try:self.call("Browser.close",timeout=3)
        except Exception:pass
        try:self.child.wait(timeout=5)
        except subprocess.TimeoutExpired:self.child.terminate();self.child.wait(timeout=5)
        os.close(self.out);os.close(self.inp)

def main():
    browser=shutil.which("brave") or shutil.which("chromium")
    if not browser:raise SystemExit("No browser in this environment")
    shared_runtime=None
    if ACTUAL:
        assert os.getuid()!=0 and os.environ.get("MYPASS_TEST_PORTABLE_NATIVE")=="1"
        shared_runtime=pathlib.Path(os.environ["XDG_RUNTIME_DIR"]).resolve(strict=True)
        assert shared_runtime.parent.name.startswith("mypass-check.") and (shared_runtime/"portable-fixture-ready").is_file()
    if ACTUAL:
        base=shared_runtime.parent/'portable-browser-fixture'
        base.mkdir(mode=0o700,exist_ok=True)
        assert base.is_dir() and not base.is_symlink() and base.stat().st_uid==os.getuid() and not base.stat().st_mode&0o077
        assert not (base/'profile').exists(), 'prior synthetic browser profile must be retired before retry'
    else:
        base=pathlib.Path(tempfile.mkdtemp(prefix="portable-browser-fixture-",dir=HERE.parent))
    # Keep owned evidence on failure, no user profile paths.
    try:
        native=base/"native";native.mkdir(mode=0o700,exist_ok=True)
        if ACTUAL:
            (native/"passkey.pub").write_bytes(pathlib.Path('/usr/share/mypass/bitwarden-fixture-public.pem').read_bytes())
            host=pathlib.Path('/usr/bin/mypass')
            assert host.stat().st_uid==0 and host.is_file()
        else:
            key=native/"passkey.pem"
            run("openssl","ecparam","-name","prime256v1","-genkey","-noout","-out",str(key))
            public=run("openssl","pkey","-in",str(key),"-pubout")
            (native/"passkey.pub").write_bytes(public)
            host=native/"host.py";host.write_text("#!/usr/bin/python3\n"+NATIVE);host.chmod(0o700)
        cert=base/"cert.pem";certkey=base/"cert-key.pem"
        config=base/'openssl-fixture.cnf'
        config.write_text('[req]\ndistinguished_name = req_dn\n[req_dn]\n')
        run("openssl","req","-config",str(config),"-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN="+HOST,
            "-addext","subjectAltName=DNS:"+HOST,"-keyout",str(certkey),"-out",str(cert))
        spki=run("openssl","x509","-in",str(cert),"-pubkey","-noout")
        spki=run("openssl","pkey","-pubin","-outform","DER",input=spki)
        import hashlib
        pin=base64.b64encode(hashlib.sha256(spki).digest()).decode()
        results=[]
        class Handler(BaseHTTPRequestHandler):
            def log_message(self,*_):pass
            def do_GET(self):
                if self.path.startswith("/?mode=frame"):
                    page=b'''<!doctype html><iframe src="/frame-contents"></iframe><script>
                    window.result=null;window.addEventListener('message',e=>{if(e.origin===location.origin&&e.source===document.querySelector('iframe').contentWindow)window.result=e.data});
                    </script>'''
                    self.send_response(200);self.send_header("Content-Type","text/html");self.end_headers();self.wfile.write(page);return
                page=f'''<!doctype html><button id="go">Use passkey</button><script>
                window.result=null;
                document.querySelector('#go').onclick=async()=>{{
                  try {{
                    const mode=new URL(location.href).searchParams.get('mode');
                    const abort=new AbortController();if(mode==='unavailable'||window!==top)setTimeout(()=>abort.abort(),1500);
                    const x=await navigator.credentials.get({{publicKey:{{rpId:mode==='wrong-rp'?'evil.invalid':'{RP}',
                      challenge:new Uint8Array({list(CHALLENGE)}),allowCredentials:[{{type:'public-key',id:new Uint8Array({list(CRED)})}}],
                      userVerification:'required',timeout:8000}},signal:abort.signal}});
                    const answer=x.toJSON();
                    const r=await fetch('/assert',{{method:'POST',body:JSON.stringify(answer)}});
                    window.result={{accepted:r.ok,instance:x instanceof PublicKeyCredential}};
                  }}catch(e){{window.result={{accepted:false,error:e.name}}}}
                  if(window!==top)parent.postMessage(window.result,location.origin);
                }};
                </script>'''.encode()
                self.send_response(200);self.send_header("Content-Type","text/html");self.end_headers();self.wfile.write(page)
            def do_POST(self):
                ok=False
                try:
                    v=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                    a=v["response"];client=unb64(a["clientDataJSON"]);data=json.loads(client)
                    auth=unb64(a["authenticatorData"]);sig=unb64(a["signature"])
                    signed=auth+hashlib.sha256(client).digest();(base/"signature.der").write_bytes(sig);(base/"signed.bin").write_bytes(signed)
                    ok=(v["id"]==b64(CRED) and a["userHandle"]==b64(HANDLE) and
                        data=={"type":"webauthn.get","challenge":b64(CHALLENGE),"origin":origin,"crossOrigin":False} and
                        auth==hashlib.sha256(RP.encode()).digest()+bytes([0x1d,0,0,0,0]) and
                        subprocess.run(["openssl","dgst","-sha256","-verify",str(native/"passkey.pub"),"-signature",
                            str(base/"signature.der"),str(base/"signed.bin")],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0)
                except Exception:pass
                results.append(ok);self.send_response(200 if ok else 400);self.end_headers()
        server=ThreadingHTTPServer(("127.0.0.1",0),Handler)
        port=server.server_address[1];origin=f"https://{HOST}:{port}"
        (native/"origin").write_text(origin);(native/"mode").write_text("normal")
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(cert,certkey);server.socket=ctx.wrap_socket(server.socket,server_side=True)
        threading.Thread(target=server.serve_forever,daemon=True).start()
        extension=base/"extension";shutil.copytree(EXT,extension)
        manifest=json.loads((extension/"manifest.json").read_text())
        manifest["host_permissions"]=["https://*/*"]
        manifest["content_scripts"]=[
          {"matches":["https://"+HOST+"/*"],"js":["passkeys-isolated.js"],"run_at":"document_start","all_frames":False,"world":"ISOLATED"},
          {"matches":["https://"+HOST+"/*"],"js":["passkeys-main.js"],"run_at":"document_start","all_frames":False,"world":"MAIN"}]
        (extension/"manifest.json").write_text(json.dumps(manifest))
        if ACTUAL:
            # This private extension page exercises the actual native v3
            # messaging bridge and actor. The production popup's form and
            # document-pinned injection are separately tested in companion.mjs.
            (extension/"native-fixture.html").write_text('<!doctype html><script src="native-fixture.js"></script>')
            (extension/"native-fixture.js").write_text("""
window.nativeResult=null;
const origin='https://login.example.test';
const request='01234567-89ab-4def-8012-3456789abcde';
const wrong=new URL(location.href).searchParams.has('wrong');
chrome.runtime.sendNativeMessage('dev.itsmesamey.mypass',{v:3,origin,documentUrl:wrong?'https://evil.example.test/signin':origin+'/signin',request},reply=>{
 const err=chrome.runtime.lastError;
 window.nativeResult=wrong?(!err&&reply===false):(!err&&reply?.v===3&&reply.origin===origin&&reply.request===request&&reply.username==='imported-user'&&reply.password==='imported-secret');
});
""")
        home=base/"home";home.mkdir(mode=0o700)
        if ACTUAL:
            # Exact normal package manifest mounted by the private wrapper;
            # no user-level substitute for the real native host authority.
            installed=json.loads(pathlib.Path('/etc/brave/native-messaging-hosts/dev.itsmesamey.mypass.json').read_text())
            assert installed['path']=='/usr/bin/mypass' and installed['allowed_origins']==['chrome-extension://oheopgkmpamjmcmembcoineijcmpblhc/']
        else:
            for browser_dir in ("BraveSoftware/Brave-Browser","chromium","google-chrome"):
                directory=home/".config"/browser_dir/"NativeMessagingHosts";directory.mkdir(parents=True)
                (directory/"dev.itsmesamey.mypass.json").write_text(json.dumps({"name":"dev.itsmesamey.mypass","description":"Synthetic fixture",
                    "path":str(host),"type":"stdio","allowed_origins":["chrome-extension://oheopgkmpamjmcmembcoineijcmpblhc/"]}))
        env=os.environ.copy()
        for name in ("DISPLAY","WAYLAND_DISPLAY","DBUS_SESSION_BUS_ADDRESS","CHROME_USER_DATA_DIR","CHROME_CONFIG_HOME",
                     "XDG_DATA_HOME","XDG_RUNTIME_DIR","SSH_AUTH_SOCK"):
            env.pop(name,None)
        runtime=shared_runtime if ACTUAL else home/"runtime"
        if not ACTUAL:runtime.mkdir(mode=0o700)
        env["HOME"]=str(home);env["XDG_CONFIG_HOME"]=str(home/".config");env["XDG_CACHE_HOME"]=str(home/".cache")
        env["XDG_DATA_HOME"]=str(home/".local/share");env["XDG_RUNTIME_DIR"]=str(runtime)
        args=["--headless=new","--disable-gpu","--disable-background-networking","--no-first-run",
            "--no-default-browser-check","--disable-sync","--no-proxy-server","--user-data-dir="+str(base/"profile"),
            "--disable-extensions-except="+str(extension),"--load-extension="+str(extension),
            "--host-resolver-rules=MAP "+HOST+" 127.0.0.1, MAP * ~NOTFOUND","--ignore-certificate-errors-spki-list="+pin]
        pipe=Pipe(browser,args,env)
        try:
            def case(mode):
                target=pipe.call("Target.createTarget",{"url":origin+"/?mode="+mode})["targetId"]
                session=pipe.call("Target.attachToTarget",{"targetId":target,"flatten":True})["sessionId"]
                end=time.monotonic()+10
                while time.monotonic()<end:
                    state=pipe.call("Runtime.evaluate",{"expression":"document.readyState==='complete'&&!!(document.querySelector('#go')||document.querySelector('iframe')?.contentDocument?.querySelector('#go'))","returnByValue":True},session)
                    if state.get("result",{}).get("value"):break
                    time.sleep(.1)
                pos=pipe.call("Runtime.evaluate",{"expression":"JSON.stringify((()=>{const b=document.querySelector('#go');if(b)return b.getBoundingClientRect().toJSON();const f=document.querySelector('iframe'),r=f.getBoundingClientRect(),c=f.contentDocument.querySelector('#go').getBoundingClientRect();return {x:r.x+c.x+f.clientLeft,y:r.y+c.y+f.clientTop,width:c.width,height:c.height}})())","returnByValue":True},session)
                box=json.loads(pos["result"]["value"]);x=box["x"]+box["width"]/2;y=box["y"]+box["height"]/2
                for kind in ("mousePressed","mouseReleased"):
                    pipe.call("Input.dispatchMouseEvent",{"type":kind,"x":x,"y":y,"button":"left","clickCount":1},session)
                end=time.monotonic()+12
                while time.monotonic()<end:
                    answer=pipe.call("Runtime.evaluate",{"expression":"JSON.stringify(window.result)","returnByValue":True},session)
                    value=json.loads(answer["result"]["value"])
                    if value is not None:break
                    time.sleep(.1)
                else:raise RuntimeError("synthetic RP did not complete")
                pipe.call("Target.closeTarget",{"targetId":target})
                return value
            assert case("normal")=={"accepted":True,"instance":True}
            assert results==[True]
            if ACTUAL:
                def password_bridge(wrong=False):
                    url="chrome-extension://oheopgkmpamjmcmembcoineijcmpblhc/native-fixture.html"+("?wrong=1" if wrong else "")
                    target=pipe.call("Target.createTarget",{"url":url})["targetId"]
                    session=pipe.call("Target.attachToTarget",{"targetId":target,"flatten":True})["sessionId"]
                    end=time.monotonic()+15
                    while time.monotonic()<end:
                        result=pipe.call("Runtime.evaluate",{"expression":"window.nativeResult","returnByValue":True},session)["result"].get("value")
                        if result is not None:break
                        time.sleep(.1)
                    else:raise RuntimeError("actual native password bridge timed out")
                    pipe.call("Target.closeTarget",{"targetId":target});return result
                assert password_bridge() is True
                assert password_bridge(True) is True
            else:
                (native/"mode").write_text("wrong")
                assert not case("wrong")["accepted"]
                assert results==[True]
                (native/"mode").write_text("unavailable")
                assert not case("unavailable")["accepted"]
                assert results==[True]
            assert not case("wrong-rp")["accepted"]
            assert not case("frame")["accepted"]
            if ACTUAL:
                assert results==[True]
                (shared_runtime/"portable-fixture-done").touch(exist_ok=False)
                print("PASS actual private Brave/Chromium native MyPass host: imported passkey signature, v3 password bridge, wrong origin/RP and iframe rejection")
            else:
                assert (native/"requests").read_text().count("request")==3
                print("Actual private browser synthetic RP: normal signed assertion, wrong challenge denied, unavailable fallback, wrong RP and iframe native rejected.")
        finally:pipe.close();server.shutdown()
    except Exception:
        print("Owned synthetic fixture retained:",base)
        raise
    else:shutil.rmtree(base)
if __name__=="__main__":main()
