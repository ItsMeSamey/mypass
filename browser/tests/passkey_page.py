"""Chromium page and Rust desktop ABI test with a disposable synthetic vault.

The in-memory page runs the production content scripts and worker in one
realm with fixture ports and a Rust callback in place of browser IPC and Qt
consent. No extension installation or existing browser profile is used.
"""
import base64
import ctypes as c
import hashlib
import json
import os
from pathlib import Path
import struct
import tempfile
import time

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from playwright.sync_api import sync_playwright

ORIGIN = "https://login.example.org"
RP = "example.org"
SCRIPTS = Path(__file__).resolve().parents[1] / "companion"


def decode(value):
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def verify(reply, challenge, kind):
    data = decode(reply["response"]["clientDataJSON"])
    client = json.loads(data)
    assert client["origin"] == ORIGIN and client["type"] == "webauthn." + kind
    assert not client["crossOrigin"] and decode(client["challenge"]) == challenge
    auth = decode(reply["response"]["authenticatorData"])
    assert auth[:32] == hashlib.sha256(RP.encode()).digest()
    assert auth[32] & 0x05 == 0x05
    return auth + hashlib.sha256(data).digest()


class TestVault:
    def __init__(self, path):
        self.expected = set()
        self.allowed = []
        self.selected = None
        self.lib = c.CDLL(os.environ["MYPASS_TEST_LIB"])
        self.lib.mypass_local_v2_now_ms.restype = c.c_uint64
        self.client, session = c.create_string_buffer(16), c.create_string_buffer(16)
        assert self.lib.mypass_local_v2_open(path, c.c_size_t(len(path)), self.client, session) == 0
        self.session = session.raw
        self.password = os.urandom(32).hex().encode("ascii")
        self.call(1, self.password)

    def call(self, op, body):
        admission = os.urandom(16)
        deadline = self.lib.mypass_local_v2_now_ms() + 30000
        durable = os.urandom(16) if op == 1 else bytes(16)
        frame = struct.pack("<H16s16sQB16s", 2, admission, self.session, deadline, op, durable) + body
        assert self.lib.mypass_local_v2_submit(self.client, frame, c.c_size_t(len(frame))) == 0
        lease = c.create_string_buffer(16)
        size = c.c_size_t()
        while True:
            status = self.lib.mypass_local_v2_poll(self.client, self.session, admission, lease, c.byref(size))
            if status != 1:
                break
            assert self.lib.mypass_local_v2_now_ms() < deadline
            time.sleep(.001)
        assert status == 0
        try:
            out = c.create_string_buffer(size.value)
            assert self.lib.mypass_local_v2_reply_copy(lease, out, size) == 0
        finally:
            assert self.lib.mypass_local_v2_reply_free(lease) == 0
        receipt, status, session = struct.unpack_from("<16si16s", out.raw)
        assert receipt == admission and status == (2 if op in (1, 47) else 0), (op, status)
        if op in (1, 2):
            assert session != bytes(16)
            self.session = session
        else:
            assert session == bytes(16)
        return out.raw[36:]

    def reopen(self):
        locked = c.create_string_buffer(16)
        assert self.lib.mypass_local_v2_lock_exact(self.client, self.session, locked) == 0
        self.session = locked.raw
        self.call(2, self.password)

    def reply(self, request):
        assert request["origin"] == ORIGIN and request["rpId"] == RP
        envelope = {k: request[k] for k in ("request", "origin", "v", "rpId")}
        query = json.dumps({k: v for k, v in request.items() if k not in ("request", "v")}).encode()
        framed = struct.pack("<I", len(query)) + query
        if "excludeCredentialIds" in request:
            envelope["registration"] = json.loads(self.call(47, framed + self.password))
        else:
            # The fixture stands in for the Qt user choice. Require the actual
            # actor to return all and only eligible credentials before choosing.
            assert request["allowCredentialIds"] == self.allowed
            rows = json.loads(self.call(32, query))
            assert len(rows) == len(self.expected)
            assert {r["credentialId"] for r in rows} == self.expected
            row, = (r for r in rows if r["credentialId"] == self.selected)
            refs = decode(row["itemId"]) + decode(row["revisionId"])
            key = decode(row["credentialId"])
            body = framed + refs + struct.pack("<H", len(key)) + key + self.password
            envelope["assertion"] = json.loads(self.call(33, body))
        return envelope


PAGE = """<!doctype html><button>Continue</button>
<script src="/passkeys-main.js"></script>
<script type="module">
const sender = {id:'fixture',frameId:0,tab:{id:1,incognito:false},documentId:'test',
  url:location.href,origin:location.origin}
function event() {
  const listeners = new Set()
  return {addListener:f=>listeners.add(f),removeListener:f=>listeners.delete(f),
    emit:value=>{for(const listener of [...listeners]) listener(value)}}
}
const runtime = {id:sender.id,onMessage:event(),onConnect:event()}
runtime.connect=({name})=>{
  const outgoing=event(), incoming=event(), disconnected=event()
  let closed=false
  const disconnect=()=>{if(!closed){closed=true;disconnected.emit()}}
  runtime.onConnect.emit({name,sender,onMessage:outgoing,onDisconnect:disconnected,
    postMessage:m=>incoming.emit(m),disconnect})
  return {onMessage:incoming,onDisconnect:disconnected,postMessage:m=>outgoing.emit(m),disconnect}
}
runtime.connectNative=name=>{
  if(name!=='dev.itsmesamey.mypass')throw Error('Unexpected host')
  const onMessage=event(),onDisconnect=event()
  return {onMessage,onDisconnect,disconnect(){},async postMessage(request){
    try { onMessage.emit(await testVault(request)) }
    catch { window.failure='Desktop operation failed' }
    finally { onDisconnect.emit() }
  }}
}
window.chrome.runtime=runtime
window.chrome.permissions={onRemoved:event(),contains:async()=>true}
await import('/worker.mjs')
await import('/passkeys-isolated.js')
window.registered=[]
document.querySelector('button').onclick=async()=>{
  try {
    const c=new Uint8Array(32).fill(window.step)
    const key=window.createKey ? await navigator.credentials.create({publicKey:{
      challenge:c, rp:{id:'example.org',name:'Test'}, user:{id:new Uint8Array([1,2,3+window.account]),name:'test'+window.account,displayName:'Test '+window.account},
      pubKeyCredParams:[{type:'public-key',alg:-7}],extensions:{credProps:true},
      authenticatorSelection:{userVerification:'required',residentKey:'required'}}})
      : await navigator.credentials.get({publicKey:{
        challenge:c,rpId:'example.org',userVerification:'required',
        allowCredentials:window.discover?[]:[{type:'public-key',id:window.registered[window.account]}]}})
    if (!(key instanceof PublicKeyCredential)) throw Error('Credential type')
    if (window.createKey) {
      if (!key.getClientExtensionResults().credProps.rk) throw Error('Not discoverable')
      window.registered[window.account]=key.rawId
    }
    window.reply=key.toJSON()
  } catch(error) { window.failure ||= error.message }
}
</script>"""


def exercise(vault, browser):
    page = browser.new_page()
    page.expose_function("testVault", vault.reply)
    resources = {ORIGIN + "/": ("text/html", PAGE)}
    for name in ("passkeys-main.js", "passkeys-isolated.js", "worker.mjs", "fill.mjs", "passkey-protocol.mjs"):
        resources[ORIGIN + "/" + name] = ("text/javascript", (SCRIPTS / name).read_text())

    def route(r):
        resource = resources.get(r.request.url)
        if resource:
            r.fulfill(content_type=resource[0], body=resource[1])
        else:
            r.abort()

    page.route("**/*", route)
    page.goto(ORIGIN)
    page.wait_for_function("!!document.querySelector('button').onclick", timeout=5000)
    accounts = {}
    # Retain the single-account path, then select both identities in each
    # mode after a second enrollment at the same relying party.
    cases = [(0, "create"), (0, "discover"), (0, "allow"), (1, "create"),
             (1, "discover"), (0, "discover"), (0, "allow"), (1, "allow")]
    for step, (account, mode) in enumerate(cases, 1):
        create = mode == "create"
        if not create:
            vault.selected, public = accounts[account]
            vault.allowed = [] if mode == "discover" else [vault.selected]
            vault.expected = {key for key, _ in accounts.values()} if mode == "discover" else {vault.selected}
        page.evaluate("state=>{Object.assign(window,state)}",
                      dict(reply=None, step=step, account=account, createKey=create, discover=mode == "discover"))
        page.get_by_role("button").click()
        page.wait_for_function("window.reply||window.failure", timeout=20000)
        assert not page.evaluate("window.failure"), page.evaluate("window.failure")
        reply = page.evaluate("window.reply")
        data = verify(reply, bytes([step]) * 32, "create" if create else "get")
        if create:
            assert reply["clientExtensionResults"] == {"credProps": {"rk": True}}
            public = serialization.load_der_public_key(decode(reply["response"]["publicKey"]))
            credential = reply["id"]
            assert decode(credential) == data[55:87]
            assert credential not in {key for key, _ in accounts.values()}
            accounts[account] = (credential, public)
            vault.reopen()
        else:
            assert reply["id"] == vault.selected
            assert decode(reply["response"]["userHandle"]) == bytes([1, 2, 3 + account])
            public.verify(decode(reply["response"]["signature"]), data, ec.ECDSA(hashes.SHA256()))


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("This integration test requires Python assertions")
    with tempfile.TemporaryDirectory() as directory, sync_playwright() as pw:
        vault = TestVault(os.fsencode(Path(directory) / "fixture"))
        try:
            browser = pw.chromium.launch(executable_path="/usr/bin/chromium")
            exercise(vault, browser)
            browser.close()
        finally:
            assert vault.lib.mypass_local_v2_close_join(vault.client) == 0
    print("PASS Chromium page and desktop vault, two registrations, reopen, six verified sign-ins")
