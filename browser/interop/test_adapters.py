import base64
import hashlib
import json
import subprocess
import unittest
from unittest.mock import patch
import pyotp
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import load_der_public_key
from fido2.cose import ES256
from fido2.webauthn import AttestedCredentialData
from adapters.agent import handle
from adapters.contract import Assertion, KNOWN
from adapters.passkey import verify_discoverable
from adapters.totp import display, _render_inside_core

FAIL = bytes.fromhex('0000000105')
LIST = bytes.fromhex('000000010b')
RECORD = b'fixture-record01'


class Fixture:
    version = 1
    capabilities = KNOWN
    unlocked = True
    approval = None

    def consume(self, *request):
        prior, self.approval = self.approval, None
        return self.unlocked and prior == request

    def list_ed25519(self):
        return (self.pub,) if self.consume('list') else None

    def sign_ed25519(self, public, data):
        if self.consume('sign', public, data) and public == self.pub:
            return self.key.sign(data)

    def display_totp(self, record):
        return self.consume('display',record) and _render_inside_core(
            self.generator, self.epoch, self.view)

    def discover(self, rp, origin, challenge, user_verification):
        if not self.consume('get', rp, origin, challenge, user_verification):
            return None
        if self.change == 'replay':
            return self.last
        self.proc.stdin.write(json.dumps(dict(rp=rp, origin=origin,
            challenge=base64.urlsafe_b64encode(challenge).decode().rstrip('='),
            uv=user_verification,change=self.change))+'\n')
        self.proc.stdin.flush()
        fields = map(bytes.fromhex,json.loads(self.proc.stdout.readline()))
        self.last = Assertion(b'other' if self.change=='id' else b'cred',
            b'other' if self.change=='handle' else b'user',*fields)
        return self.last


def pack(data):
    return len(data).to_bytes(4,'big') + data


class Interop(unittest.TestCase):
    def setUp(self):
        f = self.f = Fixture()
        f.key = Ed25519PrivateKey.generate()
        f.pub = f.key.public_key().public_bytes_raw()
        self.entry = pack(bytes.fromhex('0000000b') + b'ssh-ed25519' + pack(f.pub))
        self.data = b'fixture\x00\xff'
        self.req = pack(bytes([13])+self.entry+pack(self.data)+bytes(4))

    def test_capability_denials(self):
        f = self.f
        self.assertEqual(handle(LIST),FAIL)
        self.assertFalse(display(RECORD))
        self.assertFalse(verify_discoverable(None,b'user'))
        for version, caps in [(True,KNOWN),(2,KNOWN),(1,frozenset()),(1,KNOWN|{'extra'})]:
            f.version,f.capabilities,f.approval = version,caps,('list',)
            self.assertEqual(handle(LIST,f),FAIL)
            self.assertEqual(f.approval,('list',))

    def test_agent_node_verify(self):
        f = self.f
        f.approval = ('list',)
        self.assertEqual(handle(LIST,f),pack(bytes.fromhex('0c00000001')+self.entry+bytes(4)))
        f.approval = ('sign',f.pub,self.data)
        reply = handle(self.req,f)
        subprocess.run(['node','interop/fixture.mjs','ssh'],
            input=json.dumps([x.hex() for x in (f.pub,self.data,reply)])+'\n',
            check=True,text=True,timeout=5)
        self.assertEqual(handle(self.req,f),FAIL)

    def test_agent_rejections(self):
        f = self.f
        f.approval = ('sign',f.pub,self.data)
        for packet in [b'',LIST+b'x',pack(bytes([17])),self.req[:-1],self.req+b'x',
                       self.req[:-1]+bytes([1]),self.req.replace(b'ed25519',b'unknown'),
                       pack(bytes([13])+self.entry+pack(bytes(8193))+bytes(4)),
                       bytearray(self.req)]:
            self.assertEqual(handle(packet,f),FAIL)
        self.assertIsNotNone(f.approval)
        f.unlocked = False
        self.assertEqual(handle(self.req,f),FAIL)
        f.unlocked = True
        f.approval = ('sign',f.pub,b'changed')
        self.assertEqual(handle(self.req,f),FAIL)
        f.sign_ed25519 = lambda *_: bytes(64)
        self.assertEqual(handle(self.req,f),FAIL)

    def test_discoverable_es256(self):
        f = self.f
        with subprocess.Popen(['node','interop/fixture.mjs','assertion'],
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True) as proc:
            f.proc = proc
            try:
                pub = load_der_public_key(bytes.fromhex(proc.stdout.readline()))
                record = AttestedCredentialData.create(bytes(16), b'cred',
                    ES256.from_cryptography_key(pub))
                def approve(*request):
                    f.approval = request
                    return Fixture.consume(f,*request)
                f.consume = approve
                for change in ('valid','replay','origin','rp','cross','challenge','id',
                               'handle','signature','noUV','noUP'):
                    f.change = change
                    with self.subTest(change=change):
                        self.assertEqual(verify_discoverable(record,b'user',f),change=='valid')
                f.change = 'valid'
                with patch('adapters.passkey.monotonic', side_effect=[0,31]):
                    self.assertFalse(verify_discoverable(record,b'user',f))
                f.unlocked = False
                f.change = 'valid'
                self.assertFalse(verify_discoverable(record,b'user',f))
            finally:
                proc.stdin.close()
                proc.wait(timeout=5)

    def test_rfc6238_appendix_b(self):
        f = self.f
        vectors = [(59,'94287082','46119246','90693936'),
                   (1111111109,'07081804','68084774','25091201'),
                   (1111111111,'14050471','67062674','99943326'),
                   (1234567890,'89005924','91819424','93441116'),
                   (2000000000,'69279037','90698825','38618901'),
                   (20000000000,'65353130','77737706','47863826')]
        for epoch,*expected in vectors:
            for digest,n,code in zip((hashlib.sha1,hashlib.sha256,hashlib.sha512),
                                     (20,32,64),expected):
                seed = base64.b32encode((b'1234567890'*7)[:n]).decode()
                f.generator = pyotp.TOTP(seed,digits=8,digest=digest)
                f.epoch = epoch
                f.view = lambda value,end: value==code and end==epoch+30-epoch%30
                f.approval = ('display',RECORD)
                self.assertIs(display(RECORD,f),True)
                self.assertFalse(display(RECORD,f))

    def test_totp_boundary(self):
        f = self.f
        f.generator = pyotp.TOTP(base64.b32encode(b'12345678901234567890').decode())
        for f.epoch,code,expiry in ((59,'287082',60),(60,'359152',90)):
            f.view = lambda value,end: value==code and end==expiry
            f.approval = ('display',RECORD)
            self.assertTrue(display(RECORD,f))
        f.unlocked = False
        f.approval = ('display',RECORD)
        self.assertFalse(display(RECORD,f))

    def test_private_projection(self):
        f = self.f
        f.display_totp = lambda _: {'unexpected':'synthetic'}
        self.assertFalse(display(RECORD,f))
        def broken(*args):
            raise ValueError('synthetic')
        f.display_totp = f.sign_ed25519 = broken
        self.assertFalse(display(RECORD,f))
        self.assertEqual(handle(self.req,f),FAIL)
