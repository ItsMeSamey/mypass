import io
import json
import subprocess
import unittest
from native import host

BASE = dict(v=1,id='01234567-89ab-4def-8012-3456789abcde',op='fill',
            origin=host.SITE,tab=3,window=2,frame=0,document='D1',gesture=True,issued=9000)


def frame(data):
    return host.HEADER.pack(len(data)) + data


class MockDesktop:
    def __init__(self):
        self.unlocked = self.allowed = False
        self.seen = set()

    def request_prompt(self, req):
        if req['id'] in self.seen:
            return 'denied'
        self.seen.add(req['id'])
        if not self.unlocked:
            return 'locked'
        if not self.allowed:
            return 'denied'
        return 'pending'


class TestHost(unittest.TestCase):
    def exchange(self, req, core=None, caller=host.CALLER):
        data = req if isinstance(req, bytes) else frame(json.dumps(req).encode())
        out = io.BytesIO()
        rc = host.serve([caller], io.BytesIO(data), out, core, lambda:10000)
        body = out.getvalue()
        if rc:
            self.assertEqual(body, b'')
            return None
        self.assertEqual(frame(body[4:]), body)
        result = json.loads(body[4:])
        self.assertEqual(result, dict(v=1,id=BASE['id'],state=result['state']))
        return result['state']

    def test_invalid(self):
        for field in BASE:
            self.assertIsNone(self.exchange({k:v for k,v in BASE.items() if k != field}))
        for k,v in [('v',True),('frame',False),('frame',1),('tab',0),('window',2**31),
                    ('origin',host.SITE+'.invalid'),('origin',host.SITE+'/'),('id','x'),
                    ('document','x'*65),('gesture',1),('op','ssh'),('extra',0)]:
            self.assertIsNone(self.exchange(dict(BASE, **{k:v})))
        self.assertIsNone(self.exchange(BASE, caller=host.CALLER+'other'))

    def test_framing(self):
        for data in [b'',b'123',frame(b''),frame(b'x'*1025),frame(b'{}')[:-1],
                     frame(b'\xff'), frame(b'{"v":1,'+json.dumps(BASE).encode()[1:])]:
            self.assertIsNone(self.exchange(data))

    def test_time_window(self):
        for issued in (4999,10001):
            self.assertEqual(self.exchange(dict(BASE,issued=issued)), 'expired')
        self.assertEqual(self.exchange(dict(BASE,issued=5000)), 'disabled')

    def test_policy(self):
        for op in host.ACTIONS:
            req = dict(BASE,op=op)
            for unlocked, allowed, status in [(False,True,'locked'),(True,False,'denied'),(True,True,'pending')]:
                mock = MockDesktop()
                mock.unlocked, mock.allowed = unlocked, allowed
                self.assertEqual(self.exchange(req,mock),status)
                self.assertEqual(self.exchange(req,mock),'denied')

    def test_no_broker_data(self):
        mock = MockDesktop()
        mock.request_prompt = lambda _: {'unexpected': 'synthetic'}
        self.assertEqual(self.exchange(BASE,mock),'denied')
        self.assertEqual(self.exchange(BASE,object()),'denied')

    def test_binary_rejects_untrusted_caller(self):
        run = subprocess.run(['build/mypass-native','other'],input=frame(json.dumps(BASE).encode()),capture_output=True)
        self.assertEqual((run.returncode,run.stdout,run.stderr),(1,b'',b''))
