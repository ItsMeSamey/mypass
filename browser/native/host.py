"""One Chrome sendNativeMessage exchange. No production vault binding."""
import json
import re
import struct
import sys
import time

CALLER = 'chrome-extension://kleafgiamhpmmoejihnhfcplbombijjp/'
SITE = 'https://login.example.invalid'
LIMIT = 1024
HEADER = struct.Struct('=I')
FIELDS = {'v','id','op','origin','tab','window','frame','document','gesture','issued'}
ACTIONS = ('fill','reveal')
STATES = ('disabled','locked','denied','expired','pending')


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError()
    return result


def valid(req):
    if type(req) is not dict or req.keys() != FIELDS:
        return False
    for field in ('v','frame','tab','window','issued'):
        if type(req[field]) is not int:
            return False
    if type(req['id']) is not str or not re.fullmatch(
            '[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}', req['id']):
        return False
    if type(req['document']) is not str or not re.fullmatch('[a-zA-Z0-9_-]{1,64}', req['document']):
        return False
    return (req['v'] == 1 and req['frame'] == 0 and req['gesture'] is True
            and req['op'] in ACTIONS and req['origin'] == SITE
            and all(0 < req[k] <= 2147483647 for k in ('tab','window')))


def decide(req, core, now):
    if not 0 <= now - req['issued'] <= 5000:
        return 'expired'
    if core is None:
        return 'disabled'
    # The future desktop broker owns deduplication, unlock check and consent.
    # It may only queue a prompt. Never propagate arbitrary broker output.
    try:
        state = core.request_prompt(dict(req))
        if type(state) is str and state in STATES:
            return state
    except Exception:
        pass
    return 'denied'


def serve(argv, source, sink, core=None, clock=lambda: time.time_ns() // 1000000):
    if argv != [CALLER]:
        return 1
    try:
        size, = HEADER.unpack(source.read(4))
        if not 0 < size <= LIMIT:
            return 1
        data = source.read(size)
        if len(data) != size:
            return 1
        req = json.loads(data.decode('utf-8'), object_pairs_hook=unique)
        if not valid(req):
            return 1
        reply = dict(v=1, id=req['id'], state=decide(req, core, clock()))
        body = json.dumps(reply, separators=(',',':')).encode()
        if len(body) > LIMIT:
            return 1
        sink.write(HEADER.pack(len(body)) + body)
        sink.flush()
        return 0
    except (ValueError, struct.error, OSError, RecursionError):
        return 1


if __name__ == '__main__':
    raise SystemExit(serve(sys.argv[1:], sys.stdin.buffer, sys.stdout.buffer))
