"""Run the standalone favicon_https.cpp binary against a disposable HTTPS site."""
import gzip
import http.server
import os
import pathlib
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import zlib


def chunk(kind, body):
    return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))


image = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 16, 16, 8, 2, 0, 0, 0))
         + chunk(b"IDAT", zlib.compress((b"\0" + b"\0\xff\0"*16)*16)) + chunk(b"IEND", b""))
blue = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 16, 16, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress((b"\0" + b"\0\0\xff"*16)*16)) + chunk(b"IEND", b""))
visits = []
body_bytes = []
body_write_failures = []


class Site(http.server.BaseHTTPRequestHandler):
    def body(self, data):
        try:
            self.wfile.write(data)
        except OSError:
            body_write_failures.append((self.headers["Host"], self.path, len(data)))
            raise
        body_bytes.append((self.headers["Host"], self.path, len(data)))

    def do_GET(self):
        host = self.headers["Host"]
        visits.append((host, self.path))
        assert not any(self.headers.get(h) for h in ("Cookie", "Authorization", "Referer"))
        if host == "refresh.example.org":
            attempts = visits.count((host, "/favicon.ico"))
            if self.path == "/favicon.ico" and attempts in (2, 3):
                self.send_response(200)
                self.end_headers()
                self.body(image if attempts == 2 else blue)
                return
            if self.path == "/favicon.ico" and attempts == 1:
                time.sleep(0.35)  # prove the GUI publishes while the real request is pending
            self.send_response(404)
            self.end_headers()
            return
        if host == "account.example.org" and self.path == "/":
            self.send_response(301)
            self.send_header("Location", "https://example.org/")
        elif host == "touch.example.org" and self.path == "/apple-touch-icon.png":
            self.send_response(200)
            self.end_headers()
            self.body(image)
            return
        elif host == "example.org" and self.path == "/":
            self.send_response(301)
            self.send_header("Location", "https://www.example.org/")
        elif host == "www.example.org" and self.path == "/":
            self.send_response(200)
            body = gzip.compress(b"""<link rel="icon" href="https://unrelated.org/logo.png">
                <link rel="icon" href="/bad.png?secret">
                <link rel="icon" href="/broken.ico">
                <link rel="icon" href="/broken.ico">
                <link REL="apple-touch-icon" href="apple.png?v=123">""" + __import__("random").Random(839).randbytes(300000), mtime=0)
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.body(body)
            return
        elif self.path == "/apple.png":
            self.send_response(302)
            self.send_header("Location", "/assets/icon.png")
        elif self.path == "/assets/icon.png":
            self.send_response(200)
            self.end_headers()
            self.body(image)
            return
        else:
            self.send_response(404)
        self.end_headers()


with tempfile.TemporaryDirectory() as temp:
    cert = pathlib.Path(temp) / "fixture.pem"
    key = pathlib.Path(temp) / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=example.org", "-addext",
                    "subjectAltName=DNS:example.org,DNS:www.example.org,DNS:miss.example.org,DNS:refresh.example.org,DNS:account.example.org,DNS:touch.example.org",
                    "-keyout", key, "-out", cert], check=True, stderr=subprocess.DEVNULL)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    with http.server.HTTPServer(("127.0.0.1", 0), Site) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            subprocess.run([sys.argv[1], str(server.server_port), cert], timeout=40, check=True,
                           env=dict(os.environ, QT_QPA_PLATFORM="offscreen", HOME=temp, XDG_RUNTIME_DIR=temp))
        finally:
            server.shutdown()
assert visits == ([("example.org", "/favicon.ico"), ("example.org", "/")] +
                  [("www.example.org", path) for path in ("/", "/broken.ico", "/apple.png", "/assets/icon.png")] +
                  [("account.example.org", "/favicon.ico"), ("account.example.org", "/"),
                   ("example.org", "/")] +
                  [("www.example.org", path) for path in ("/", "/broken.ico", "/apple.png", "/assets/icon.png")] +
                  [("touch.example.org", path) for path in ("/favicon.ico", "/", "/favicon.png", "/apple-touch-icon.png")] +
                  [("miss.example.org", path) for path in ("/favicon.ico", "/", "/favicon.png", "/apple-touch-icon.png")]*2 +
                  [("refresh.example.org", path) for path in ("/favicon.ico", "/", "/favicon.png", "/apple-touch-icon.png",
                                                           "/favicon.ico", "/favicon.ico")]), visits
print("PASS exact HTTPS request sequence and privacy checks")

import json
print("MYPASS_HTTPS_METRICS "+json.dumps({"requests":visits,"body_bytes_accepted_by_server_socket":body_bytes,"failed_body_write_attempts_unknown_partial_bytes":body_write_failures,"total_payload_bytes_accepted_by_server_socket":sum(x[2] for x in body_bytes)},sort_keys=True))
