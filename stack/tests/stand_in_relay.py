#!/usr/bin/env python3
"""Small stand-ins for Buzz relays, for session_checks.py.

Each listens on a port of its own, over TLS, under a certificate authority of
its own that is made at the start. It answers every disconnect command with
200 and counts whom each named. It checks nothing that a real relay checks.

It is a test tool: it uses Python's standard library and the `openssl`
command, listens on 127.0.0.1, and session_checks.py runs it in a container
with no way in from outside. The private keys stay in the container.

    python3 stand_in_relay.py DIR 9501 9502

    DIR/<port>.crt                each port's authority
    DIR/ready                     written once every port listens
    POST /api/nip-fi/disconnect   {"pubkey": KEY}
    GET  /info                    an information document
    GET  /taken                   {KEY: how many commands named it}
"""
import json
import ssl
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

OUT, PORTS = Path(sys.argv[1]), [int(p) for p in sys.argv[2:]]
EC = ("-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes")


def openssl(*args):
    subprocess.run(["openssl", *args], check=True, capture_output=True)


def authority_and_server(port, d):
    """Makes the port's authority and its certificate for localhost."""
    openssl("req", "-x509", *EC, "-days", "2", "-subj", f"/CN=stand-in relay authority {port}",
            "-addext", "keyUsage=critical,keyCertSign", "-keyout", f"{d}/ca.key", "-out", f"{d}/ca.crt")
    openssl("req", "-new", *EC, "-subj", "/CN=localhost", "-keyout", f"{d}/server.key", "-out", f"{d}/server.csr")
    Path(f"{d}/ext").write_text("subjectAltName=DNS:localhost\nbasicConstraints=critical,CA:FALSE\n")
    openssl("x509", "-req", "-in", f"{d}/server.csr", "-CA", f"{d}/ca.crt", "-CAkey", f"{d}/ca.key",
            "-CAcreateserial", "-days", "2", "-extfile", f"{d}/ext", "-out", f"{d}/server.crt")
    (OUT / f"{port}.crt").write_bytes(Path(f"{d}/ca.crt").read_bytes())
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(f"{d}/server.crt", f"{d}/server.key")
    return context


def relay(port):
    taken, lock = {}, threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def answer(self, status, body):
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path == "/info":
                self.answer(200, {"name": f"stand-in relay {port}"})
            elif self.path == "/taken":
                with lock:
                    self.answer(200, taken)
            else:
                self.answer(404, {})

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
            if self.path != "/api/nip-fi/disconnect":
                return self.answer(404, {})
            with lock:
                taken[body["pubkey"]] = taken.get(body["pubkey"], 0) + 1
            return self.answer(200, {"disconnected": True})

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    with tempfile.TemporaryDirectory() as d:
        context = authority_and_server(port, d)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()


if __name__ == "__main__":
    for each in PORTS:
        relay(each)
    (OUT / "ready").write_text("")
    print(f"stand-in relays on {PORTS}", flush=True)
    threading.Event().wait()
