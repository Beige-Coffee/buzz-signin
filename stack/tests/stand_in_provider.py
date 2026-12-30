#!/usr/bin/env python3
"""A small stand-in for an OpenID provider, for session_checks.py.

It does what a real provider does at the wrong moment, on request: it holds
back the answer to a refresh, gives a sign-in no refresh token, ends a
person's tokens, removes the person, or fails to say who they are. The answer
to a refresh is settled when the request arrives and only then held back, as
with a slow provider.

It is a test tool: it signs in whoever the browser says it is, with no
password. It uses Python's standard library alone, listens on 127.0.0.1, and
session_checks.py runs it in a container with no way in from outside.

    CLIENT_SECRET=... python3 stand_in_provider.py 8081

    GET  /be?who=SUB     this browser is SUB from now on (a cookie)
    POST /person         {"sub": ..., and any of the fields of PERSON}
    GET  /refreshes?sub= how many refreshes of SUB have arrived and been answered
"""
import base64
import hashlib
import json
import os
import secrets
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlsplit

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8081
ISSUER = f"http://127.0.0.1:{PORT}"
CLIENT_SECRET = os.environ["CLIENT_SECRET"]

# What the provider does for one person, and how the tests change it.
PERSON = {
    "email": None,          # what the claims say now
    "email_in_id_token": True,  # or only from the UserInfo endpoint
    "verified_in_id_token": True,  # the same for `email_verified`
    "userinfo_email": None,     # another address, which that endpoint gives
    "userinfo_fails": False,    # that endpoint answers 503
    "removed": False,       # no sign-in and no refresh any more
    "brings_token": True,   # whether a sign-in brings a refresh token
    "refresh_wait": 0,      # seconds each answer to a refresh is held back
    "end_tokens": False,    # ends every refresh token given so far
    "refresh_id_token": "good",  # or "none", or "wrong": one for another client
    "logged_in_at": None,   # when their browser logged in here, or just now
    "extra": {},            # more claims for the ID token
}
LOCK = threading.Lock()
PEOPLE, CODES, TOKENS, COUNTS = {}, {}, {}, {}
WHOSE = {}  # whose every token given was, live or ended
ACCESS = {}  # whose every access token is, and the scopes it was given for
SCOPES = "openid email"

# NIST P-256, for ES256 signatures.
P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
     0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)


def add(a, b):
    if a is None or b is None:
        return a or b
    if a[0] == b[0]:
        if (a[1] + b[1]) % P == 0:
            return None
        m = (3 * a[0] * a[0] - 3) * pow(2 * a[1], -1, P) % P
    else:
        m = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (m * m - a[0] - b[0]) % P
    return x, (m * (a[0] - x) - a[1]) % P


def mul(k, point):
    out = None
    while k:
        if k & 1:
            out = add(out, point)
        point = add(point, point)
        k >>= 1
    return out


KEY = secrets.randbelow(N - 1) + 1
PUBLIC = mul(KEY, G)


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def sign(claims):
    head = b64u(json.dumps({"alg": "ES256", "typ": "JWT", "kid": "stand-in"}).encode())
    text = f"{head}.{b64u(json.dumps(claims).encode())}"
    e = int.from_bytes(hashlib.sha256(text.encode()).digest(), "big")
    while True:
        k = secrets.randbelow(N - 1) + 1
        r = mul(k, G)[0] % N
        s = pow(k, -1, N) * (e + r * KEY) % N
        if r and s:
            return f"{text}.{b64u(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


def id_token(sub, client, nonce=None, scope=SCOPES):
    now, person = int(time.time()), PEOPLE[sub]
    claims = {"iss": ISSUER, "sub": sub, "aud": client, "iat": now, "exp": now + 300,
              "auth_time": person["logged_in_at"] or now, **person["extra"]}
    if person["email_in_id_token"] and "email" in scope.split():
        claims["email"] = person["email"]
        if person["verified_in_id_token"]:
            claims["email_verified"] = True
    if nonce:
        claims["nonce"] = nonce
    return sign(claims)


def tokens(sub, client, nonce=None, scope=SCOPES):
    access = secrets.token_urlsafe(24)
    ACCESS[access] = sub, scope
    return {"token_type": "Bearer", "access_token": access, "expires_in": 300,
            "id_token": id_token(sub, client, nonce, scope)}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def answer(self, status, body=None, headers=()):
        data = json.dumps(body or {}).encode()
        self.send_response(status)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()

    def do_GET(self):
        u = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        if u.path == "/.well-known/openid-configuration":
            self.answer(200, {
                "issuer": ISSUER, "authorization_endpoint": f"{ISSUER}/auth", "token_endpoint": f"{ISSUER}/token",
                "jwks_uri": f"{ISSUER}/keys", "userinfo_endpoint": f"{ISSUER}/userinfo",
                "scopes_supported": ["openid", "email", "offline_access"],
                "response_types_supported": ["code"], "id_token_signing_alg_values_supported": ["ES256"]})
        elif u.path == "/keys":
            x, y = (b64u(n.to_bytes(32, "big")) for n in PUBLIC)
            self.answer(200, {"keys": [{"kty": "EC", "crv": "P-256", "x": x, "y": y, "kid": "stand-in",
                                        "alg": "ES256", "use": "sig"}]})
        elif u.path == "/userinfo":
            sub, scope = ACCESS.get(self.headers.get("Authorization", "").removeprefix("Bearer "), (None, ""))
            if sub is None:
                self.answer(401)
            elif PEOPLE[sub]["userinfo_fails"]:
                self.answer(503)
            elif "email" not in scope.split():
                self.answer(200, {"sub": sub})
            else:
                email = PEOPLE[sub]["userinfo_email"] or PEOPLE[sub]["email"]
                self.answer(200, {"sub": sub, "email": email, "email_verified": True})
        elif u.path == "/be":
            self.answer(200, headers=[("Set-Cookie", f"person={q['who']}; Path=/")])
        elif u.path == "/refreshes":
            self.answer(200, COUNTS.get(q["sub"], {"arrived": 0, "answered": 0}))
        elif u.path == "/auth":
            cookies = dict(c.strip().split("=", 1) for c in self.headers.get("Cookie", "").split(";") if "=" in c)
            sub = cookies.get("person")
            back = {"state": q.get("state", "")}
            if sub not in PEOPLE or PEOPLE[sub]["removed"]:
                back["error"] = "access_denied"
            else:
                code = secrets.token_urlsafe(24)
                CODES[code] = dict(q, sub=sub)
                back["code"] = code
            self.answer(302, headers=[("Location", f"{q['redirect_uri']}?{urlencode(back)}")])
        else:
            self.answer(404)

    def do_POST(self):
        text = self.body()
        if self.path == "/person":
            change = json.loads(text)
            sub = change.pop("sub")
            with LOCK:
                person = PEOPLE.setdefault(sub, dict(PERSON))
                person.update({k: v for k, v in change.items() if k in PERSON})
                if change.get("end_tokens"):
                    for t in [t for t, owner in TOKENS.items() if owner == sub]:
                        del TOKENS[t]
            return self.answer(200)
        if self.path != "/token":
            return self.answer(404)
        form = {k: v[0] for k, v in parse_qs(text).items()}
        if not secrets.compare_digest(form.get("client_secret", ""), CLIENT_SECRET):
            return self.answer(401, {"error": "invalid_client"})
        if form.get("grant_type") == "authorization_code":
            c = CODES.pop(form.get("code", ""), None)
            challenge = b64u(hashlib.sha256(form.get("code_verifier", "").encode()).digest())
            if not c or c["code_challenge"] != challenge or c["client_id"] != form.get("client_id"):
                return self.answer(400, {"error": "invalid_grant"})
            out = tokens(c["sub"], c["client_id"], c.get("nonce"), c.get("scope", ""))
            if PEOPLE[c["sub"]]["brings_token"]:
                out["refresh_token"] = secrets.token_urlsafe(32)
                TOKENS[out["refresh_token"]] = c["sub"]
                WHOSE[out["refresh_token"]] = c["sub"]
            return self.answer(200, out)
        if form.get("grant_type") == "refresh_token":
            token = form.get("refresh_token", "")
            sub = WHOSE.get(token)
            if sub is None:
                return self.answer(400, {"error": "invalid_grant"})
            with LOCK:
                person = dict(PEOPLE[sub])
                good = TOKENS.get(token) == sub and not person["removed"]
                out = tokens(sub, form.get("client_id")) if good else None
                if good and person["refresh_id_token"] == "none":
                    del out["id_token"]
                elif good and person["refresh_id_token"] == "wrong":
                    out["id_token"] = id_token(sub, "another-client")
                n = COUNTS.setdefault(sub, {"arrived": 0, "answered": 0})
                n["arrived"] += 1
            time.sleep(person["refresh_wait"])
            if good:
                self.answer(200, out)
            else:
                self.answer(400, {"error": "invalid_grant", "error_description": "the token is not active"})
            with LOCK:
                n["answered"] += 1
            return None
        return self.answer(400, {"error": "unsupported_grant_type"})


if __name__ == "__main__":
    ThreadingHTTPServer.request_queue_size = 128  # many people at once
    print(f"stand-in provider on {ISSUER}", flush=True)
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
