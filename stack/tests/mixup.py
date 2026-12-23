#!/usr/bin/env python3
"""The mix-up test against buzz-signin (RFC 9700 section 4.4).

Sign-in server B is the real buzz-signin on the stack
(https://signin.test:9444), with the real Keycloak login in the scripted
browser. Sign-in server A (hostile, https://adapter-a.test, on loopback)
sends the browser on to B's login start with the client's return_to,
challenge and state, and redeems whatever the client sends to its exchange
at B, then uses the session. The client is tried with two callback rules:
"FA today" (no state, no iss check) and "draft rule" (state and iss checked
as exact strings before the exchange, block/buzz#10475).

buzz-signin offers no bound (DPoP) logins and refuses `dpop_jkt` at the
start, which is one more check.

Each case states what should happen and is judged PASS or FAIL. Case 1 is
the attack working against a client that checks nothing: it passes when A
gets a session, which shows why the checks are needed, not a fault in
buzz-signin. The record goes to logs/mixup-<UTC>.json.

    $PY -B mixup.py
"""
import asyncio
import hashlib
import html
import json
import re
import secrets
import socket
import sys
import time
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit

import aiohttp
from aiohttp import web

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import signin_client as sc  # noqa: E402
from people import make  # noqa: E402
from removal_checks import fresh_start, signin  # noqa: E402


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


B_BASE, A_BASE, A_PORT = sc.BASE, "https://adapter-a.test", free_port()
PERSON = ("dee", f"dee@{sc.DOMAIN}")
SECRET_PARAMS = {"code", "handoff_challenge", "state", "handoff_secret"}


def local(url):
    return f"http://127.0.0.1:{A_PORT}" + url[len(A_BASE):] if url.startswith(A_BASE) else url


def tag(v):
    return "#" + hashlib.sha256(str(v).encode()).hexdigest()[:6] if v else v


def redact(url):
    p = urlsplit(url)
    q = [(k, tag(v) if k in SECRET_PARAMS else (f"<{v[:24]}>" if k == "return_to" else v))
         for k, v in parse_qsl(p.query, keep_blank_values=True)]
    where = f"{p.scheme}://{p.hostname}" + (":<port>" if p.hostname == "127.0.0.1" else f":{p.port}" if p.port else "")
    return {"to": where + p.path, "params": q if p.hostname != "keycloak.test" else "(provider)"}


class AdapterA:
    def __init__(self):
        self.key = make(f"mixup/attacker/{time.time()}")
        self.got, self.redeem, self.abuse = {}, [], {}

    async def start(self, req):
        return web.Response(status=302, headers={"Location": B_BASE + "/v1/login/start?" + req.query_string})

    async def exchange(self, req):
        body = await req.json()
        self.got = {"fields": sorted(body), "code": tag(body.get("code")), "handoff_secret": tag(body.get("handoff_secret"))}
        st, j, _ = await sc.post_json("/v1/login/exchange", body)
        self.redeem.append({"status": st, "error": j.get("error")})
        if st == 200:
            tok = j["session_token"]
            s2, j2 = await sc.check_session(tok)
            self.abuse["session_check"] = {"status": s2, "email": j2.get("email")}
            s3, j3, _ = await sc.assertion(tok, self.key)
            self.abuse["pass_for_attacker_key"] = {"status": s3, "error": j3.get("error")}
            if s3 == 200:
                self.abuse["pass_claims"] = {k: v for k, v in sc.claims(j3["assertion"])[1].items()
                                             if k in ("iss", "aud")}
        return web.json_response({"error": "invalid_grant"}, status=400)

    def app(self):
        a = web.Application()
        a.router.add_get("/v1/login/start", self.start)
        a.router.add_post("/v1/login/exchange", self.exchange)
        return a


class Browser:
    """Follows redirects one hop at a time and records each, redacted. At
    Keycloak's login form it signs the test person in, as the person would."""

    def __init__(self):
        self.hops, self.s = [], None

    async def visit(self, url):
        async with sc.session() as s:
            for _ in range(12):
                async with s.get(local(url), allow_redirects=False) as r:
                    self.hops.append({**redact(url), "status": r.status})
                    if r.status in (301, 302, 303, 307, 308):
                        url = r.headers["Location"]
                        continue
                    page = await r.text()
                m = re.search(r'<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"', page)
                if not m:
                    return
                form = {"username": PERSON[0], "password": sc.password(PERSON[0]), "credentialId": ""}
                async with s.post(html.unescape(m.group(1)), data=form, allow_redirects=False) as r:
                    self.hops.append({"to": "keycloak login form", "status": r.status})
                    if r.status not in (302, 303):
                        return
                    url = r.headers["Location"]


class Client:
    def __init__(self, rule):
        self.rule, self.decisions, self.result, self.pending = rule, [], {}, None

    async def callback(self, req):
        pairs = parse_qsl(req.query_string, keep_blank_values=True)
        q = dict(pairs)
        seen = {k: tag(v) if k in SECRET_PARAMS else v for k, v in q.items()}
        if self.pending is None or self.pending.done():
            self.decisions.append({"callback": seen, "decision": "no login waiting; ignored"})
            return web.Response(text="no login in progress")
        if self.rule == "draft":
            if len(pairs) != len(q):
                return self.drop(seen, "duplicate parameters")
            if q.get("state") != self.state:
                return self.drop(seen, "state does not match; discarded, login still pending")
            if q.get("iss") != self.adapter:
                return self.drop(seen, f"iss is {q.get('iss')!r}, expected {self.adapter}; rejected before the exchange")
        if "error" in q:
            self.decisions.append({"callback": seen, "decision": "error accepted; login cancelled"})
            self.pending.set_result(("error", q["error"]))
        elif "code" in q:
            self.decisions.append({"callback": seen, "decision": "code accepted; exchanging"})
            self.pending.set_result(("code", q["code"]))
        else:
            return self.drop(seen, "neither code nor error")
        return web.Response(text="you can close this window")

    def drop(self, seen, why):
        self.decisions.append({"callback": seen, "decision": why})
        return web.Response(status=400, text="ignored")

    async def login(self, adapter, browser, forged=(), extra=None):
        self.adapter = adapter
        app = web.Application()
        app.router.add_get("/cb", self.callback)
        runner = web.AppRunner(app)
        await runner.setup()
        await web.TCPSite(runner, "127.0.0.1", 0).start()
        cb = f"http://127.0.0.1:{runner.addresses[0][1]}/cb"
        self.secret = sc.b64u(secrets.token_bytes(32))
        self.state = sc.b64u(secrets.token_bytes(32)) if self.rule == "draft" else None
        params = {"return_to": cb, "handoff_challenge": sc.b64u(hashlib.sha256(self.secret.encode()).digest()),
                  "handoff_challenge_method": "S256"}
        if self.state:
            params["state"] = self.state
        params.update(extra or {})
        self.pending = asyncio.get_running_loop().create_future()
        try:
            for f in forged:
                await browser.visit(f(cb, self.state))
            await browser.visit(adapter + "/v1/login/start?" + urlencode(params))
            try:
                kind, value = await asyncio.wait_for(asyncio.shield(self.pending), 3)
            except asyncio.TimeoutError:
                self.result = {"stopped": "no callback accepted; nothing sent to the exchange"}
                return self.result
            if kind == "error":
                self.result = {"stopped": f"cancelled by an error callback ({value})"}
                return self.result
            body = {"code": value, "handoff_secret": self.secret}
            if adapter == A_BASE:
                async with aiohttp.ClientSession() as h:
                    async with h.post(local(A_BASE) + "/v1/login/exchange", json=body) as r:
                        st, j = r.status, await r.json()
            else:
                st, j, _ = await sc.post_json("/v1/login/exchange", body)
            self.result = {"exchange_with": adapter, "exchange_status": st, "exchange_error": j.get("error")}
            if st == 200:
                s2, _ = await sc.check_session(j["session_token"])
                self.result["session_check_status"] = s2
            return self.result
        finally:
            await runner.cleanup()


def forged_error(iss, state_ok):
    def f(cb, state):
        q = {"error": "access_denied"}
        if state is not None:
            q["state"] = state if state_ok else sc.b64u(secrets.token_bytes(32))
        if iss:
            q["iss"] = iss
        return cb + "?" + urlencode(q)
    return f


async def run_case(name, what, *, rule, start_at, forged=(), extra=None):
    await fresh_start(PERSON[1], PERSON[0])
    a = AdapterA()
    runner = web.AppRunner(a.app())
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", A_PORT).start()
    try:
        browser, client = Browser(), Client(rule)
        result = await client.login(start_at, browser, forged, extra)
        await asyncio.sleep(0.05)
    finally:
        await runner.cleanup()
    got = any(x["status"] == 200 for x in a.redeem)
    rec = {"case": name, "what": what, "setup": {"client_rule": rule, "client_starts_at": start_at},
           "browser_hops": browser.hops, "client_callbacks": client.decisions, "client_result": result,
           "A_received": a.got or None, "A_redemption_at_B": a.redeem, "A_got_session_at_B": got,
           "A_with_the_session": a.abuse or None}
    print(f"{name}: client {result}; A got session at B: {got}"
          + (f"; A's pass for its own key: {a.abuse.get('pass_for_attacker_key')}" if got else ""), flush=True)
    return rec


# What each case should show: the client's result and whether A got a session.
EXPECT = {
    "0a": ({"exchange_with": B_BASE, "exchange_status": 200, "exchange_error": None, "session_check_status": 200},
           False),
    "0b": ({"stopped": "cancelled by an error callback (invalid_request)"}, False),
    "1": ({"exchange_with": A_BASE, "exchange_status": 400, "exchange_error": "invalid_grant"}, True),
    "2": ({"stopped": "no callback accepted; nothing sent to the exchange"}, False),
    "3": ({"exchange_with": B_BASE, "exchange_status": 200, "exchange_error": None, "session_check_status": 200},
          False),
    "3t": ({"stopped": "cancelled by an error callback (access_denied)"}, False),
}


async def main():
    cases = [
        ("0a", "Control: login straight at buzz-signin, draft-rule client.",
         dict(rule="draft", start_at=B_BASE)),
        ("0b", "Control: a bound login (dpop_jkt) at buzz-signin, which it refuses at the start.",
         dict(rule="draft", start_at=B_BASE, extra={"dpop_jkt": sc.b64u(secrets.token_bytes(32))})),
        ("1", "Mix-up, client without iss or state checks (FA today), buzz-signin sending iss.",
         dict(rule="fa-today", start_at=A_BASE)),
        ("2", "Mix-up, client checks iss and state (draft rule).",
         dict(rule="draft", start_at=A_BASE)),
        ("3", "Forged error callbacks before buzz-signin's real one, draft-rule client signing in at "
              "buzz-signin: right state with no iss, right state with iss of A, wrong state with iss of B.",
         dict(rule="draft", start_at=B_BASE,
              forged=(forged_error(None, True), forged_error(A_BASE, True), forged_error(B_BASE, False)))),
        ("3t", "Contrast: one forged error callback (no state, no iss) first, FA-today client.",
         dict(rule="fa-today", start_at=B_BASE, forged=(forged_error(None, False),))),
    ]
    log = {"started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "adapter_b": B_BASE, "cases": []}
    counts = {"PASS": 0, "FAIL": 0}
    for name, what, kw in cases:
        rec = await run_case(name, what, **kw)
        want_result, want_session = EXPECT[name]
        got = (rec["client_result"], rec["A_got_session_at_B"])
        rec["expected"] = {"client_result": want_result, "A_got_session_at_B": want_session}
        rec["verdict"] = "PASS" if got == (want_result, want_session) else "FAIL"
        counts[rec["verdict"]] += 1
        print(f"{rec['verdict']}  case {name}: expected {(want_result, want_session)!r}, got {got!r}", flush=True)
        log["cases"].append(rec)
    signin("users", "unlink", PERSON[1])
    log["counts"] = counts
    log["finished"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    path = HERE / "logs" / f"mixup-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}.json"
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(log, indent=1))
    print(f"\n{counts['PASS']} PASS, {counts['FAIL']} FAIL. Record: {path}")
    return counts['FAIL']


if __name__ == "__main__":
    sys.exit(1 if asyncio.run(main()) else 0)
