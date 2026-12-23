#!/usr/bin/env python3
"""Sign-in checks against the stack's Keycloak and relay (DESIGN.md section
15).

    ../stack.sh up
    $PY -B signin_checks.py

Signs test people in through Keycloak and checks that every callback,
errors included, carries `iss` and the app's `state`, to a loopback address
and to the app callbacks stack/signin.toml lists (block/buzz#10475,
change 1). Checks that return addresses near a listed one are refused.
Asks for assertions and checks the denials. The community admin, who signs
in like anyone else, adds a member (kind 9030). Runs the real `buzz` command
line (its Linux build, in Docker) with a session token and a test key, when
the volume BUZZ_CLI_VOLUME (default bsitest-buzz-cli) holds it as /buzz, and
posts and reads back over wss:// with a small client. The record goes to
logs/signin-<UTC>.json.
"""
import asyncio
import json
import os
import secrets
import subprocess
import sys
import time
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import signin_client as sc  # noqa: E402
from people import make  # noqa: E402
import nostr  # noqa: E402
import relay as rc  # noqa: E402

RECORD, COUNTS = [], {"PASS": 0, "FAIL": 0, "SKIP": 0}
CLI_VOLUME = os.environ.get("BUZZ_CLI_VOLUME", "bsitest-buzz-cli")
CLI_IMAGE = os.environ.get("BUZZ_CLI_IMAGE", "ghcr.io/block/buzz:sha-5414efb")
PULL = os.environ.get("PULL_POLICY", "missing")


def note(name, expect, got, detail=""):
    verdict = "PASS" if expect == got else "FAIL"
    COUNTS[verdict] += 1
    RECORD.append({"step": name, "expected": expect, "got": got, "detail": detail, "verdict": verdict})
    print(f"{verdict}  {name}: expected {expect!r}, got {got!r} {detail}"[:300], flush=True)


def observe(name, detail):
    RECORD.append({"step": name, "observed": detail})
    print(f"OBS   {name}: {detail}"[:300], flush=True)


def skip(name, why):
    COUNTS["SKIP"] += 1
    RECORD.append({"step": name, "skipped": why})
    print(f"SKIP  {name}: {why}"[:300], flush=True)


def cli_ready():
    if subprocess.run(["docker", "volume", "inspect", CLI_VOLUME], capture_output=True).returncode != 0:
        return False
    r = subprocess.run(["docker", "run", "--rm", "--pull", PULL, "-v", f"{CLI_VOLUME}:/cli:ro", "--entrypoint", "test",
                        CLI_IMAGE, "-x", "/cli/buzz"], capture_output=True, text=True, timeout=60)
    return r.returncode == 0


def cli(key_hex, token, *args):
    """The buzz command line built for Linux, in Docker on the stack's inside
    network, with the test authority in SSL_CERT_FILE for its HTTPS calls."""
    cmd = ["docker", "run", "--rm", "--pull", PULL, "--network", "bsitest_inside",
           "--add-host", "signin.test:10.231.19.10", "--add-host", "relay.test:10.231.19.10",
           "-v", f"{CLI_VOLUME}:/cli:ro", "-v", "bsitest-pki:/pki:ro",
           "-e", "SSL_CERT_FILE=/pki/bundle.crt", "-e", f"BUZZ_PRIVATE_KEY={key_hex}",
           "-e", f"BUZZ_RELAY_URL={sc.RELAY}",
           "-e", f"BUZZ_FEDERATED_IDENTITY_TOKEN={token}",
           "-e", f"BUZZ_FEDERATED_IDENTITY_ADAPTER={sc.BASE}",
           "--entrypoint", "/cli/buzz", CLI_IMAGE, *args]
    t0 = time.perf_counter()
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    return r.returncode, r.stdout.strip(), r.stderr.strip(), round((time.perf_counter() - t0) * 1000)


async def send(conn, ev, timeout=6.0):
    seen = len(conn.frames)
    await conn.ws.send_str(json.dumps(["EVENT", ev]))
    end = time.time() + timeout
    while time.time() < end:
        for _, d in conn.frames[seen:]:
            f = json.loads(d)
            if f[0] == "OK" and f[1] == ev["id"]:
                return f[2], f[3]
        await asyncio.sleep(0.05)
    return None, "no OK"


async def fetch(conn, flt, timeout=6.0):
    sub, seen = uuid.uuid4().hex[:8], len(conn.frames)
    await conn.ws.send_str(json.dumps(["REQ", sub, flt]))
    end = time.time() + timeout
    while time.time() < end:
        if any(json.loads(d)[0] in ("EOSE", "CLOSED") and json.loads(d)[1] == sub for _, d in conn.frames[seen:]):
            break
        await asyncio.sleep(0.05)
    return [json.loads(d)[2] for _, d in conn.frames[seen:] if json.loads(d)[0] == "EVENT" and json.loads(d)[1] == sub]


async def callbacks():
    """Every callback carries iss and state, to every kind of return address."""
    state = "app-" + secrets.token_hex(8)
    ada = await sc.sign_in("ada", state=state)
    observe("ada sign-in steps", ada.steps)
    note("callback goes back to the loopback address", sc.LOOPBACK, ada.steps.get("back_to_app"))
    note("callback carries iss, the server's own address", sc.BASE, ada.steps.get("iss"))
    note("callback returns the app's state", True, ada.steps.get("state_back"))
    note("code exchange", 200, ada.steps.get("exchange"))
    note("session check gives the exchange's expiry", True, ada.steps.get("same_expiry"))
    note("email from Keycloak, lower case", f"ada@{sc.DOMAIN}", ada.email)

    eve = await sc.sign_in("eve")
    observe("eve (outside.test) sign-in steps", eve.steps)
    note("a person the rules refuse: error callback", "access_denied", eve.steps.get("error"))
    note("the error callback carries iss too", sc.BASE, eve.steps.get("iss"))
    note("the error callback returns the app's state", True, eve.steps.get("state_back"))

    bad = await sc.sign_in("ada", extra={"dpop_jkt": "x"})
    observe("login start with dpop_jkt", bad.steps)
    note("a refused login start: error callback", "invalid_request", bad.steps.get("error"))
    note("that error callback carries iss", sc.BASE, bad.steps.get("iss"))
    note("that error callback returns the app's state", True, bad.steps.get("state_back"))

    # The app callbacks the operator lists: the stock phone's private-use
    # scheme and a claimed https address (RFC 8252 sections 7.1 and 7.2).
    for name, to in (("phone callback (private-use scheme)", sc.PHONE_CALLBACK),
                     ("claimed https callback", sc.WEB_CALLBACK)):
        got = await sc.sign_in("ben", return_to=to)
        observe(f"{name}: sign-in steps", got.steps)
        note(f"{name}: the browser goes back to it", to, got.steps.get("back_to_app"))
        note(f"{name}: carries code, iss and state", ["code", "iss", "state"], got.steps.get("callback_params"))
        note(f"{name}: iss", sc.BASE, got.steps.get("iss"))
        note(f"{name}: state", True, got.steps.get("state_back"))
        note(f"{name}: exchange", 200, got.steps.get("exchange"))
        if got.session_token:
            await sc.logout(got.session_token)
        out = await sc.sign_in("eve", return_to=to)
        note(f"{name}: a refused person's error callback goes there too", (to, "access_denied"),
             (out.steps.get("back_to_app"), out.steps.get("error")))
        note(f"{name}: that error callback carries iss and state", (sc.BASE, True),
             (out.steps.get("iss"), out.steps.get("state_back")))

    # Another app that catches the phone's callback has the code but not the
    # handoff secret, which never leaves the app that started the login.
    caught = await sc.sign_in("ben", return_to=sc.PHONE_CALLBACK, exchange=False)
    st, j = await sc.exchange_code(caught.code, sc.b64u(secrets.token_bytes(32)))
    note("an intercepted code without the handoff secret is refused", (400, "invalid_grant"), (st, j.get("error")))
    st, j = await sc.exchange_code(caught.code, caught.secret)
    note("and the try burns it: the real app's exchange is refused too", (400, "invalid_grant"),
         (st, j.get("error")))
    fine = await sc.sign_in("ben", return_to=sc.PHONE_CALLBACK, exchange=False)
    st, j = await sc.exchange_code(fine.code, fine.secret)
    note("a code with its handoff secret: one exchange", 200, st, j.get("error", ""))
    if st == 200:
        await sc.logout(j["session_token"])
    st, j = await sc.exchange_code(fine.code, fine.secret)
    note("the same code again", (400, "invalid_grant"), (st, j.get("error")))

    # Return addresses near a listed one, and other refused forms. The server
    # cannot send an error back to an address it does not accept, so it
    # answers 400 itself and redirects nowhere.
    near = [
        sc.PHONE_CALLBACK + "/",
        sc.PHONE_CALLBACK + "?x=1",
        sc.PHONE_CALLBACK + "#f",
        "XYZ.block.buzz.mobile:/auth/callback",
        "xyz.block.buzz.mobile://auth/callback",
        "xyz.block.buzz.mobilex:/auth/callback",
        "com.example.other:/auth/callback",
        sc.WEB_CALLBACK + "s",
        sc.WEB_CALLBACK.replace("app.team.test", "app.team.test.evil.test"),
        sc.WEB_CALLBACK.replace("https://", "http://"),
        sc.WEB_CALLBACK.replace("app.team.test", "app.team.test:443"),
        "http://localhost:53682/callback",
        "http://127.0.0.1.evil.test/callback",
        "https://127.0.0.1:53682/callback",
    ]
    for to in near:
        st, loc, body = await sc.start_only(to)
        note(f"refused return address {to!r}", (400, ""), (st, loc), body.strip()[:80])


async def main():
    started = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    await callbacks()

    # Relay assertion.
    ada = await sc.sign_in("ada")
    key = make("signin-ada-laptop")
    token = ada.session_token
    st, j, h = await sc.assertion(token, key)
    # On a fresh stack the first signing key may still be waiting out its publication
    # time (DESIGN.md section 7): then 503 issuance_unavailable with Retry-After, by design.
    note("assertion for ada's key (first key link): 200, or 503 issuance_unavailable while a new key waits",
         True, st == 200 or (st == 503 and j.get("error") == "issuance_unavailable"), f"{st} {j.get('error', '')}")
    if st == 503:
        wait = int(h.get("Retry-After", h.get("retry-after", "30")))
        observe("first key still waiting out its publication time, seconds", wait)
        await asyncio.sleep(wait + 1)
        st, j, h = await sc.assertion(token, key)
        note("assertion after the wait", 200, st, j.get("error", ""))
    if st == 200:
        hdr, cl = sc.claims(j["assertion"])
        note("protected header has exactly alg, typ, kid", ["alg", "kid", "typ"], sorted(hdr))
        note("typ", "nip-fi+jwt", hdr.get("typ"))
        note("claims are exactly iss, sub, aud, iat, exp, nostr_pubkey",
             sorted(["iss", "sub", "aud", "iat", "exp", "nostr_pubkey"]), sorted(cl))
        note("aud is https plus the relay's authority", sc.COMMUNITY, cl.get("aud"))
        note("expires_at equals exp", cl.get("exp"), j.get("expires_at"))
        observe("assertion lifetime, seconds", cl["exp"] - cl["iat"])
    other = make("signin-ada-other")
    st, j, _ = await sc.assertion(token, other)
    note("a second key for ada", (403, "binding_mismatch"), (st, j.get("error")))

    # Denials (DESIGN.md 6.4).
    body = json.dumps({"relay_url": sc.RELAY, "nostr_pubkey": key.pubkey}).encode()
    url = f"{sc.BASE}/v1/identity/assertions"
    p = sc.proof(key, url, body)
    cases = [
        ("no Authorization", {"Nostr-Authorization": p}, body, (401, "session_required")),
        ("a DPoP header", {"Authorization": f"Bearer {token}", "DPoP": "x", "Nostr-Authorization": p}, body,
         (401, "invalid_dpop_proof")),
        ("Basic scheme", {"Authorization": "Basic eDp4", "Nostr-Authorization": p}, body, (400, "invalid_request")),
        ("unknown session", {"Authorization": "Bearer bsi_s_nope", "Nostr-Authorization": p}, body,
         (401, "session_required")),
        ("no proof header", {"Authorization": f"Bearer {token}"}, body, (400, "invalid_request")),
        ("a relay that is not configured",
         {"Authorization": f"Bearer {token}",
          "Nostr-Authorization": sc.proof(key, url, json.dumps({"relay_url": "wss://other.test", "nostr_pubkey": key.pubkey}).encode())},
         json.dumps({"relay_url": "wss://other.test", "nostr_pubkey": key.pubkey}).encode(), (403, "authorization_denied")),
        ("a proof for another URL", {"Authorization": f"Bearer {token}",
                                     "Nostr-Authorization": sc.proof(key, url + "x", body)}, body, (403, "invalid_proof")),
        ("an unknown body field", {"Authorization": f"Bearer {token}", "Nostr-Authorization": p},
         json.dumps({"relay_url": sc.RELAY, "nostr_pubkey": key.pubkey, "x": 1}).encode(), (400, "invalid_request")),
        ("a body over 4096 bytes", {"Authorization": f"Bearer {token}", "Nostr-Authorization": p},
         b"{" + b" " * 5000 + b"}", (413, "request_too_large")),
    ]
    for name, headers, b, want in cases:
        st, j, _ = await sc.post_json("/v1/identity/assertions", None, raw=b, headers=headers)
        note(f"denial: {name}", want, (st, j.get("error")))
    st, j, _ = await sc.post_json("/v1/identity/assertions", None, raw=body,
                                  headers={"Authorization": f"Bearer {token}", "Nostr-Authorization": p})
    note("first use of a proof with a nonce", 200, st, j.get("error", ""))
    st, j, _ = await sc.post_json("/v1/identity/assertions", None, raw=body,
                                  headers={"Authorization": f"Bearer {token}", "Nostr-Authorization": p})
    note("the same proof again (nonce): single use", (403, "invalid_proof"), (st, j.get("error")))

    # Before the admin adds ada, the relay refuses her: signing in does not
    # make anyone a member (DESIGN.md section 2).
    st, j, _ = await sc.assertion(token, key)
    before = await rc.connect(sc.TARGET, key, j.get("assertion"), who="ada-not-yet")
    note("ada, signed in but not a member, is refused by the relay", False, before.admitted, before.refusal)
    await rc.close(before)
    # The community admin, signed in with their own key, adds ada (kind 9030).
    ok, msg = await sc.owner_publish(9030, key.pubkey)
    note("the community admin adds ada as a member (kind 9030)", True, ok, msg)

    # The real buzz command line, Linux build, with ada's session and key.
    cid = None
    if not cli_ready():
        skip("buzz command line", f"no /buzz in the volume {CLI_VOLUME}")
    else:
        rcode, out, err, ms = cli(key.secret_hex, token, "channels", "list")
        note("buzz channels list (HTTPS, assertion from buzz-signin)", 0, rcode, (err or out)[-200:])
        observe("buzz channels list, ms (docker run included)", ms)
        name = f"signin-{int(time.time())}"
        rcode, out, err, ms = cli(key.secret_hex, token, "channels", "create", "--name", name,
                                  "--type", "stream", "--visibility", "open")
        note("buzz channels create", 0, rcode, (err or out)[-200:])
        try:
            jj = json.loads(out)
            cid = jj.get("channel_id") or jj.get("id") or (jj.get("channel") or {}).get("id")
        except Exception:  # noqa: BLE001
            pass
        observe("channel id", cid)
        if cid:
            rcode, out, err, ms = cli(key.secret_hex, token, "messages", "send", "--channel", cid,
                                      "--content", "posted by the buzz CLI")
            note("buzz messages send", 0, rcode, (err or out)[-200:])

    # The small client: wss:// with the test authority, assertion, NIP-42, post, read back.
    st, j, _ = await sc.assertion(token, key)
    conn = await rc.connect(sc.TARGET, key, j.get("assertion"), who="ada-client")
    note("test client admitted at wss://relay.test:9444", True, conn.admitted, conn.refusal)
    if conn.admitted:
        if not cid:
            cid = str(uuid.uuid4())
            ok, msg = await send(conn, nostr.event(key, 9007, "", [["h", cid], ["name", f"test-{started}"],
                                                                   ["visibility", "open"], ["channel_type", "stream"]]))
            note("test client makes a channel (9007)", True, ok, msg)
        ev = nostr.event(key, 9, "posted over wss by the test client", [["h", cid]])
        ok, msg = await send(conn, ev)
        note("test client posts in the channel", True, ok, msg)
        got = await fetch(conn, {"kinds": [9], "#h": [cid], "limit": 10})
        note("test client reads its post back", True, any(e["id"] == ev["id"] for e in got))
        observe("messages in the channel", [e["content"] for e in got])
    await rc.close(conn)

    # Sign-out ends the session on the server (DESIGN.md 6.9).
    ben = await sc.sign_in("ben")
    st = await sc.logout(ben.session_token)
    note("sign-out with Authorization: Bearer", 204, st)
    st, j = await sc.check_session(ben.session_token)
    note("the session is gone after sign-out", (401, "session_required"), (st, j.get("error")))

    out = HERE / "logs" / f"signin-{started}.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps({"started": started, "counts": COUNTS, "steps": RECORD}, indent=1, default=str))
    print(f"\n{COUNTS['PASS']} PASS, {COUNTS['FAIL']} FAIL, {COUNTS['SKIP']} SKIP. Record: {out}")


if __name__ == "__main__":
    asyncio.run(main())
    sys.exit(1 if COUNTS['FAIL'] else 0)
