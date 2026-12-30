#!/usr/bin/env python3
"""The log search that DESIGN.md section 13 promises: the sign-in server's logs hold
none of the secrets the suite used. Run with the stack up, as the last part
of tests/run_all.sh before the stack stops, so that the log covers the whole
run.

    $PY -B log_leak_checks.py

The server's whole log is what ../stack.sh kept of each sign-in server it
recreated during the run (state/signin-kept.log; `up` starts it afresh) and
the running server's own. The part that tests dev_insecure runs its own
server after this one and is not covered.

Three searches, each a FAIL when it finds anything:

1. The secrets ../stack.sh made for this stack: the provider's client secret, the admin
   client's secret, the test people's passwords, the database password, the
   directory's token, the operator key and each master secret, the last in
   hex and in base64.
2. Every credential this script makes or sees in one more round of the
   flows, the refused ones included: the provider's code and session_state,
   the callback's query string, the login cookie, the login code, the
   handoff secret, the session token, NIP-98 proofs, an assertion, an owner
   attestation, an agent grant and an agent assertion, and made-up ones of
   the same kinds; and, through the "Continue as ...?" page, its form value,
   its cookie, which holds the code sealed, and the code and session that
   follow. Each is looked for as sent, URL-encoded and JSON-escaped, and a
   token's signature part on its own. The `state` the server sends the
   provider is not looked for: it is the attempt's id, which the server logs
   on purpose to follow a sign-in (src/routes/login.rs, "login started"),
   and it opens nothing without the attempt's cookie.
3. Shapes, for what the other parts made: JWTs, NIP-98 proofs, bearer
   credentials, the server's session and grant tokens, the callback's query
   string, and credential parameters and fields with a value.

When BSITEST_ALL_RUN names the run (tests/run_all.sh sets it), the run's own
records, tests/logs/all-<run>-*.txt, are searched the same way, and what is
found is only observed: someone may pass a record on, so a hit there is
worth a look, though it is no fault of the server.

A value found is named by its kind and the first 12 hex digits of its
SHA-256, never itself. The record goes to logs/log-leak-<UTC>.json.
"""
import asyncio
import base64
import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
import uuid
from pathlib import Path
from urllib.parse import quote, urlencode, urlsplit

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import signin_client as sc  # noqa: E402
from removal_checks import fresh_start, key, note, observe, RECORD, COUNTS, RUN  # noqa: E402
from agent_checks import GRANT, REQUESTED, SUBJECT, attestation, form_post  # noqa: E402

SERVER = "bsitest-signin-1"
KEPT = HERE.parent / "state" / "signin-kept.log"
USER = "leak"
SESSION_PREFIX, GRANT_PREFIX = "bsi_s_", "bsi_g_"  # src/app.rs
ANSI = re.compile(r"\x1b\[[0-9;]*m")
SHAPES = {
    "a JWT": re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}"),
    "a NIP-98 proof": re.compile(r"Nostr [A-Za-z0-9+/]{40,}"),
    "a bearer credential": re.compile(r"Bearer [A-Za-z0-9._~+/-]{16,}"),
    "a session token": re.compile(re.escape(SESSION_PREFIX) + r"[A-Za-z0-9_-]{43}"),
    "an agent grant": re.compile(re.escape(GRANT_PREFIX) + r"[A-Za-z0-9_-]{43}"),
    "the callback's query string": re.compile(r"/oidc/callback\?"),
    "a credential parameter": re.compile(
        r"\b(code|state|session_state|handoff_secret|refresh_token|id_token|access_token|client_secret"
        r"|owner_attestation|subject_token)=[A-Za-z0-9._~%+/-]{16,}"),
    "a credential field": re.compile(
        r"\"(code|handoff_secret|refresh_token|id_token|access_token|client_secret|owner_attestation"
        r"|subject_token|session_token|assertion)\"\s*:\s*\"[^\"]{16,}\""),
}


class Seen:
    """Credentials this script made or saw, with their kinds. Never printed."""

    def __init__(self):
        self.values = []

    def add(self, kind, value):
        if isinstance(value, str) and len(value) >= 8:
            self.values.append((kind, value))

    def jwt(self, kind, token):
        self.add(kind, token)
        if isinstance(token, str) and token.count(".") == 2:
            self.add(kind + ", its signature part", token.rsplit(".", 1)[1])

    def proof(self, header):
        self.add("a NIP-98 proof", header)
        if isinstance(header, str) and header.startswith("Nostr "):
            self.add("a NIP-98 proof, its base64 part", header[6:])
            try:
                self.add("a NIP-98 proof, its signature", json.loads(base64.b64decode(header[6:]))["sig"])
            except (ValueError, KeyError):
                pass

    def kinds(self):
        out = {}
        for kind, _ in self.values:
            out[kind] = out.get(kind, 0) + 1
        return out


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()[:12]


def forms(value):
    return {f for f in (value, quote(value, safe=""), json.dumps(value)[1:-1]) if len(f) >= 8}


def hits(text, values):
    found = {}
    for kind, value in values:
        if any(f in text for f in forms(value)):
            found.setdefault(kind, set()).add(digest(value))
    return {k: sorted(v) for k, v in sorted(found.items())}


def shape_hits(text):
    found = {}
    for kind, rx in SHAPES.items():
        ms = [m.group(0) for m in rx.finditer(text)]
        if ms:
            found[kind] = {"count": len(ms), "first": digest(ms[0])}
    return found


def server_log():
    """The server's whole log for this run: what stack.sh kept of each
    recreated server, then the running one's."""
    kept = KEPT.read_text(errors="replace") if KEPT.exists() else ""
    r = subprocess.run(["docker", "logs", SERVER], capture_output=True, text=True, timeout=120)
    return ANSI.sub("", kept + "\n" + r.stdout + r.stderr), len(kept), r.returncode


def fixed_values(seen):
    """The stack's fixed secrets. Returns how many master secrets were read."""
    seen.add("the provider's client secret", sc.SECRETS["client_secrets"]["buzz-signin"])
    seen.add("the admin client's secret", sc.admin_client_secret())
    for pw in [*sc.SECRETS["passwords"].values(), *sc._made().values()]:
        seen.add("a test person's password", pw)
    seen.add("the database password", sc.SECRETS["signin_db_password"])
    seen.add("the directory's token", sc.SECRETS["directory_token"])
    seen.add("the operator key", sc.SECRETS["operator_key"])
    r = subprocess.run(["docker", "exec", SERVER, "sh", "-c", 'for f in /data/*.bin; do base64 -w0 "$f"; echo; done'],
                       capture_output=True, text=True, timeout=30)
    n = 0
    for line in r.stdout.split():
        raw = base64.b64decode(line)
        n += 1
        for form in (raw.hex(), raw.hex().upper(), base64.b64encode(raw).decode(),
                     base64.urlsafe_b64encode(raw).rstrip(b"=").decode()):
            seen.add("a master secret", form)
    return n


async def post(path, body: bytes, token, proof):
    return await sc.post_json(path, None, raw=body, headers={"Authorization": f"Bearer {token}",
                                                             "Nostr-Authorization": proof})


async def flows(seen, steps):
    """One more round of the flows, the refused ones included, keeping every
    credential this script makes or sees."""
    email = await sc.ensure_person(USER)
    await fresh_start(email, USER)
    handoff = sc.b64u(secrets.token_bytes(32))
    state = "app-" + secrets.token_hex(8)
    seen.add("the handoff secret", handoff)
    seen.add("the app's state", state)
    q = {"return_to": sc.LOOPBACK, "handoff_challenge": sc.b64u(hashlib.sha256(handoff.encode()).digest()),
         "handoff_challenge_method": "S256", "state": state, "prompt": "login"}
    async with sc.session() as s:
        async with s.get(f"{sc.BASE}/v1/login/start?{urlencode(q)}", allow_redirects=False) as r:
            steps["start"] = r.status
            at = r.headers.get("location", "")
        # Only the server's login cookie is in the jar before the provider.
        for c in s.cookie_jar:
            seen.add("the login cookie", c.value)
        # The server's state at the provider is the attempt's id, logged on
        # purpose, and not looked for (see the top of this file).
        back, trip = at, 0
        while back.startswith(f"{sc.KEYCLOAK}/") and trip < 2:
            trip += 1
            cb = await sc._at_provider(s, back, USER, steps, f"provider_form_{trip}")
            if not cb or not cb.startswith(f"{sc.BASE}/oidc/callback"):
                steps["error"] = f"no callback from the provider on trip {trip}"
                return None
            p = sc._params(cb)
            for k in ("code", "session_state"):
                seen.add(f"the provider's {k}", p.get(k))
            seen.add("the callback's query string", urlsplit(cb).query)
            async with s.get(cb, allow_redirects=False) as r:
                steps[f"callback_{trip}"] = r.status
                back = r.headers.get("location", "")
    code = sc._params(back).get("code")
    seen.add("the login code", code)
    st, ex = await sc.exchange_code(code, handoff)
    steps["exchange"] = st
    token = ex.get("session_token") if isinstance(ex, dict) else None
    seen.add("the session token", token)
    steps["session"], _ = await sc.check_session(token)

    device, agent = key("leak-device"), key("leak-agent")
    url = f"{sc.BASE}/v1/identity/assertions"
    body = json.dumps({"relay_url": sc.RELAY, "nostr_pubkey": device.pubkey}).encode()
    for _ in range(3):
        pr = sc.proof(device, url, body)
        seen.proof(pr)
        st, j, h = await post("/v1/identity/assertions", body, token, pr)
        if st != 503:
            break
        await asyncio.sleep(min(10, int(h.get("Retry-After", h.get("retry-after", "5")))))
    steps["assertion"] = st
    seen.jwt("an assertion", j.get("assertion"))
    steps["proof_again"], _, _ = await post("/v1/identity/assertions", body, token, pr)

    att = attestation(device, agent.pubkey)
    seen.add("an owner attestation", att)
    seen.add("an owner attestation, its signature", json.loads(att)[3])
    fields = {"grant_type": GRANT, "subject_token": token, "subject_token_type": SUBJECT,
              "requested_token_type": REQUESTED, "agent_pubkey": agent.pubkey, "owner_attestation": att}
    pr = sc.proof(agent, f"{sc.BASE}/v1/nip-fi/agent-grant", urlencode(fields).encode())
    seen.proof(pr)
    steps["grant"], g, _ = await form_post("/v1/nip-fi/agent-grant", fields, {"Nostr-Authorization": pr})
    grant = g.get("access_token")
    seen.add("an agent grant", grant)
    abody = json.dumps({"relay_url": sc.RELAY, "nostr_pubkey": agent.pubkey}).encode()
    pr = sc.proof(agent, f"{sc.BASE}/v1/nip-fi/agent-assertion", abody)
    seen.proof(pr)
    steps["agent_assertion"], j, _ = await post("/v1/nip-fi/agent-assertion", abody, grant, pr)
    seen.jwt("an agent assertion", j.get("assertion"))

    # Refused requests with made-up credentials of every kind.
    made = {k: sc.b64u(secrets.token_bytes(32)) for k in ("code", "handoff secret")}
    made["session token"] = SESSION_PREFIX + sc.b64u(secrets.token_bytes(32))
    made["agent grant"] = GRANT_PREFIX + sc.b64u(secrets.token_bytes(32))
    for k, v in made.items():
        seen.add(f"a made-up {k}", v)
    steps["made_up_session"], _ = await sc.check_session(made["session token"])
    steps["made_up_exchange"], _ = await sc.exchange_code(made["code"], made["handoff secret"])
    pr = sc.proof(agent, f"{sc.BASE}/v1/nip-fi/agent-assertion", abody)
    seen.proof(pr)
    steps["made_up_grant"], _, _ = await post("/v1/nip-fi/agent-assertion", abody, made["agent grant"], pr)
    forged = json.dumps(["auth", device.pubkey, "", secrets.token_hex(64)])
    seen.add("a forged owner attestation", forged)
    other = key("leak-agent-2")
    f2 = dict(fields, agent_pubkey=other.pubkey, owner_attestation=forged)
    pr = sc.proof(other, f"{sc.BASE}/v1/nip-fi/agent-grant", urlencode(f2).encode())
    seen.proof(pr)
    steps["forged_attestation"], _, _ = await form_post("/v1/nip-fi/agent-grant", f2, {"Nostr-Authorization": pr})
    fake = {"code": sc.b64u(secrets.token_bytes(24)), "state": sc.b64u(secrets.token_bytes(24)),
            "session_state": str(uuid.uuid4()), "iss": f"{sc.KEYCLOAK}/realms/team-test"}
    for k in ("code", "state"):
        seen.add(f"a made-up callback {k}", fake[k])
    seen.add("a made-up callback's query string", urlencode(fake))
    async with sc.session() as s:
        async with s.get(f"{sc.BASE}/oidc/callback?{urlencode(fake)}", allow_redirects=False) as r:
            steps["made_up_callback"] = r.status
        async with s.post(f"{sc.BASE}/v1/nip-fi/agent-revoke", data=urlencode({"agent_pubkey": agent.pubkey}),
                          headers={"Authorization": f"Bearer {token}",
                                   "Content-Type": "application/x-www-form-urlencoded"}) as r:
            steps["agent_revoke"] = r.status
    steps["logout"] = await sc.logout(token)

    # The "Continue as ...?" page: a sign-in to the phone callback on a
    # browser Keycloak still knows, once its login there is older than the
    # server's allowance for the clocks (src/routes/login.rs, CLOCK_ALLOWANCE,
    # 60 seconds), as in continue_checks.py.
    browser = sc.session()
    try:
        await sc.other_app_login(browser, USER)
        await asyncio.sleep(65)
        held = await sc.sign_in(USER, browser=browser, return_to=sc.PHONE_CALLBACK, confirm=None)
        steps["continue_page_shown"] = held.page is not None
        seen.add("the handoff secret", held.secret)
        if held.page:
            seen.add("the page's form value", held.page["fields"].get("form"))
            for c in browser.cookie_jar:
                if c.key.startswith("__Host-bsi-login-"):
                    seen.add("the page's cookie", c.value)
            back = await sc.answer_page(browser, held.page, steps, "continue")
            code = sc._params(back or "").get("code")
            seen.add("the login code from the page", code)
            steps["continue_exchange"], ex = await sc.exchange_code(code or "", held.secret)
            page_token = ex.get("session_token")
            seen.add("the session token from the page", page_token)
            if page_token:
                await sc.logout(page_token)
    finally:
        await browser.close()
    return token


async def main():
    p = "leaks"
    seen, steps = Seen(), {}
    masters = fixed_values(seen)
    fixed = list(seen.values)
    observe(f"{p}: the stack's fixed secrets to look for, by kind", seen.kinds())
    note(f"{p}: the master secrets were read from the server", True, masters >= 1, f"{masters} file(s)")

    seen.values = []
    await flows(seen, steps)
    observe(f"{p}: the round of flows, the status of each step", steps)
    note(f"{p}: the round got a session, an assertion, a grant and an agent assertion", (200, 200, 200, 200),
         (steps.get("exchange"), steps.get("assertion"), steps.get("grant"), steps.get("agent_assertion")))
    note(f"{p}: the round went through the Continue page to a session", (True, 303, 200),
         (steps.get("continue_page_shown"), steps.get("continue_post"), steps.get("continue_exchange")))
    observe(f"{p}: this round's credentials to look for, by kind", seen.kinds())

    await asyncio.sleep(2)
    log, kept, rc_ = server_log()
    note(f"{p}: the server's whole log was read", (0, True), (rc_, len(log) > 1000),
         f"{len(log)} characters, {kept} of them kept from recreated servers")
    note(f"{p}: no fixed secret of the stack is in the server's log", {}, hits(log, fixed))
    note(f"{p}: no credential of this round is in the server's log", {}, hits(log, seen.values))
    note(f"{p}: no credential shape is in the server's log", {}, shape_hits(log))

    run = os.environ.get("BSITEST_ALL_RUN")
    if run:
        records = [f for f in sorted((HERE / "logs").glob(f"all-{run}-*.txt")) if not f.name.endswith("-leaks.txt")]
        text = "\n".join(f.read_text(errors="replace") for f in records)
        observe(f"{p}: the run's records, fixed secrets found", hits(text, fixed))
        observe(f"{p}: the run's records, this round's credentials found", hits(text, seen.values))
        observe(f"{p}: the run's records, credential shapes found ({len(records)} files)", shape_hits(text))

    out = HERE / "logs" / f"log-leak-{RUN}.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps({"started": RUN, "counts": COUNTS, "steps": RECORD}, indent=1, default=str))
    print(f"\n{COUNTS['PASS']} PASS, {COUNTS['FAIL']} FAIL. Record: {out}")


if __name__ == "__main__":
    asyncio.run(main())
    sys.exit(1 if COUNTS["FAIL"] else 0)
