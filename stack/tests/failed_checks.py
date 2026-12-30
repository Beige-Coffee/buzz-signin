#!/usr/bin/env python3
"""Failed credential checks counted per client address (DESIGN.md section 14), on
the test stack. A stranger's made-up session tokens are limited per address,
but only together with `trusted_proxies`: without it, everyone behind a
proxy shares one address, and one stranger's tokens would get them all
refused. So the count runs
only while `trusted_proxies` is set (../signin.toml sets it), and only under
an address that is one client's: the client a trusted proxy names, or a
peer that sent no forwarding header. An address that has used up its
allowance (120 failures at once, then 120 a minute) is refused before the
database read, unless the server recognises the credential as one it gave
out (src/recognise.rs): an office shares one address, and nobody there is
refused for somebody else's tokens. The same server with no
`trusted_proxies` counts nothing: dev_checks.py.

Two routes answer a bad credential with something other than 401: sign-out
says 204 whatever it is given, and the agent grant says 400. Both count
all the same once the database has been read, and neither reads it for a
request that shows without it that it is no good: a sign-out token in
another form than a session's, an agent grant whose proof does not verify.

The requests come straight to the server from short-lived containers with
fixed addresses, as in proxy_checks.py:

  P  10.231.19.250, the stand-in trusted proxy, naming a client of its own
     in X-Forwarded-For for each part, or naming none;
  C  10.231.19.60, an address the server does not trust, with and without
     a forwarding header.

Run with the stack up:

    $PY -B failed_checks.py
"""
import asyncio
import json
import re
import secrets
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlencode

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import signin_client as sc  # noqa: E402
from agent_checks import attestation, grant, GRANT, REQUESTED, SUBJECT  # noqa: E402
from removal_checks import fresh_start, key, note, observe, stack, RECORD, COUNTS, RUN  # noqa: E402

IMAGE = "rust:1.98.1-bookworm"  # the server's own image, which has curl
P, C = "10.231.19.250", "10.231.19.60"
SESSION = "http://signin:8080/v1/session"
LOGOUT = "http://signin:8080/v1/auth/logout"
ASSERTION = "http://signin:8080/v1/identity/assertions"
AGENT_GRANT, AGENT_ASSERTION = "http://signin:8080/v1/nip-fi/agent-grant", "http://signin:8080/v1/nip-fi/agent-assertion"
FORM, JSON = "Content-Type: application/x-www-form-urlencoded", "Content-Type: application/json"
ALLOWANCE = 120  # failed_credentials, burst, the default (src/config.rs)
FLOOD = 150


def made_up():
    return sc.b64u(secrets.token_bytes(32))


def run(address, requests, header=None):
    """Requests from `address`, in one curl run, each (method, url, token),
    or with its own headers and body after these. `header` is a forwarding
    header sent with every one. Returns each answer's (status, retry-after,
    seconds)."""
    curl = ["curl"]
    for i, (method, url, token, *own) in enumerate(requests):
        if i:
            curl.append("--next")
        curl += ["-s", "-o", "/dev/null", "-X", method, "-w", "A|%{http_code}|%header{retry-after}|%{time_total}\\n"]
        headers, body = own or ([JSON], "{}")
        if token:
            curl += ["-H", f"Authorization: Bearer {token}"]
        if method == "POST":
            curl += [arg for h in headers for arg in ("-H", h)] + ["--data", body]
        if header:
            curl += ["-H", header]
        curl.append(url)
    cmd = ["docker", "run", "--rm", "--pull", "never", "--network", "bsitest_inside", "--ip", address, IMAGE, *curl]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    if r.returncode != 0:
        observe(f"curl from {address} failed", r.stderr.strip()[-300:])
    return [(int(a), b, float(c)) for a, b, c in re.findall(r"A\|(\d{3})\|([^|]*)\|([\d.]+)", r.stdout)]


def agent_grant(agent, session, attested="{}", proof="good"):
    """The request for an agent grant, with a proof by the agent's key: a
    good one, an "old" one, made ten minutes ago, or a "bad" one, for another
    body."""
    body = urlencode({"grant_type": GRANT, "subject_token": session, "subject_token_type": SUBJECT,
                      "requested_token_type": REQUESTED, "agent_pubkey": agent.pubkey, "owner_attestation": attested})
    signed = body + "x" if proof == "bad" else body
    at = time.time() - 600 if proof == "old" else None
    shown = sc.proof(agent, f"{sc.BASE}/v1/nip-fi/agent-grant", signed.encode(), at=at)
    return "POST", AGENT_GRANT, None, [FORM, f"Nostr-Authorization: {shown}"], body


def agent_assertion(agent, grant_token):
    """The request for an agent's assertion."""
    body = json.dumps({"relay_url": sc.RELAY, "nostr_pubkey": agent.pubkey})
    shown = sc.proof(agent, f"{sc.BASE}/v1/nip-fi/agent-assertion", body.encode())
    return "POST", AGENT_ASSERTION, grant_token, [JSON, f"Nostr-Authorization: {shown}"], body


def grants(address, header, n, proof="good"):
    """`n` agent grants from `address`, each with a made-up session and a key
    of its own."""
    agents = [sc.nostr.Keys(secrets.token_hex(32)) for _ in range(n)]
    return run(address, [agent_grant(a, made_up(), proof=proof) for a in agents], header)


def tally(answers):
    out = {}
    for st, _, _ in answers:
        out[str(st)] = out.get(str(st), 0) + 1
    return out


def flood(address, header=None):
    return run(address, [("GET", SESSION, made_up()) for _ in range(FLOOD)], header)


def refused(address, header, make):
    """The answer from an address whose allowance is used up: made-up tokens
    first take what refilled since (two a second), then the request checked,
    then one more made-up token. When that one doesn't get 429, the
    allowance refilled in between, and the check is tried again, up to four
    times. `make` gives the request, a new one for each try, because the
    server takes a proof only once."""
    for _ in range(4):
        request = make()
        *_, a, after = run(address, [("GET", SESSION, made_up()) for _ in range(10)] + [request]
                           + [("GET", SESSION, made_up())], header)
        if after[0] == 429:
            return a
        observe("inside the allowance again; trying again", [address, request[1], a[0], after[0]])
    return a


# The session check's lookup and sign-out's (src/routes/session.rs), and the
# read of the database's clock (src/db.rs), which the server's own timers
# make as well, a few times a second.
SESSION_QUERY = "where s.session_hash = $1"
LOGOUT_QUERY = "delete from sessions where session_hash = $1"
CLOCK_QUERY = ": select floor(extract(epoch from clock_timestamp()))::bigint\n"


def psql(sql):
    subprocess.run(["docker", "exec", "bsitest-signin-db-1", "psql", "-U", "signin", "-d", "signin", "-tAc", sql],
                   capture_output=True, text=True, timeout=60)


def session_lookups(since, query=SESSION_QUERY):
    """Session lookups in Postgres's log since `since`, with every statement logged."""
    r = subprocess.run(["docker", "logs", "--since", since, "bsitest-signin-db-1"], capture_output=True, text=True, timeout=60)
    return ((r.stdout or "") + (r.stderr or "")).count(query)


def utc_now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def status_numbers():
    rcode, out = stack("signin", "status")
    refused_n = sum(int(n) for n in re.findall(r"after too many failed credential checks from their address (\d+)", out))
    unlisted = sum(int(n) for n in re.findall(r"forwarding header from an address not in trusted_proxies (\d+)", out))
    return refused_n, unlisted, out


def counted_part(label, address, header):
    answers = flood(address, header)
    t = tally(answers)
    observe(f"{label}: {FLOOD} made-up session tokens", t)
    note(f"{label}: at least the {ALLOWANCE} at once are read and get 401", True, t.get("401", 0) >= ALLOWANCE)
    note(f"{label}: every other one gets 429", FLOOD, t.get("401", 0) + t.get("429", 0))
    note(f"{label}: the 429s carry Retry-After in whole seconds", True,
         all(ra.isdigit() and int(ra) >= 1 for st, ra, _ in answers if st == 429))


def not_counted_part(label, address, header):
    t = tally(flood(address, header))
    observe(f"{label}: {FLOOD} made-up session tokens", t)
    note(f"{label}: never counted, every one is read and gets 401", {"401": FLOOD}, t)


async def main():
    rcode, out = stack("signin", "status")
    line = next((l for l in out.splitlines() if l.startswith("failed credential checks")), None)
    observe("status", line)
    note("status: failed credential checks are counted, 120 at once then 120 a minute",
         "failed credential checks per client address: 120 at once, then 120 a minute", line)
    before_refused, before_unlisted, _ = status_numbers()

    await fresh_start(await sc.ensure_person("failcheck"), "failcheck")
    token = (await sc.sign_in("failcheck")).session_token
    owner, a1, a2 = key("failcheck-owner"), key("failcheck-agent-1"), key("failcheck-agent-2")
    st, j, _ = await sc.assertion(token, owner)
    st, j = await grant(token, owner, a1)
    note("failcheck's agent gets a grant from their own address: 200", 200, st, j.get("error", ""))
    agents_grant = j.get("access_token")
    X, Y, Z = "198.51.100.130", "198.51.100.131", "198.51.100.132"
    xff = "X-Forwarded-For: "

    # Through a trusted proxy that names the client: counted under it.
    counted_part(f"P naming {X}", P, xff + X)
    st, ra, _ = refused(P, xff + X, lambda: ("GET", SESSION, token))
    note(f"{X}, over its allowance: a valid session is not refused for the made-up ones: 200", 200, st)
    note(f"{X}: nor on the assertion route, which asks for the proof this request lacks: 400", 400,
         refused(P, xff + X, lambda: ("POST", ASSERTION, token))[0])
    note(f"{X}: a made-up session is refused there: 429", 429,
         refused(P, xff + X, lambda: ("POST", ASSERTION, "bsi_s_" + made_up()))[0])
    note(f"{X}: a real agent grant gets its assertion: 200", 200,
         refused(P, xff + X, lambda: agent_assertion(a1, agents_grant))[0])
    note(f"{X}: a made-up one is refused: 429", 429,
         refused(P, xff + X, lambda: agent_assertion(a1, "bsi_g_" + made_up()))[0])
    note(f"{X}: a real session gets another agent its grant: 200", 200,
         refused(P, xff + X, lambda: agent_grant(a2, token, attestation(owner, a2.pubkey)))[0])
    note(f"{X}: a made-up one is refused: 429", 429,
         refused(P, xff + X, lambda: agent_grant(a2, "bsi_s_" + made_up(), attestation(owner, a2.pubkey)))[0])
    y = run(P, [("GET", SESSION, token), ("GET", SESSION, made_up())], xff + Y)
    note(f"{Y}, behind the same proxy, has its own allowance: the session 200, a made-up token 401",
         [200, 401], [a[0] for a in y])

    # The agent grant carries its session in the body, and its answer to one
    # that is not live is a 400, which counts as well.
    W = "198.51.100.133"
    t = tally(grants(P, xff + W, FLOOD))
    observe(f"{W}: {FLOOD} agent grants with made-up sessions", t)
    note(f"{W}: at least the {ALLOWANCE} at once are read and get 400, and every other one 429", (True, FLOOD),
         (ALLOWANCE <= t.get("400", 0) < FLOOD, t.get("400", 0) + t.get("429", 0)))

    # So does a proof that is good but for its age, which takes the
    # database's clock to see.
    t = tally(grants(P, xff + "198.51.100.134", FLOOD, "old"))
    observe(f"198.51.100.134: {FLOOD} agent grants with proofs ten minutes old", t)
    note("198.51.100.134: at least the 120 at once are read and get 400, and every other one 429", (True, FLOOD),
         (ALLOWANCE <= t.get("400", 0) < FLOOD, t.get("400", 0) + t.get("429", 0)))

    # And a sign-out with a made-up session, though its answer is 204.
    V = "198.51.100.135"
    answers = run(P, [("POST", LOGOUT, "bsi_s_" + made_up()) for _ in range(FLOOD)], xff + V)
    t = tally(answers)
    observe(f"{V}: {FLOOD} sign-outs with made-up sessions", t)
    note(f"{V}: at least the {ALLOWANCE} at once are read and get 204, and every other one 429", (True, FLOOD),
         (ALLOWANCE <= t.get("204", 0) < FLOOD, t.get("204", 0) + t.get("429", 0)))
    note(f"{V}: a session check from there with a made-up one is refused too: 429", 429,
         refused(P, xff + V, lambda: ("GET", SESSION, "bsi_s_" + made_up()))[0])
    note(f"{V}: and with a valid one it isn't: 200", 200, refused(P, xff + V, lambda: ("GET", SESSION, token))[0])
    # One for each try, because a sign-out ends the session.
    spares = [(await sc.sign_in("failcheck")).session_token for _ in range(4)]
    spare = spares[-1]
    note(f"{V}: a real sign-out from there: 204", 204, refused(P, xff + V, lambda: ("POST", LOGOUT, spares.pop()))[0])
    note(f"{V}: and that session has ended: 401", 401, run(P, [("GET", SESSION, spare)], xff + Y)[0][0])

    # Refused before the database read: with every statement logged for a
    # moment, each made-up token answered 401 shows one session lookup in
    # Postgres's log, and each 429 none.
    psql("alter system set log_statement = 'all'")
    psql("select pg_reload_conf()")
    time.sleep(2)
    since = utc_now()
    still = run(P, [("GET", SESSION, made_up()) for _ in range(200)], xff + X)
    time.sleep(2)
    lookups_x = session_lookups(since)
    since = utc_now()
    read = run(P, [("GET", SESSION, made_up()) for _ in range(100)], xff + Z)
    time.sleep(2)
    lookups_z = session_lookups(since)
    since = utc_now()
    out_other = tally(run(P, [("POST", LOGOUT, made_up()) for _ in range(100)], xff + "198.51.100.136"))
    time.sleep(2)
    lookups_other = session_lookups(since, LOGOUT_QUERY)
    since = utc_now()
    out_v = tally(run(P, [("POST", LOGOUT, "bsi_s_" + made_up()) for _ in range(200)], xff + V))
    time.sleep(2)
    lookups_v = session_lookups(since, LOGOUT_QUERY)
    since = utc_now()
    time.sleep(3)
    clock_idle = session_lookups(since, CLOCK_QUERY)
    since = utc_now()
    bad = tally(grants(P, xff + "198.51.100.137", 200, "bad"))
    time.sleep(2)
    clock_bad = session_lookups(since, CLOCK_QUERY)
    psql("alter system reset log_statement")
    psql("select pg_reload_conf()")
    tx, tz = tally(still), tally(read)
    observe(f"200 more made-up tokens from {X}, and the session lookups in Postgres's log", [tx, lookups_x])
    observe(f"100 made-up tokens from {Z}, and the session lookups", [tz, lookups_z])
    note(f"{Z}, inside its allowance: 100 answered 401, with 100 session lookups", (100, 100),
         (tz.get("401", 0), lookups_z))
    note(f"{X}, over it: most of the 200 refused with 429", True, tx.get("429", 0) >= 150)
    note(f"{X}: a session lookup for each 401 and none for the 429s", tx.get("401", 0), lookups_x)
    note("100 sign-outs with a token in another form than a session's: 204, and no lookup", ({"204": 100}, 0),
         (out_other, lookups_other))
    observe(f"200 more sign-outs with made-up sessions from {V}, and their lookups", [out_v, lookups_v])
    note(f"{V}, over its allowance: a lookup for each 204 and none for the 429s, which are most", (True, out_v.get("204", 0)),
         (out_v.get("429", 0) > 100, lookups_v))
    observe("reads of the database's clock: in 3 idle seconds, and during 200 agent grants with bad proofs",
            [clock_idle, clock_bad])
    note("200 agent grants with proofs that do not verify: all 400, and none reads the database", ({"400": 200}, True),
         (bad, clock_bad < 100))

    # Never counted: a trusted proxy that names no client, and an address
    # that is not trusted but sends a forwarding header.
    not_counted_part("P naming no client", P, None)
    not_counted_part(f"C, not trusted, with X-Forwarded-For naming {X}", C, xff + X)
    # Counted: the same untrusted address with no forwarding header.
    counted_part("C with no forwarding header", C, None)

    time.sleep(7)  # the counters are written every five seconds
    after_refused, after_unlisted, out = status_numbers()
    observe("status: refused after too many failures, forwarding headers from untrusted addresses; before, after",
            [[before_refused, before_unlisted], [after_refused, after_unlisted]])
    note("status counts the refusals, at least the 250 from the two refused addresses", True, after_refused - before_refused >= 250)
    note(f"status counts C's {FLOOD} requests with a forwarding header", True, after_unlisted - before_unlisted >= FLOOD)

    # The person's own session, through the stack's proxy, as the app uses it.
    st, j = await sc.check_session(token)
    note("the person's session still works from their own address: 200", 200, st)


if __name__ == "__main__":
    asyncio.run(main())
    out = HERE / "logs" / f"failed-{RUN}.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps({"started": RUN, "counts": COUNTS, "steps": RECORD}, indent=1, default=str))
    print(f"\n{COUNTS['PASS']} PASS, {COUNTS['FAIL']} FAIL. Record: {out}")
    sys.exit(1 if COUNTS["FAIL"] else 0)
