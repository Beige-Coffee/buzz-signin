#!/usr/bin/env python3
"""A login start or provider callback over its rate limit (DESIGN.md section 14),
on the test stack. The browser goes back to the app with
`temporarily_unavailable`, the app's `state` and `iss`, as for a database or
provider outage, but only to a return address that is checked and
accepted: loopback, or one of `app_callbacks`. Where the
address cannot be checked without database work, the answer stays 429 with
`Retry-After` (RFC 6749, section 4.1.2.1: never redirect to an invalid or
mismatched address).

The requests come from P, the stand-in trusted proxy at 10.231.19.250
(../signin.toml), straight to the server, each run naming a client address
of its own in X-Forwarded-For, so using up one address's allowance touches
no other check. A flood first uses up the address's allowance. Each
check after it is one curl run that uses up what refilled since (5 a
second on these routes) and then sends the request checked. An answer only
a request inside its allowance can get (the provider, the page that says
start again, or the app with another error) means it refilled in between,
and the check is tried again, up to four times.
Run with the stack up:

    $PY -B limited_login_checks.py
"""
import hashlib
import json
import re
import secrets
import subprocess
import sys
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import signin_client as sc  # noqa: E402
from removal_checks import note, observe, RECORD, COUNTS, RUN  # noqa: E402

IMAGE = "rust:1.98.1-bookworm"  # the server's own image, which has curl
P = "10.231.19.250"
SERVER = "http://signin:8080"
ISSUER = "https://signin.test:9444"  # public_url in ../signin.toml
APP_CALLBACK = "https://app.team.test/buzz/callback"  # listed in ../signin.toml
FLOOD = 400  # more than the 300 at once each address has on these routes


def start_url(return_to=sc.LOOPBACK, state=None, extra=""):
    challenge = sc.b64u(hashlib.sha256(secrets.token_bytes(32)).digest())
    q = {"return_to": return_to, "handoff_challenge": challenge, "handoff_challenge_method": "S256"}
    if state is not None:
        q["state"] = state
    return f"{SERVER}/v1/login/start?{urlencode(q)}{extra}"


def run(named, groups):
    """GETs from P naming `named`, in one curl run. `groups` is a list of
    (times, url, headers). Returns one list a group of the answers, each a
    dict of status, location, retry-after and set-cookie."""
    curl = ["curl"]
    for i, (times, url, headers) in enumerate(groups):
        if i:
            curl.append("--next")
        curl += ["-s", "-w", f"R{i}|%{{http_code}}|%{{redirect_url}}|%header{{retry-after}}|%header{{set-cookie}}\\n",
                 "-H", f"X-Forwarded-For: {named}"]
        for h in headers:
            curl += ["-H", h]
        for _ in range(times):
            curl += [url, "-o", "/dev/null"]
    cmd = ["docker", "run", "--rm", "--pull", "never", "--network", "bsitest_inside", "--ip", P, IMAGE, *curl]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    if r.returncode != 0:
        observe(f"curl naming {named} failed", r.stderr.strip()[-300:])
    out = [[] for _ in groups]
    for line in r.stdout.splitlines():
        m = re.match(r"R(\d+)\|(\d{3})\|([^|]*)\|([^|]*)\|(.*)$", line)
        if m:
            out[int(m.group(1))].append({"status": int(m.group(2)), "location": m.group(3),
                                         "retry_after": m.group(4), "set_cookie": m.group(5)})
    return out


def kind(a):
    """What an answer is: the provider, back to the app as limited, refused, or its status."""
    if a["status"] == 303 and "temporarily_unavailable" in a["location"]:
        return "back to the app, limited"
    if a["status"] == 303 and a["location"].startswith("https://keycloak.test"):
        return "to the provider"
    if a["status"] == 429:
        return "429"
    return str(a["status"])


def tally(answers):
    out = {}
    for a in answers:
        out[kind(a)] = out.get(kind(a), 0) + 1
    return out


LIMITED = ("back to the app, limited", "429")


def limited(named, drain, url, headers=()):
    """The answer to `url` from an address whose allowance is used up."""
    for attempt in range(4):
        a = run(named, [(30, drain, []), (1, url, list(headers))])[1][0]
        if kind(a) in LIMITED:
            return a
        observe(f"inside the allowance again ({kind(a)}); trying again", url[:90])
    return a


def query(location):
    return {k: v for k, v in parse_qs(urlsplit(location).query, keep_blank_values=True).items()}


def back_ok(label, a, to, state):
    """A 303 to `to` with temporarily_unavailable, iss and (when given) state."""
    note(f"{label}: 303", 303, a["status"])
    note(f"{label}: back to the address it gave", to, a["location"].split("?")[0])
    q = query(a["location"])
    note(f"{label}: error temporarily_unavailable", ["temporarily_unavailable"], q.get("error"))
    note(f"{label}: iss is this server", [ISSUER], q.get("iss"))
    note(f"{label}: the app's state", [state] if state is not None else None, q.get("state"))


def refused_ok(label, a):
    note(f"{label}: 429", 429, a["status"])
    note(f"{label}: no redirect", "", a["location"])
    note(f"{label}: Retry-After in whole seconds", True, a["retry_after"].isdigit() and int(a["retry_after"]) >= 1)


def starts():
    s = secrets.token_hex(8)
    who, drain = "198.51.100.120", start_url(state="drain")
    flood = run(who, [(FLOOD, start_url(state="flood"), [])])[0]
    t = tally(flood)
    observe(f"{FLOOD} login starts naming {who}", t)
    note("at least the 300 at once go to the provider", True, t.get("to the provider", 0) >= 300)
    note("every other start in the flood goes back to the app, limited", FLOOD,
         t.get("to the provider", 0) + t.get("back to the app, limited", 0))
    note("a limited start sets no login cookie", True,
         all(not a["set_cookie"] for a in flood if kind(a) != "to the provider"))
    loop = limited(who, drain, start_url(state=s))
    back_ok("limited start, loopback return address", loop, sc.LOOPBACK, s)
    note("limited start, loopback return address: no login cookie", "", loop["set_cookie"])
    back_ok("limited start, a listed app callback", limited(who, drain, start_url(return_to=APP_CALLBACK, state=s)),
            APP_CALLBACK, s)
    refused_ok("limited start, an unlisted https address",
               limited(who, drain, start_url(return_to="https://evil.test/callback", state=s)))
    refused_ok("limited start, a loopback-like address the server does not accept",
               limited(who, drain, start_url(return_to="http://127.0.0.2:53682/callback", state=s)))
    refused_ok("limited start, a parameter repeated", limited(who, drain, start_url(state=s, extra="&state=again")))
    back_ok("limited start, a state too long for the login start", limited(who, drain, start_url(state="x" * 513)),
            sc.LOOPBACK, None)
    fresh = run("198.51.100.123", [(1, start_url(state=s), [])])[0][0]
    note("another address is not limited: to the provider", "to the provider", kind(fresh))
    a = run(who, [(30, drain, []), (1, start_url(state=s), []), (1, f"{SERVER}/.well-known/jwks.json", [])])
    note("the limited address still gets the key set", ("back to the app, limited", 200), (kind(a[1][0]), a[2][0]["status"]))


def callbacks():
    s = secrets.token_hex(8)
    begun = run("198.51.100.141", [(1, start_url(state=s), [])])[0][0]
    note("a login started for the callback checks goes to the provider", "to the provider", kind(begun))
    provider_state = query(begun["location"]).get("state", [""])[0]
    cookie = begun["set_cookie"].split(";")[0]
    name, value = cookie.split("=", 1)
    observe("the login cookie's name", name)
    tampered = f"{name}={value[:-4]}AAAA"
    cb = f"{SERVER}/oidc/callback?state={provider_state}&code=made-up"
    who, drain = "198.51.100.142", f"{SERVER}/oidc/callback?state=none&code=made-up"
    flood = run(who, [(FLOOD, drain, [])])[0]
    t = tally(flood)
    observe(f"{FLOOD} callbacks with no login cookie, naming {who}", t)
    note("at least the 300 at once get the page that says start again", True, t.get("400", 0) >= 300)
    note("every other callback in the flood gets 429: no cookie to check the return address with", FLOOD,
         t.get("400", 0) + t.get("429", 0))
    with_cookie = limited(who, drain, cb, [f"Cookie: {cookie}"])
    back_ok("limited callback with the attempt's cookie", with_cookie, sc.LOOPBACK, s)
    note("limited callback with the attempt's cookie: the cookie is cleared", True,
         with_cookie["set_cookie"].startswith(f"{name}=;") and "Max-Age=0" in with_cookie["set_cookie"])
    refused_ok("limited callback without the cookie", limited(who, drain, cb))
    refused_ok("limited callback with a cookie the server did not seal", limited(who, drain, cb, [f"Cookie: {tampered}"]))


def main():
    starts()
    callbacks()


if __name__ == "__main__":
    main()
    out = HERE / "logs" / f"limited-login-{RUN}.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps({"started": RUN, "counts": COUNTS, "steps": RECORD}, indent=1, default=str))
    print(f"\n{COUNTS['PASS']} PASS, {COUNTS['FAIL']} FAIL. Record: {out}")
    sys.exit(1 if COUNTS["FAIL"] else 0)
