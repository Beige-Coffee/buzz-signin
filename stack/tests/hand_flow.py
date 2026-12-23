#!/usr/bin/env python3
"""The checks between the sign-ins by hand against a real provider, run
beside the page of hand_signin.py while a person follows it. Each step waits
for the one before it, so the page moves on by itself:

  1. Person B signs in (the page asks the provider for a login). B's
     session works and links a key.
  2. Person A signs in the same way, and links a key.
  3. `users unlink` A, as for a lost laptop: A's session ends.
  4. A signs in again with no login asked for: the provider still holds A's
     earlier login, which is older than the unlink, so the server sends the
     browser back for a new login (DESIGN.md section 10; the server logs
     "login goes back to the provider for a new login"). The new session
     works, the same account, and a new key links.
  5. Provider checks of A and B run and pass (`users show`, last_check).
  6. The person removes B at the provider. B's session ends at B's next
     provider check, when the provider refuses B's refresh token.

Run with the stack up for the provider, and the page running:

    PROVIDER=okta $PY -B hand_flow.py

Email addresses are kept out of the record: only whether one came, and its
domain.
"""
import asyncio
import calendar
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import hand_signin as hand  # noqa: E402
import signin_client as sc  # noqa: E402
from removal_checks import note, observe, stack, RECORD, COUNTS, RUN  # noqa: E402

PROVIDER = os.environ.get("PROVIDER", "")
FLOW = {
    "okta": {
        "name": "Okta",
        "b1": "okta-b-1", "a1": "okta-a-first2", "a2": "okta-a-2", "off": "okta-b-off",
        "off_where": "Okta admin console",
        "off_what": ("deactivate test person B: Directory, People, person B, More actions, Deactivate. "
                     "Sign in there with an admin account of your test organization; this is the last Okta step"),
    },
    "entra": {
        "name": "Entra",
        "b1": "entra-b-1", "a1": "entra-a-first", "a2": "entra-a-2", "off": "entra-b-off",
        "off_where": "Microsoft Entra admin center",
        "off_what": ("block sign-in for test person B: Users, person B, Edit properties, Settings, "
                     "clear Account enabled, Save. Sign in there with an admin account of your test tenant; "
                     "this is the last Entra step"),
    },
}
EMAIL = re.compile(r"email (\S+)")
LINE = re.compile(r"([0-9a-f-]{36}) (\S+) email (\S+) key (\S+) counter (\d+) cutoff (\S+) latest_exp (\S+) "
                  r"refresh (\S+) last_check (\S+)")


def hide(text):
    return EMAIL.sub(lambda m: "email " + ("-" if m.group(1) == "-" else "(redacted)"), text)


def accounts():
    rcode, out = stack("signin", "users", "list")
    rows = {}
    for line in out.splitlines():
        m = LINE.match(line.strip())
        if m:
            k = ["id", "status", "email", "key", "counter", "cutoff", "latest_exp", "refresh", "last_check"]
            rows[m.group(1)] = dict(zip(k, m.groups()))
    return rows


def shown(a):
    return {k: ("(redacted)" if k == "email" and v != "-" else v) for k, v in a.items()}


def utc(t=None):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


def server_log(since):
    r = subprocess.run(["docker", "logs", "--since", since, "bsitest-signin-1"], capture_output=True, text=True, timeout=60)
    return (r.stdout or "") + (r.stderr or "")


async def wait_for(label, hours=2):
    end = time.time() + hours * 3600
    while time.time() < end:
        r = hand.results().get(label)
        if r:
            return r
        await asyncio.sleep(3)
    return None


def token(label):
    return (hand.DIR / f"{label}.sess").read_text()


def logins(account):
    """The account's login and fresh-login-required audit events, oldest
    first, with the ID token's auth_time each kept (src/routes/login.rs)."""
    r = subprocess.run(["docker", "exec", "bsitest-signin-db-1", "psql", "-U", "signin", "-d", "signin", "-tAc",
                        "select at, action, coalesce(detail->>'auth_time', '-'), coalesce(detail->>'unlinked_at', '-') "
                        f"from audit_events where account_id = '{account}' and action in ('login', 'fresh-login-required', 'unlink') "
                        "order by id"], capture_output=True, text=True, timeout=60)
    return [dict(zip(("at", "action", "auth_time", "unlinked_at"), l.split("|"))) for l in r.stdout.splitlines() if l.strip()]


def account_of(label):
    """The account a sign-in's session belongs to: sessions are stored by the
    SHA-256 of their token (src/app.rs). None once the session is gone."""
    h = hashlib.sha256(token(label).encode()).hexdigest()
    r = subprocess.run(["docker", "exec", "bsitest-signin-db-1", "psql", "-U", "signin", "-d", "signin", "-tAc",
                        f"select account_id from sessions where session_hash = decode('{h}', 'hex')"],
                       capture_output=True, text=True, timeout=60)
    return r.stdout.strip() or None


async def signed_in(step, label, others, who):
    r = await wait_for(label)
    observe(f"{who}: the page's record", {k: v for k, v in (r or {}).items() if k not in ("email",)})
    note(f"{who}: the sign-in ends with a working session", True, bool(r and r.get("ok")))
    if not (r and r.get("ok")):
        return None, None
    note(f"{who}: the server sent the browser back with iss and state, and the app's checks passed", True, r.get("iss_ok"))
    observe(f"{who}: an email address came", bool(r.get("email")))
    acct_id = account_of(label)
    note(f"{who}: an account of its own, not one signed in before", True, bool(acct_id) and acct_id not in others)
    acct = accounts().get(acct_id) if acct_id and acct_id not in others else None
    if acct:
        observe(f"{who}: the account", shown(acct))
    keys = sc.make(f"hand-{PROVIDER}-{step}")
    st, j, _ = await sc.assertion(token(label), keys)
    note(f"{who}: an assertion links a key", 200, st, str(j)[:120] if st != 200 else "")
    return acct, keys


async def main():
    f = FLOW[PROVIDER]
    name = f["name"]
    # Accounts from before this flow's own sign-ins (an earlier sign-in that
    # was set aside, say) are not B's or A's.
    ours = {account_of(f[k]) for k in ("b1", "a1") if f[k] in hand.results()}
    others = set(accounts()) - ours
    observe("accounts already on the server, set aside", len(others))

    B, kb = await signed_in("b1", f["b1"], others, f"{name} B")
    if not B:
        return
    others.add(B["id"])
    A, ka1 = await signed_in("a1", f["a1"], others, f"{name} A")
    if not A:
        return
    t_a1 = hand.results()[f["a1"]]["at"]
    # The unlink comes a minute after A's sign-in at the earliest, so that a
    # clock difference of under a minute between this machine and the
    # provider cannot put A's provider login after the unlink.
    wait = 60 - (time.time() - calendar.timegm(time.strptime(t_a1, "%Y-%m-%dT%H:%M:%SZ")))
    if wait > 0:
        await asyncio.sleep(wait)
    observe(f"{name} A: seconds from A's sign-in to the unlink, at least",
            round(time.time() - calendar.timegm(time.strptime(t_a1, "%Y-%m-%dT%H:%M:%SZ"))))

    # A lost laptop: unlink A. Its session ends and its key is retired.
    rcode, out = stack("signin", "users", "unlink", A["id"])
    observe("users unlink A", hide(out.splitlines()[-1] if out else ""))
    note(f"{name} A: users unlink succeeds", 0, rcode)
    st, _ = await sc.check_session(token(f["a1"]))
    note(f"{name} A: the session from before the unlink ends: 401", 401, st)
    since = utc()
    hand.add(f["a2"], f"{name} person A",
             f"sign in again as A. {name} may let you in without asking first; the server then sends you back "
             f"once, and {name} asks for A's password. That is the check")

    r = await wait_for(f["a2"])
    observe(f"{name} A again: the page's record", {k: v for k, v in (r or {}).items() if k not in ("email",)})
    note(f"{name} A again: the sign-in ends with a working session", True, bool(r and r.get("ok")))
    log = server_log(since)
    trips = log.count("login goes back to the provider for a new login")
    observe(f"{name} A again: the server's log since the unlink, trips back for a new login", trips)
    # No trip back means the ID token's auth_time was later than the unlink
    # (src/routes/login.rs, fresh_enough): the provider asked for a new login
    # by itself, or it stamped a new auth_time on a sign-in without one. Only
    # the person at the browser can tell the two apart.
    answer = None
    if trips == 0 and r and r.get("ok"):
        hand.add(f["a2"] + "-asked", f"{name} person A",
                 f"at the sign-in you just did, did {name} ask for A's password or another factor?",
                 choices=("yes", "no"))
        answer = (await wait_for(f["a2"] + "-asked") or {}).get("answer")
        observe(f"{name} A again: {name} asked for a password or another factor (the person's answer)", answer)
    note(f"{name} A again: the sign-in after the unlink took a new provider login, by a trip back or by {name} itself",
         True, trips >= 1 or answer == "yes")
    a = accounts().get(A["id"], {})
    observe(f"{name} A again: the account", shown(a) if a else None)
    seen = logins(A["id"])
    observe(f"{name} A: login events with the ID token's auth_time (at, action, auth_time, unlinked_at)", seen)
    unlink_at = next((int(e["at"]) for e in seen if e["action"] == "unlink"), None)
    after = [e for e in seen if e["action"] == "login" and unlink_at and int(e["at"]) > unlink_at]
    note(f"{name} A again: the login let in after the unlink has an auth_time later than the unlink", True,
         bool(after) and all(e["auth_time"] != "-" and int(e["auth_time"]) > unlink_at for e in after))
    note(f"{name} A again: the same account, active, its key retired", ("active", "-"), (a.get("status"), a.get("key")))
    if r and r.get("ok"):
        ka2 = sc.make(f"hand-{PROVIDER}-a2")
        st, j, _ = await sc.assertion(token(f["a2"]), ka2)
        note(f"{name} A again: an assertion links a new key", 200, st, str(j)[:120] if st != 200 else "")

    # Provider checks of both, after A's second sign-in.
    t_a2 = r["at"] if r else utc()
    end = time.time() + 300
    while time.time() < end:
        now = accounts()
        if now.get(A["id"], {}).get("last_check", "-") > t_a2 and now.get(B["id"], {}).get("last_check", "-") > t_a2:
            break
        await asyncio.sleep(5)
    now = accounts()
    observe("A and B after their provider checks", [shown(now.get(A["id"], {})), shown(now.get(B["id"], {}))])
    note(f"{name}: provider checks of A and B passed after A's second sign-in", (True, True, "active", "active"),
         (now.get(A["id"], {}).get("last_check", "-") > t_a2, now.get(B["id"], {}).get("last_check", "-") > t_a2,
          now.get(A["id"], {}).get("status"), now.get(B["id"], {}).get("status")))
    refused = [l for l in server_log(t_a1).splitlines() if "provider refused the refresh token" in l]
    note(f"{name}: no refresh token refused so far", 0, len(refused), refused[:2])

    # B removed at the provider: B's session ends at B's next provider check,
    # which can come before the person presses Done.
    t_asked = time.time()
    since = utc(t_asked - 5)
    hand.add(f["off"], f["off_where"], f["off_what"], action=True)
    r = await wait_for(f["off"])
    t_off = time.time()
    ended = None
    while time.time() < t_off + 600:
        st, _ = await sc.check_session(token(f["b1"]))
        if st == 401:
            ended = time.time() - t_off
            break
        await asyncio.sleep(5)
    observe(f"{name} B: seconds from Done to the end of B's session", round(ended) if ended is not None else None)
    note(f"{name} B: removed at the provider, B's session ends within ten minutes: 401", True, ended is not None)
    lines = [hide(l) for l in server_log(since).splitlines() if "provider refused the refresh token" in l]
    observe(f"{name} B: the server's log since the step was shown", lines[:3])
    note(f"{name} B: the provider refused B's refresh token at the check", True, any(B["id"] in l for l in lines))
    b = accounts().get(B["id"], {})
    observe(f"{name} B: the account", shown(b) if b else None)
    st, _ = await sc.check_session(token(f["a2"]))
    note(f"{name} A: A's session is untouched: 200", 200, st)


if __name__ == "__main__":
    if PROVIDER not in FLOW:
        sys.exit("PROVIDER must be okta or entra")
    asyncio.run(main())
    out = HERE / "logs" / f"hand-{PROVIDER}-{RUN}.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps({"started": RUN, "counts": COUNTS, "steps": RECORD}, indent=1, default=str))
    print(f"\n{COUNTS['PASS']} PASS, {COUNTS['FAIL']} FAIL. Record: {out}")
    sys.exit(1 if COUNTS["FAIL"] else 0)
