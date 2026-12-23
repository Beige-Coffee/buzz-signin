#!/usr/bin/env python3
"""The Google run by hand: a new login after `users unlink` (DESIGN.md 6.1),
beside the page of hand_signin.py, in a browser profile of its own that is
signed in to the test account only. Close every
tab of the page in other profiles first: one left open there shows the same
steps, and a Start pressed in it signs in with that profile's Google login.
Each step waits for the one before it:

  1. The test person signs in. The session works, the account is one of its
     own, and an assertion links a key.
  2. `users unlink`, a minute or more after that sign-in: the session ends.
  3. The person signs in again. Google answers at once with the browser's
     login, which is older than the unlink. The google preset makes no trip
     back (src/oidc.rs, takes_new_login), so the server shows its page that
     names the way out, answered 403. The person reads it and presses "Back
     to the app": the page here records access_denied, with the advice as
     error_description. The audit has fresh-login-required, trip_back false.
  4. The person says whether that page named Google and said to sign out of
     Google in this browser.
  5. The person signs out of Google in this profile.
  6. The person signs in again, and Google asks for the password. The unlink
     dropped the refresh token (src/revoke.rs), so if Google sends none the
     server goes back once for Google's consent screen (src/routes/login.rs,
     refresh_step). The new session works on the same account, its old key
     retired, a new key links, and the login let in has an auth_time later
     than the unlink.
  7. The account's next provider check, later than the one the sign-in
     itself records, passes with Google's refresh token.

Google takes no redirect on a .test name, so the server is reached at
http://localhost:9445 for this run (signin-google.toml, compose.google.yml).
Run the page and the checks with that base, and the stack up for Google:

    BSITEST_SIGNIN_BASE=http://localhost:9445 $PY -B hand_signin.py serve
    PROVIDER=google BSITEST_SIGNIN_BASE=http://localhost:9445 $PY -B google_flow.py

Email addresses are kept out of the record.
"""
import asyncio
import calendar
import json
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import hand_signin as hand  # noqa: E402
import signin_client as sc  # noqa: E402
from hand_flow import PROVIDER, accounts, account_of, hide, server_log, shown, token, utc, wait_for  # noqa: E402
from removal_checks import note, observe, stack, RECORD, COUNTS, RUN  # noqa: E402

WHO = "Google test person"
FIRST, REFUSED, PAGE, SIGNOUT, AGAIN = "google-a-1", "google-a-refused", "google-a-page", "google-signout", "google-a-2"
# The page's advice, as the app gets it (src/routes/login.rs, SIGN_IN_AGAIN).
SIGN_IN_AGAIN = "Sign out at your sign-in provider in this browser, then sign in again with your password."
TRIP = "login goes back to the provider for a new login"
CONSENT = "login goes back to the provider for its consent screen"


def events(account):
    """The account's unlink, login and fresh-login-required audit events,
    oldest first: at, action, the ID token's auth_time, the unlink time, and
    whether the server had sent the browser back (trip_back)."""
    r = subprocess.run(["docker", "exec", "bsitest-signin-db-1", "psql", "-U", "signin", "-d", "signin", "-tAc",
                        "select at, action, coalesce(detail->>'auth_time', '-'), coalesce(detail->>'unlinked_at', '-'), "
                        "coalesce(detail->>'trip_back', '-') from audit_events "
                        f"where account_id = '{account}' and action in ('login', 'fresh-login-required', 'unlink') "
                        "order by id"], capture_output=True, text=True, timeout=60)
    keys = ("at", "action", "auth_time", "unlinked_at", "trip_back")
    return [dict(zip(keys, line.split("|"))) for line in r.stdout.splitlines() if line.strip()]


def unlink_commands():
    """The disconnect commands `users unlink` queued for the relay (src/revoke.rs),
    with the relay's answer once the server's loop has sent them
    (src/delivery.rs): reason, attempts, result, delivered."""
    r = subprocess.run(["docker", "exec", "bsitest-signin-db-1", "psql", "-U", "signin", "-d", "signin", "-tAc",
                        "select reason, attempts, coalesce(last_result, '-'), delivered_at is not null "
                        "from relay_commands where reason = 'unlink' order by id"],
                       capture_output=True, text=True, timeout=60)
    keys = ("reason", "attempts", "result", "delivered")
    return [dict(zip(keys, line.split("|"))) for line in r.stdout.splitlines() if line.strip()]


def record_of(label):
    r = hand.results().get(label) or {}
    return {k: v for k, v in r.items() if k != "email"}


async def main():
    rcode, out = stack("signin", "status")
    issuer = next((line.split(": ", 1)[1] for line in out.splitlines() if line.startswith("issuer: ")), None)
    observe("the server's issuer, and the base the page and these checks use", (issuer, sc.BASE))
    if issuer != sc.BASE:
        note("the page and these checks use the server's issuer as their base", sc.BASE, issuer,
             "set BSITEST_SIGNIN_BASE for both")
        return
    others = set(accounts())
    observe("accounts already on the server, set aside", len(others))

    # 1. The first sign-in.
    hand.add(FIRST, WHO, "sign in with the test account. Google may show its account chooser and a consent page")
    r = await wait_for(FIRST)
    observe("first sign-in: the page's record", record_of(FIRST))
    note("first sign-in: a working session", True, bool(r and r.get("ok")))
    if not (r and r.get("ok")):
        return
    note("first sign-in: the server sent the browser back with iss and state, and the app's checks passed", True, r.get("iss_ok"))
    acct_id = account_of(FIRST)
    note("first sign-in: an account of its own", True, bool(acct_id) and acct_id not in others)
    if not acct_id:
        return
    keys1 = sc.make("hand-google-1")
    st, j, _ = await sc.assertion(token(FIRST), keys1)
    note("first sign-in: an assertion links a key", 200, st, str(j)[:120] if st != 200 else "")
    first_login = [e for e in events(acct_id) if e["action"] == "login"]
    observe("first sign-in: login events (at, auth_time)", [(e["at"], e["auth_time"]) for e in first_login])
    note("first sign-in: Google sent auth_time, which the google preset asks for", True,
         bool(first_login) and first_login[-1]["auth_time"] != "-",
         "" if first_login and first_login[-1]["auth_time"] != "-" else
         "Session age claims is off in the Google Auth Platform (OPERATORS.md); the rest needs it")
    if not first_login or first_login[-1]["auth_time"] == "-":
        return

    # 2. The unlink, a minute after the sign-in at the earliest, so that a
    # clock difference of under a minute cannot put the login after it.
    wait = 60 - (time.time() - calendar.timegm(time.strptime(r["at"], "%Y-%m-%dT%H:%M:%SZ")))
    if wait > 0:
        await asyncio.sleep(wait)
    rcode, out = stack("signin", "users", "unlink", acct_id)
    observe("users unlink", hide(out.splitlines()[-1] if out else ""))
    note("users unlink succeeds", 0, rcode)
    st, _ = await sc.check_session(token(FIRST))
    note("the session from before the unlink ends: 401", 401, st)
    since = utc()

    # 3. The sign-in after the unlink, which Google answers with the old login.
    hand.add(REFUSED, WHO, "sign in again. Google lets you in without asking, and the server shows a page "
                           "\"Sign in again at Google\". Read it, then press Back to the app on it")
    r = await wait_for(REFUSED)
    observe("after the unlink: the page's record", record_of(REFUSED))
    if r and r.get("ok"):
        note("after the unlink: the sign-in on Google's older login is refused", False, True,
             "a session came: Google's auth_time was later than the unlink")
    else:
        note("after the unlink: the app gets access_denied, with iss and state",
             ("access_denied", True), (r and r.get("error"), r and r.get("iss_ok")))
        note("after the unlink: error_description gives the way out", SIGN_IN_AGAIN, r and r.get("error_description"))
    log = server_log(since)
    note("after the unlink: no trip back to Google for a new login (google preset)", 0, log.count(TRIP))
    ev = events(acct_id)
    unlink_at = next((int(e["at"]) for e in ev if e["action"] == "unlink"), None)
    refused = [e for e in ev if e["action"] == "fresh-login-required" and unlink_at and int(e["at"]) >= unlink_at]
    observe("after the unlink: fresh-login-required events (at, auth_time, unlinked_at, trip_back)",
            [(e["at"], e["auth_time"], e["unlinked_at"], e["trip_back"]) for e in refused])
    note("after the unlink: recorded as fresh-login-required, with no trip back and Google's older auth_time", True,
         bool(refused) and all(e["trip_back"] == "false" and e["auth_time"] != "-" and int(e["auth_time"]) <= unlink_at
                               for e in refused))

    # 4. What the page said, as the person read it.
    hand.add(PAGE, WHO, "did the server's page name Google and tell you to sign out of Google in this browser, "
                        "then sign in again with your password?", choices=("yes", "no"))
    answer = (await wait_for(PAGE) or {}).get("answer")
    note("the page named Google and the way out (the person's answer)", "yes", answer)

    # 5. Sign out of Google in this profile.
    hand.add(SIGNOUT, "Google, in this browser profile",
             "sign out of Google: open https://accounts.google.com/Logout in this window and sign out, "
             "then come back to this page and press Done", action=True)
    await wait_for(SIGNOUT)
    since = utc()

    # 6. The sign-in with the password.
    hand.add(AGAIN, WHO, "sign in again. Google asks for the test account's password; enter it. "
                         "Google may then show its consent page again; allow it")
    r = await wait_for(AGAIN)
    observe("after signing out of Google: the page's record", record_of(AGAIN))
    note("after signing out of Google: a working session", True, bool(r and r.get("ok")))
    log = server_log(since)
    note("after signing out of Google: no trip back for a new login", 0, log.count(TRIP))
    observe("after signing out of Google: trips back for Google's consent screen", log.count(CONSENT))
    note("after signing out of Google: the same account", acct_id, account_of(AGAIN) if r and r.get("ok") else None)
    a = accounts().get(acct_id, {})
    observe("after signing out of Google: the account", shown(a) if a else None)
    note("after signing out of Google: active, its old key retired", ("active", "-"), (a.get("status"), a.get("key")))
    ev = events(acct_id)
    observe("the account's events (at, action, auth_time, unlinked_at, trip_back)",
            [(e["at"], e["action"], e["auth_time"], e["unlinked_at"], e["trip_back"]) for e in ev])
    after = [e for e in ev if e["action"] == "login" and unlink_at and int(e["at"]) > unlink_at]
    note("the login let in after the unlink has Google's new auth_time, later than the unlink", True,
         bool(after) and all(e["auth_time"] != "-" and int(e["auth_time"]) > unlink_at for e in after),
         [(e["at"], e["auth_time"]) for e in after])
    if r and r.get("ok"):
        keys2 = sc.make("hand-google-2")
        st, j, _ = await sc.assertion(token(AGAIN), keys2)
        note("after signing out of Google: an assertion links a new key", 200, st, str(j)[:120] if st != 200 else "")

    # 7. The next provider check, with Google's refresh token. The sign-in
    # itself sets last_check (src/routes/login.rs), so wait for a later one.
    signed_in_check = a.get("last_check", "-")
    t_again = r["at"] if r else utc()
    end = time.time() + 300
    while time.time() < end:
        if accounts().get(acct_id, {}).get("last_check", "-") > signed_in_check:
            break
        await asyncio.sleep(5)
    a = accounts().get(acct_id, {})
    observe("the provider checks (at the sign-in, after it)", (signed_in_check, a.get("last_check")))
    note("the next provider check passed", (True, "active"),
         (a.get("last_check", "-") > signed_in_check, a.get("status")))
    refused = [hide(line) for line in server_log(t_again).splitlines() if "provider refused the refresh token" in line]
    note("no refresh token refused", 0, len(refused), refused[:2])

    # The relay's answer to the unlink's disconnect command. The relay checks
    # it against the server's keys at the https address stack.sh gives it
    # (RELAY_JWKS_URI), under the issuer http://localhost:9445. Observed only:
    # it says whether the stack was whole, not how Google behaved.
    cmds = []
    for _ in range(20):
        cmds = unlink_commands()
        if cmds and all(c["result"] != "-" for c in cmds):
            break
        await asyncio.sleep(3)
    observe("the relay's answer to the unlink's disconnect commands (reason, attempts, result, delivered)", cmds)


if __name__ == "__main__":
    if PROVIDER != "google":
        sys.exit("PROVIDER must be google")
    asyncio.run(main())
    out = HERE / "logs" / f"hand-google-{RUN}.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps({"started": RUN, "counts": COUNTS, "steps": RECORD}, indent=1, default=str))
    print(f"\n{COUNTS['PASS']} PASS, {COUNTS['FAIL']} FAIL. Record: {out}")
    sys.exit(1 if COUNTS["FAIL"] else 0)
