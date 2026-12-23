#!/usr/bin/env python3
"""`users allow-login`, the admin's fallback after an unlink when the
provider sends no `auth_time` (DESIGN.md 6.1). With Google, an admin first
ends all of the person's Google sessions with the Admin SDK's
users.signOut, then runs this command, so the next sign-in is let in
although its provider login is not newer than the unlink.

Keycloak sends `auth_time`, so here the browser stands for one whose login
at the provider is older than the unlink: the person's own browser keeps
its Keycloak session from before. It is signed in to another app at
Keycloak first, as a work laptop's browser would be: Keycloak 26.4 ends a
browser session whose only app is buzz-signin once the server redeems the
code (sc.other_app_login). Without it Keycloak asks for the password after
the unlink by itself, and the server's trip back never comes into play.
The checks:

  1. With no unlink waiting, `users allow-login` clears nothing.
  2. After `users unlink`, that browser without the password is sent back
     for a new login (`max_age=0`, `prompt=login`). Keycloak honours it and
     asks for the password, so the sign-in stops there with nothing kept.
     The server records fresh-login-required only when the provider's
     second answer still carries an older `auth_time` (DESIGN.md section 6.1),
     which Keycloak never sends; the unit test covers that judgement
     (fresh_enough, src/routes/login.rs). The older login sets no sign-in
     mark on the account either, which would hold a refusal there for 11
     minutes.
  3. `users allow-login` clears the unlink's time, with an audit event.
  4. The same browser, still without the password, is now let in on its
     older Keycloak login: no form, no trip back. A new key links, the
     retired one does not.
  5. Run again, `users allow-login` clears nothing.

Run with the stack up:

    $PY -B allow_login_checks.py
"""
import asyncio
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import signin_client as sc  # noqa: E402
from removal_checks import note, observe, signin, after_unlink, RECORD, COUNTS, RUN  # noqa: E402

PERSON = "allowee"


def audit(account):
    r = subprocess.run(["docker", "exec", "bsitest-signin-db-1", "psql", "-U", "signin", "-d", "signin", "-tAc",
                        f"select action || ' ' || detail::text from audit_events where account_id = '{account}' order by at, action"],
                       capture_output=True, text=True, timeout=60)
    return [l for l in r.stdout.splitlines() if l.strip()]


def sign_in_mark(account):
    r = subprocess.run(["docker", "exec", "bsitest-signin-db-1", "psql", "-U", "signin", "-d", "signin", "-tAc",
                        "select coalesce(signin_mark::text, 'none'), coalesce(signin_hold_until, 0) from accounts "
                        f"where id = '{account}'"], capture_output=True, text=True, timeout=60)
    return r.stdout.strip()


async def main():
    email = await sc.ensure_person(PERSON)
    browser = sc.session()
    try:
        other = await sc.other_app_login(browser, PERSON)
        note("the browser signs in to another app at Keycloak, with the form", (200, 302),
             (other.get("other_app_form"), other.get("other_app_form_post")), other.get("other_app_back", ""))
        first = await sc.sign_in(PERSON, browser=browser)
        note("the person signs in on that Keycloak login, without a form", ("skipped", 200),
             (first.steps.get("provider_form"), first.steps.get("exchange")))
        k1 = sc.make("allow-login-1")
        st, j, _ = await sc.assertion(first.session_token, k1)
        note("a key links", 200, st, str(j)[:100] if st != 200 else "")
        rcode, out = signin("users", "show", email)
        account = out.split()[0] if rcode == 0 else ""
        observe("the account", account)

        rcode, out = signin("users", "allow-login", email, "--yes")
        note("with no unlink waiting, allow-login clears nothing", (0, True), (rcode, out.startswith("nothing to clear")), out)

        rcode, out = signin("users", "unlink", email)
        note("users unlink", (0, True), (rcode, out.startswith("unlinked")), out)
        await after_unlink()
        logins_before = sum(l.startswith("login ") for l in audit(account))
        mark_before = sign_in_mark(account)
        refused = await sc.sign_in(PERSON, browser=browser, knows_password=False)
        observe("the browser with its older login, after the unlink", refused.steps)
        note("it is sent back for a new login", ["max_age=0", "prompt=login"], refused.steps.get("second_trip"))
        note("without the password it gets no session", None, refused.session_token)
        note("Keycloak asks for the password on the trip back", 200, refused.steps.get("second_form"))
        note("nothing is recorded for the sign-in that stopped there: no fresh-login-required, no new login",
             (False, logins_before),
             (any(l.startswith("fresh-login-required ") for l in audit(account)),
              sum(l.startswith("login ") for l in audit(account))))

        observe("the account's sign-in mark before and after it", [mark_before, sign_in_mark(account)])
        note("the older login left the account's sign-in mark as it was", True,
             bool(mark_before) and sign_in_mark(account) == mark_before)

        rcode, out = signin("users", "allow-login", email)
        note("without --yes, allow-login refuses and changes nothing", (True, True, True),
             (rcode != 0, "--yes" in out, not any(l.startswith("allow-login ") for l in audit(account))), out)
        rcode, out = signin("users", "allow-login", email, "--yes")
        note("users allow-login clears the unlink's time", (0, True, True),
             (rcode, out.startswith(f"allowed {account}"), "unlink at " in out), out)
        events = [l for l in audit(account) if l.startswith("allow-login ")]
        observe("the audit event", events)
        note("one allow-login audit event, naming the operator and the unlink's time", (1, True, True),
             (len(events), '"actor": "operator"' in "".join(events), '"unlinked_at": ' in "".join(events)))

        let_in = await sc.sign_in(PERSON, browser=browser, knows_password=False)
        observe("the same browser, still without the password", let_in.steps)
        logins = [json.loads(l.split(" ", 1)[1]) for l in audit(account) if l.startswith("login ")]
        note("every login audit event keeps the ID token's auth_time", True,
             bool(logins) and all(isinstance(e.get("auth_time"), int) for e in logins), logins)
        note("it is let in on its older Keycloak login: no form, no trip back, a session", ("skipped", None, 200, 200),
             (let_in.steps.get("provider_form"), let_in.steps.get("second_trip"), let_in.steps.get("exchange"),
              let_in.steps.get("session")))
        if let_in.session_token:
            st, j, _ = await sc.assertion(let_in.session_token, sc.make("allow-login-2"))
            note("a new key links", 200, st, str(j)[:100] if st != 200 else "")
            st, j, _ = await sc.assertion(let_in.session_token, k1)
            note("the key retired by the unlink does not", True, st != 200, (st, j.get("error")))

        rcode, out = signin("users", "allow-login", email, "--yes")
        note("run again, allow-login clears nothing", (0, True), (rcode, out.startswith("nothing to clear")), out)
    finally:
        await browser.close()


if __name__ == "__main__":
    asyncio.run(main())
    out = HERE / "logs" / f"allow-login-{RUN}.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps({"started": RUN, "counts": COUNTS, "steps": RECORD}, indent=1, default=str))
    print(f"\n{COUNTS['PASS']} PASS, {COUNTS['FAIL']} FAIL. Record: {out}")
    sys.exit(1 if COUNTS["FAIL"] else 0)
