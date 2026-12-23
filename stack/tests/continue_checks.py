#!/usr/bin/env python3
"""The "Continue as ...?" page (DESIGN.md 6.1; RFC 8252 section 8.6). Before
a login code goes to a private-use app callback, the server asks the person
to continue when the provider did not make them log in during this sign-in.
The stack runs the default setting, confirm_sign_in = "when_silent".

Keycloak signs a browser in without a form while that browser holds a
Keycloak session another app shares (sc.other_app_login: Keycloak 26.4 ends
a browser session whose only app is buzz-signin once the server redeems the
code). The ID token's `auth_time` is then the time of that earlier login.
The server counts a login up to 60 seconds before the sign-in began as part
of it, for the clocks (src/routes/login.rs, CLOCK_ALLOWANCE), so the checks
first wait until the earlier login is older than that.

  1. A sign-in with the password, to the phone callback: no page.
  2. On the browser Keycloak still knows, to the phone callback: the page,
     with its headers, naming the person and holding no code. Continue
     sends the code with iss and state, the exchange gives a session, and
     the login is recorded as confirmed.
  3. The same browser, Cancel: access_denied with iss and state, no code,
     recorded as sign-in-cancelled.
  4. The same browser to the claimed https callback and to loopback: no
     page.
  5. Answers that are refused and leave the page working: from a browser
     without its cookie, with a wrong form value, from another site
     (Sec-Fetch-Site), with an unknown choice, and by GET; and the page's
     cookie at the callback route. Then Continue works.
  6. Continue posted twice with the page's cookie, as a double click can:
     the same code both times, one session from it, one login recorded.
  7. A block between the page and Continue: access_denied.

Run with the stack up:

    $PY -B continue_checks.py
"""
import asyncio
import json
import secrets
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlencode

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import signin_client as sc  # noqa: E402
from removal_checks import note, observe, signin, fresh_start, RECORD, COUNTS, RUN  # noqa: E402

PERSON = "conti"
ALLOWANCE = 60  # src/routes/login.rs, CLOCK_ALLOWANCE
NO_PAGE = {"fields": {}, "action": "/v1/login/continue"}


def audit(account):
    r = subprocess.run(["docker", "exec", "bsitest-signin-db-1", "psql", "-U", "signin", "-d", "signin", "-tAc",
                        f"select action || ' ' || detail::text from audit_events where account_id = '{account}' order by at, action"],
                       capture_output=True, text=True, timeout=60)
    return [l for l in r.stdout.splitlines() if l.strip()]


def events(account, action):
    return [json.loads(l.split(" ", 1)[1]) for l in audit(account) if l.startswith(action + " ")]


def page_cookie(browser, attempt):
    """The page's cookie in `browser`, found by the id its form names."""
    for c in browser.cookie_jar:
        if attempt and c.key.startswith("__Host-bsi-login-") and c.key.endswith("-" + attempt):
            return c.key, c.value
    return None


async def post_answer(page, choice, *, browser=None, cookie=None, headers=None, form=None):
    """Posts an answer to `page` from `browser`, or from a new browser that
    sends only `cookie`. Returns (status, Location, the start of the body)."""
    fields = dict(page["fields"], choice=choice)
    if form is not None:
        fields["form"] = form
    h = dict(headers or {})
    if cookie:
        h["Cookie"] = f"{cookie[0]}={cookie[1]}"
    s = browser or sc.session()
    try:
        async with s.post(sc.BASE + page["action"], data=fields, headers=h, allow_redirects=False) as r:
            return r.status, r.headers.get("location", ""), (await r.text())[:120]
    finally:
        if browser is None:
            await s.close()


async def end(token):
    if token:
        await sc.logout(token)


async def main():
    email = await sc.ensure_person(PERSON)
    await fresh_start(email, PERSON)

    typed = await sc.sign_in(PERSON, return_to=sc.PHONE_CALLBACK)
    observe("1. a sign-in with the password, to the phone callback", typed.steps)
    note("1. with the password, to the phone callback: the form, no page, a session", (200, 303, False, 200),
         (typed.steps.get("provider_form"), typed.steps.get("callback"), typed.page is not None,
          typed.steps.get("exchange")))
    await end(typed.session_token)
    rcode, out = signin("users", "show", email)
    account = out.split()[0] if rcode == 0 and out else ""
    observe("the account", account)
    logins = events(account, "login")
    note("1. its login is not marked confirmed", (True, None), (bool(logins), logins[-1].get("confirmed") if logins else None))

    browser = sc.session()
    try:
        other = await sc.other_app_login(browser, PERSON)
        note("the browser signs in to another app at Keycloak, with the form", (200, 302),
             (other.get("other_app_form"), other.get("other_app_form_post")), other.get("other_app_back", ""))
        await asyncio.sleep(ALLOWANCE + 5)

        got = await sc.sign_in(PERSON, browser=browser, return_to=sc.PHONE_CALLBACK)
        observe("2. on that browser, to the phone callback", got.steps)
        page = got.page or {}
        h = page.get("headers", {})
        policy = h.get("content-security-policy", "")
        note("2. Keycloak signs the browser in without a form", "skipped", got.steps.get("provider_form"))
        note("2. the callback shows the Continue page", (200, True), (got.steps.get("callback"), bool(page)))
        note("2. the page names the person by their email (the record keeps no address)", True,
             page.get("heading") == f"Continue as {email}?")
        note("2. its form posts attempt and form to /v1/login/continue", (["attempt", "form"], "/v1/login/continue"),
             (sorted(page.get("fields", {})), page.get("action")))
        note("2. its headers: html, no-store, no-referrer, no frames, its own style only",
             (True, "no-store", "no-referrer", "DENY", True, True, False),
             (h.get("content-type", "").startswith("text/html"), h.get("cache-control"), h.get("referrer-policy"),
              h.get("x-frame-options"), "frame-ancestors 'none'" in policy, "style-src 'sha256-" in policy,
              "unsafe" in policy), policy)
        note("2. Continue: back to the phone callback with code, iss and state",
             (303, sc.PHONE_CALLBACK, ["code", "iss", "state"], sc.BASE, True),
             (got.steps.get("continue_post"), got.steps.get("back_to_app"), got.steps.get("callback_params"),
              got.steps.get("iss"), got.steps.get("state_back")))
        note("2. the page never held the code", True, bool(got.code) and got.code not in page.get("text", ""))
        note("2. the exchange gives a session", 200, got.steps.get("exchange"), str(got.steps.get("error", "")))
        await end(got.session_token)
        logins = events(account, "login")
        note("2. the login is recorded as confirmed, with Keycloak's earlier auth_time", (True, True),
             (bool(logins) and logins[-1].get("confirmed") is True,
              bool(logins) and isinstance(logins[-1].get("auth_time"), int)), logins[-1] if logins else None)

        cancelled = len(events(account, "sign-in-cancelled"))
        no = await sc.sign_in(PERSON, browser=browser, return_to=sc.PHONE_CALLBACK, confirm="cancel")
        observe("3. Cancel", no.steps)
        note("3. Cancel: back to the phone callback with access_denied, iss and state, no code",
             (303, sc.PHONE_CALLBACK, "access_denied", sc.BASE, True, None),
             (no.steps.get("continue_post"), no.steps.get("back_to_app"), no.steps.get("error"), no.steps.get("iss"),
              no.steps.get("state_back"), no.code))
        note("3. recorded as sign-in-cancelled", cancelled + 1, len(events(account, "sign-in-cancelled")))

        for name, to in (("the claimed https callback", sc.WEB_CALLBACK), ("loopback", sc.LOOPBACK)):
            x = await sc.sign_in(PERSON, browser=browser, return_to=to)
            observe(f"4. {name}, same browser", x.steps)
            note(f"4. {name}, same browser: no form, no page, a session", ("skipped", 303, False, 200),
                 (x.steps.get("provider_form"), x.steps.get("callback"), x.page is not None, x.steps.get("exchange")))
            await end(x.session_token)

        held = await sc.sign_in(PERSON, browser=browser, return_to=sc.PHONE_CALLBACK, confirm=None)
        page = held.page or NO_PAGE
        attempt = page["fields"].get("attempt", "")
        note("5. a page waits for an answer", (True, "the Continue page"), (held.page is not None, held.steps.get("stopped_at")))
        note("5. the browser holds the page's cookie", True, page_cookie(browser, attempt) is not None)
        tries = [
            ("from a browser without the page's cookie", await post_answer(page, "continue")),
            ("with a wrong form value",
             await post_answer(page, "continue", browser=browser, form=sc.b64u(secrets.token_bytes(16)))),
            ("that says it came from another site",
             await post_answer(page, "continue", browser=browser, headers={"Sec-Fetch-Site": "cross-site"})),
            ("with an unknown choice", await post_answer(page, "maybe", browser=browser)),
        ]
        for name, (st, loc, body) in tries:
            note(f"5. an answer {name}: refused with a page, no redirect", (400, ""), (st, loc), body.strip()[:80])
        async with browser.get(f"{sc.BASE}/v1/login/continue", allow_redirects=False) as r:
            note("5. a GET of the answer's route", 405, r.status)
        q = urlencode({"state": attempt, "code": "made-up"})
        async with browser.get(f"{sc.BASE}/oidc/callback?{q}", allow_redirects=False) as r:
            note("5. the page's cookie at the callback route: refused, no redirect", (400, ""),
                 (r.status, r.headers.get("location", "")))
        note("5. the page's cookie is still there", True, page_cookie(browser, attempt) is not None)
        st, loc, _ = await post_answer(page, "continue", browser=browser)
        params = sc._params(loc)
        note("5. then Continue works: a code to the phone callback", (303, sc.PHONE_CALLBACK, True),
             (st, loc.split("?")[0], bool(params.get("code"))))
        st, j = await sc.exchange_code(params.get("code", ""), held.secret)
        note("5. and the exchange gives a session", 200, st, j.get("error", ""))
        await end(j.get("session_token") if st == 200 else None)

        held = await sc.sign_in(PERSON, browser=browser, return_to=sc.PHONE_CALLBACK, confirm=None)
        page = held.page or NO_PAGE
        cookie = page_cookie(browser, page["fields"].get("attempt", ""))
        before = len(events(account, "login"))
        first = await post_answer(page, "continue", cookie=cookie)
        second = await post_answer(page, "continue", cookie=cookie)
        c1, c2 = sc._params(first[1]).get("code"), sc._params(second[1]).get("code")
        note("6. Continue twice with the page's cookie: the same code both times", (303, 303, True),
             (first[0], second[0], bool(c1) and c1 == c2))
        note("6. one login recorded for the two", before + 1, len(events(account, "login")))
        st, j = await sc.exchange_code(c1 or "", held.secret)
        note("6. one exchange", 200, st, j.get("error", ""))
        await end(j.get("session_token") if st == 200 else None)
        st, j = await sc.exchange_code(c1 or "", held.secret)
        note("6. the same code again", (400, "invalid_grant"), (st, j.get("error")))

        held = await sc.sign_in(PERSON, browser=browser, return_to=sc.PHONE_CALLBACK, confirm=None)
        rcode, out = signin("users", "block", email)
        note("7. users block while the page waits", (0, True), (rcode, out.startswith("blocked ")), out)
        st, loc, _ = await post_answer(held.page or NO_PAGE, "continue", browser=browser)
        params = sc._params(loc)
        note("7. Continue after the block: access_denied, no code", (303, "access_denied", None),
             (st, params.get("error"), params.get("code")))
        rcode, out = signin("users", "unblock", email)
        observe("7. users unblock", (rcode, out))
    finally:
        await browser.close()


if __name__ == "__main__":
    asyncio.run(main())
    out = HERE / "logs" / f"continue-{RUN}.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps({"started": RUN, "counts": COUNTS, "steps": RECORD}, indent=1, default=str))
    print(f"\n{COUNTS['PASS']} PASS, {COUNTS['FAIL']} FAIL. Record: {out}")
    sys.exit(1 if COUNTS["FAIL"] else 0)
