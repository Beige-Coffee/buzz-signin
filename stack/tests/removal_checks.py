#!/usr/bin/env python3
"""Removal checks, on the server side. Run with the stack up (../stack.sh up).

    $PY -B removal_checks.py

A. Lost laptop: `users unlink`. Both of the person's devices hold the key;
   their connections close and the key can never be linked again. The lost
   laptop's browser still holds the provider's own session, so the next
   sign-in there must not link a key without the person's password. The
   person signs in on another device with a new key, and the community admin
   swaps the keys in the member list (9031, 9030).
B. Offboarding: `users block`, then the admin removes the key (9031).
   One person is connected when it happens and one is not; both are cut off.
C. The provider check: the person is disabled in Keycloak, the server's next
   check revokes them, and they come back once enabled and signed in again.
   Then a refusal in the seconds after a person's own sign-in, which is held
   (DESIGN.md section 10): someone whose tokens Keycloak ended, but who still
   belongs, stays connected and their next sign-in settles it, and someone
   disabled is revoked at the hold's deadline. session_checks.py has the
   other orders these can come in.
D. A restore that goes back in time: the server refuses to serve, `recover`
   ends every session, replaces the keys, and the relay drops everyone it
   knows; the relay is restarted once the new keys are published. The
   server resends each command every minute (src/delivery.rs); the check
   waits for the next resend after the restart.

Relay release 0.3.0 blocks a revoked key outright until the command's
`until`, even for a person allowed straight back (DESIGN.md section 1), and keeps
its blocks in memory only, so a restart forgets them (DESIGN.md section 10). With
the relay container on 0.3.0, parts C and D check that behaviour instead
of the pinned relay's cutoff.

Keys are new on every run (labels carry the run's time). The record goes
to logs/removal-<UTC>.json.
"""
import asyncio
import json
import re
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import signin_client as sc  # noqa: E402
from people import make  # noqa: E402
import relay as rc  # noqa: E402

STACK = HERE.parent / "stack.sh"
RECORD, COUNTS = [], {"PASS": 0, "FAIL": 0}
RUN = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())


def note(name, expect, got, detail=""):
    verdict = "PASS" if expect == got else "FAIL"
    COUNTS[verdict] += 1
    RECORD.append({"step": name, "expected": expect, "got": got, "detail": detail, "verdict": verdict,
                   "at": time.strftime("%H:%M:%S", time.gmtime())})
    print(f"{verdict}  {name}: expected {expect!r}, got {got!r} {detail}"[:300], flush=True)


def observe(name, detail):
    RECORD.append({"step": name, "observed": detail})
    print(f"OBS   {name}: {detail}"[:300], flush=True)


RELEASE_030 = False  # set in main() from the relay container's image


def relay_image():
    r = subprocess.run(["docker", "inspect", "bsitest-relay-1", "--format", "{{.Config.Image}}"],
                       capture_output=True, text=True, timeout=60)
    return r.stdout.strip()


async def wait_for_signing_key():
    """On a fresh stack the active key waits out its publication time before
    it may sign (DESIGN.md section 7). Waits for it, as signin_checks.py does with
    the first assertion, so that part A does not start on 503
    issuance_unavailable when this script runs straight after ../stack.sh up."""
    for _ in range(3):
        rcode, out = stack("signin", "status")
        m = re.search(r"active [^\n']*may sign in (\d+) s", out)
        if not m or int(m.group(1)) == 0:
            return
        observe("the active signing key may sign in after, seconds", int(m.group(1)))
        await asyncio.sleep(int(m.group(1)) + 2)


def stack(*args):
    r = subprocess.run([str(STACK), *args], capture_output=True, text=True, timeout=600)
    out = r.stdout.strip()
    return r.returncode, out if out else r.stderr.strip()[-300:]


def signin(*args):
    rcode, out = stack("signin", *args)
    return rcode, out.splitlines()[-1] if out else ""


def key(label):
    return make(f"rm-{RUN}-{label}")


def account_key(email):
    rcode, out = signin("users", "show", email)
    if rcode != 0:
        return None
    parts = out.split()
    return parts[parts.index("key") + 1] if "key" in parts else None


def sql(q):
    r = subprocess.run(["docker", "exec", "bsitest-signin-db-1", "psql", "-U", "signin", "-d", "signin", "-tAc", q],
                       capture_output=True, text=True, timeout=60)
    return r.stdout.strip() if r.returncode == 0 else f"error: {r.stderr.strip()[-200:]}"


async def until_sql(q, want, seconds):
    """Asks the database `q` until it answers `want`, and returns its last answer."""
    end = time.time() + seconds
    while True:
        got = sql(q)
        if got == want or time.time() > end:
            return got
        await asyncio.sleep(1)


async def mark_cleared(email):
    """Waits for the check that follows a sign-in by ten seconds to accept its
    token. Until then a refusal by the provider is held, not acted on
    (DESIGN.md section 10)."""
    return await until_sql(f"select signin_mark is null from accounts where email = '{email}'", "t", 40)


async def fresh_start(email, username):
    """Leaves the test person unblocked, enabled and with no linked key."""
    await sc.set_enabled(username, True)
    signin("users", "unblock", email)
    k = account_key(email)
    if k and k != "-":
        signin("users", "unlink", email)
        await after_unlink()


async def after_unlink():
    """After `users unlink` the next sign-in needs a provider login later
    than the unlink, by whole seconds (routes/login.rs, fresh_enough): a
    script that signs in at once could land in the same second."""
    await asyncio.sleep(1.1)


async def member_in(person, label, device, browser=None):
    """Signs `person` in on `device`, links (or uses) the key, adds it to the
    member list, connects. Returns (login, keys, assertion, conn)."""
    login = await sc.sign_in(person, browser=browser)
    k = label if isinstance(label, type(make("x"))) else key(label)
    st, j, _ = await sc.assertion(login.session_token, k)
    if st != 200:
        observe(f"assertion for {device} refused", (st, j.get("error")))
        return login, k, None, None
    ok, msg = await sc.owner_publish(9030, k.pubkey)
    if not ok:
        observe(f"admin could not add {device}'s key", msg)
    conn = await rc.connect(sc.TARGET, k, j["assertion"], who=device)
    return login, k, j["assertion"], conn


async def closed_within(conns, seconds):
    if any(c is None for c in conns):
        return None, 0
    t0 = time.time()
    await rc.wait_closed(conns, seconds)
    return all(not c.open for c in conns), round(time.time() - t0, 1)


async def part_a():
    p = "A lost laptop"
    await fresh_start(f"ben@{sc.DOMAIN}", "ben")
    # What Keycloak 26.4 does with a browser session whose only app is
    # buzz-signin: the server's sign-in asks for offline_access, and the
    # session is gone once the server redeems the code.
    note(f"{p}: ben's earlier sessions at Keycloak ended (admin API)", 204, await sc.provider_logout("ben"))
    lone = sc.session()
    await sc.sign_in("ben", browser=lone)
    observe(f"{p}: ben's sessions at Keycloak after a sign-in in a browser with no other app",
            await sc.provider_sessions("ben"))
    await lone.close()
    # The laptop's browser, kept for the thief. It is signed in at Keycloak
    # for another app too, as a work laptop's browser would be, so its
    # session at Keycloak outlives the sign-in to buzz-signin.
    laptop_browser = sc.session()
    other = await sc.other_app_login(laptop_browser, "ben")
    note(f"{p}: the laptop's browser signs in to another app at Keycloak", (200, 302),
         (other.get("other_app_form"), other.get("other_app_form_post")), other.get("other_app_back", ""))
    laptop, k1, a1, l1 = await member_in("ben", "ben-laptop", "ben-laptop", browser=laptop_browser)
    note(f"{p}: laptop connects with ben's key", True, bool(l1 and l1.admitted), l1.refusal if l1 else "")
    note(f"{p}: Keycloak signed the laptop in to buzz-signin without a form", "skipped",
         laptop.steps.get("provider_form"))
    observe(f"{p}: ben's sessions at Keycloak with the laptop signed in", await sc.provider_sessions("ben"))
    phone = await sc.sign_in("ben")
    st, j, _ = await sc.assertion(phone.session_token, k1)
    p1 = await rc.connect(sc.TARGET, k1, j.get("assertion"), who="ben-phone")
    note(f"{p}: phone, same key, connects", True, p1.admitted, p1.refusal)

    rcode, out = signin("users", "unlink", f"ben@{sc.DOMAIN}")
    note(f"{p}: users unlink", True, rcode == 0 and out.startswith("unlinked") and "1 relay commands queued" in out, out)
    await after_unlink()
    ok, secs = await closed_within([l1, p1], 30)
    note(f"{p}: both connections closed", True, ok, f"{secs} s after unlink; codes {l1.close_code}, {p1.close_code}")
    st, j = await sc.check_session(laptop.session_token)
    note(f"{p}: the laptop's session ended", 401, st, j.get("error", ""))
    st, j = await sc.check_session(phone.session_token)
    note(f"{p}: the phone's session ended", 401, st, j.get("error", ""))

    # Whoever holds the lost laptop does not know ben's password, but the
    # laptop's browser still holds a session at Keycloak, so Keycloak sends
    # it straight back without a form. A key linked from that sign-in would
    # be theirs. The server sends the browser back once for a new login
    # (prompt=login, max_age=0), and that needs the password.
    thief = await sc.sign_in("ben", browser=laptop_browser, knows_password=False)
    observe(f"{p}: sign-in on the lost laptop's browser after unlink", thief.steps)
    note(f"{p}: Keycloak still knows the lost laptop's browser (no form on the first trip)", "skipped",
         thief.steps.get("provider_form"))
    note(f"{p}: the server sends it back for a new login", ["max_age=0", "prompt=login"],
         thief.steps.get("second_trip"))
    tk = key("thief")
    if thief.session_token:
        st, j, _ = await sc.assertion(thief.session_token, tk)
        tst = (st, j.get("error"))
    else:
        tst = None
    note(f"{p}: the lost laptop's browser cannot link a key without the password", None, tst,
         str(thief.steps.get("error")))
    # ben, with the password, on the same browser: through the second trip.
    own = await sc.sign_in("ben", browser=laptop_browser)
    note(f"{p}: ben, with the password on that browser, signs in through the new login",
         ("skipped", ["max_age=0", "prompt=login"], 302, 200),
         (own.steps.get("provider_form"), own.steps.get("second_trip"), own.steps.get("second_form_post"),
          own.steps.get("exchange")))
    if own.session_token:
        await sc.logout(own.session_token)
    await laptop_browser.close()

    new = await sc.sign_in("ben")
    observe(f"{p}: ben signs in on a new device", {k: new.steps.get(k) for k in ("provider_form", "second_trip")})
    st, j, _ = await sc.assertion(new.session_token, k1)
    note(f"{p}: the old key can never be linked again", (403, "binding_mismatch"), (st, j.get("error")))
    k2 = key("ben-new")
    st, j, _ = await sc.assertion(new.session_token, k2)
    note(f"{p}: the next sign-in links a new key", 200, st, j.get("error", ""))
    ok, msg = await sc.owner_publish(9031, k1.pubkey)
    note(f"{p}: the admin removes the old key (9031)", True, ok, msg)
    ok, msg = await sc.owner_publish(9030, k2.pubkey)
    note(f"{p}: the admin adds the new key (9030)", True, ok, msg)
    n1 = await rc.connect(sc.TARGET, k2, j.get("assertion"), who="ben-new-laptop")
    note(f"{p}: the new device connects with the new key", True, n1.admitted, n1.refusal)
    thief = await rc.connect(sc.TARGET, k1, a1, who="lost-laptop")
    note(f"{p}: the lost laptop's unexpired assertion is refused", False, thief.admitted, thief.refusal)
    await rc.close(thief)
    return {"ben": new, "ben_conn": n1}


async def part_b():
    p = "B offboarding"
    await fresh_start(f"cy@{sc.DOMAIN}", "cy")
    await fresh_start(f"dee@{sc.DOMAIN}", "dee")
    cy, k3, a3, c1 = await member_in("cy", "cy", "cy-laptop")
    note(f"{p}: cy connected", True, bool(c1 and c1.admitted), c1.refusal if c1 else "")
    dee = await sc.sign_in("dee")
    k4 = key("dee")
    st, j, _ = await sc.assertion(dee.session_token, k4)
    a4 = j.get("assertion")
    await sc.owner_publish(9030, k4.pubkey)
    note(f"{p}: dee holds an assertion but is not connected", 200, st)

    t0 = time.time()
    rcode, out = signin("users", "block", f"cy@{sc.DOMAIN}")
    note(f"{p}: users block cy", True, rcode == 0 and out.startswith("blocked"), out)
    ok, msg = await sc.owner_publish(9031, k3.pubkey)
    note(f"{p}: the admin removes cy's key (9031)", True, ok, msg)
    rcode, out = signin("users", "block", f"dee@{sc.DOMAIN}")
    note(f"{p}: users block dee", True, rcode == 0 and out.startswith("blocked"), out)
    ok, msg = await sc.owner_publish(9031, k4.pubkey)
    note(f"{p}: the admin removes dee's key (9031)", True, ok, msg)
    ok, secs = await closed_within([c1], 30)
    note(f"{p}: cy's connection closed", True, ok, f"{round(time.time() - t0, 1)} s after block; code {c1.close_code}")

    st, j = await sc.check_session(cy.session_token)
    note(f"{p}: cy's session ended", 401, st, j.get("error", ""))
    again = await sc.sign_in("cy")
    note(f"{p}: cy cannot sign in again", "access_denied", again.steps.get("error"))
    late = await rc.connect(sc.TARGET, k3, a3, who="cy-again")
    note(f"{p}: cy's unexpired assertion is refused", False, late.admitted, late.refusal)
    await rc.close(late)
    late = await rc.connect(sc.TARGET, k4, a4, who="dee-later")
    note(f"{p}: dee, not connected at the time, is refused with her unexpired assertion", False, late.admitted,
         late.refusal)
    await rc.close(late)
    st, j, _ = await sc.assertion(dee.session_token, k4)
    note(f"{p}: dee gets no new assertion", 401, st, j.get("error", ""))
    signin("users", "unblock", f"cy@{sc.DOMAIN}")
    signin("users", "unblock", f"dee@{sc.DOMAIN}")


async def part_c(ctx):
    p = "C provider check"
    await fresh_start(f"ada@{sc.DOMAIN}", "ada")
    ada, k5, a5, c5 = await member_in("ada", "ada", "ada-laptop")
    note(f"{p}: ada connected", True, bool(c5 and c5.admitted), c5.refusal if c5 else "")
    note(f"{p}: the check after ada's sign-in accepts her token", "t", await mark_cleared(f"ada@{sc.DOMAIN}"))
    st = await sc.set_enabled("ada", False)
    note(f"{p}: ada disabled in Keycloak", 204, st)
    t0 = time.time()
    ended = None
    while time.time() - t0 < 200:
        st, j = await sc.check_session(ada.session_token)
        if st == 401:
            ended = round(time.time() - t0, 1)
            break
        await asyncio.sleep(2)
    note(f"{p}: the server's check ends ada's session", True, ended is not None,
         f"{ended} s after disabling (check interval while connected: 60 s)")
    ok, secs = await closed_within([c5], 30)
    note(f"{p}: ada's connection closed", True, ok, f"code {c5.close_code}")
    again = await sc.sign_in("ada")
    note(f"{p}: ada cannot sign in while disabled", True, again.session_token is None, str(again.steps.get("error")))
    st = await sc.set_enabled("ada", True)
    back = await sc.sign_in("ada")
    note(f"{p}: ada signs in once enabled again", 200, back.steps.get("exchange"))
    st, j, _ = await sc.assertion(back.session_token, k5)
    c6 = await rc.connect(sc.TARGET, k5, j.get("assertion"), who="ada-back")
    if RELEASE_030:
        # The cutoff field is not in 0.3.0 (block/buzz#9917, DESIGN.md section 11):
        # the whole key stays blocked until the command's `until`.
        note(f"{p}: relay 0.3.0 still refuses the same key with a fresh assertion (whole-key block)",
             False, c6.admitted, c6.refusal)
    else:
        note(f"{p}: same key, fresh assertion, connects", True, c6.admitted, c6.refusal)
    ctx["ada"], ctx["ada_conn"], ctx["ada_key"] = back, c6, k5


async def part_c_held():
    p, who, email = "C held refusal", "dee", f"dee@{sc.DOMAIN}"
    held = f"select refusal_held_until is not null from accounts where email = '{email}'"
    counter = f"select auth_counter from accounts where email = '{email}'"
    await fresh_start(email, who)
    dee, k, _, conn = await member_in(who, "dee-held", "dee-laptop")
    note(f"{p}: dee connected", True, bool(conn and conn.admitted), conn.refusal if conn else "")
    before = sql(counter)
    note(f"{p}: Keycloak ends dee's tokens; dee still belongs", (204, 204), await sc.end_tokens(who))
    note(f"{p}: the refusal seconds after the sign-in is held", "t", await until_sql(held, "t", 40))
    st, j, _ = await sc.assertion(dee.session_token, k)
    note(f"{p}: dee is served as before", (200, True, before), (st, conn.open, sql(counter)), str(j.get("error", "")))
    again = await sc.sign_in(who)
    note(f"{p}: dee's next sign-in brings a token and settles it", (200, "f"), (again.steps.get("exchange"), sql(held)))
    note(f"{p}: the check after it accepts that token", "t", await mark_cleared(email))
    st, _ = await sc.check_session(dee.session_token)
    note(f"{p}: dee was not signed out or disconnected", (200, True, before), (st, conn.open, sql(counter)))

    last = await sc.sign_in(who)
    note(f"{p}: dee is disabled in Keycloak right after a sign-in", 204, await sc.set_enabled(who, False))
    note(f"{p}: the refusal is held", "t", await until_sql(held, "t", 40))
    left = sql(f"select refusal_held_until - floor(extract(epoch from clock_timestamp()))::bigint from accounts where email = '{email}'")
    note(f"{p}: for no more than 11 minutes from the start of that sign-in", True, left.isdigit() and int(left) <= 660, f"{left} s left")
    sql(f"update accounts set refusal_held_until = floor(extract(epoch from clock_timestamp()))::bigint - 1 where email = '{email}'")
    ok, secs = await closed_within([conn], 40)
    note(f"{p}: past the deadline dee's connection is closed", True, ok, f"after {secs} s; code {conn.close_code}")
    st, j = await sc.check_session(last.session_token)
    note(f"{p}: and dee is signed out", 401, st, j.get("error", ""))
    await sc.set_enabled(who, True)


def jwks_kids():
    r = subprocess.run(["curl", "-s", "--cacert", str(HERE.parent / "pki/out/bsitest-test-ca.crt"),
                        "--resolve", "signin.test:9444:127.0.0.1", f"{sc.BASE}/.well-known/jwks.json"],
                       capture_output=True, text=True)
    try:
        return sorted(k["kid"] for k in json.loads(r.stdout)["keys"])
    except Exception:  # noqa: BLE001
        return r.stdout[:80]


async def part_d(ctx):
    p = "D restore and recover"
    before = jwks_kids()
    rcode, out = stack("exec", "signin-db", "pg_dump", "-U", "signin", "-Fc", "-f", "/tmp/signin-backup.dump", "signin")
    note(f"{p}: backup taken (pg_dump)", 0, rcode, out[-200:])
    late = await sc.sign_in("cy")
    observe(f"{p}: cy signs in after the backup (a session the restored data will not know)",
            late.steps.get("exchange"))

    rcode, out = stack("stop-signin")
    rcode, out = stack("exec", "signin-db", "sh", "-c",
                       "dropdb -U signin signin && createdb -U signin signin && "
                       "pg_restore -U signin -d signin /tmp/signin-backup.dump")
    note(f"{p}: database restored from the backup", 0, rcode, out[-200:])
    rcode, out = stack("start-signin")
    st, j, h = await sc.assertion(ctx["ada"].session_token, ctx["ada_key"], retry=False)
    note(f"{p}: the server refuses to serve on restored data", (503, "issuance_unavailable"), (st, j.get("error")))
    rcode, out = stack("signin", "status")
    note(f"{p}: status names the difference", True, "DIFFERS" in out, [ln for ln in out.splitlines() if "database" in ln])

    rcode, out = signin("recover")
    note(f"{p}: recover", True, rcode == 0 and out.startswith("recover:"), out)
    t0 = time.time()
    serving = None
    while time.time() - t0 < 60:
        st, j = await sc.check_session(ctx["ada"].session_token)
        if st != 503:
            serving = round(time.time() - t0, 1)
            break
        await asyncio.sleep(1)
    observe(f"{p}: seconds until the server served again", serving)
    st, j = await sc.check_session(ctx["ada"].session_token)
    note(f"{p}: ada's session (in the backup) ended", 401, st, j.get("error", ""))
    st, j = await sc.check_session(ctx["ben"].session_token)
    note(f"{p}: ben's session (in the backup) ended", 401, st, j.get("error", ""))
    st, j = await sc.check_session(late.session_token)
    note(f"{p}: cy's session (after the backup) is unknown", 401, st, j.get("error", ""))
    after = jwks_kids()
    note(f"{p}: signing keys replaced", True, isinstance(after, list) and not set(after) & set(before),
         f"before {before}, after {after}")
    ok, secs = await closed_within([ctx["ada_conn"], ctx["ben_conn"]], 120)
    note(f"{p}: the relay drops the people the restored data knows", True, ok,
         f"{secs} s after recover (commands wait for the new key's publication)")
    rcode, out = stack("relay")
    note(f"{p}: relay restarted once the new keys are published", 0, rcode, out[-120:])
    back = await sc.sign_in("ada")
    st, j, _ = await sc.assertion(back.session_token, ctx["ada_key"])
    note(f"{p}: ada signs in again and gets an assertion", 200, st, j.get("error", ""))
    c = await rc.connect(sc.TARGET, ctx["ada_key"], j.get("assertion"), who="ada-after-recover")
    note(f"{p}: ada connects again", True, c.admitted, c.refusal)
    if c.admitted:
        # The next resend reaches the restarted relay within a minute
        # (next_attempt_at = last send + 60 s, src/delivery.rs).
        gone, secs = await closed_within([c], 90)
        if RELEASE_030:
            note(f"{p}: relay 0.3.0 forgot the blocks at the restart; the resent command closes ada's "
                 "connection again", True, gone, f"{secs} s after she connected; code {c.close_code}")
            st, j, _ = await sc.assertion(back.session_token, ctx["ada_key"])
            c2 = await rc.connect(sc.TARGET, ctx["ada_key"], j.get("assertion"), who="ada-after-resend")
            note(f"{p}: relay 0.3.0 then refuses ada's key with a fresh assertion, until the block's `until`",
                 False, c2.admitted, c2.refusal)
            await rc.close(c2)
        else:
            note(f"{p}: ada stays connected through the next resend (her assertion is newer than the cutoff)",
                 False, gone, f"watched {secs} s")
    await rc.close(c)


async def main():
    global RELEASE_030
    ctx = {}
    image = relay_image()
    RELEASE_030 = image.endswith(":0.3.0")
    observe("relay image", image)
    await wait_for_signing_key()
    for cmd in (("status",), ("users", "list"), ("keys", "list")):
        rcode, out = stack("signin", *cmd)
        observe("operator: " + " ".join(cmd), out.splitlines()[-6:])
    ctx.update(await part_a())
    if sys.argv[1:] != ["a"]:
        await part_b()
        await part_c(ctx)
        await part_c_held()
        await part_d(ctx)
    for c in ("ben_conn", "ada_conn"):
        if c in ctx:
            await rc.close(ctx[c])
    out = HERE / "logs" / f"removal-{RUN}.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps({"started": RUN, "counts": COUNTS, "steps": RECORD}, indent=1, default=str))
    print(f"\n{COUNTS['PASS']} PASS, {COUNTS['FAIL']} FAIL. Record: {out}")


if __name__ == "__main__":
    asyncio.run(main())
    sys.exit(1 if COUNTS['FAIL'] else 0)
