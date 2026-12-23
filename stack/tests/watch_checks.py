#!/usr/bin/env python3
"""`watch_signed_out` and the relays' information documents (DESIGN.md
sections 10, 11 and 13) on the test stack.

The stack's relay has scheduled messages switched off, so the server reads a
real document without a `send_later` object. A relay that offers them is
then entered in the database, as the reader records one (1,200 seconds
ahead, 60 late), and the server must act on it:

A. The reader: `status` shows the document read and the relay's clock.
B. With the setting off, `status` warns.
C. Off: a signed-out person's token goes once the last assertion expired.
D. On: a signed-out person's token is kept for the watch, a provider check
   still runs, and a removal at the provider then reaches the relay as a
   disconnect command, which is what stops a scheduled message (NIP-FI).
E. On: a token whose watch has passed goes.

Times are moved in the account rows in place of waiting: the last assertion's
expiry, and the last check, which housekeeping requires to be 15 minutes old.
`unavailable_at` set ahead keeps the provider check away while housekeeping
looks. Run with the stack up:

    $PY -B watch_checks.py
"""
import asyncio
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import signin_client as sc  # noqa: E402
from removal_checks import note, observe, stack, key, wait_for_signing_key, RECORD, COUNTS, RUN, STACK  # noqa: E402

RELAY = "wss://relay.test:9444"


def cli(*args):
    return stack("exec", "signin", "/target/release/buzz-signin", *args)


def sql(q):
    r = subprocess.run(["docker", "exec", "bsitest-signin-db-1", "psql", "-U", "signin", "-d", "signin", "-tAc", q],
                       capture_output=True, text=True, timeout=60)
    return r.stdout.strip() if r.returncode == 0 else f"error: {r.stderr.strip()[-200:]}"


def recreate(watch):
    env = dict(os.environ, PULL_POLICY="never")
    env.pop("BSI_WATCH_SIGNED_OUT", None)
    if watch:
        env["BSI_WATCH_SIGNED_OUT"] = "true"
    r = subprocess.run([str(STACK), "recreate-signin"], env=env, capture_output=True, text=True, timeout=300)
    return r.returncode


def status_lines():
    rcode, out = cli("status")
    return [l for l in out.splitlines() if l.startswith(("relay ", "watch_signed_out", "warning: a relay"))]


async def wait_status(pattern, seconds=90):
    lines = []
    for _ in range(seconds // 3):
        lines = status_lines()
        if any(re.search(pattern, l) for l in lines):
            return lines, True
        await asyncio.sleep(3)
    return lines, False


async def signed_out(person, label):
    """Signs `person` in, links a key with an assertion, and signs out
    everywhere. Returns the key."""
    await sc.ensure_person(person)
    login = await sc.sign_in(person)
    k = key(label)
    st, j, _ = await sc.assertion(login.session_token, k)
    note(f"{person}: an assertion links a key", 200, st, "" if st == 200 else str(j)[:100])
    note(f"{person}: signed out", 204, await sc.logout(login.session_token))
    return k


def age_account(person, exp_ago, check_away):
    """The last assertion expired `exp_ago` seconds ago, the last check is 16
    minutes old and settled the last sign-in, and, with `check_away`, the
    provider check stays away for three minutes."""
    away = "floor(extract(epoch from now()))::bigint + 120" if check_away else "null"
    return sql(f"update accounts set latest_exp = floor(extract(epoch from now()))::bigint - {exp_ago}, "
               f"last_check_at = floor(extract(epoch from now()))::bigint - 960, unavailable_at = {away}, "
               "signin_mark = null, signin_mark_at = null, signin_hold_until = null "
               f"where email = '{person}@{sc.DOMAIN}'")


def has_token(person):
    return sql(f"select refresh_sealed is not null from accounts where email = '{person}@{sc.DOMAIN}'")


async def token_after(person, seconds=75):
    """Waits through one housekeeping round (every 60 s) and says whether the
    token is still there."""
    await asyncio.sleep(seconds)
    return has_token(person)


async def main():
    await wait_for_signing_key()
    # A. The reader.
    lines, ok = await wait_status(rf"^relay {re.escape(RELAY)}: information document read")
    observe("status, relay lines", lines)
    note("the server read the relay's information document", True, ok)
    note("it has no scheduled messages", True, any(l.endswith("no scheduled messages") for l in lines))
    m = next((re.search(r"relay clock ([+-]\d+) s", l) for l in lines if "relay clock" in l), None)
    note("the relay's clock is within 5 s of the database's", True, bool(m) and abs(int(m.group(1))) <= 5,
         m.group(0) if m else "")
    note("no warning while no relay offers scheduled messages", False, any(l.startswith("warning: a relay") for l in lines))

    # B. A relay that offers them, as the reader records one, with the setting off.
    observe("entered", sql("update relay_documents set send_later_seen_at = floor(extract(epoch from now()))::bigint, "
                           f"max_not_before_delta = 1200, release_window = 60 where relay = '{RELAY}'"))
    lines = status_lines()
    observe("status, relay lines", lines)
    note("status counts the relay as offering scheduled messages", True, any("scheduled messages offered" in l for l in lines))
    note("status warns that watch_signed_out is off", True, any(l.startswith("warning: a relay offers scheduled messages") for l in lines))

    # C. Off: the token goes once the last assertion has expired.
    await signed_out("watchoff", "watchoff")
    observe("aged", age_account("watchoff", 10, True))
    note("off: the signed-out person's token is deleted", "f", await token_after("watchoff"))

    # D. On.
    note("the server restarts with watch_signed_out on", 0, recreate(True))
    lines, ok = await wait_status(r"^watch_signed_out: on; a token is kept and checked 1260 s")
    observe("status, relay lines", lines)
    note("status: on, keeping a token 1,260 s after the last assertion", True, ok)
    note("no warning with the setting on", False, any(l.startswith("warning: a relay") for l in lines))
    k = await signed_out("watched", "watched")
    observe("aged", age_account("watched", 10, True))
    note("on: the signed-out person's token is kept through the watch", "t", await token_after("watched"))
    # A check the provider accepts first, as after any sign-in (section 10's hold).
    observe("due", age_account("watched", 10, False))
    t0 = int(sql("select floor(extract(epoch from now()))::bigint"))
    checked = None
    for _ in range(30):
        checked = sql(f"select last_check_at >= {t0} from accounts where email = 'watched@{sc.DOMAIN}'")
        if checked == "t":
            break
        await asyncio.sleep(2)
    note("on: the provider check runs for the signed-out person", "t", checked)
    note("the person is removed at the provider", 204, await sc.set_enabled("watched", False))
    try:
        observe("due", age_account("watched", 10, False))
        sent = None
        for _ in range(45):
            sent = sql(f"select count(*) from relay_commands where target_pubkey = '{k.pubkey}' and delivered_at is not null")
            if sent not in ("", "0"):
                break
            await asyncio.sleep(2)
        note("on: the removal reaches the relay as a delivered disconnect command", True, sent not in ("", "0", None), sent)
        observe("the account after the removal",
                sql(f"select auth_counter, refresh_sealed is not null from accounts where email = 'watched@{sc.DOMAIN}'"))
    finally:
        await sc.set_enabled("watched", True)

    # E. On: a token whose watch has passed goes.
    await signed_out("watchend", "watchend")
    observe("aged", age_account("watchend", 1300, True))
    note("on: a token whose watch has passed is deleted", "f", await token_after("watchend"))

    # The stack as it was: the setting off, no relay offering.
    sql(f"update relay_documents set send_later_seen_at = null, max_not_before_delta = null, release_window = null where relay = '{RELAY}'")
    note("the server restarts with the stack's own setting", 0, recreate(False))


if __name__ == "__main__":
    asyncio.run(main())
    out = HERE / "logs" / f"watch-{RUN}.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps({"started": RUN, "counts": COUNTS, "steps": RECORD}, indent=1, default=str))
    print(f"\n{COUNTS['PASS']} PASS, {COUNTS['FAIL']} FAIL. Record: {out}")
    sys.exit(1 if COUNTS["FAIL"] else 0)
