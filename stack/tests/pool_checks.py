#!/usr/bin/env python3
"""The server's own load (DESIGN.md sections 10 and 14) on the test stack.

A. A request that cannot get a database connection within a few seconds is
   answered 503 with Retry-After; the login start sends the browser back to
   the app with temporarily_unavailable; sign-out still answers 204. The
   database is paused while 30 session checks ask for a connection; the
   pool tests a connection before it hands it out, so none is handed out.
B. No more than 8 provider checks run at once, and a check waits for its
   turn before it claims the lease: with Keycloak paused and 12 checks due,
   8 leases are taken and 4 accounts wait without one. Before the pause no
   check is due and no lease is held, so no round is caught in flight: a
   round waits for every check it started (src/checker.rs, round), and one
   check caught by the pause would hold back the round that takes the 12.
C. The timer gives each account its own place inside the interval: after
   those 12 checks ran together, each account's next check comes at its
   own place (`users show` prints it), not all together.
D. A check that a request starts runs to its end as a task of its own: the
   request answers after 8 seconds and the check, still waiting on the
   paused provider, completes once the provider answers.
E. The write that stores a new refresh token keeps trying until the lease
   ends: the database is stopped between the provider's answer and that
   write, then started again, and the new token is stored.

Containers are paused and stopped only in this stack (bsitest); every one
is running again when the script ends. Run with the stack up:

    $PY -B pool_checks.py
"""
import asyncio
import json
import re
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import signin_client as sc  # noqa: E402
from removal_checks import note, observe, stack, key, wait_for_signing_key, RECORD, COUNTS, RUN  # noqa: E402

DB = "bsitest-signin-db-1"
KC = "bsitest-keycloak-1"
SRV = "bsitest-signin-1"
CONNECTED, IDLE = 60, 120  # stack/signin.toml


def docker(*args, timeout=120):
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout).returncode


def sql(q):
    r = subprocess.run(["docker", "exec", DB, "psql", "-U", "signin", "-d", "signin", "-tAc", q],
                       capture_output=True, text=True, timeout=60)
    return r.stdout.strip() if r.returncode == 0 else f"error: {r.stderr.strip()[-200:]}"


def db_now():
    return int(sql("select floor(extract(epoch from clock_timestamp()))::bigint"))


def cli(*args):
    return stack("exec", "signin", "/target/release/buzz-signin", *args)


def emails(people):
    return ", ".join(f"'{p}@{sc.DOMAIN}'" for p in people)


def place_from_id(account_id, every):
    return int(account_id.replace("-", "")[-8:], 16) % every


def shown(person):
    """`users show`: the account id and its two places."""
    rcode, out = cli("users", "show", f"{person}@{sc.DOMAIN}")
    m = re.search(r"place (\d+)/(\d+) (\d+)/(\d+)", out)
    return out.split()[0] if rcode == 0 else None, (tuple(int(x) for x in m.groups()) if m else None)


async def signed_in(person, label=None):
    """Signs `person` in; with `label`, links a key with an assertion too.
    Returns the session token."""
    await sc.ensure_person(person)
    login = await sc.sign_in(person)
    if label:
        st, j, _ = await sc.assertion(login.session_token, key(label))
        if st != 200:
            note(f"{person}: an assertion links a key", 200, st, str(j)[:100])
    return login.session_token


async def timed_get(s, url, token):
    t0 = time.monotonic()
    try:
        async with s.get(url, headers={"Authorization": f"Bearer {token}"}) as r:
            await r.read()
            return r.status, r.headers.get("retry-after"), round(time.monotonic() - t0, 1)
    except Exception as e:  # noqa: BLE001
        return f"error {type(e).__name__}", None, round(time.monotonic() - t0, 1)


async def part_a():
    token = await signed_in("poolwait")
    paused = docker("pause", DB) == 0
    note("A: the database is paused", True, paused)
    try:
        async with sc.session() as s:
            checks = [asyncio.create_task(timed_get(s, f"{sc.BASE}/v1/session", token)) for _ in range(30)]
            await asyncio.sleep(0.5)
            t0 = time.monotonic()
            start = asyncio.create_task(sc.start_only(sc.LOOPBACK))
            # In a session token's form: any other never reaches the database.
            out = asyncio.create_task(sc.logout("bsi_s_not-a-session"))
            st, loc, _ = await start
            t_start = round(time.monotonic() - t0, 1)
            signed_out = await out
            t_out = round(time.monotonic() - t0, 1)
            await asyncio.sleep(max(0, 9 - (time.monotonic() - t0)))
            docker("unpause", DB)
            results = await asyncio.gather(*checks)
    finally:
        docker("unpause", DB)
    refused = [r for r in results if r[0] == 503]
    observe("A: the 30 session checks (status, Retry-After, seconds)", sorted(set(results), key=str))
    note("A: checks that found no connection were answered 503", True, len(refused) > 0, f"{len(refused)} of 30")
    note("A: each such 503 has Retry-After and came after the pool's wait", True,
         bool(refused) and all(r[1] and int(r[1]) >= 1 and r[2] >= 4.5 for r in refused))
    note("A: no check waited longer than the pool's few seconds", True,
         all(isinstance(r[2], float) and r[2] <= 6.5 for r in results), f"longest {max(r[2] for r in results)} s")
    q = parse_qs(urlsplit(loc).query)
    observe("A: the login start", {"status": st, "to": loc.split("?")[0], "error": q.get("error"), "seconds": t_start})
    note("A: the login start sent the browser back to the app with temporarily_unavailable", (True, ["temporarily_unavailable"]),
         (loc.startswith(sc.LOOPBACK), q.get("error")))
    note("A: sign-out answered 204", 204, signed_out, f"after {t_out} s")
    st, _ = await sc.check_session(token)
    note("A: the session check answers again", 200, st)


async def part_b_c():
    people = [f"poolcheck{i}" for i in range(12)]
    for i, p in enumerate(people):
        await signed_in(p, f"poolcheck{i}")
    ids = {p: shown(p)[0] for p in people}
    places = {p: shown(p)[1] for p in people[:1]}
    observe("B: users show places for one account (connected, idle)", places)
    pid = ids[people[0]]
    note("B: users show gives the place the id gives", (place_from_id(pid, CONNECTED), CONNECTED, place_from_id(pid, IDLE), IDLE),
         places[people[0]])
    note("B: the timer's SQL reads the id's last eight hex digits as unsigned", "4294967295",
         sql("select ('x' || 'ffffffff')::bit(32)::bigint"))
    not_due = ("update accounts set last_check_at = floor(extract(epoch from clock_timestamp()))::bigint, "
               "signin_mark = null, signin_mark_at = null, signin_hold_until = null "
               "where status = 'active' and refresh_sealed is not null")
    sql(not_due)
    t_quiet, quiet_after = time.monotonic(), None
    for _ in range(240):
        held = int(sql("select count(*) from accounts "
                       "where lease_until > floor(extract(epoch from clock_timestamp()))::bigint") or 0)
        if held == 0:
            quiet_after = round(time.monotonic() - t_quiet, 1)
            break
        await asyncio.sleep(0.25)
    note("B: before the pause no check is due and no lease is held", True, quiet_after is not None,
         f"after {quiet_after} s" if quiet_after is not None else
         f"a lease held at each of 240 looks, {round(time.monotonic() - t_quiet)} s")
    sql(not_due)
    note("B: Keycloak is paused", 0, docker("pause", KC))
    try:
        sql(f"update accounts set last_check_at = floor(extract(epoch from clock_timestamp()))::bigint - 1000, "
            f"unavailable_at = null where email in ({emails(people)})")
        most, least_waiting = 0, 12
        for _ in range(32):
            n = int(sql(f"select count(*) from accounts where email in ({emails(people)}) "
                        "and lease_until > floor(extract(epoch from clock_timestamp()))::bigint") or 0)
            most = max(most, n)
            await asyncio.sleep(0.25)
        observe("B: most leases held at once while the provider did not answer", most)
        note("B: 8 checks ran at once and the other 4 waited for a turn without a lease", 8, most)
        t_unpause = db_now()
    finally:
        docker("unpause", KC)
    done = {}
    for _ in range(40):
        rows = sql(f"select email, last_check_at from accounts where email in ({emails(people)})").splitlines()
        done = {r.split("|")[0]: int(r.split("|")[1]) for r in rows if r.split("|")[1] and int(r.split("|")[1]) >= t_unpause}
        if len(done) == 12:
            break
        await asyncio.sleep(1)
    note("B: all 12 checks completed once the provider answered", 12, len(done))

    # C. Each account's next check, at its own place.
    first = {p: done.get(f"{p}@{sc.DOMAIN}") for p in people}
    nxt = {}
    for _ in range(80):
        rows = sql(f"select email, last_check_at from accounts where email in ({emails(people)})").splitlines()
        for r in rows:
            email, t = r.split("|")
            p = email.split("@")[0]
            if first.get(p) and t and int(t) > first[p] and p not in nxt:
                nxt[p] = int(t)
        if len(nxt) == 12:
            break
        await asyncio.sleep(1)
    offsets = {p: (nxt[p] - place_from_id(ids[p], CONNECTED)) % CONNECTED for p in nxt}
    observe("C: seconds after its own place at which each account was checked next", offsets)
    observe("C: next checks, seconds after the first of them", sorted(t - min(nxt.values()) for t in nxt.values()))
    note("C: every account was checked again within one interval", 12, len(nxt))
    note("C: each next check came within 6 s after the account's own place", True,
         len(offsets) == 12 and all(o <= 6 for o in offsets.values()))
    note("C: the next checks were spread over the interval, not together", True,
         len(nxt) == 12 and max(nxt.values()) - min(nxt.values()) >= 20,
         f"{max(nxt.values()) - min(nxt.values())} s apart" if nxt else "")


async def part_d():
    person = "poolrequest"
    token = await signed_in(person)
    pid, places = shown(person)
    place = places[2]
    # The account is idle (no assertion yet): the timer checks it at its
    # place in the 120 s interval. Wait until that place is 62 to 80 s
    # past, so its check is stale for a request (over 60 s) and the timer
    # does not come to it for another 40 s or more.
    for _ in range(130):
        since = (db_now() - place) % IDLE
        if 62 <= since <= 80:
            break
        await asyncio.sleep(1)
    count = sql(f"select token_count from accounts where id = '{pid}'")
    note("D: Keycloak is paused", 0, docker("pause", KC))
    try:
        sql(f"update accounts set last_check_at = floor(extract(epoch from clock_timestamp()))::bigint "
            f"- ((floor(extract(epoch from clock_timestamp()))::bigint - {place}) % {IDLE}), unavailable_at = null "
            f"where id = '{pid}'")
        t0 = time.monotonic()
        st, j, _ = await sc.assertion(token, key("poolrequest"), retry=False)
        waited = round(time.monotonic() - t0, 1)
        note("D: the request was served after its few seconds' wait, under the hour's rule", 200, st, f"after {waited} s")
        lease = sql(f"select lease_until > floor(extract(epoch from clock_timestamp()))::bigint from accounts where id = '{pid}'")
        note("D: the check it started still holds the lease after the request ended", "t", lease)
        await asyncio.sleep(2)
        t_unpause = db_now()
    finally:
        docker("unpause", KC)
    row = ""
    for _ in range(10):
        await asyncio.sleep(1)
        row = sql(f"select last_check_at >= {t_unpause}, lease_until is null, token_count from accounts where id = '{pid}'")
        if row.startswith("t|t"):
            break
    observe("D: the account after the provider answered (checked, lease released, token count)", (row, f"count before {count}"))
    note("D: the check ran to its end once the provider answered, well inside its lease", True, row.startswith("t|t"))


async def part_e():
    person = "poolwrite"
    await signed_in(person)
    pid, _ = shown(person)
    count = int(sql(f"select token_count from accounts where id = '{pid}'"))
    since = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 2))
    note("E: Keycloak is paused", 0, docker("pause", KC))
    stopped = False
    try:
        sql(f"update accounts set last_check_at = floor(extract(epoch from clock_timestamp()))::bigint - 1000, "
            f"unavailable_at = null where id = '{pid}'")
        leased = ""
        for _ in range(24):
            leased = sql(f"select lease_until > floor(extract(epoch from clock_timestamp()))::bigint from accounts where id = '{pid}'")
            if leased == "t":
                break
            await asyncio.sleep(0.25)
        note("E: the timer's check took the lease and is waiting on the provider", "t", leased)
        stopped = docker("stop", "-t", "5", DB) == 0
        note("E: the database is stopped", True, stopped)
    finally:
        docker("unpause", KC)
    await asyncio.sleep(8)
    note("E: the database is started again", 0, docker("start", DB))
    stopped = False
    for _ in range(30):
        if subprocess.run(["docker", "exec", DB, "pg_isready", "-U", "signin"], capture_output=True).returncode == 0:
            break
        await asyncio.sleep(1)
    row = ""
    for _ in range(40):
        row = sql(f"select token_count, last_check_at > floor(extract(epoch from clock_timestamp()))::bigint - 60 "
                  f"from accounts where id = '{pid}'")
        if row == f"{count + 1}|t":
            break
        await asyncio.sleep(1)
    observe("E: token count and a recent check", (row, f"count before {count}"))
    note("E: the new refresh token was stored and the check completed", f"{count + 1}|t", row)
    logs = subprocess.run(["docker", "logs", "--since", since, SRV], capture_output=True, text=True).stderr
    logs = re.sub(r"\x1b\[[0-9;]*m", "", logs)
    tries = [l for l in logs.splitlines() if "trying again inside the lease" in l and pid in l]
    observe("E: the server's retries", len(tries))
    note("E: the write was tried again while the database was down", True, len(tries) >= 1)
    note("E: no token was lost at the lease's end", False, "could not be stored before the lease ended" in logs)


async def main():
    await wait_for_signing_key()
    try:
        await part_a()
        await part_b_c()
        await part_d()
        await part_e()
    finally:
        docker("unpause", DB)
        docker("unpause", KC)
        docker("start", DB)


if __name__ == "__main__":
    asyncio.run(main())
    out = HERE / "logs" / f"pool-{RUN}.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps({"started": RUN, "counts": COUNTS, "steps": RECORD}, indent=1, default=str))
    print(f"\n{COUNTS['PASS']} PASS, {COUNTS['FAIL']} FAIL. Record: {out}")
    sys.exit(1 if COUNTS["FAIL"] else 0)
