#!/usr/bin/env python3
"""Load test of buzz-signin on the test stack: login starts, whole sign-ins
and assertions. Run with the stack up (../stack.sh up).

    $PY -B load.py starts [--seconds 30] [--concurrency 64]
    $PY -B load.py signins [--count 100] [--concurrency 8]
    $PY -B load.py assertions [--people 20] [--count 2000] [--concurrency 32]
    $PY -B load.py all
    $PY -B load.py all --expect-limits --poll-every 1 --pause-between 65

With --expect-limits the run also checks that the rate limits (DESIGN.md section 14)
held back part of the flood (a login start goes back to the app with
`temporarily_unavailable`, an assertion gets 429 with Retry-After) while
the key set and /readyz stayed 200, and that every person still got at least seven
assertions, the room the design leaves for the end of a session. The key set
is then polled every --poll-every seconds, like a relay rather than a flood,
since the key set has its own allowance per client address. --pause-between
waits between parts so the next part starts with full allowances.

starts: a flood of login starts beside a relay's key set fetch. Workers send
login starts as fast as the server answers for the given time, while one
poller fetches the key set every 100 ms and /readyz every second, first for
10 s with no flood as a baseline. Passes when every key set fetch during the
flood answered 200 and every start answered 303 to the provider, 303 back to the app with `temporarily_unavailable` (a start
over its limit whose return address the server accepts, DESIGN.md section 14),
or 503 or 429 with Retry-After; anything else, or a dropped connection,
fails.

signins: whole sign-ins through Keycloak's login form and the code exchange,
for test people load-0, load-1, ... (made in Keycloak when missing). Passes
when every one ends with a session.

assertions: that many people sign in and link a key each, then workers ask
for assertions round-robin, each with a new NIP-98 proof. Passes when every
answer is 200, or 503 or 429 with Retry-After.

Each part records rates, latency percentiles, the status counts and
`docker stats` for the stack's containers before and after, to
logs/load-<part>-<UTC>.json. The numbers depend on the machine; the record
gives its size.
"""
import argparse
import asyncio
import hashlib
import json
import os
import platform
import secrets
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlencode

import aiohttp

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import signin_client as sc  # noqa: E402
from people import make  # noqa: E402
import relay as rc  # noqa: E402

COUNTS = {"PASS": 0, "FAIL": 0}


def note(name, expect, got, detail=""):
    verdict = "PASS" if expect == got else "FAIL"
    COUNTS[verdict] += 1
    print(f"{verdict}  {name}: expected {expect!r}, got {got!r} {detail}"[:400], flush=True)
    return {"check": name, "expected": expect, "got": got, "detail": detail, "verdict": verdict}


def pct(xs, p):
    if not xs:
        return None
    xs = sorted(xs)
    return round(xs[min(len(xs) - 1, int(round(p / 100 * (len(xs) - 1))))], 1)


def summary(ms):
    return {"n": len(ms), "p50": pct(ms, 50), "p95": pct(ms, 95), "p99": pct(ms, 99),
            "max": round(max(ms), 1) if ms else None}


def docker_stats():
    r = subprocess.run(["docker", "stats", "--no-stream", "--format",
                        "{{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}"], capture_output=True, text=True, timeout=60)
    return [ln.split("\t") for ln in r.stdout.splitlines() if ln.startswith("bsitest-")]


def machine():
    out = {"system": platform.system(), "python": platform.python_version(), "cpus": os.cpu_count()}
    r = subprocess.run(["docker", "info", "--format", "{{.NCPU}} {{.MemTotal}}"], capture_output=True, text=True)
    if r.returncode == 0 and r.stdout.strip():
        n, mem = r.stdout.split()
        out["docker_cpus"], out["docker_mem_gib"] = int(n), round(int(mem) / 2**30, 1)
    return out


async def stats_midway(delay):
    """A `docker stats` snapshot taken while a part is under way."""
    await asyncio.sleep(delay)
    return await asyncio.to_thread(docker_stats)


def load_context():
    """The machine's load average, since other work on it skews the numbers."""
    return {"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "loadavg_1_5_15": [round(x, 2) for x in os.getloadavg()]}


SIGNIN_CMD = [str(HERE.parent / "stack.sh"), "signin"]


def connector(limit):
    return aiohttp.TCPConnector(resolver=rc.TestNames(), ssl=rc.test_ssl(), limit=limit)


def start_url():
    challenge = sc.b64u(hashlib.sha256(secrets.token_bytes(32)).digest())
    return f"{sc.BASE}/v1/login/start?" + urlencode({
        "return_to": sc.LOOPBACK, "handoff_challenge": challenge, "handoff_challenge_method": "S256",
        "state": secrets.token_hex(8)})


POLL_EVERY = 0.1
EXPECT_LIMITS = False


async def poll(s, stop, out, every=None):
    """The relay's view: the key set every `every` seconds, /readyz every second."""
    every = POLL_EVERY if every is None else every
    last_ready = 0.0
    while not stop.is_set():
        t0 = time.perf_counter()
        try:
            async with s.get(f"{sc.BASE}/.well-known/jwks.json") as r:
                await r.read()
                out["jwks"].append((r.status, (time.perf_counter() - t0) * 1000))
        except Exception as e:  # noqa: BLE001
            out["jwks"].append((f"error {type(e).__name__}", (time.perf_counter() - t0) * 1000))
        if time.time() - last_ready >= 1:
            last_ready = time.time()
            t1 = time.perf_counter()
            try:
                async with s.get(f"{sc.BASE}/readyz") as r:
                    await r.read()
                    out["readyz"].append((r.status, (time.perf_counter() - t1) * 1000))
            except Exception as e:  # noqa: BLE001
                out["readyz"].append((f"error {type(e).__name__}", (time.perf_counter() - t1) * 1000))
        await asyncio.sleep(max(0.0, every - (time.perf_counter() - t0)))


def by_status(rows):
    c = {}
    for st, _ in rows:
        c[str(st)] = c.get(str(st), 0) + 1
    return c


async def part_starts(seconds, concurrency):
    rec = {"part": "starts", "seconds": seconds, "concurrency": concurrency, "poll_every": POLL_EVERY,
           "expect_limits": EXPECT_LIMITS, "checks": []}
    retry_after = []
    jar = aiohttp.DummyCookieJar()
    async with aiohttp.ClientSession(connector=connector(4), cookie_jar=jar) as ps:
        stop = asyncio.Event()
        base = {"jwks": [], "readyz": []}
        poller = asyncio.create_task(poll(ps, stop, base))
        await asyncio.sleep(10)
        stop.set()
        await poller
        rec["baseline"] = {"jwks": summary([ms for st, ms in base["jwks"] if st == 200]),
                           "jwks_status": by_status(base["jwks"]), "readyz_status": by_status(base["readyz"])}
        print("baseline key set:", rec["baseline"], flush=True)

        rec["stats_before"] = docker_stats()
        starts = []
        stop = asyncio.Event()
        during = {"jwks": [], "readyz": []}
        poller = asyncio.create_task(poll(ps, stop, during))
        async with aiohttp.ClientSession(connector=connector(concurrency), cookie_jar=jar) as fs:
            end = time.time() + seconds

            async def worker():
                while time.time() < end:
                    t0 = time.perf_counter()
                    try:
                        async with fs.get(start_url(), allow_redirects=False) as r:
                            await r.read()
                            loc = r.headers.get("location", "")
                            retry = r.headers.get("retry-after")
                            if r.status == 303 and loc.startswith(f"{sc.KEYCLOAK}/"):
                                kind = "303 to the provider"
                            elif r.status == 303 and loc.startswith(sc.LOOPBACK):
                                err = loc.split("error=")[1].split("&")[0] if "error=" in loc else "?"
                                kind = f"303 back to the app ({err})"
                            elif r.status in (429, 503) and retry:
                                kind = f"{r.status} with Retry-After"
                                if r.status == 429:
                                    retry_after.append(int(retry))
                            else:
                                kind = f"{r.status} other"
                    except Exception as e:  # noqa: BLE001
                        kind = f"error {type(e).__name__}"
                    starts.append((kind, (time.perf_counter() - t0) * 1000))

            t_start = time.perf_counter()
            await asyncio.gather(*(worker() for _ in range(concurrency)))
            elapsed = time.perf_counter() - t_start
        rec["stats_after"] = docker_stats()
        await asyncio.sleep(2)
        stop.set()
        await poller

    kinds = by_status(starts)
    rec["starts"] = {"total": len(starts), "per_second": round(len(starts) / elapsed, 1), "by_answer": kinds,
                     "latency_ms": summary([ms for _, ms in starts]),
                     "retry_after_429_seconds": {"min": min(retry_after), "max": max(retry_after)} if retry_after else None}
    rec["during"] = {"jwks": summary([ms for st, ms in during["jwks"] if st == 200]),
                     "jwks_status": by_status(during["jwks"]), "readyz_status": by_status(during["readyz"]),
                     "readyz": summary([ms for st, ms in during["readyz"] if st == 200])}
    print("starts:", rec["starts"], flush=True)
    print("key set during the flood:", rec["during"], flush=True)
    ok = {"303 to the provider", "303 back to the app (temporarily_unavailable)", "429 with Retry-After", "503 with Retry-After"}
    rec["checks"].append(note("every start answered 303 to the provider, 303 back to the app with "
                              "temporarily_unavailable, or 429 or 503 with Retry-After",
                              True, set(kinds) <= ok, str(kinds)))
    rec["checks"].append(note("every key set fetch during the flood answered 200", True,
                              set(rec["during"]["jwks_status"]) == {"200"}, str(rec["during"]["jwks_status"])))
    if EXPECT_LIMITS:
        # The starts name a loopback return address, which the server accepts
        # without database work, so a start over its limit goes back to the
        # app (DESIGN.md section 14).
        rec["checks"].append(note("the start limit sent part of the flood back to the app with "
                                  "temporarily_unavailable", True,
                                  kinds.get("303 back to the app (temporarily_unavailable)", 0) > 0, str(kinds)))
        rec["checks"].append(note("every /readyz during the flood answered 200", True,
                                  set(rec["during"]["readyz_status"]) == {"200"}, str(rec["during"]["readyz_status"])))
    return rec


async def people(n):
    names = [f"load-{i}" for i in range(n)]
    made = 0
    for u in names:
        st, found = await sc.keycloak_admin("GET", f"/users?username={u}&exact=true")
        if not (st == 200 and found):
            await sc.make_person(u)
            made += 1
    return names, made


async def part_signins(count, concurrency):
    rec = {"part": "signins", "count": count, "concurrency": concurrency, "checks": []}
    names, made = await people(min(count, 50))
    rec["people_made"] = made
    rec["stats_before"] = docker_stats()
    q = asyncio.Queue()
    for i in range(count):
        q.put_nowait(names[i % len(names)])
    results = []

    async def worker():
        while True:
            try:
                u = q.get_nowait()
            except asyncio.QueueEmpty:
                return
            t0 = time.perf_counter()
            try:
                got = await sc.sign_in(u)
                ok = got.session_token is not None
                err = None if ok else str(got.steps.get("error"))[:80]
                if ok:
                    await sc.logout(got.session_token)
            except Exception as e:  # noqa: BLE001
                ok, err = False, f"error {type(e).__name__}"
            results.append((ok, err, (time.perf_counter() - t0) * 1000))

    t0 = time.perf_counter()
    mid = asyncio.create_task(stats_midway(1))
    await asyncio.gather(*(worker() for _ in range(concurrency)))
    elapsed = time.perf_counter() - t0
    rec["stats_during"] = await mid
    rec["stats_after"] = docker_stats()
    errs = {}
    for ok, err, _ in results:
        if not ok:
            errs[err] = errs.get(err, 0) + 1
    rec["signins"] = {"total": len(results), "ok": sum(1 for r in results if r[0]),
                      "per_second": round(len(results) / elapsed, 2), "errors": errs,
                      "latency_ms": summary([ms for ok, _, ms in results if ok])}
    print("sign-ins:", rec["signins"], flush=True)
    rec["checks"].append(note("every sign-in ended with a session", count, rec["signins"]["ok"], str(errs)))
    return rec


async def part_assertions(n_people, count, concurrency):
    rec = {"part": "assertions", "people": n_people, "count": count, "concurrency": concurrency,
           "expect_limits": EXPECT_LIMITS, "checks": []}
    names, made = await people(n_people)
    rec["people_made"] = made
    run = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    holders = []
    for u in names:
        await sc.set_enabled(u, True)
        login = await sc.sign_in(u)
        if login.session_token is None:
            continue
        # A new key each run: unlink whatever key the person had.
        subprocess.run(SIGNIN_CMD + ["users", "unlink", f"{u}@{sc.DOMAIN}"],
                       capture_output=True, text=True, timeout=120)
        await asyncio.sleep(1.1)  # the next login must be in a later second (removal_checks.after_unlink)
        login = await sc.sign_in(u)
        k = make(f"load-{run}-{u}")
        st, j, _ = await sc.assertion(login.session_token, k)
        if st == 200:
            holders.append((login.session_token, k))
    rec["linked"] = len(holders)
    print(f"{len(holders)} people signed in with a linked key", flush=True)
    rec["stats_before"] = docker_stats()
    url = f"{sc.BASE}/v1/identity/assertions"
    q = asyncio.Queue()
    for i in range(count):
        q.put_nowait(i % len(holders))
    results = []
    answered = {}  # 200 answers per person
    async with aiohttp.ClientSession(connector=connector(concurrency), cookie_jar=aiohttp.DummyCookieJar()) as s:
        async def worker():
            while True:
                try:
                    who = q.get_nowait()
                except asyncio.QueueEmpty:
                    return
                token, k = holders[who]
                body = json.dumps({"relay_url": sc.RELAY, "nostr_pubkey": k.pubkey}).encode()
                headers = {"Authorization": f"Bearer {token}", "Nostr-Authorization": sc.proof(k, url, body),
                           "Content-Type": "application/json"}
                t0 = time.perf_counter()
                try:
                    async with s.post(url, data=body, headers=headers) as r:
                        await r.read()
                        kind = str(r.status)
                        if r.status in (429, 503) and r.headers.get("retry-after"):
                            kind += " with Retry-After"
                        if r.status == 200:
                            answered[who] = answered.get(who, 0) + 1
                except Exception as e:  # noqa: BLE001
                    kind = f"error {type(e).__name__}"
                results.append((kind, (time.perf_counter() - t0) * 1000))

        t0 = time.perf_counter()
        mid = asyncio.create_task(stats_midway(0.2))
        await asyncio.gather(*(worker() for _ in range(concurrency)))
        elapsed = time.perf_counter() - t0
        rec["stats_during"] = await mid
    rec["stats_after"] = docker_stats()
    kinds = by_status(results)
    per_person = [answered.get(i, 0) for i in range(len(holders))]
    rec["assertions"] = {"total": len(results), "per_second": round(len(results) / elapsed, 1), "by_answer": kinds,
                         "latency_ms": summary([ms for k, ms in results if k == "200"]),
                         "answered_200_per_person": {"min": min(per_person), "max": max(per_person)} if per_person else None}
    print("assertions:", rec["assertions"], flush=True)
    ok = {"200", "429 with Retry-After", "503 with Retry-After"}
    rec["checks"].append(note("every assertion answered 200, or 429 or 503 with Retry-After",
                              True, set(kinds) <= ok, str(kinds)))
    if EXPECT_LIMITS:
        rec["checks"].append(note("the session limit refused part of the flood with 429 and Retry-After", True,
                                  kinds.get("429 with Retry-After", 0) > 0, str(kinds)))
        rec["checks"].append(note("every person got at least 7 assertions (DESIGN.md section 14, the end of a session)",
                                  True, bool(per_person) and min(per_person) >= 7, str(per_person)))
    for token, _ in holders:
        await sc.logout(token)
    return rec


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("part", choices=["starts", "signins", "assertions", "all"])
    ap.add_argument("--seconds", type=int, default=30)
    ap.add_argument("--concurrency", type=int)
    ap.add_argument("--count", type=int)
    ap.add_argument("--people", type=int, default=20)
    ap.add_argument("--expect-limits", action="store_true")
    ap.add_argument("--poll-every", type=float, default=0.1)
    ap.add_argument("--pause-between", type=int, default=0)
    a = ap.parse_args()
    global POLL_EVERY, EXPECT_LIMITS
    POLL_EVERY, EXPECT_LIMITS = a.poll_every, a.expect_limits
    started = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    recs = []
    plan = []
    if a.part in ("starts", "all"):
        plan.append(("starts", lambda: part_starts(a.seconds, a.concurrency or 64)))
    if a.part in ("signins", "all"):
        plan.append(("signins", lambda: part_signins(a.count or 100, a.concurrency or 8)))
    if a.part in ("assertions", "all"):
        plan.append(("assertions", lambda: part_assertions(a.people, a.count or 2000, a.concurrency or 32)))
    for i, (name, run) in enumerate(plan):
        if i and a.pause_between:
            print(f"OBS   pause of {a.pause_between} s before {name}, so it starts with full allowances", flush=True)
            await asyncio.sleep(a.pause_between)
        before = load_context()
        print(f"OBS   {name}: before: load {before['loadavg_1_5_15']}", flush=True)
        rec = await run()
        after = load_context()
        rec["context_before"], rec["context_after"] = before, after
        print(f"OBS   {name}: after: load {after['loadavg_1_5_15']}", flush=True)
        recs.append(rec)
    out = HERE / "logs" / f"load-{a.part}-{started}.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps({"started": started, "machine": machine(), "counts": COUNTS, "parts": recs},
                              indent=1, default=str))
    print(f"\n{COUNTS['PASS']} PASS, {COUNTS['FAIL']} FAIL. Record: {out}")


if __name__ == "__main__":
    asyncio.run(main())
    sys.exit(1 if COUNTS["FAIL"] else 0)
