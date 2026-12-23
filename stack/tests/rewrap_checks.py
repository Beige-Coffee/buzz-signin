#!/usr/bin/env python3
"""Changing the master secret with `keys rewrap` (DESIGN.md section 7), on the
test stack, by the steps the design gives for a single copy of the server:

1. A person signs in, so the database holds sealed signing keys and a sealed
   refresh token, all under the stack's master secret, A. One key is
   revoked. Its row stays, nothing opens it again, and nothing below counts
   it or seals it again.
2. A new secret, B, is made and put in front of A; the server is restarted.
   It must open everything A sealed, and `status` must count the rows under
   each secret.
3. `keys rewrap` seals everything again under B and prints the counts.
4. With A alone the server must refuse to start (it cannot open its keys);
   with B alone it must start, serve the person, and make a provider check
   with the rewrapped refresh token.
5. The same back from B to A, which leaves the stack as it was configured.

The secrets are made by the server's own command inside its container and
never read here. Run with the stack up:

    $PY -B rewrap_checks.py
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

A, B = "/data/master.bin", "/data/master2.bin"


def cli(*args):
    return stack("exec", "signin", "/target/release/buzz-signin", *args)


def restart_with(files):
    """Recreates the server with BSI_MASTER_SECRET_FILES set to `files`, or
    to the stack's own setting when None, and waits for it to be healthy."""
    env = dict(os.environ, PULL_POLICY="never")
    env.pop("BSI_MASTER_SECRET_FILES", None)
    if files:
        env["BSI_MASTER_SECRET_FILES"] = files
    r = subprocess.run([str(STACK), "recreate-signin"], env=env, capture_output=True, text=True, timeout=300)
    if r.returncode:
        observe(f"recreate-signin with {files or 'the stack setting'}", r.stderr.strip()[-200:])
    return r.returncode


def counts():
    rcode, out = cli("status")
    return {m.group(1): int(m.group(3)) for m in
            re.finditer(r"^stored secrets sealed under master secret (\w+)( \(the first, which seals\))?.*?: (\d+)$",
                        out, re.M)}, [l for l in out.splitlines() if l.startswith("stored secrets") or l.startswith("master secret ids")]


def sql(q):
    r = subprocess.run(["docker", "exec", "bsitest-signin-db-1", "psql", "-U", "signin", "-d", "signin", "-tAc", q],
                       capture_output=True, text=True, timeout=60)
    return r.stdout.strip()


def server_log(since):
    r = subprocess.run(["docker", "logs", "--since", since, "bsitest-signin-1"], capture_output=True, text=True)
    return re.sub(r"\x1b\[[0-9;]*m", "", r.stdout + r.stderr).splitlines()


def secret_id(path):
    """Makes a new secret at `path` with the server's command and returns
    the identifier it prints."""
    rcode, out = cli("new-master-secret", path)
    m = re.search(r"\(id (\w+)\)", out)
    observe(f"new-master-secret {path}", out.splitlines()[-1] if out else rcode)
    return m.group(1) if m else None


async def assertion_works(login, k, label):
    st, j, _ = await sc.assertion(login.session_token, k)
    note(f"{label}: an assertion for the person answers 200", 200, st, "" if st == 200 else str(j)[:120])


async def rotate(login, k, old, new, old_id, new_id, total, label):
    """Puts `new` in front of `old`, rewraps, and drops `old`."""
    note(f"{label}: the server starts with the new secret first", 0, restart_with(f"{new},{old}"))
    by, lines = counts()
    observe(f"{label}: status before rewrap", lines)
    # From here the running server seals what it stores under the new
    # secret: a provider check that brings a new refresh token stores it
    # there. In the full run the earlier parts leave accounts checked every
    # minute, so only the sum is fixed.
    note(f"{label}: status counts every stored secret under one of the two", total,
         (by.get(new_id) or 0) + (by.get(old_id) or 0))
    note(f"{label}: the old secret still seals stored secrets before the rewrap", True, (by.get(old_id) or 0) > 0)
    await assertion_works(login, k, f"{label}, both secrets")
    rcode, out = cli("keys", "rewrap")
    observe(f"{label}: keys rewrap", out.splitlines())
    note(f"{label}: keys rewrap succeeds", 0, rcode)
    m = re.search(r"rewrap: (\d+) sealed again under the first master secret, (\d+) already under it, (\d+) read again after a change, (\d+) that no listed secret opens", out)
    n = tuple(int(x) for x in m.groups()) if m else None
    # Each stored secret ends sealed again or found already under the first
    # secret; a row a check changed meanwhile is read again first.
    note(f"{label}: rewrap left every stored secret under the first, none it could not open", (total, 0),
         (n[0] + n[1], n[3]) if n else None)
    by, lines = counts()
    note(f"{label}: status then counts everything under the new secret and nothing under the old",
         (total, 0), (by.get(new_id), by.get(old_id)))
    rcode, out = cli("keys", "rewrap")
    note(f"{label}: a second rewrap finds everything already done", True, f"rewrap: 0 sealed again under the first master secret, {total} already under it" in out)
    since = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    note(f"{label}: with the old secret alone the server does not start", True, restart_with(old) != 0)
    why = [l for l in server_log(since) if "signing keys" in l or "not configured" in l]
    observe(f"{label}: why it stopped", why[-2:])
    started = int(sql("select floor(extract(epoch from now()))::bigint"))
    note(f"{label}: with the new secret alone the server starts", 0, restart_with(new))
    by, lines = counts()
    observe(f"{label}: status with the new secret alone", lines)
    note(f"{label}: nothing is sealed under a secret that is not listed", [new_id], sorted(by))
    await assertion_works(login, k, f"{label}, new secret alone")
    return started


async def main():
    person = "rewrap"
    await wait_for_signing_key()
    await sc.ensure_person(person)
    login = await sc.sign_in(person)
    k = key("rewrap")
    await assertion_works(login, k, "signed in")
    standby = sql("select kid from signing_keys where state = 'standby'")
    rcode, out = cli("keys", "revoke", standby)
    revoked = f"select state, encode(private_sealed, 'hex') from signing_keys where kid = '{standby}'"
    before = sql(revoked)
    note("the standby is revoked, and its row stays", (0, True), (rcode, before.startswith("revoked|")))
    tokens = int(sql("select count(*) from accounts where refresh_sealed is not null"))
    keys = int(sql("select count(*) from signing_keys where state <> 'revoked'"))
    observe("stored secrets: signing keys, refresh tokens", (keys, tokens))
    note("a refresh token is stored", True, tokens >= 1)
    total = keys + tokens
    a_id = counts()[0]
    a_id = next(iter(a_id)) if len(a_id) == 1 else None
    b_id = secret_id(B)
    note("the stack's secret and the new one have identifiers", True, bool(a_id and b_id and a_id != b_id))

    started = await rotate(login, k, A, B, a_id, b_id, total, "A to B")
    # A provider check with the rewrapped refresh token, under B alone.
    since = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(started))
    checked = None
    for _ in range(40):
        checked = sql(f"select count(*) from accounts where refresh_sealed is not null and last_check_at >= {started}")
        if checked not in ("", "0"):
            break
        await asyncio.sleep(5)
    note("a provider check ran with the rewrapped refresh token", True, checked not in ("", "0", None))
    bad = [l for l in server_log(since) if "does not open" in l]
    note("the server log has no refresh token that does not open", [], bad)
    note("the revoked key's row is as it was", True, sql(revoked) == before)

    # Back to A, so the stack runs on its own setting again.
    await rotate(login, k, B, A, b_id, a_id, total, "B to A")
    note("the server starts on the stack's own setting", 0, restart_with(None))
    by, lines = counts()
    observe("status on the stack's own setting", lines)
    note("everything sealed under the stack's secret", {a_id: total}, by)


if __name__ == "__main__":
    asyncio.run(main())
    out = HERE / "logs" / f"rewrap-{RUN}.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps({"started": RUN, "counts": COUNTS, "steps": RECORD}, indent=1, default=str))
    print(f"\n{COUNTS['PASS']} PASS, {COUNTS['FAIL']} FAIL. Record: {out}")
    sys.exit(1 if COUNTS["FAIL"] else 0)
