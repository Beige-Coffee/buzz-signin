#!/usr/bin/env python3
"""The database checks of DESIGN.md section 14 on the test stack, with the
server running throughout:

1. A new timeline. The stack's database is restarted into an archive
   recovery with no archive (recovery.signal and restore_command 'false'),
   which ends on a new timeline, as a point-in-time restore does
   (DESIGN.md section 14). The server must warn, keep serving, and show the change
   in `status`.
2. A database switched under the server. A dump of the stack's database is
   loaded into a second, fresh Postgres, which then takes the database's
   name on the network while the first is stopped. The server's first new
   connection must notice it and refuse (DESIGN.md section 14), `status` must say
   which value differs, and `adopt-database` must bring serving back within
   seconds, without a restart. Someone signed out after the dump was made
   asks for their session all the while, and no request may be answered from
   the dump.
3. The server started on such a database. It must refuse from the start and
   change nothing there, although there is a key whose publication was never
   recorded and an account last judged by other rules. After
   `adopt-database` it must do both and serve, again without a restart.
4. The stack's own database back: serving goes on.

The second Postgres runs from the stack's own local image, on a tmpfs, and
is removed at the end. Run with the stack up:

    $PY -B db_checks.py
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
from removal_checks import note, observe, stack, RECORD, COUNTS, RUN  # noqa: E402
import test_secrets  # noqa: E402

DB = "bsitest-signin-db-1"
SERVER = "bsitest-signin-1"
OTHER = "bsitest-signin-db-other"
IMAGE = "postgres:17-alpine"


def sh(*cmd, input=None, timeout=120):
    r = subprocess.run(list(cmd), capture_output=True, text=input is None or isinstance(input, str),
                       input=input, timeout=timeout)
    return r


def psql(container, sql):
    r = sh("docker", "exec", container, "psql", "-U", "signin", "-d", "signin", "-tAc", sql)
    return (r.stdout or "").strip() if r.returncode == 0 else f"error: {(r.stderr or '').strip()[-200:]}"


def code(path):
    rcode, out = stack("exec", "signin", "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
                       f"http://127.0.0.1:8080{path}")
    return int(out) if out.isdigit() else out


def wait_for(what, want, path="/readyz", seconds=40):
    got = None
    for _ in range(seconds):
        got = code(path)
        if got == want:
            return got
        time.sleep(1)
    observe(f"waited {seconds} s for {what}", got)
    return got


def keep_asking(token, seconds):
    """Asks for the session about eight times a second, from inside the
    server's container. Its output is each answer's status, in order."""
    ask = (f"end=$(($(date +%s) + {seconds})); while [ $(date +%s) -lt $end ]; do "
           "curl -s -m 8 -o /dev/null -w '%{http_code} ' -H \"authorization: Bearer $TOKEN\" "
           "http://127.0.0.1:8080/v1/session; sleep 0.1; done")
    return subprocess.Popen(["docker", "exec", "-e", f"TOKEN={token}", SERVER, "sh", "-c", ask],
                            stdout=subprocess.PIPE, text=True)


def cli(*args):
    """The server's commands, run in the server's own container. `stack.sh
    signin` uses `compose run`, which would start the stopped database again
    through depends_on, and two databases would answer to one name."""
    return stack("exec", "signin", "/target/release/buzz-signin", *args)


def status_lines(pattern):
    rcode, out = cli("status")
    return [l for l in out.splitlines() if re.search(pattern, l)]


def server_log(since):
    r = sh("docker", "logs", "--since", since, SERVER)
    text = re.sub(r"\x1b\[[0-9;]*m", "", (r.stdout or "") + (r.stderr or ""))
    return text.splitlines()


def ready(container, seconds=60):
    for _ in range(seconds):
        logs = sh("docker", "logs", container)
        done = "init process complete" in (logs.stdout or "") + (logs.stderr or "") or container == DB
        if done and sh("docker", "exec", container, "pg_isready", "-U", "signin", "-d", "signin").returncode == 0:
            return True
        time.sleep(1)
    return False


def timeline_check():
    observe("status before", status_lines(r"^database"))
    since = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    note("set restore_command for an archive recovery", "ALTER SYSTEM",
         sh("docker", "exec", DB, "psql", "-U", "signin", "-d", "signin", "-c",
            "alter system set restore_command = 'false'").stdout.strip())
    sh("docker", "exec", DB, "sh", "-c", 'touch "$PGDATA/recovery.signal"')
    sh("docker", "restart", DB, timeout=120)
    note("the stack's database came back", True, ready(DB))
    # Postgres takes connections before the recovery has ended; the new
    # timeline starts when it has.
    for _ in range(60):
        if psql(DB, "select pg_is_in_recovery()") == "f":
            break
        time.sleep(1)
    wal = psql(DB, "select pg_walfile_name(pg_current_wal_lsn())")
    observe("WAL file after the archive recovery", wal)
    note("the database is on timeline 2", "00000002", wal[:8])
    psql(DB, "alter system reset restore_command")
    psql(DB, "select pg_reload_conf()")
    note("the server reached the database again: /readyz 200", 200, wait_for("readyz", 200))
    time.sleep(7)  # one turn of the five-second checks
    lines = status_lines(r"^database")
    observe("status after", lines)
    note("status shows the change of timeline", True,
         any(re.match(r"database timeline: 2; it changed from 1 at ", l) for l in lines))
    note("status still says the database is the recorded one", True, "database: the recorded one" in lines)
    warned = [l for l in server_log(since) if "new timeline" in l]
    observe("server log", warned)
    note("the server log warns of the new timeline once", 1, len(warned))
    note("serving goes on: the key set answers 200", 200, code("/.well-known/jwks.json"))


async def signed_in(username):
    email = await sc.ensure_person(username)
    return email, (await sc.sign_in(username)).session_token


def switch_check():
    _, token = asyncio.run(signed_in("db-switch"))
    note("someone signs in", 200, asyncio.run(sc.check_session(token))[0])
    password = test_secrets.read()["signin_db_password"]
    r = sh("docker", "run", "-d", "--rm", "--pull", "never", "--name", OTHER, "--network", "bsitest_inside",
           "--tmpfs", "/var/lib/postgresql/data:rw,size=256m", "-e", "POSTGRES_USER=signin",
           "-e", "POSTGRES_DB=signin", "-e", f"POSTGRES_PASSWORD={password}", IMAGE)
    note("a second Postgres started", 0, r.returncode, (r.stderr or "")[-200:])
    note("the second Postgres is ready", True, ready(OTHER))
    dump = sh("docker", "exec", DB, "pg_dump", "-U", "signin", "-d", "signin", "--no-owner", input=None)
    load = sh("docker", "exec", "-i", OTHER, "psql", "-U", "signin", "-d", "signin", "-q", "-v", "ON_ERROR_STOP=1",
              input=dump.stdout)
    note("the dump loaded into the second Postgres", 0, load.returncode, (load.stderr or "")[-200:])
    asyncio.run(sc.logout(token))
    note("and out again, after the dump was made", 401, asyncio.run(sc.check_session(token))[0])
    since = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    sh("docker", "stop", DB, timeout=120)
    asking = keep_asking(token, 6)
    sh("docker", "network", "disconnect", "bsitest_inside", OTHER)
    r = sh("docker", "network", "connect", "--alias", "signin-db", "bsitest_inside", OTHER)
    note("the second Postgres took the database's name", 0, r.returncode, (r.stderr or "")[-200:])
    # The key set, since it goes on answering from memory while the database
    # is only unreachable, and /readyz does not.
    note("the server refuses: the key set answers 503", 503,
         wait_for("the key set 503", 503, "/.well-known/jwks.json", 10))
    note("refusing: /readyz 503", 503, code("/readyz"))
    note("refusing: /healthz still 200", 200, code("/healthz"))
    answers = asking.communicate(timeout=60)[0].split()
    observe("the ended session, asked for all the while", {a: answers.count(a) for a in sorted(set(answers))})
    note("no request is answered from the other database", (True, 0), (len(answers) > 20, answers.count("200")))
    caught = [l for l in server_log(since) if "a new connection reached a database that is not the one recorded" in l]
    observe("server log", caught)
    note("a new connection noticed the switch", True, len(caught) >= 1)
    lines = status_lines(r"^database")
    observe("status on the second Postgres", lines)
    note("status names the value that differs", True,
         any(l.startswith("database: DIFFERS in") and "system_identifier" in l for l in lines))
    rcode, out = cli("adopt-database", "--yes")
    observe("adopt-database", out.splitlines()[-3:])
    note("adopt-database succeeds", 0, rcode)
    # adopt-database names the newest change the data holds, or says it
    # holds none, and never says "from never".
    said = ("This data holds no changes yet." in out
            or re.search(r"The newest change this data holds is from \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\.", out) is not None)
    note("adopt-database names the data's newest change or says it has none, not \"from never\"", (True, False),
         (said, "never" in out))
    started = time.time()
    got = wait_for("readyz after adopt-database", 200, seconds=20)
    observe("seconds from adopt-database to /readyz 200", round(time.time() - started, 1))
    note("serving again after adopt-database, without a restart: /readyz 200", 200, got)
    note("the key set answers 200", 200, code("/.well-known/jwks.json"))
    note("status: the recorded one", True, "database: the recorded one" in status_lines(r"^database"))


def data():
    """All the second Postgres holds, as text. pg_dump marks each dump with
    a random word on lines of its own."""
    out = sh("docker", "exec", OTHER, "pg_dump", "-U", "signin", "-d", "signin", "--data-only").stdout
    return [l for l in out.splitlines() if not l.startswith(("\\restrict", "\\unrestrict"))]


def refused_start_check():
    sh("docker", "stop", SERVER, timeout=120)
    account = psql(OTHER, "select account_id from sessions order by created_at desc limit 1")
    psql(OTHER, "update signing_keys set published_at = null where state = 'standby'")
    psql(OTHER, f"update accounts set refresh_sealed = null, last_check_rules = 'older' where id = '{account}'")
    psql(OTHER, "update server_state set system_identifier = 'another' where id = 1")
    left = ("select (select count(*) from signing_keys where state = 'standby' and published_at is null), "
            f"(select last_check_rules = 'older' from accounts where id = '{account}')")
    before = data()
    note("the data is as after a restore elsewhere, with two things a start would change", (True, "1|t"),
         (len(before) > 50, psql(OTHER, left)))
    sh("docker", "start", SERVER, timeout=120)
    note("the server starts on it: /healthz 200", 200, wait_for("healthz", 200, "/healthz"))
    time.sleep(12)  # two turns of the five-second checks
    note("and refuses: /readyz and the key set 503", (503, 503), (code("/readyz"), code("/.well-known/jwks.json")))
    after = data()
    note("twelve seconds on, it has changed nothing in it", 0, len(set(before) ^ set(after)))
    rcode, out = cli("adopt-database", "--yes")
    note("adopt-database succeeds", 0, rcode)
    note("it serves within seconds, without a restart: /readyz 200", 200, wait_for("readyz", 200, seconds=20))
    note("the key set answers 200", 200, code("/.well-known/jwks.json"))
    note("both things are done by then", "0|f", psql(OTHER, left))


def back_check():
    sh("docker", "stop", OTHER, timeout=120)  # --rm removes it and its tmpfs
    sh("docker", "start", DB, timeout=120)
    note("the stack's database is back", True, ready(DB))
    note("the server serves from it: /readyz 200", 200, wait_for("readyz", 200))
    time.sleep(7)
    note("status: the recorded one", True, "database: the recorded one" in status_lines(r"^database"))
    note("the key set answers 200", 200, code("/.well-known/jwks.json"))


def main():
    try:
        timeline_check()
        switch_check()
        refused_start_check()
    finally:
        if sh("docker", "ps", "-aq", "--filter", f"name=^{OTHER}$").stdout.strip():
            back_check()
        elif not sh("docker", "ps", "-q", "--filter", f"name=^{DB}$").stdout.strip():
            sh("docker", "start", DB, timeout=120)


if __name__ == "__main__":
    main()
    out = HERE / "logs" / f"db-{RUN}.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps({"started": RUN, "counts": COUNTS, "steps": RECORD}, indent=1, default=str))
    print(f"\n{COUNTS['PASS']} PASS, {COUNTS['FAIL']} FAIL. Record: {out}")
    sys.exit(1 if COUNTS["FAIL"] else 0)
