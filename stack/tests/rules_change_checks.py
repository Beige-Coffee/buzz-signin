#!/usr/bin/env python3
"""The re-check after the rules change (DESIGN.md section 10). The server keeps a
fingerprint of the access rules with each account's check and sign-in, and
after a restart with other rules it checks every account again before
anything more is issued to it:

  - an account with a refresh token is checked with the provider at its
    next request, before the answer;
  - one without is judged on the claims kept from its last check or
    sign-in: kept on if a rule allows, revoked if none does and every
    claim the rules test was kept, and otherwise left to its next sign-in,
    its sessions ended at once.

Three test people sign in under the stack's rules (`email_domains` team.test)
and link a key: rc-keep keeps its refresh token, and rc-carry and rc-drop
have theirs taken away in the database, standing for accounts with no
refresh token. Then the server restarts twice with other rules, written to
../state/rules-change/signin.toml and mounted in place of ../signin.toml
(BSITEST_SIGNIN_TOML, ../compose.yml):

  1. `emails` without rc-drop: rc-carry is kept on and rc-drop revoked at
     the restart; rc-keep's next assertion comes after a provider check
     under the new rules.
  2. `emails` without rc-carry, or `preferred_username` rc-carry, a claim
     the stack's rules never kept: rc-carry cannot be judged, so its
     session ends at the restart; signing in again, with that claim,
     brings it back.

Each `emails` rule lists every account on the server but the one left out,
so that the server's own timer, which checks other accounts during the
restarts, revokes nobody that the other parts of the run use.

The server is then restarted on ../signin.toml, also when a step fails.
Run with the Keycloak stack up:

    $PY -B rules_change_checks.py
"""
import asyncio
import json
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import signin_client as sc  # noqa: E402
from removal_checks import mark_cleared, note, observe, signin, RECORD, COUNTS, RUN  # noqa: E402

KEEP, CARRY, DROP = "rc-keep", "rc-carry", "rc-drop"
RULES_REVOKE = "rules-refused"  # Kind::Rules (src/revoke.rs)
STACK = HERE.parent / "stack.sh"
DEFAULT = HERE.parent / "signin.toml"
OTHER = HERE.parent / "state" / "rules-change" / "signin.toml"
STOCK_RULES = '[[access.rules]]\nemail_domains = ["team.test"]\n'


def psql(sql):
    r = subprocess.run(["docker", "exec", "bsitest-signin-db-1", "psql", "-U", "signin", "-d", "signin", "-tAc", sql],
                       capture_output=True, text=True, timeout=60)
    return r.stdout.strip()


def audit(account):
    """(action, detail) of the account's audit events, oldest first."""
    rows = psql(f"select action || ' ' || detail::text from audit_events where account_id = '{account}' order by id")
    return [(l.split(" ", 1)[0], json.loads(l.split(" ", 1)[1])) for l in rows.splitlines() if l.strip()]


def restart(rules=None):
    """Restarts the server with the stack's rules in place of `rules`, or on
    ../signin.toml with none. Returns (exit code, the server log's sweep line)."""
    env = dict(os.environ)
    if rules is not None:
        text = DEFAULT.read_text()
        assert text.count(STOCK_RULES) == 1, "the stack's rules are not where this script expects them"
        OTHER.parent.mkdir(parents=True, exist_ok=True)
        OTHER.write_text(text.replace(STOCK_RULES, rules))
        env["BSITEST_SIGNIN_TOML"] = str(OTHER)
    else:
        env.pop("BSITEST_SIGNIN_TOML", None)
    r = subprocess.run([str(STACK), "recreate-signin"], capture_output=True, text=True, timeout=300, env=env)
    log = subprocess.run(["docker", "logs", "bsitest-signin-1"], capture_output=True, text=True, timeout=60)
    line = next((l for l in (log.stdout + log.stderr).splitlines() if "accounts judged by other rules" in l), "")
    return r.returncode, re.sub(r"\x1b\[[0-9;]*m", "", line)


def sweep_counts(line):
    """allowed, revoked, undecided and to_check from the sweep's log line."""
    plain = re.sub(r"\x1b\[[0-9;]*m", "", line)
    return {k: (int(m.group(1)) if (m := re.search(rf"\b{k}=(\d+)", plain)) else None)
            for k in ("allowed", "revoked", "undecided", "to_check")}


def emails_but(left_out):
    """Every account's email on the server but `left_out`, as a TOML array."""
    rows = psql("select email from accounts where status = 'active' and email is not null order by email")
    return json.dumps([e.strip() for e in rows.splitlines() if e.strip() and e.strip() != left_out])


def rules_of(account):
    return psql(f"select coalesce(last_check_rules, '-') from accounts where id = '{account}'")


async def clear_of_timer(account, seconds):
    """Waits until the server's timer is not due to check this account for
    `seconds`. It checks each account at the account's own place in the
    interval (src/checker.rs, `place`), and a check that fell between the
    restart and rc-keep's request would judge rc-keep first."""
    every = tomllib.loads(DEFAULT.read_text())["check_interval_connected_seconds"]
    place = int(account.replace("-", "")[-8:], 16) % every
    while (left := (place - int(psql("select extract(epoch from now())::bigint"))) % every) < seconds:
        await asyncio.sleep(left + 5)


async def person(username, label):
    email = await sc.ensure_person(username)
    got = await sc.sign_in(username)
    k = sc.make(f"rules-change-{RUN}-{label}")
    st, j, _ = await sc.assertion(got.session_token, k)
    rcode, out = signin("users", "show", email)
    account = out.split()[0] if rcode == 0 else ""
    note(f"{username} signs in and links a key", (200, 200, True), (got.steps.get("exchange"), st, bool(account)),
         str(j)[:100] if st != 200 else "")
    return email, account, got.session_token, k


async def main():
    keep_email, keep, keep_token, keep_key = await person(KEEP, "keep")
    carry_email, carry, carry_token, carry_key = await person(CARRY, "carry")
    drop_email, drop, drop_token, drop_key = await person(DROP, "drop")
    # The check that follows a sign-in by seconds would otherwise come after
    # the restart and judge rc-keep before its next request does.
    note("rc-keep's new refresh token is checked, seconds after the sign-in", "t", await mark_cleared(keep_email))
    stock_fp = rules_of(keep)
    observe("the fingerprint each sign-in kept, under the stack's rules", (stock_fp, rules_of(carry), rules_of(drop)))
    note("every sign-in keeps the rules' fingerprint", True, stock_fp != "-" and rules_of(carry) == rules_of(drop) == stock_fp)
    psql(f"update accounts set refresh_sealed = null, refresh_client_id = null where id in ('{carry}', '{drop}')")
    observe("refresh tokens taken away in the database, standing for accounts without one",
            psql(f"select count(*) from accounts where id in ('{carry}', '{drop}') and refresh_sealed is null"))
    await clear_of_timer(keep, 30)
    try:
        # 1. Rules that the kept email claims can judge.
        observe("accounts on the server, every one listed in the new rules but the one left out",
                psql("select count(*) from accounts where status = 'active' and email is not null"))
        rcode, line = restart(f'[[access.rules]]\nemails = {emails_but(drop_email)}\n')
        note("the server restarts with rules 1", 0, rcode)
        observe("the server's line on accounts judged by other rules", line[-330:])
        counts = sweep_counts(line)
        note("at the start, accounts without a refresh token were judged: at least one kept on and one revoked", True,
             (counts["allowed"] or 0) >= 1 and (counts["revoked"] or 0) >= 1, counts)
        carry_events = [d for a, d in audit(carry) if a == "rules-change"]
        drop_events = [d for a, d in audit(drop) if a == "rules-change"]
        observe("rc-carry's and rc-drop's rules-change events", (carry_events, drop_events))
        fp1 = carry_events[-1].get("rules") if carry_events else None
        note("rc-carry, allowed by its kept email, is kept on", "allowed", carry_events[-1].get("result") if carry_events else None)
        note("rc-drop, refused on its kept email, is revoked by the rules", ("refused", True),
             (drop_events[-1].get("result") if drop_events else None,
              any(a == RULES_REVOKE and d.get("actor") == "rules-change" for a, d in audit(drop))))
        note("the new fingerprint differs from the stack's", True, bool(fp1) and fp1 != stock_fp, (stock_fp, fp1))
        st, _ = await sc.check_session(carry_token)
        st2, j2, _ = await sc.assertion(carry_token, carry_key)
        note("rc-carry's session lives and its key gets an assertion", (200, 200), (st, st2), str(j2)[:100] if st2 != 200 else "")
        st, _ = await sc.check_session(drop_token)
        st2, j2, _ = await sc.assertion(drop_token, drop_key)
        note("rc-drop's session is gone and it gets no assertion", (401, True), (st, st2 != 200), (st2, j2.get("error")))
        note("rc-keep, with a refresh token, still has the stack's fingerprint before its next request", stock_fp, rules_of(keep))
        before = len(audit(keep))
        st2, j2, _ = await sc.assertion(keep_token, keep_key)
        new = audit(keep)[before:]
        observe("rc-keep's audit events from its assertion", new)
        note("rc-keep's assertion comes after a provider check under the new rules", (200, True),
             (st2, any(a == "provider-check" and d.get("rules") == fp1 and d.get("result") == "current" for a, d in new)),
             str(j2)[:100] if st2 != 200 else "")
        note("rc-keep's account now has the new fingerprint", fp1, rules_of(keep))

        # 2. A rule on a claim the stack's rules never kept.
        rcode, line = restart(f'[[access.rules]]\nemails = {emails_but(carry_email)}\n\n'
                              f'[[access.rules]]\nclaim = "preferred_username"\nclaim_values = ["{CARRY}"]\n')
        note("the server restarts with rules 2", 0, rcode)
        observe("the server's line on accounts judged by other rules", line[-330:])
        carry_events = [d for a, d in audit(carry) if a == "rules-change"]
        observe("rc-carry's rules-change events", carry_events)
        last = carry_events[-1] if carry_events else {}
        note("rc-carry cannot be judged on its kept claims: undecided, its session ended at the start", ("undecided", 1),
             (last.get("result"), last.get("sessions_ended")))
        st, _ = await sc.check_session(carry_token)
        note("rc-carry's old session is gone", 401, st)
        note("rc-carry's check is overdue", "-", psql(f"select coalesce(last_check_at::text, '-') from accounts where id = '{carry}'"))
        again = await sc.sign_in(CARRY)
        note("rc-carry signs in again, with preferred_username, and is let in", 200, again.steps.get("exchange"))
        if again.session_token:
            st2, j2, _ = await sc.assertion(again.session_token, carry_key)
            note("its key, never revoked, gets an assertion", 200, st2, str(j2)[:100] if st2 != 200 else "")
        kept = psql(f"select last_check_claims::text from accounts where id = '{carry}'")
        observe("rc-carry's kept claims after that sign-in", kept)
        note("the sign-in kept the claim the new rules test", True, '"preferred_username"' in kept)
    finally:
        rcode, line = restart(None)
        note("the server restarts on ../signin.toml, with the stack's rules", 0, rcode)
        observe("the server's line on accounts judged by other rules", line[-330:])
        if OTHER.exists():
            OTHER.unlink()


if __name__ == "__main__":
    asyncio.run(main())
    out = HERE / "logs" / f"rules-change-{RUN}.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps({"started": RUN, "counts": COUNTS, "steps": RECORD}, indent=1, default=str))
    print(f"\n{COUNTS['PASS']} PASS, {COUNTS['FAIL']} FAIL. Record: {out}")
    sys.exit(1 if COUNTS["FAIL"] else 0)
