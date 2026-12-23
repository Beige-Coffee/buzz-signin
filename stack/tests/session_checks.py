#!/usr/bin/env python3
"""Sessions that must end, and sessions that must not (DESIGN.md 6.1, 6.4 and
section 10), against a stand-in provider that answers at the wrong moment.

Four throwaway containers share one network namespace, as in
dev_checks.py: Postgres on a tmpfs, stand_in_provider.py, stand_in_relay.py,
and the server from the stack's build volume with dev_insecure on. Nothing is
published outside it, and this script plays the browser with curl inside it.
It needs no other part of the stack, only ./stack.sh build.

    python3 -B session_checks.py

A. A person signs in again while a check of their earlier refresh token is
   still waiting for its answer. The answer, a refusal or claims that no
   longer pass, is about the past: nobody is signed out.
B. A sign-in that brings no refresh token presents the stored one. A live
   one is kept. A dead one is refused, and the refusal is held: the
   person's other sessions go on, and their next sign-in settles it.
C. A sign-in that finds a check running waits for it.
D. Someone removed at the provider is signed out: at once when no sign-in
   came just before, and at the hold's deadline when one did.
E. While an account has no key, a session lasts `unlinked_session_seconds`.
   One that has passed that limit stays ended when a key is linked from
   another session.
F. Housekeeping takes a second look before it deletes a refresh token: one
   that a finishing sign-in just used stays.
G. The provider gives the email the rules need only from its UserInfo
   endpoint, and that fails. A sign-in is told to try again and a check
   counts as not made: nobody is refused or revoked for it. The same where
   only the email's `email_verified` has to come from there, and that one
   counts for the address it came with and no other.
H. A signing key that has been in use for 90 days is replaced by the
   standby once, and assertions go on without a gap.
I. The queue of disconnect commands, long, with one relay down and one taken
   out of the configuration. A new command reaches the relays that answer
   at once, each under its own certificate authority, and re-sends go on.
J. What a stranger writes in the callback's address cannot put a line of
   its own in the server's log.
K. A check that cannot be made, for an answer the server cannot use, is not
   made again for a minute, and signs nobody out.
L. Hundreds of accounts whose stored token does not open do not keep the
   others from their checks.
M. The signing keys change while the database fails. The server stops
   issuing and withdraws its key set, and takes both up again by itself
   once the database answers, without a restart. The same when only the
   new keys' publication could not be recorded.
N. A login at the provider that is older than `users unlink`, as in the
   browser of a lost device, cannot end the owner's new session. Whoever
   holds that browser can have the provider leave out what the rules need.

The record goes to logs/session-<UTC>.json.
"""
import base64
import hashlib
import json
import os
import secrets
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import parse_qs, parse_qsl, urlencode, urlsplit

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "testbed" / "lib"))
import nostr  # noqa: E402

DB, IDP, RELAYS, SRV = "bssess-db", "bssess-provider", "bssess-relays", "bssess-signin"
TARGET = os.environ.get("SIGNIN_TARGET_VOLUME", "bsitest-target")
SERVER, PROVIDER = "http://127.0.0.1:8443", "http://127.0.0.1:8081"
RELAY = "wss://relay.test:9444"  # no such address here: it is down
ANSWER = {"wss://relay-a.test": 9501, "wss://relay-b.test": 9502}
RETURN_TO = "http://127.0.0.1:53682/callback"
UNLINKED = 900  # unlinked_session_seconds, its default
HOLD = 660
RUN = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
RECORD, COUNTS = [], {"PASS": 0, "FAIL": 0}
LOCK = threading.Lock()


def note(name, expect, got, detail=""):
    verdict = "PASS" if expect == got else "FAIL"
    with LOCK:
        COUNTS[verdict] += 1
        RECORD.append({"step": name, "expected": expect, "got": got, "detail": detail, "verdict": verdict,
                       "at": time.strftime("%H:%M:%S", time.gmtime())})
        print(f"{verdict}  {name}: expected {expect!r}, got {got!r} {detail}"[:300], flush=True)


def sh(*cmd, timeout=120, **kw):
    return subprocess.run(list(cmd), capture_output=True, text=True, timeout=timeout, **kw)


def curl(*args):
    return sh("docker", "exec", SRV, "curl", "-s", *args).stdout


def sql(q):
    r = sh("docker", "exec", DB, "psql", "-U", "dev", "-d", "dev", "-tAc", q)
    return r.stdout.strip() if r.returncode == 0 else "error: " + r.stderr.strip()[-200:]


def until(fn, seconds, step=0.3):
    """The first true value of fn() within `seconds`, or the last one."""
    end = time.time() + seconds
    while True:
        got = fn()
        if got or time.time() > end:
            return got
        time.sleep(step)


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


class Person:
    """One person at the provider, with a browser of their own."""

    def __init__(self, label):
        self.sub = f"{label}-{secrets.token_hex(4)}"
        self.email = f"{self.sub}@team.test"
        self.jar = f"/tmp/jar-{self.sub}"
        self.set(email=self.email)
        curl("-o", "/dev/null", "-c", self.jar, "-b", self.jar, f"{PROVIDER}/be?who={self.sub}")

    def set(self, **fields):
        curl("-o", "/dev/null", "-d", json.dumps({"sub": self.sub, **fields}), f"{PROVIDER}/person")

    def sign_in(self, scope=None):
        """Returns (session token or None, the error the app was given). With
        `scope`, whoever holds the browser asks the provider for that."""
        secret, state = b64u(secrets.token_bytes(32)), secrets.token_hex(8)
        q = {"return_to": RETURN_TO, "handoff_challenge": b64u(hashlib.sha256(secret.encode()).digest()),
             "handoff_challenge_method": "S256", "state": state}
        url = f"{SERVER}/v1/login/start?{urlencode(q)}"
        if scope:
            to = urlsplit(curl("-c", self.jar, "-b", self.jar, "-o", "/dev/null", "-w", "%{redirect_url}", url))
            url = to._replace(query=urlencode({**dict(parse_qsl(to.query)), "scope": scope})).geturl()
        # curl follows the browser's redirects and stops at the app's
        # address, where nothing listens.
        end = curl("-L", "-c", self.jar, "-b", self.jar, "-o", "/dev/null", "-w", "%{url_effective}", url)
        got = {k: v[0] for k, v in parse_qs(urlsplit(end).query).items()}
        if not end.startswith(RETURN_TO) or got.get("state") != state:
            return None, f"stopped at {end.split('?')[0]}"
        if "code" not in got:
            return None, got.get("error")
        answer = json.loads(curl("-H", "Content-Type: application/json", "-d",
                                 json.dumps({"code": got["code"], "handoff_secret": secret}),
                                 f"{SERVER}/v1/login/exchange"))
        return answer.get("session_token"), answer.get("error")

    # The account, as the server has it.
    def get(self, what):
        return sql(f"select {what} from accounts where provider_subject = '{self.sub}'")

    def put(self, what):
        return sql(f"update accounts set {what} where provider_subject = '{self.sub}'")

    def actions(self, since=0):
        out = sql("select coalesce(string_agg(action, ',' order by id), '') from audit_events "
                  f"where id > {since} and account_id = (select id from accounts where provider_subject = '{self.sub}')")
        return out.split(",") if out else []

    def refreshes(self):
        return json.loads(curl(f"{PROVIDER}/refreshes?sub={self.sub}"))

    def check_now(self):
        """Makes the timer's check of this account due at its next tick."""
        self.put("last_check_at = 0")

    def accepted(self):
        """Has the provider accept the account's token once, so nothing of
        the last sign-in is still being settled."""
        since = last_audit()
        self.check_now()
        return until(lambda: "provider-check" in self.actions(since), 30)


def signin(*args):
    return sh("docker", "exec", SRV, "/target/release/buzz-signin", *args).stdout


def server_log():
    r = sh("docker", "logs", SRV)
    return (r.stdout + r.stderr).splitlines()


def last_audit():
    return int(sql("select coalesce(max(id), 0) from audit_events"))


def session(token):
    return curl("-o", "/dev/null", "-w", "%{http_code}", "-H", f"Authorization: Bearer {token}", f"{SERVER}/v1/session")


def assertion(token, keys):
    """A relay assertion for `keys`, which links the key at the first one."""
    url = f"{SERVER}/v1/identity/assertions"
    body = json.dumps({"relay_url": RELAY, "nostr_pubkey": keys.pubkey})
    proof = nostr.event(keys, 27235, "", [
        ["u", url], ["method", "POST"], ["payload", hashlib.sha256(body.encode()).hexdigest()],
        ["nonce", secrets.token_hex(16)]])
    out = curl("-w", "\n%{http_code}", "-H", f"Authorization: Bearer {token}", "-H", "Content-Type: application/json",
               "-H", "Nostr-Authorization: Nostr " + base64.b64encode(json.dumps(proof).encode()).decode(),
               "-d", body, url)
    text, _, status = out.rpartition("\n")
    return int(status), json.loads(text or "{}").get("error")


def told_relay(keys):
    return int(sql("select count(*) from relay_commands "
                   f"where target_pubkey = '{keys.pubkey}' and relay_url = '{RELAY}'"))


def late_answer(p, label, change, back):
    """A check of `p` is waiting for its answer when they sign in again."""
    first, _ = p.sign_in()
    keys = nostr.Keys(secrets.token_hex(32))
    note(f"{label}: signed in, with a key linked", (200, None), assertion(first, keys))
    p.accepted()
    counter, since, seen = p.get("auth_counter"), last_audit(), p.refreshes()
    p.set(refresh_wait=4, **change)
    p.check_now()
    waiting = until(lambda: p.refreshes()["arrived"] > seen["arrived"], 15)
    p.set(refresh_wait=0, **back)
    second, error = p.sign_in()
    note(f"{label}: they sign in again while the check waits", (True, True, None),
         (bool(waiting), p.refreshes()["answered"] == seen["answered"], error))
    until(lambda: p.refreshes()["answered"] > seen["answered"], 15)
    time.sleep(1.5)
    note(f"{label}: the late answer ends neither session", ("200", "200"), (session(first), session(second)))
    note(f"{label}: nobody is revoked and the relay is told nothing", (counter, False, False, 0),
         (p.get("auth_counter"), "provider-refused" in p.actions(since), "rules-refused" in p.actions(since),
          told_relay(keys)), str(p.actions(since)))
    note(f"{label}: the next check accepts the new token", True, bool(p.accepted()))


def part_a_refusal():
    late_answer(Person("late"), "A a late refusal", {"end_tokens": True}, {})


def part_a_claims():
    p = Person("claims")
    late_answer(p, "A late claims that no longer pass", {"email": f"{p.sub}@outside.test"}, {"email": p.email})


def part_b():
    p, t = Person("notoken"), "B a sign-in that brings no token"
    first, _ = p.sign_in()
    keys = nostr.Keys(secrets.token_hex(32))
    note(f"{t}: signed in, with a key linked", (200, None), assertion(first, keys))
    p.accepted()
    p.set(brings_token=False)
    since = last_audit()
    second, error = p.sign_in()
    acts = p.actions(since)
    note(f"{t}: with a live stored token they are signed in", (True, None), (bool(second), error))
    note(f"{t}: the stored token was presented before the login was recorded", True,
         "provider-check" in acts and "login" in acts and acts.index("provider-check") < acts.index("login"), str(acts))

    p.set(end_tokens=True)
    counter, since = p.get("auth_counter"), last_audit()
    third, error = p.sign_in()
    note(f"{t}: with a dead stored token the sign-in is refused, as none is left", (None, "server_error"), (third, error))
    note(f"{t}: the refusal is held", (True, False),
         ("provider-refusal-held" in p.actions(since), "provider-refused" in p.actions(since)), str(p.actions(since)))
    note(f"{t}: their other sessions go on", ("200", "200"), (session(first), session(second)))
    note(f"{t}: and are given assertions", (200, None), assertion(first, keys))
    left = p.get("refusal_held_until - floor(extract(epoch from clock_timestamp()))::bigint")
    note(f"{t}: the deadline is 11 minutes after the sign-in began", True,
         left.isdigit() and HOLD - 30 <= int(left) <= HOLD, f"{left} s left")

    p.set(brings_token=True)
    since = last_audit()
    fourth, error = p.sign_in()
    note(f"{t}: the next one that brings a token settles it", (True, True, "t"),
         (bool(fourth), "provider-refusal-settled" in p.actions(since), p.get("refusal_held_until is null")))
    note(f"{t}: nobody was revoked and the relay was told nothing", (counter, 0, "200", "200"),
         (p.get("auth_counter"), told_relay(keys), session(first), session(fourth)))
    since = last_audit()
    checked = until(lambda: "provider-check" in p.actions(since), 25)
    note(f"{t}: that token is checked by itself seconds later, and nothing is left to settle", (True, "t"),
         (bool(checked), p.get("signin_mark is null")))


def part_c():
    p, t = Person("wait"), "C a sign-in that finds a check running"
    first, _ = p.sign_in()
    p.accepted()
    counter, since, seen = p.get("auth_counter"), last_audit(), p.refreshes()
    p.set(refresh_wait=3, end_tokens=True, brings_token=False)
    p.check_now()
    until(lambda: p.refreshes()["arrived"] > seen["arrived"], 15)
    second, error = p.sign_in()
    note(f"{t}: waits for it, and is refused when it leaves no token", (None, "server_error", True),
         (second, error, p.refreshes()["answered"] > seen["answered"]))
    note(f"{t}: the refusal is held and their session goes on", (True, counter, "200"),
         ("provider-refusal-held" in p.actions(since), p.get("auth_counter"), session(first)), str(p.actions(since)))


def part_d_at_once():
    p, t = Person("removed"), "D removed, no sign-in just before"
    token, _ = p.sign_in()
    p.accepted()
    since = last_audit()
    p.set(removed=True)
    p.check_now()
    gone = until(lambda: session(token) == "401", 10)
    note(f"{t}: the next check signs them out at once", (True, True, False),
         (gone, "provider-refused" in p.actions(since), "provider-refusal-held" in p.actions(since)))
    note(f"{t}: they cannot sign in again", (None, "access_denied"), p.sign_in())


def part_d_deadline():
    p, t = Person("leaver"), "D removed just after a sign-in"
    token, _ = p.sign_in()
    keys = nostr.Keys(secrets.token_hex(32))
    note(f"{t}: signed in, with a key linked", (200, None), assertion(token, keys))
    since = last_audit()
    p.set(removed=True)
    held = until(lambda: "provider-refusal-held" in p.actions(since), 25)
    note(f"{t}: the check seconds later is refused, and held", (True, "200", "f"),
         (bool(held), session(token), p.get("refresh_sealed is not null")))
    note(f"{t}: they cannot sign in again", (None, "access_denied"), p.sign_in())
    p.put("refusal_held_until = floor(extract(epoch from clock_timestamp()))::bigint - 1")
    gone = until(lambda: session(token) == "401", 20)
    note(f"{t}: past the deadline they are signed out", (True, True), (gone, "provider-refused" in p.actions(since)))
    note(f"{t}: the relay is told", 1, told_relay(keys))

    # The same, with a request that comes before the timer's look.
    p, t = Person("asker"), "D removed just after a sign-in, asking past the deadline"
    token, _ = p.sign_in()
    keys = nostr.Keys(secrets.token_hex(32))
    assertion(token, keys)
    p.put("refresh_sealed = null, refusal_held_until = floor(extract(epoch from clock_timestamp()))::bigint - 1")
    note(f"{t}: gets no assertion", (401, "session_expired"), assertion(token, keys))


def part_e():
    p, t = Person("nokey"), "E a session past its limit with no key"
    lapsed, _ = p.sign_in()
    linking, _ = p.sign_in()
    recent, _ = p.sign_in()
    sql(f"update sessions set created_at = created_at - {UNLINKED + 60} "
        f"where session_hash = '\\x{hashlib.sha256(lapsed.encode()).hexdigest()}'")
    note(f"{t}: has ended", "401", session(lapsed))
    since = last_audit()
    note(f"{t}: another session links a key", (200, None), assertion(linking, nostr.Keys(secrets.token_hex(32))))
    note(f"{t}: it stays ended, and the two inside their limit go on", ("401", "200", "200"),
         (session(lapsed), session(linking), session(recent)))
    note(f"{t}: the audit says so", True, "lapsed-sessions-ended" in p.actions(since), str(p.actions(since)))


def part_f():
    """Housekeeping looks every minute. The row is held while it does, so its
    second look has to wait, and sees what a sign-in wrote meanwhile."""
    t = "F housekeeping"
    kept, idle = Person("kept"), Person("idle")
    for p in (kept, idle):
        token, _ = p.sign_in()
        p.accepted()
        curl("-o", "/dev/null", "-X", "POST", "-H", f"Authorization: Bearer {token}", f"{SERVER}/v1/auth/logout")
    with subprocess.Popen(["docker", "exec", "-i", DB, "psql", "-U", "dev", "-d", "dev", "-qtA"],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True) as hold:
        for p in (kept, idle):
            p.put("last_check_at = floor(extract(epoch from clock_timestamp()))::bigint - 1000")
        hold.stdin.write(f"begin;\nselect 1 from accounts where provider_subject = '{kept.sub}' for update;\n")
        hold.stdin.flush()
        waits = until(lambda: sql("select count(*) from pg_stat_activity where wait_event_type = 'Lock' "
                                  "and query like '%from accounts where id = $1 for update%'") not in ("", "0"), 75)
        note(f"{t}: its second look waits for the row", True, bool(waits))
        hold.stdin.write("update accounts set last_check_at = floor(extract(epoch from clock_timestamp()))::bigint "
                         f"where provider_subject = '{kept.sub}';\ncommit;\n")
        hold.stdin.close()
        hold.wait(20)
    note(f"{t}: an idle person's token, with nothing left to protect, is deleted", True,
         bool(until(lambda: idle.get("refresh_sealed is null") == "t", 70)))
    note(f"{t}: the token a sign-in used meanwhile stays", "f", kept.get("refresh_sealed is null"))


def part_g():
    p, t = Person("userinfo"), "G claims from UserInfo"
    p.set(email_in_id_token=False)
    first, error = p.sign_in()
    keys = nostr.Keys(secrets.token_hex(32))
    note(f"{t}: they are signed in, with a key linked", (None, 200, None), (error, *assertion(first, keys)))
    p.accepted()
    counter, since = p.get("auth_counter"), last_audit()
    p.set(userinfo_fails=True)
    note(f"{t}: a sign-in while it fails is told to try again", (None, "temporarily_unavailable"), p.sign_in())
    seen = p.refreshes()["answered"]
    p.check_now()
    asked = until(lambda: p.refreshes()["answered"] > seen, 25)
    time.sleep(1.5)
    note(f"{t}: a check while it fails revokes nobody", (True, "200", counter, False, 0),
         (bool(asked), session(first), p.get("auth_counter"), "rules-refused" in p.actions(since), told_relay(keys)),
         str(p.actions(since)))
    p.put("last_check_at = floor(extract(epoch from clock_timestamp()))::bigint")
    note(f"{t}: they are still given assertions, as the last good check is recent", (200, None), assertion(first, keys))
    p.set(userinfo_fails=False)
    second, error = p.sign_in()
    note(f"{t}: once it answers, they sign in again", (True, None), (bool(second), error))
    p.set(email=f"{p.sub}@outside.test")
    note(f"{t}: an answer the rules refuse still counts", (None, "access_denied"), p.sign_in())
    note(f"{t}: and signs them out", ("401", "401"), (session(first), session(second)))
    q = Person("verified")
    q.set(verified_in_id_token=False)
    third, error = q.sign_in()
    note(f"{t}: with only email_verified missing from the ID token, it is asked for and they are signed in", (True, None),
         (bool(third), error))
    q.set(userinfo_fails=True)
    note(f"{t}: and a sign-in while it fails is told to try again", (None, "temporarily_unavailable"), q.sign_in())
    r = Person("twoanswers")
    r.set(verified_in_id_token=False, userinfo_email=f"{r.sub}@else.test")
    note(f"{t}: UserInfo's email_verified does not count for an address it does not name", (None, "access_denied"),
         r.sign_in())


def key_ids():
    rows = sql("select string_agg(state || ' ' || kid, ',') from signing_keys where state in ('active', 'standby', 'retired')")
    return dict(r.split(" ") for r in rows.split(","))


def part_h():
    """Housekeeping looks at the key every minute, so its next look after the
    rotation is waited out as well."""
    p, t = Person("keys"), "H a signing key in use for 90 days"
    token, _ = p.sign_in()
    keys = nostr.Keys(secrets.token_hex(32))
    note(f"{t}: signed in, with a key linked", (200, None), assertion(token, keys))
    was = key_ids()
    # Both keys are as old as the last rotation, as they are 90 days after it.
    sql("update signing_keys set created_at = created_at - 91 * 86400")
    sql("update signing_keys set active_since = active_since - 91 * 86400 where state = 'active'")
    until(lambda: key_ids()["active"] != was["active"], 75, 1)
    now = key_ids()
    note(f"{t}: the standby takes over and a new standby is made", (was["standby"], was["active"], True),
         (now["active"], now.get("retired"), now["standby"] not in was.values()))
    note(f"{t}: assertions go on at once", (200, None), assertion(token, keys))
    published = [k["kid"] for k in json.loads(curl(f"{SERVER}/.well-known/jwks.json"))["keys"]]
    note(f"{t}: the old key stays published", True, was["active"] in published)
    time.sleep(65)
    note(f"{t}: a minute later it has not rotated again", now, key_ids())
    note(f"{t}: and assertions still go on", (200, None), assertion(token, keys))


def taken(port):
    """Whom the commands a stand-in relay has taken named, and how often."""
    return json.loads(curl("-k", f"https://localhost:{port}/taken") or "{}")


def part_i():
    p, t = Person("queue"), "I the queue of commands"
    token, _ = p.sign_in()
    keys = nostr.Keys(secrets.token_hex(32))
    note(f"{t}: signed in, with a key linked", (200, None), assertion(token, keys))
    now = "floor(extract(epoch from clock_timestamp()))::bigint"

    def older(relay, n, delivered_at):
        sql("insert into relay_commands (relay_url, target_pubkey, until_at, reason, created_at, delivered_at) "
            f"select '{relay}', encode(sha256(convert_to('{relay}' || n, 'UTF8')), 'hex'), {now} + 3600, 'made-up', "
            f"{now} - 600, {delivered_at} from generate_series(1, {n}) n")

    # More than a minute of rounds could send, for a relay that is gone and
    # for the one that is down, and re-sends that are due.
    a, b = ANSWER.values()
    older("wss://gone.test", 1500, "null")
    older(RELAY, 1500, "null")
    older("wss://relay-a.test", 300, f"{now} - 600")
    signin("users", "revoke", p.email)
    got = until(lambda: keys.pubkey in taken(a) and keys.pubkey in taken(b), 15)
    note(f"{t}: behind 3,300 older ones, a new one reaches both relays that answer, each by its own authority",
         True, bool(got), f"at A {keys.pubkey in taken(a)}, at B {keys.pubkey in taken(b)}")
    recorded = f"target_pubkey = '{keys.pubkey}' and (delivered_at is not null) = (relay_url <> '{RELAY}')"
    note(f"{t}: and is recorded as delivered there and nowhere else", True,
         bool(until(lambda: sql(f"select count(*) from relay_commands where {recorded}") == "3", 5)))
    again = until(lambda: len(taken(a)) >= 301, 45)
    note(f"{t}: every re-send that was due goes out", True, bool(again), f"{len(taken(a))} keys at A")
    tried = int(sql(f"select count(*) from relay_commands where relay_url = '{RELAY}' and attempts > 0"))
    note(f"{t}: a relay that is down is tried once at each look, not with the whole queue", True, 1 <= tried <= 120,
         f"{tried} tried")
    status = [line for line in signin("status").splitlines() if "wss://gone.test" in line]
    note(f"{t}: status says which are for a relay no longer configured", (1500, True),
         (len(status), all("this relay is not in the configuration" in line for line in status)))
    sql("delete from relay_commands where reason = 'made-up'")


def part_j():
    t, mark = "J a stranger's text in the log", secrets.token_hex(6)
    jar = f"/tmp/jar-{mark}"
    q = {"return_to": RETURN_TO, "handoff_challenge": b64u(hashlib.sha256(mark.encode()).digest()),
         "handoff_challenge_method": "S256", "state": mark}
    to = curl("-c", jar, "-o", "/dev/null", "-w", "%{redirect_url}", f"{SERVER}/v1/login/start?{urlencode(q)}")
    state = parse_qs(urlsplit(to).query)["state"][0]
    text = f"no\n2026-01-01T00:00:00.000000Z  INFO buzz_signin: marked-{mark} " + "x" * 3000
    back = curl("-b", jar, "-o", "/dev/null", "-w", "%{redirect_url}",
                f"{SERVER}/oidc/callback?{urlencode({'state': state, 'error': text})}")
    note(f"{t}: the app is told the sign-in was refused", ["access_denied"], parse_qs(urlsplit(back).query).get("error"))
    lines = until(lambda: [line for line in server_log() if f"marked-{mark}" in line], 10)
    note(f"{t}: it stays inside the one line that reports it, cut short", (1, True, True),
         (len(lines), "provider sent an error" in lines[0], len(lines[0]) < 400) if lines else (0, False, False))


def part_k():
    p, t = Person("unmade"), "K a check that cannot be made"
    token, _ = p.sign_in()
    p.accepted()
    counter = p.get("auth_counter")
    cases = (
        ("no ID token, and UserInfo fails", {"refresh_id_token": "none", "userinfo_fails": True},
         {"refresh_id_token": "good", "userinfo_fails": False}),
        ("an ID token for another client", {"refresh_id_token": "wrong"}, {"refresh_id_token": "good"}),
    )
    for label, change, back in cases:
        p.set(**change)
        seen = p.refreshes()["answered"]
        p.check_now()
        until(lambda seen=seen: p.refreshes()["answered"] > seen, 15)
        time.sleep(6)  # six more looks of the timer
        note(f"{t}, {label}: the provider is asked once, and nobody is signed out", (1, "200", counter),
             (p.refreshes()["answered"] - seen, session(token), p.get("auth_counter")))
        p.set(**back)
        p.put("unavailable_at = null")
        note(f"{t}, {label}: the next one is made", True, bool(p.accepted()))
    p.set(refresh_id_token="none")
    note(f"{t}: with no ID token, what UserInfo says is enough", True, bool(p.accepted()))
    p.set(email=f"{p.sub}@outside.test")
    p.check_now()
    note(f"{t}: and signs out someone the rules no longer allow", True, bool(until(lambda: session(token) == "401", 10)))


def part_l():
    """On its own, after the others: it fills the timer's rounds."""
    p, t = Person("among"), "L accounts whose token does not open"
    p.sign_in()
    p.accepted()
    now = "floor(extract(epoch from clock_timestamp()))::bigint"

    def warned():
        return sum("refresh token does not open" in line for line in server_log())

    sql("insert into accounts (id, provider_issuer, provider_subject, created_at, refresh_sealed, refresh_client_id, "
        f"unavailable_at) select gen_random_uuid(), '{PROVIDER}', 'stuck-' || n, {now}, decode(repeat('00', 64), 'hex'), "
        f"'session-checks', {now} - 61 from generate_series(1, 500) n")
    since = last_audit()
    p.check_now()
    note(f"{t}: someone else's check is made at once", True, bool(until(lambda: "provider-check" in p.actions(since), 5)))
    until(lambda: warned() >= 500, 45, 1)
    time.sleep(5)
    note(f"{t}: each of the 500 is tried once, and not at every look", 500, warned())
    note(f"{t}: status counts them", True, any(
        line.startswith("accounts whose provider check could not be made in the last hour: ") and int(line.split()[-1]) >= 500
        for line in signin("status").splitlines()))
    sql("delete from accounts where provider_subject like 'stuck-%'")


def part_m():
    """On its own, last: nothing is issued to anyone while it runs."""
    t = "M keys that change while the database fails"
    p, keys = Person("reload"), nostr.Keys(secrets.token_hex(32))

    def key_set():
        return curl("-o", "/dev/null", "-w", "%{http_code}", f"{SERVER}/.well-known/jwks.json")

    first, _ = p.sign_in()
    note(f"{t}: signed in, with a key linked, and the key set is served", ((200, None), "200"),
         (assertion(first, keys), key_set()))
    # The counter says the keys changed, and reading them fails.
    sql("alter table signing_keys rename to signing_keys_away; "
        "update server_state set key_counter = key_counter + 1")
    until(lambda: key_set() == "503", 10)
    note(f"{t}: the key set is withdrawn and nothing is signed", ("503", (503, "issuance_unavailable")),
         (key_set(), assertion(first, keys)))
    sql("alter table signing_keys_away rename to signing_keys")
    until(lambda: key_set() == "200", 12)
    note(f"{t}: both are back once the database answers, without a restart", ("200", (200, None)),
         (key_set(), assertion(first, keys)))

    # New keys, and the write that records their publication fails.
    sql("create function not_now() returns trigger language plpgsql as "
        "$$ begin raise exception 'not now'; end $$; "
        "create trigger not_now before update of published_at on signing_keys for each row execute function not_now()")
    signin("keys", "reset", "--yes")
    second, _ = p.sign_in()
    recorded = "select count(*) from signing_keys where state in ('active', 'standby') and published_at is not null"
    time.sleep(6)
    note(f"{t}: new keys whose publication cannot be recorded do not sign", ("0", (503, "issuance_unavailable")),
         (sql(recorded), assertion(second, keys)))
    sql("drop trigger not_now on signing_keys")
    until(lambda: sql(recorded) == "2", 12)
    note(f"{t}: it is recorded once the database takes it", "2", sql(recorded))
    until(lambda: assertion(second, keys)[0] == 200, 20, 1)
    note(f"{t}: and they sign, without a restart", (200, None), assertion(second, keys))


def part_n():
    p, t = Person("lost"), "N a login older than an unlink"
    lost, _ = p.sign_in()
    note(f"{t}: signed in on a device, with a key linked", (200, None), assertion(lost, nostr.Keys(secrets.token_hex(32))))
    then = int(time.time())
    time.sleep(1.5)  # the times are in whole seconds
    signin("users", "unlink", p.email)
    time.sleep(1.5)
    token, _ = p.sign_in()
    keys = nostr.Keys(secrets.token_hex(32))
    note(f"{t}: after the unlink, the owner's new device is in with a new key and the lost one is out",
         ((200, None), "401"), (assertion(token, keys), session(lost)))
    p.accepted()
    counter, since = p.get("auth_counter"), last_audit()
    p.set(logged_in_at=then)
    note(f"{t}: the lost device's browser, asking the provider for no email, is refused", (None, "access_denied"),
         p.sign_in(scope="openid"))
    note(f"{t}: the owner's session goes on, their token stays and the relay is told nothing", ("200", counter, "t", 0, []),
         (session(token), p.get("auth_counter"), p.get("refresh_sealed is not null"), told_relay(keys), p.actions(since)))
    p.set(logged_in_at=None)
    note(f"{t}: the same from a login newer than the unlink is refused, and does count", ((None, "access_denied"), "401"),
         (p.sign_in(scope="openid"), session(token)), str(p.actions(since)))


def start(tmp):
    secret, pg = secrets.token_urlsafe(24), secrets.token_hex(12)
    (Path(tmp) / "client-secret").write_text(secret)
    (Path(tmp) / "server.toml").write_text(f"""\
public_url = "{SERVER}"
dev_insecure = true
listen = "127.0.0.1:8443"
master_secret_files = ["/data/master.bin"]
# A check comes when this script asks for one, or after a sign-in.
check_interval_connected_seconds = 86400
check_interval_idle_seconds = 86400
worker_tick_seconds = 1
jwks_refresh_interval_seconds = 1
publish_margin_seconds = 1

[rate_limits]
login = {{ burst = 1000, per_minute = 1000 }}

[oidc]
preset = "generic"
issuer = "{PROVIDER}"
client_id = "session-checks"
client_secret_file = "/etc/buzz-signin/client-secret"

[[access.rules]]
email_domains = ["team.test"]

[[relays]]
url = "{RELAY}"
""" + "".join(f"""
[[relays]]
url = "{url}"
command_url = "https://localhost:{port}"
ca_file = "/etc/buzz-signin/relays/{port}.crt"
""" for url, port in ANSWER.items()))
    (Path(tmp) / "relays").mkdir()
    run = ["docker", "run", "-d", "--rm", "--pull", "never"]
    for r in (
        sh(*run, "--name", DB, "--tmpfs", "/var/lib/postgresql/data:rw,size=256m", "-e", "POSTGRES_USER=dev",
           "-e", "POSTGRES_DB=dev", "-e", f"POSTGRES_PASSWORD={pg}", "postgres:17-alpine"),
        sh(*run, "--name", IDP, "--network", f"container:{DB}", "-e", f"CLIENT_SECRET={secret}",
           "-v", f"{HERE / 'stand_in_provider.py'}:/stand_in_provider.py:ro", "rust:1.98.1-bookworm",
           "python3", "-B", "/stand_in_provider.py", "8081"),
        sh(*run, "--name", RELAYS, "--network", f"container:{DB}", "-v", f"{Path(tmp) / 'relays'}:/relays",
           "-v", f"{HERE / 'stand_in_relay.py'}:/stand_in_relay.py:ro", "rust:1.98.1-bookworm",
           "python3", "-B", "/stand_in_relay.py", "/relays", *map(str, ANSWER.values())),
        sh(*run, "--name", SRV, "--network", f"container:{DB}", "-v", f"{TARGET}:/target:ro",
           "-v", f"{tmp}:/etc/buzz-signin:ro", "--tmpfs", "/data", "-e", "BSI_CONFIG=/etc/buzz-signin/server.toml",
           "-e", f"BSI_DATABASE_URL=postgres://dev:{pg}@127.0.0.1:5432/dev", "-e", "RUST_LOG=buzz_signin=info",
           "rust:1.98.1-bookworm", "sh", "-c",
           "/target/release/buzz-signin new-master-secret /data/master.bin >/dev/null && "
           "until [ -e /etc/buzz-signin/relays/ready ]; do sleep 0.2; done && "
           "until /target/release/buzz-signin migrate >/dev/null 2>&1; do sleep 1; done && "
           "exec /target/release/buzz-signin serve"),
    ):
        if r.returncode != 0:
            raise SystemExit(r.stderr.strip()[-300:])
    ready = until(lambda: sh("docker", "exec", SRV, "curl", "-fs", f"{SERVER}/readyz").returncode == 0, 60, 1)
    note("the server, its database and the stand-in provider are up", True, bool(ready),
         "" if ready else sh("docker", "logs", "--tail", "5", SRV).stderr[-300:])
    # A new signing key waits out its publication time before it signs.
    signs = until(lambda: "may sign in 0 s" in sh("docker", "exec", SRV, "/target/release/buzz-signin", "status").stdout, 30)
    note("the signing key is ready", True, bool(signs))
    nostr.Keys(secrets.token_hex(32))  # fills nostr.py's table before threads use it
    return ready and signs


PARTS = [part_a_refusal, part_a_claims, part_b, part_c, part_d_at_once, part_d_deadline, part_e, part_f, part_g, part_h,
         part_i, part_j, part_k, part_n]


def guarded(part):
    """One part's fault is that part's failure, and the others go on."""
    try:
        part()
    except Exception as e:  # noqa: BLE001
        note(f"{part.__name__} ran to its end", None, f"{type(e).__name__}: {e}")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="bssess-") as tmp:
        try:
            if start(tmp):
                # Each part has people of its own, so they run together.
                with ThreadPoolExecutor(len(PARTS)) as pool:
                    list(pool.map(guarded, PARTS))
                guarded(part_l)
                guarded(part_m)
        finally:
            sh("docker", "rm", "-f", SRV, RELAYS, IDP, DB)
    out = HERE / "logs" / f"session-{RUN}.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps({"started": RUN, "counts": COUNTS, "steps": RECORD}, indent=1, default=str))
    print(f"\n{COUNTS['PASS']} PASS, {COUNTS['FAIL']} FAIL. Record: {out}")
    sys.exit(1 if COUNTS["FAIL"] else 0)
