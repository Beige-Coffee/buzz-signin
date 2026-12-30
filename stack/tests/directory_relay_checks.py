#!/usr/bin/env python3
"""Directory sync with a real Buzz relay (DESIGN.md section 19).

    ../stack.sh up
    $PY -B directory_relay_checks.py

This script is the company's directory: it sends what Okta sends. Keycloak's
id of a person is their `externalId` and the `sub` of their ID token.

People the directory lists sign in, connect, post and read with no invite,
and one of them has an agent. The directory switches them off. How long each
is still connected is measured, and then everything they had is tried again.
At last they are switched on again and come back.

On a relay without the operator API (RELAY_IMAGE=ghcr.io/block/buzz:0.3.0)
the server has to say so in plain words. People get in by an invite there,
and a leave still ends their connections and sessions.

The server restarts with the directory's settings, written to
../state/directory/signin.toml (BSITEST_SIGNIN_TOML), and at the end, also
when a step fails, on ../signin.toml. The record goes to
logs/directory-relay-<UTC>.json.
"""
import asyncio
import json
import os
import statistics
import subprocess
import sys
import time
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import signin_client as sc  # noqa: E402
from agent_checks import agent_assertion, grant  # noqa: E402
from removal_checks import key, note, observe, relay_image, signin, sql, wait_for_signing_key, COUNTS, RECORD, RUN  # noqa: E402
from signin_checks import fetch, send  # noqa: E402
import nostr  # noqa: E402
import relay as rc  # noqa: E402

STACK = HERE.parent
DEFAULT, OTHER = STACK / "signin.toml", STACK / "state" / "directory" / "signin.toml"
TOKEN = sc.SECRETS["directory_token"]
PEOPLE = 10
SETTINGS = """community_id = "{community}"
operator_origin = "https://admin.relay.test:9444"
operator_key_file = "/data/operator-key"
"""
DIRECTORY = """
[directory]
token_files = ["/data/directory-token"]
match_claim = "sub"
compare_interval_seconds = 3600
"""


def run(*cmd, env=None, stdin=None):
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=300, input=stdin, env=env)
    return r.returncode, r.stdout + r.stderr


def relay_sql(q):
    return run("docker", "exec", "bsitest-relay-db-1", "psql", "-U", "buzz", "-d", "buzz", "-tAc", q)[1].strip()


def on_list(keys):
    """How many of the keys are on the relay's own member list."""
    names = ",".join(f"'{k.pubkey}'" for k in keys)
    return int(relay_sql(f"select count(*) from relay_members where pubkey in ({names})"))


def restart(text=None, swap=()):
    """Restarts the server with `text` after the stack's settings, in which
    each pair of `swap` replaces a line, or as the stack has it."""
    env = {k: v for k, v in os.environ.items() if k != "BSITEST_SIGNIN_TOML"}
    if text is not None:
        OTHER.parent.mkdir(parents=True, exist_ok=True)
        base = DEFAULT.read_text().rstrip()
        for old, new in swap:
            assert old in base, old
            base = base.replace(old, new)
        OTHER.write_text(base + "\n" + text)
        env["BSITEST_SIGNIN_TOML"] = str(OTHER)
        # Every command of this script is to use the same settings.
        os.environ["BSITEST_SIGNIN_TOML"] = str(OTHER)
    else:
        os.environ.pop("BSITEST_SIGNIN_TOML", None)
    return run(str(STACK / "stack.sh"), "recreate-signin", env=env)[0]


async def scim(method, path, body=None):
    async with sc.session() as s:
        async with s.request(method, f"{sc.BASE}/scim/v2{path}", data=json.dumps(body) if body else None,
                             headers={"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/scim+json"}) as r:
            text = await r.text()
            return r.status, json.loads(text) if text else {}


class Person:
    def __init__(self, name):
        self.name, self.keys, self.conn = name, key(name), None

    async def listed(self):
        """Made at the provider, then listed by the directory."""
        self.email = await sc.ensure_person(self.name)
        _, found = await sc.keycloak_admin("GET", f"/users?username={self.name}&exact=true")
        st, j = await scim("POST", "/Users", {
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"], "userName": self.email, "externalId": found[0]["id"],
            "name": {"givenName": self.name, "familyName": "Test"}, "active": True})
        self.entry = j.get("id")
        return st

    async def switch(self, active):
        """As Okta does it. Returns the answer's status, when the request
        began, and how long the answer took."""
        t0 = time.time()
        st, _ = await scim("PATCH", f"/Users/{self.entry}", {
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "replace", "value": {"active": active}}]})
        return st, t0, time.time() - t0

    async def connect(self):
        """From the login start to a connection the relay admitted."""
        t0 = time.time()
        self.login = await sc.sign_in(self.name)
        st, j, _ = await sc.assertion(self.login.session_token, self.keys)
        self.assertion = j.get("assertion")
        self.conn = await rc.connect(sc.TARGET, self.keys, self.assertion, who=self.name)
        self.took = time.time() - t0
        return self.conn.admitted


async def query(p):
    """Reads over HTTP with the assertion at hand. Returns the status."""
    body = json.dumps([{"kinds": [9], "limit": 1}]).encode()
    st, _, _ = await rc.request(sc.TARGET, "POST", "/query", body=body, headers={
        "Content-Type": "application/json", "Authorization": sc.proof(p.keys, f"{sc.COMMUNITY}/query", body),
        "Nostr-Federated-Identity": f"Bearer {p.assertion}"})
    return st


async def post_and_read(p, channel, text):
    ev = nostr.event(p.keys, 9, text, [["h", channel]])
    ok, msg = await send(p.conn, ev)
    return ok and any(e["id"] == ev["id"] for e in await fetch(p.conn, {"kinds": [9], "#h": [channel], "limit": 10})), msg


def spread(seconds):
    s = sorted(seconds)
    return f"middle {statistics.median(s):.2f} s, longest {s[-1]:.2f} s"


async def main():
    release = "0.3.0" in relay_image()
    observe("relay", (relay_image(), run("docker", "image", "inspect", relay_image(), "--format", "{{json .Config.Labels}}")[1].strip()))
    await wait_for_signing_key()
    community = relay_sql("select id from communities where host = 'relay.test:9444'")
    for name, value in (("directory-token", TOKEN), ("operator-key", sc.SECRETS["operator_key"])):
        run("docker", "exec", "-i", "bsitest-signin-1", "sh", "-c", f"umask 077; cat > /data/{name}", stdin=value)
    note("the server starts with a directory", 0, restart(SETTINGS.format(community=community) + DIRECTORY))
    _, out = run(str(STACK / "stack.sh"), "signin", "check-config")
    line = next((x for x in out.splitlines() if "member list" in x), out[-300:])
    if release:
        note("check-config says that this relay has no operator API", True, "has no operator API for members" in line, line)
    else:
        note("check-config reads the relay's member list", f"member list {sc.RELAY}: OK", line)

    people = [Person(f"dir-{RUN[9:15]}-{i}") for i in range(PEOPLE)]
    note("the directory lists ten people", {201}, set(await asyncio.gather(*(p.listed() for p in people))))
    if release:
        invited = [await sc.owner_publish(9030, p.keys.pubkey) for p in people]
        note("an admin invites them", [True] * PEOPLE, [x[0] for x in invited], next((x[1] for x in invited if not x[0]), ""))
    admitted = [await p.connect() for p in people]
    note("each signs in and is admitted" + (", with an invite" if release else " with no invite"), [True] * PEOPLE, admitted,
         str([p.conn.refusal for p in people if not p.conn.admitted])[:200])
    observe("from the login start to the connection", spread([p.took for p in people]))
    first = people[0]
    channel = str(uuid.uuid4())
    ok, msg = await send(first.conn, nostr.event(first.keys, 9007, "", [
        ["h", channel], ["name", f"directory-{RUN}"], ["visibility", "open"], ["channel_type", "stream"]]))
    note("the first makes a channel", True, ok, msg)
    note("posts there and reads it back", True, (await post_and_read(first, channel, "before"))[0])
    note("and reads over HTTP", 200, await query(first))
    agent = key("dir-agent")
    st, g = await grant(first.login.session_token, first.keys, agent)
    _, j = await agent_assertion(g.get("access_token"), agent)
    agent_conn = await rc.connect(sc.TARGET, agent, j.get("assertion"), who="agent")
    note("their agent connects", True, agent_conn.admitted, agent_conn.refusal)
    guest = key("dir-guest")
    await sc.owner_publish(9030, agent.pubkey)
    await sc.owner_publish(9030, guest.pubkey)
    note("everybody is on the relay's member list, with the agent and a guest", PEOPLE + 2,
         on_list([p.keys for p in people] + [agent, guest]))

    # Out.
    for p in people:
        p.off, p.t0, p.answer = await p.switch(False)
    note("the directory switches all ten off", {200}, {p.off for p in people})
    await rc.wait_closed([p.conn for p in people] + [agent_conn], 30)
    note("every connection is closed, the agent's too", [], [c.who for c in [p.conn for p in people] + [agent_conn] if c.open])
    observe("the directory had its answer after", spread([p.answer for p in people]))
    observe("a connection was closed after the directory's request", spread([p.conn.closed_at - p.t0 for p in people if p.conn.closed_at]))
    observe("how the relay closed it", (first.conn.close_code, first.conn.close_reason))
    note("no session is left", {401}, {(await sc.check_session(p.login.session_token))[0] for p in people})
    st, j = await agent_assertion(g.get("access_token"), agent)
    note("nor the agent's grant", True, st in (400, 401), f"{st} {j.get('error')}")
    again = await rc.connect(sc.TARGET, first.keys, first.assertion, who="old assertion")
    note("an assertion from before, not yet expired, is refused", False, again.admitted, again.refusal)
    st = await query(first)
    note("also over HTTP", True, st in (401, 403), str(st))
    note("a new sign-in is refused", "access_denied", (await sc.sign_in(first.name)).steps.get("error"))
    if not release:
        end = time.time() + 10
        while on_list([p.keys for p in people] + [agent]) and time.time() < end:
            await asyncio.sleep(0.2)
        note("and nobody of them is on the member list, nor the agent", 0, on_list([p.keys for p in people] + [agent]))
        observe("their keys came off, by the server's record in whole seconds, after at most", sql(
            "select max(done_at - due_at) from member_changes where event = 'left'"))
    note("the guest still is", 1, on_list([guest]))

    # Back.
    st, t0, _ = await first.switch(True)
    if not release:
        end = time.time() + 10
        while not on_list([first.keys]) and time.time() < end:
            await asyncio.sleep(0.1)
        note("switched on again, the first is back on the member list before any sign-in", 1, on_list([first.keys]),
             f"{time.time() - t0:.2f} s")
    await first.connect()
    note("signs in and gets an assertion", True, bool(first.assertion))
    if release:
        # DESIGN.md section 11: 0.3.0 blocks the whole key, so somebody who
        # comes back waits until the assertions from before have expired.
        note("the relay refuses the key for as long as it blocks it", False, first.conn.admitted, first.conn.refusal)
    else:
        note("is admitted", True, first.conn.admitted, first.conn.refusal)
        note("posts and reads", True, (await post_and_read(first, channel, "after"))[0])
    await rc.close(first.conn)

    _, out = run(str(STACK / "stack.sh"), "signin", "status")
    lines = [x for x in out.splitlines() if "directory" in x or "member list" in x or "comparing" in x or x.startswith("owner")]
    if release:
        note("status says what this relay lacks", True, any("has no operator API for members" in x for x in lines), str(lines))
        note("the server starts without the relay's three settings", 0, restart(DIRECTORY))
        _, out = run(str(STACK / "stack.sh"), "signin", "check-config")
        note("check-config says the list is kept by hand", True, "kept by hand" in out)
        last = Person(f"dir-{RUN[9:15]}-last")
        await last.listed()
        await sc.owner_publish(9030, last.keys.pubkey)
        note("somebody else signs in, with an invite", True, await last.connect(), last.conn.refusal)
        _, t0, _ = await last.switch(False)
        await rc.wait_closed([last.conn], 30)
        note("and a leave closes the connection", False, last.conn.open, f"{last.conn.closed_at - t0:.2f} s")
    else:
        note("status: nothing waits", True, f"member list {sc.RELAY}: 0 waiting" in lines, str(lines))
        _, out = run(str(STACK / "stack.sh"), "signin", "directory", "log")
        mine = {k.pubkey for k in [p.keys for p in people] + [agent]}
        log = [x for x in (json.loads(l) for l in out.splitlines() if l.startswith("{")) if x["pubkey"] in mine]
        note("the record has every key that came and went, all confirmed", (2 * PEOPLE + 2, 0),
             (len(log), len([x for x in log if not x["done_at"]])))


if __name__ == "__main__":
    try:
        asyncio.run(main())
    finally:
        note("the server is back on the stack's settings", 0, restart())
        (HERE / "logs").mkdir(exist_ok=True)
        path = HERE / "logs" / f"directory-relay-{RUN}.json"
        path.write_text(json.dumps({"started": RUN, "counts": COUNTS, "steps": RECORD}, indent=1, default=str))
        print(f"\n{COUNTS['PASS']} PASS, {COUNTS['FAIL']} FAIL. Record: {path}")
    sys.exit(1 if COUNTS["FAIL"] else 0)
