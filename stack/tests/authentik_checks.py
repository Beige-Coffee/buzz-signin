#!/usr/bin/env python3
"""Directory sync with a directory of somebody else's making (DESIGN.md
section 19): authentik signs the people in, and authentik alone tells the
server who joins and who leaves.

    ../stack.sh up
    $PY -B authentik_checks.py

authentik (../compose.authentik.yml) is set up as its documents say, with its
own defaults: a provider for signing in, a SCIM provider with this server's
address and token, and one application with both. After that the script only
changes people in authentik and looks at what happens here and on the relay.

The last part takes about a quarter of an hour: the server is away until
authentik has given up. --quick leaves it out.

Needs about 2.5 GB for authentik's image and 1.5 GB of memory. The record
goes to logs/authentik-<UTC>.json.
"""
import asyncio
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import quote, urljoin, urlsplit

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import signin_client as sc  # noqa: E402
from directory_relay_checks import DIRECTORY, SETTINGS, STACK, TOKEN, on_list, relay_sql, restart, run, spread  # noqa: E402
from removal_checks import key, note, observe, sql, wait_for_signing_key, COUNTS, RECORD, RUN  # noqa: E402
import relay as rc  # noqa: E402

AK = "https://authentik.test:9444"
KEY = sc.SECRETS["authentik_key"]
PARTS = ("authentik-db", "authentik", "authentik-worker")
SWAP = (("https://keycloak.test:9444/realms/team-test", f"{AK}/application/o/buzz/"),
        # authentik's own mapping says of every email address that it isn't
        # verified, so a rule about addresses lets nobody in.
        ('email_domains = ["team.test"]', f'claim = "iss"\nclaim_values = ["{AK}/application/o/buzz/"]'))


def compose(*args):
    env = dict(os.environ, RELAY_OWNER_PUBKEY="unset", RELAY_NIP_FI_ISSUERS="unset", RELAY_NIP_FI_COMMUNITIES="unset")
    return run("docker", "compose", "-p", "bsitest", "--env-file", str(STACK / "state/compose.env"), "-f", str(STACK / "compose.yml"),
               "-f", str(STACK / "compose.authentik.yml"), *args, env=env)


async def api(method, path, body=None):
    async with sc.session() as s:
        async with s.request(method, f"{AK}/api/v3{path}", json=body, headers={"Authorization": f"Bearer {KEY}"}) as r:
            text = await r.text()
            return r.status, json.loads(text) if text.startswith(("{", "[")) else text


async def made(path, body):
    st, j = await api("POST", path, body)
    assert st in (200, 201, 204), (path, st, j)
    return j


async def one(path, **want):
    """The first entry of a list in authentik's API that has these values."""
    _, j = await api("GET", path)
    return next((x for x in (j.get("results") or [] if isinstance(j, dict) else []) if all(x.get(k) == v for k, v in want.items())), None)


async def set_up():
    """What an administrator clicks together in authentik."""
    flow, maps, end = "/flows/instances/?page_size=100", {}, time.time() + 300
    logins = [f"authentik default OAuth Mapping: OpenID '{x}'" for x in ("openid", "email", "profile", "offline_access")]
    while not ({*logins, *(f"authentik default SCIM Mapping: {x}" for x in ("User", "Group"))} <= set(maps)
               and await one(flow, slug="default-provider-authorization-implicit-consent")
               and await one(flow, slug="default-provider-invalidation-flow") and await one("/crypto/certificatekeypairs/")):
        assert time.time() < end, "authentik did not finish its first start"
        await asyncio.sleep(2)
        st, j = await api("GET", "/propertymappings/all/?page_size=100")
        maps = {m["name"]: m["pk"] for m in j["results"]} if st == 200 else {}
    login = await made("/providers/oauth2/", {
        "name": "Buzz", "client_type": "confidential", "client_id": "buzz-signin",
        "grant_types": ["authorization_code", "refresh_token"],
        "client_secret": sc.SECRETS["client_secrets"]["buzz-signin"],
        "authorization_flow": (await one(flow, slug="default-provider-authorization-implicit-consent"))["pk"],
        "invalidation_flow": (await one(flow, slug="default-provider-invalidation-flow"))["pk"],
        "redirect_uris": [{"matching_mode": "strict", "url": f"{sc.BASE}/oidc/callback"}],
        "signing_key": (await one("/crypto/certificatekeypairs/"))["pk"],
        "property_mappings": [maps[x] for x in logins]})
    scim = await made("/providers/scim/", {
        "name": "Buzz directory", "url": f"{sc.BASE}/scim/v2", "token": TOKEN,
        "property_mappings": [maps["authentik default SCIM Mapping: User"]],
        "property_mappings_group": [maps["authentik default SCIM Mapping: Group"]]})
    await made("/core/applications/", {"name": "Buzz", "slug": "buzz", "provider": login["pk"], "backchannel_providers": [scim["pk"]]})
    return scim["pk"]


async def at_authentik(s, url, username, steps, label, knows_password=True):
    """The browser at authentik, in place of signin_client's at Keycloak."""
    for _ in range(12):
        if not urljoin(AK, url).startswith(AK + "/"):
            return url
        async with s.get(urljoin(AK, url), allow_redirects=False) as r:
            if r.status in (301, 302, 303, 307):
                url = r.headers["location"]
                continue
            page = urlsplit(str(r.url))
        flow = re.match(r"/if/flow/([^/]+)/", page.path)
        if not flow:
            steps["error"] = f"authentik stopped at {page.path}"
            return None
        steps[label] = 200
        where = f"{AK}/api/v3/flows/executor/{flow.group(1)}/?query={quote(page.query)}"
        async with s.get(where) as r:
            step = await r.json()
        url = None
        for _ in range(8):
            kind = step.get("component")
            if kind == "xak-flow-redirect" and "/flows/executor/" in step["to"]:  # the next page of the same flow
                async with s.get(urljoin(AK, step["to"])) as r:
                    step = await r.json()
                continue
            if kind == "xak-flow-redirect":
                url = step["to"]
                break
            answer = {"component": kind, "uid_field": username, "password": KEY} if kind in ("ak-stage-identification", "ak-stage-password") else None
            if answer is None or step.get("response_errors"):
                steps["error"] = f"{kind}: {step.get('error_message') or step.get('response_errors')}"[:200]
                return None
            csrf = next((c.value for c in s.cookie_jar if c.key == "authentik_csrf"), "")
            async with s.post(where, json=answer, headers={"X-authentik-CSRF": csrf, "Referer": AK}) as r:
                step = await r.json()
        if url is None:
            steps["error"] = "authentik's pages never ended"
            return None
    return None


class Person:
    conns = []

    def __init__(self, n):
        self.name = self.first_name = f"ak-{RUN[9:15]}-{n}"
        self.keys, self.conn = key(self.name), None

    async def made(self):
        t0 = time.time()
        j = await made("/core/users/", {"username": self.name, "name": f"{self.name} Test", "email": f"{self.name}@team.test", "is_active": True})
        self.pk, self.uid = j["pk"], j["uid"]
        await made(f"/core/users/{self.pk}/set_password/", {"password": KEY})
        return t0

    async def change(self, **fields):
        t0 = time.time()
        st, j = await api("PATCH", f"/core/users/{self.pk}/", fields)
        assert st == 200, (st, j)
        return t0

    async def delete(self):
        t0 = time.time()
        assert (await api("DELETE", f"/core/users/{self.pk}/"))[0] == 204
        return t0

    def here(self):
        """The server's own row: user name and whether active, or nothing."""
        return sql(f"select user_name || ' ' || active from directory_people where external_id = '{self.uid}'")

    async def until(self, want, seconds=20):
        end = time.time() + seconds
        while self.here() != want and time.time() < end:
            await asyncio.sleep(0.1)
        return self.here()

    async def connect(self):
        self.login = await sc.sign_in(self.name)
        if not self.login.session_token:
            return self.login.steps.get("error")
        st, j, _ = await sc.assertion(self.login.session_token, self.keys)
        self.conn = await rc.connect(sc.TARGET, self.keys, j.get("assertion"), who=self.name)
        self.conns.append(self.conn)
        return self.conn.admitted or self.conn.refusal


async def full_sync(scim):
    """authentik's regular full sync, started now. Returns what authentik
    itself says about it, with the warnings."""
    sched = await one("/tasks/schedules/?page_size=100", actor_name="authentik.providers.scim.tasks.scim_sync")
    before = {t["message_id"] for t in (await api("GET", TASKS))[1]["results"]}
    st, _ = await api("POST", f"/tasks/schedules/{sched['id']}/send/")
    assert st in (200, 202, 204), st
    end = time.time() + 120
    while time.time() < end:
        await asyncio.sleep(1)
        new = [t for t in (await api("GET", TASKS))[1]["results"] if t["message_id"] not in before]
        if new and all(t["state"] in ("done", "rejected") for t in new) and any(t["actor_name"].endswith("scim_sync") for t in new):
            break
    says = sorted({m["event"] for t in new for m in t["logs"] if m["log_level"] in ("warning", "error")})
    return {t["actor_name"].rsplit(".", 1)[1] + " " + t["aggregated_status"] for t in new}, says


TASKS = "/tasks/tasks/?page_size=200&ordering=-mtime"


def changes():
    return sql("select count(*) from member_changes")


async def main():
    try:
        await checks()
    finally:
        for conn in Person.conns:
            await rc.close(conn)


async def checks():
    t0 = time.time()
    code, out = compose("up", "-d", "--wait", "authentik", "authentik-worker", "proxy")
    assert code == 0, out[-1500:]
    sc.KEYCLOAK, sc._at_provider = AK, at_authentik
    scim = await set_up()
    st, v = await api("GET", "/admin/version/")
    observe("authentik", (v.get("version_current"), f"ready after {time.time() - t0:.0f} s"))
    await wait_for_signing_key()
    community = relay_sql("select id from communities where host = 'relay.test:9444'")
    for name, value in (("directory-token", TOKEN), ("operator-key", sc.SECRETS["operator_key"])):
        run("docker", "exec", "-i", "bsitest-signin-1", "sh", "-c", f"umask 077; cat > /data/{name}", stdin=value)
    note("the server starts with authentik as provider and directory", 0, restart(SETTINGS.format(community=community) + DIRECTORY, SWAP))
    st, _ = await full_sync(scim)
    observe("authentik's first full sync", sorted(st))

    people = [Person(n) for n in range(6)]
    a, b, c, d, e, f = people
    began = [await p.made() for p in people]
    seen = [(await p.until(f"{p.name} true"), time.time() - t) for p, t in zip(people, began)]
    note("people made in authentik are listed here", [f"{p.name} true" for p in people], [x for x, _ in seen])
    observe("after at most", f"{max(t for _, t in seen):.1f} s")
    note("each signs in through authentik, and the relay admits them with no invite", [True] * 6, [await p.connect() for p in people])
    note("their keys are on the relay's member list", 6, on_list([p.keys for p in people]))

    a.name += "-new"
    await a.change(username=a.name, name="Another Name", email=f"{a.name}@team.test")
    note("a new user name and address arrive", f"{a.name} true", await a.until(f"{a.name} true"))
    note("and the person stays connected and signed in", (True, 200), (a.conn.open, (await sc.check_session(a.login.session_token))[0]))
    taker = Person("taker")
    taker.name = a.first_name
    await taker.made()
    note("somebody new gets the old name", f"{taker.name} true", await taker.until(f"{taker.name} true"))

    group = await made("/core/groups/", {"name": f"group-{RUN}"})
    await made(f"/core/groups/{group['pk']}/add_user/", {"pk": c.pk})
    t0 = await b.change(is_active=False)
    await rc.wait_closed([b.conn], 30)
    note("switched off in authentik, the person is disconnected", False, b.conn.open, f"{(b.conn.closed_at or 0) - t0:.2f} s")
    note("their session is over", 401, (await sc.check_session(b.login.session_token))[0])
    await asyncio.sleep(1)
    note("their key is off the member list", 0, on_list([b.keys]))
    note("they can't sign in again", True, isinstance(await b.connect(), str), str(b.login.steps.get("error")))
    await b.change(is_active=True)
    note("switched on again, they are active here", f"{b.name} true", await b.until(f"{b.name} true"))
    note("and get in again", True, await b.connect())
    t0 = await c.delete()
    await rc.wait_closed([c.conn], 30)
    note("deleted in authentik, a person is disconnected", False, c.conn.open, f"{(c.conn.closed_at or 0) - t0:.2f} s")
    await asyncio.sleep(1)
    note("their key is off the member list", 0, on_list([c.keys]))

    before = changes()
    st, says = await full_sync(scim)
    observe("a full sync with nothing new, by authentik's own words", (sorted(st), says))
    sched = await one("/tasks/schedules/?page_size=100", actor_name="authentik.providers.scim.tasks.scim_sync")
    observe("authentik does one at (minute, hours)", sched["crontab"])
    note("changes nothing here", (before, 5), (changes(), on_list([p.keys for p in people])))
    note("nobody is disconnected", [True] * 5, [p.conn.open for p in (a, b, d, e, f)])

    # The server is away while people change.
    run(str(STACK / "stack.sh"), "stop-signin")
    away = time.time()
    new = Person("new")
    await new.made()
    await d.change(is_active=False)
    await e.delete()
    await asyncio.sleep(20)
    run(str(STACK / "stack.sh"), "start-signin")
    back = time.time()
    note("after 20 seconds away: the leaver arrives by authentik's own repeats", f"{d.name} false", await d.until(f"{d.name} false", 300), f"{time.time() - back:.0f} s after the start")
    note("the deleted person, too", "", await e.until("", 300), f"{time.time() - back:.0f} s")
    note("and the new one", f"{new.name} true", await new.until(f"{new.name} true", 300), f"{time.time() - back:.0f} s")
    await asyncio.sleep(3)
    note("both leavers are out", (0, False, False), (on_list([d.keys, e.keys]), d.conn.open, e.conn.open))
    if "--quick" in sys.argv:
        return

    # Longer than authentik tries. The relay is not told in the meantime.
    run(str(STACK / "stack.sh"), "stop-signin")
    away = time.time()
    await new.change(is_active=False)
    await f.delete()
    while time.time() - away < 1500:
        await asyncio.sleep(10)
        left = [t for t in (await api("GET", TASKS))[1]["results"] if t["actor_name"].endswith(("scim_sync_direct", "scim_sync_delete"))
                and t["state"] not in ("done", "rejected")]
        if not left:
            break
    note("authentik gave up while the server was away", [], [(t["actor_name"], t["state"]) for t in left], f"after {time.time() - away:.0f} s")
    run(str(STACK / "stack.sh"), "start-signin")
    await asyncio.sleep(5)
    observe("then, before a full sync, switched off and deleted", (new.here(), f.here()))
    st, says = await full_sync(scim)
    note("the full sync brings the one who was switched off", f"{new.name} false", await new.until(f"{new.name} false"), str(says))
    observe("the one who was deleted", f.here() or "gone")
    st, _ = await sc.check_session(f.login.session_token)
    observe("and their session", st)


if __name__ == "__main__":
    try:
        asyncio.run(main())
    finally:
        note("the server is back on the stack's settings", 0, restart())
        (HERE / "logs").mkdir(exist_ok=True)
        (HERE / "logs" / f"authentik-{RUN}.txt").write_text(compose("logs", "--no-log-prefix", "authentik-worker")[1])
        if "--keep" not in sys.argv:
            compose("rm", "-sf", *PARTS)
        path = HERE / "logs" / f"authentik-{RUN}.json"
        path.write_text(json.dumps({"started": RUN, "counts": COUNTS, "steps": RECORD}, indent=1, default=str))
        print(f"\n{COUNTS['PASS']} PASS, {COUNTS['FAIL']} FAIL. Record: {path}")
    sys.exit(1 if COUNTS["FAIL"] else 0)
