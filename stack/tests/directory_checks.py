#!/usr/bin/env python3
"""Directory sync (DESIGN.md section 19), against the real server program.

It needs no container: Python's standard library and Postgres's programs, of
which it starts a server of its own in a temporary folder. It starts the
server, the stand-in provider and two stand-in Buzz relays that check every
request to their operator API the way Buzz does, and it plays the directory
with the requests that Okta and Entra ID send by their documentation, and with
those that a real Okta sent on 2026-12-29 where they are others.

    cargo build --locked
    python3 -B stack/tests/directory_checks.py all

`cargo test` runs that too (tests/directory.rs). With a part's name in place
of `all`, only that one runs.

    --db URL     a Postgres where it may make databases (DIRECTORY_CHECKS_DB)
    --bin PATH   the server program (default target/debug/buzz-signin)
    --jobs N     how many parts at a time (default: one per processor)

Each part makes a database of its own and drops it. `all` runs these:

    scim     the token, Okta's and Entra's requests, filters, what is kept
    people   who joins, who leaves, blocks, unlinks, agents, guests, owners
    outages  a relay that doesn't answer
    restart  a relay that is down, and a restart meanwhile
    killed   the server killed with a request to a relay under way
    answers  relays whose answers are wrong or lost
    late     requests that a relay acts on late, or after newer ones
    restore  a restored backup; another match_claim; a relay taken out and back
    races    many changes of one person at once, sign-ins against leaves
    load     3,000 people in one go

And two need something more:

    upgrade  a database from 0.1.0 (--old PATH: that version's program)
    buzz     a real Buzz server (--buzz FILE: JSON with url, command_url,
             community_id, operator_origin, operator_key, owner)
"""
import argparse
import atexit
import base64
import hashlib
import http.client
import http.cookies
import json
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, urlencode, urlsplit

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE.parent / "testbed" / "lib"))
import nostr  # noqa: E402

CORE = "urn:ietf:params:scim:schemas:core:2.0:User"
ENTERPRISE = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"
PATCHOP = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
MEMBERS = "/operator/communities/members"
COUNTS, LOCK, KEPT = {"PASS": 0, "FAIL": 0}, threading.Lock(), threading.local()


def note(name, expect, got, detail=""):
    verdict = "PASS" if expect == got else "FAIL"
    with LOCK:
        COUNTS[verdict] += 1
        shown = "" if verdict == "PASS" else f": expected {expect!r}, got {got!r}"
        print(f"{verdict}  {name}{shown} {detail}"[:700], flush=True)
    return expect == got


def until(fn, seconds, step=0.05):
    end = time.time() + seconds
    while True:
        got = fn()
        if got or time.time() > end:
            return got
        time.sleep(step)


def took(fn, seconds):
    """Seconds until fn() was true, or None."""
    t = time.time()
    return round(time.time() - t, 2) if until(fn, seconds) else None


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


class Quiet(ThreadingHTTPServer):
    request_queue_size = 256
    daemon_threads = True

    def handle_error(self, request, client_address):
        pass


class Relay:
    """A Buzz relay's operator API and disconnect command. `mode`:
    ok; hang (no answer); swallow (does it, no answer); late (does it after
    `delay` seconds, no answer); error (500); other (200 from something else)."""

    def __init__(self, port, owner=None):
        self.port, self.origin = port, f"https://admin-{port}.buzz.test"
        self.url, self.community = f"wss://relay-{port}.test", str(uuid.uuid4())
        self.keys = nostr.Keys()
        self.members = {owner: "owner"} if owner else {}
        self.mode, self.delay, self.check_signatures = "ok", 0, True
        self.no_list, self.broken_after = False, None  # no member list at all; none after so many keys
        self.seen, self.asked, self.dropped, self.wrong, self.lock = set(), [], [], [], threading.Lock()
        self.server = None
        self.up()

    def settings(self):
        return (f'[[relays]]\nurl = "{self.url}"\ncommand_url = "http://127.0.0.1:{self.port}"\n'
                f'community_id = "{self.community}"\noperator_origin = "{self.origin}"\n'
                f'operator_key_file = "KEYS/operator-{self.port}"\n')

    def up(self):
        relay = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def answer(self, status, body):
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                relay.get(self)

            def do_POST(self):
                relay.post(self, self.rfile.read(int(self.headers.get("Content-Length", 0))))

        self.server = Quiet(("127.0.0.1", self.port), Handler)
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

    def down(self):
        self.server.shutdown()
        self.server.server_close()

    def signed(self, h, method, body):
        """What Buzz checks of a request, or why it is refused."""
        try:
            e = json.loads(base64.b64decode(h.headers["Authorization"].removeprefix("Nostr ")))
            tags = {t[0]: t[1] for t in e["tags"]}
            text = json.dumps([0, e["pubkey"], e["created_at"], e["kind"], e["tags"], e["content"]],
                              separators=(",", ":"), ensure_ascii=False)
            good = [e["id"] == hashlib.sha256(text.encode()).hexdigest(), e["kind"] == 27235,
                    abs(time.time() - e["created_at"]) <= 120, tags["u"] == self.origin + h.path,
                    tags["method"] == method, h.headers["Host"] == self.origin.split("://")[1],
                    body is None or tags["payload"] == hashlib.sha256(body).hexdigest(),
                    e["pubkey"] == self.keys.pubkey,
                    not self.check_signatures or nostr.verify(e["pubkey"], bytes.fromhex(e["id"]), bytes.fromhex(e["sig"]))]
            with self.lock:
                good.append(e["id"] not in self.seen)
                self.seen.add(e["id"])
        except Exception as e:  # noqa: BLE001
            good = [False, repr(e)]
        if not all(good):
            self.wrong.append(good)
        return all(good)

    def get(self, h):
        u = urlsplit(h.path)
        if u.path != MEMBERS:
            return h.answer(200, {"name": "stand-in"}) if u.path in ("/", "/info") else h.answer(404, {})
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        if self.mode == "hang":
            return time.sleep(12)
        if self.mode == "error" or self.no_list or (self.broken_after and "after" in q):
            return h.answer(500, {})
        if not self.signed(h, "GET", None):
            return h.answer(401, {"code": "unauthorized"})
        if q["community_id"] != self.community:
            return h.answer(404, {"code": "community_not_found"})
        with self.lock:
            rows = sorted(k for k in self.members if k > q.get("after", ""))
            page = rows[: self.broken_after or int(q["limit"])]
            body = {"members": [{"pubkey": k, "role": self.members[k]} for k in page],
                    "next_after": page[-1] if len(rows) > len(page) else None}
        return h.answer(200, body)

    def post(self, h, raw):
        body = json.loads(raw)
        if h.path == "/api/nip-fi/disconnect":
            if self.mode == "hang":
                return time.sleep(12)
            self.dropped.append((time.time(), body["pubkey"]))
            return h.answer(200, {"disconnected": True})
        if h.path != MEMBERS:
            return h.answer(404, {})
        key, action, mode = body["pubkey"], body["action"], self.mode
        self.asked.append((time.time(), action, key))
        if mode == "hang":
            return time.sleep(12)
        if mode == "error":
            return h.answer(500, {"code": "internal"})
        if mode == "other":
            return h.answer(200, {"hello": "world"})
        if not self.signed(h, "POST", raw):
            return h.answer(401, {"code": "unauthorized"})
        if body["community_id"] != self.community:
            return h.answer(404, {"code": "community_not_found"})
        if mode == "late":
            time.sleep(self.delay)
        elif self.delay:
            time.sleep(self.delay)
        with self.lock:
            if action == "remove" and self.members.get(key) == "owner":
                return h.answer(409, {"code": "is_owner"})
            changed = (key in self.members) == (action == "remove")
            if action == "add":
                self.members.setdefault(key, "member")
            else:
                self.members.pop(key, None)
        if mode in ("late", "swallow"):
            return None  # the connection ends without an answer
        return h.answer(200, {"community_id": self.community, "pubkey": key, "changed": changed})


def request(method, url, body=None, headers=None, timeout=30, keep=False):
    """With `keep` over a connection that this thread keeps open, as a
    directory does. Each new one takes a port of this machine for half a
    minute or more, and a Mac has 16,384 of them."""
    u = urlsplit(url)
    c = getattr(KEPT, "connection", None) if keep else None
    c = c or http.client.HTTPConnection(u.hostname, u.port, timeout=timeout)
    try:
        try:
            c.request(method, u.path + (f"?{u.query}" if u.query else ""), body, headers or {})
        except BrokenPipeError:
            pass  # refused before the body was read to its end
        r = c.getresponse()
        return r.status, r.headers, r.read()
    finally:
        if keep:
            KEPT.connection = c
        else:
            c.close()


class World:
    """The server with its provider, relays and database."""

    open = []

    def __init__(self, args, relays=2, match="sub", every=3600, directory=True, extra="", binary=None):
        self.args, self.base = args, args.base
        World.open.append(self)
        self.binary, self.proc = binary or args.bin, None
        self.server, self.provider = f"http://127.0.0.1:{self.base}", f"http://127.0.0.1:{self.base + 1}"
        self.dir = Path(tempfile.mkdtemp(prefix="directory-checks-"))
        self.db = f"bsi_dir_{self.base}_{secrets.token_hex(3)}"
        self.admin_sql(f"create database {self.db}")
        u = urlsplit(args.db)
        self.db_url = u._replace(path="/" + self.db).geturl()
        self.owner = nostr.Keys()
        self.relays = [Relay(self.base + 2 + i, self.owner.pubkey) for i in range(relays)]
        self.tokens = [secrets.token_urlsafe(24), secrets.token_urlsafe(24)]
        self.secret, self.log = secrets.token_hex(16), self.dir / "server.log"
        for i, t in enumerate(self.tokens):
            self.file(f"token-{i}", t + "\n")
        for r in self.relays:
            self.file(f"operator-{r.port}", r.keys.secret_hex + "\n")
        self.file("client", self.secret)
        self.match, self.every, self.directory, self.extra = match, every, directory, extra
        self.relay_settings = None
        self.configure()
        subprocess.run([self.binary, "new-master-secret", self.dir / "master"], check=True, capture_output=True)
        env = {**os.environ, "CLIENT_SECRET": self.secret}
        self.idp = subprocess.Popen([sys.executable, "-B", HERE / "stand_in_provider.py", str(self.base + 1)], env=env,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        until(lambda: self.reachable(self.provider + "/keys"), 10)

    def file(self, name, text):
        p = self.dir / name
        p.write_text(text)
        p.chmod(0o600)
        return p

    def configure(self):
        relays = self.relay_settings or "\n".join(r.settings() for r in self.relays)
        directory = (f'[directory]\ntoken_files = ["{self.dir}/token-0", "{self.dir}/token-1"]\n'
                     f'match_claim = "{self.match}"\ncompare_interval_seconds = {self.every}\n') if self.directory else ""
        self.file("signin.toml", f"""
public_url = "{self.server}"
listen = "127.0.0.1:{self.base}"
database_url = "{self.db_url}"
master_secret_files = ["{self.dir}/master"]
dev_insecure = true
jwks_refresh_interval_seconds = 0
publish_margin_seconds = 0
worker_tick_seconds = 1
{self.extra}
[oidc]
issuer = "{self.provider}"
client_id = "client"
client_secret_file = "{self.dir}/client"

[access]
rules = [{{ email_domains = ["team.test"] }}]

{directory}
{relays.replace("KEYS", str(self.dir))}
""")

    @staticmethod
    def reachable(url):
        try:
            return request("GET", url, timeout=2)[0] == 200
        except OSError:
            return False

    def admin_sql(self, q):
        return subprocess.run(["psql", self.args.db, "-tAqc", q], check=True, capture_output=True, text=True).stdout.strip()

    def sql(self, q):
        return subprocess.run(["psql", self.db_url, "-tAqc", q], check=True, capture_output=True, text=True).stdout.strip()

    def start(self, wait=True):
        with open(self.log, "ab") as log:
            self.proc = subprocess.Popen([self.binary, "--config", self.dir / "signin.toml", "serve"], stdout=log, stderr=log)
        if wait and not until(lambda: self.reachable(self.server + "/readyz"), 20):
            print(self.log.read_text()[-3000:])
            raise SystemExit("the server did not start")
        return self

    def kill(self, how=signal.SIGKILL):
        self.proc.send_signal(how)
        self.proc.wait(20)

    def cli(self, *args):
        r = subprocess.run([self.binary, "--config", self.dir / "signin.toml", *args], capture_output=True, text=True,
                           timeout=60)
        return r.returncode, r.stdout, r.stderr

    def record(self):
        return [json.loads(x) for x in self.cli("directory", "log")[1].splitlines()]

    def status(self):
        return [x for x in self.cli("status")[1].splitlines()
                if x.startswith(("directory:", "member list", "owner ", "comparing", "not matched", "restored"))]

    def close(self):
        World.open.remove(self)
        for p in (self.proc, self.idp):
            if p and p.poll() is None:
                p.kill()
                p.wait()
        for r in self.relays:
            self.note_wrong(r)
            r.down()
        self.admin_sql(f"drop database if exists {self.db} with (force)")
        if not COUNTS["FAIL"] and sys.exc_info()[0] is None:
            shutil.rmtree(self.dir)  # kept, with the server's log, when something failed

    @staticmethod
    def note_wrong(r):
        note(f"every request to the operator API at {r.port} was signed as Buzz wants it", [], r.wrong[:3])

    # The directory.
    def scim(self, method, path, body=None, token=0, headers=None, keep=False):
        h = {"Content-Type": "application/scim+json", "Accept": "application/scim+json"}
        if token is not None:
            h["Authorization"] = "Bearer " + (self.tokens[token] if isinstance(token, int) else token)
        raw = json.dumps(body) if isinstance(body, (dict, list)) else body
        s, h2, b = request(method, f"{self.server}/scim/v2{path}", raw, {**h, **(headers or {})}, keep=keep)
        return s, json.loads(b) if b else {}

    def announce(self, size):
        """The status for a body of this size, which is refused before it is sent."""
        c = http.client.HTTPConnection("127.0.0.1", self.base, timeout=10)
        c.putrequest("POST", "/scim/v2/Users")
        c.putheader("Authorization", f"Bearer {self.tokens[0]}")
        c.putheader("Content-Type", "application/scim+json")
        c.putheader("Content-Length", str(size))
        c.endheaders()
        try:
            return c.getresponse().status
        finally:
            c.close()

    def find(self, name, keep=False):
        s, j = self.scim("GET", f"/Users?filter={quote(f'userName eq {json.dumps(name)}')}&startIndex=1&count=100", keep=keep)
        return j["Resources"][0]["id"] if j.get("totalResults") else None

    def list_person(self, p, active=True):
        s, j = self.scim("POST", "/Users", okta_person(p.email, p.external, active))
        assert s == 201, (s, j)
        p.id = j["id"]
        return p

    def switch(self, p, active, style="okta"):
        if style == "okta":
            body = {"schemas": [PATCHOP], "Operations": [{"op": "replace", "value": {"active": active}}]}
        else:
            body = {"schemas": [PATCHOP], "Operations": [{"op": "Replace", "path": "active", "value": str(active)}]}
        return self.scim("PATCH", f"/Users/{p.id}", body)

    def on(self, keys):
        """On which relays' lists the key is, as 0s and 1s."""
        return "".join("1" if keys.pubkey in r.members else "0" for r in self.relays)

    def leaked(self, *needles):
        """Which of these are in the database or the log."""
        dump = subprocess.run(["pg_dump", "--data-only", self.db_url], capture_output=True, text=True).stdout
        if not dump:  # pg_dump may be missing or older than the server
            tables = self.sql("select string_agg(tablename, ' ') from pg_tables where schemaname = 'public'").split()
            dump = "".join(self.sql(f"select t::text from {t} t") for t in tables)
        text = dump + self.log.read_text()
        assert "directory_people" in dump or len(dump) > 100
        return [n for n in needles if n in text]


class Person:
    def __init__(self, w, name, external=None, **claims):
        self.w, self.sub = w, f"{name}-{secrets.token_hex(3)}"
        self.email, self.external = f"{self.sub}@team.test", external or self.sub
        self.keys, self.id, self.jar, self.session = nostr.Keys(), None, {}, None
        self.at_provider(email=self.email, extra=claims)

    def at_provider(self, **fields):
        request("POST", f"{self.w.provider}/person", json.dumps({"sub": self.sub, **fields}))

    def browse(self, url, stop=None):
        """Follows redirects as a browser does, up to the app's address, or
        to the first that begins with `stop`."""
        for _ in range(8):
            if stop and url.startswith(stop):
                return url
            if url.startswith("http://127.0.0.1:1/"):
                return {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}
            at_server = url.startswith(self.w.server)
            cookies = "; ".join(f"{k}={v}" for k, v in self.jar.items()) if at_server else f"person={self.sub}"
            s, h, b = request("GET", url, headers={"Cookie": cookies})
            for c in h.get_all("set-cookie") or []:
                for k, m in http.cookies.SimpleCookie(c).items():
                    self.jar[k] = m.value
            if s not in (302, 303):
                return {"error": f"stopped at {url.split('?')[0]} with {s}"}
            url = h["location"]
        return {"error": "too many redirects"}

    def code(self, stop=None):
        self.handoff = b64u(secrets.token_bytes(32))
        q = {"return_to": "http://127.0.0.1:1/cb", "handoff_challenge_method": "S256", "state": "s",
             "handoff_challenge": b64u(hashlib.sha256(self.handoff.encode()).digest())}
        self.jar = {}
        return self.browse(f"{self.w.server}/v1/login/start?{urlencode(q)}", stop)

    def exchange(self, code):
        s, _, b = request("POST", f"{self.w.server}/v1/login/exchange",
                          json.dumps({"code": code, "handoff_secret": self.handoff}), {"Content-Type": "application/json"})
        return json.loads(b)

    def sign_in(self):
        """None when signed in, or the error the app was given."""
        got = self.code()
        if "code" not in got:
            return got.get("error")
        j = self.exchange(got["code"])
        self.session = j.get("session_token")
        return None if self.session else j.get("error")

    def session_status(self):
        return request("GET", f"{self.w.server}/v1/session", headers={"Authorization": f"Bearer {self.session}"})[0]

    def signed_post(self, path, body, keys, kind, bearer=None):
        url = f"{self.w.server}{path}"
        proof = nostr.event(keys, 27235, "", [["u", url], ["method", "POST"], ["nonce", secrets.token_hex(8)],
                                              ["payload", hashlib.sha256(body.encode()).hexdigest()]])
        h = {"Content-Type": kind, "Nostr-Authorization": "Nostr " + base64.b64encode(json.dumps(proof).encode()).decode()}
        if bearer:
            h["Authorization"] = f"Bearer {bearer}"
        s, _, b = request("POST", url, body, h)
        return s, json.loads(b)

    def assertion(self, relay=0, keys=None):
        """The status, retried while a cutoff passes (a few seconds)."""
        for _ in range(8):
            s, j = self.signed_post("/v1/identity/assertions", json.dumps(
                {"relay_url": self.w.relays[relay].url, "nostr_pubkey": (keys or self.keys).pubkey}),
                keys or self.keys, "application/json", self.session)
            if s != 503:
                return s
            time.sleep(0.5)
        return s

    def grant(self, agent):
        msg = hashlib.sha256(f"nostr:agent-auth:{agent.pubkey}:".encode()).digest()
        s, j = self.signed_post("/v1/nip-fi/agent-grant", urlencode({
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange", "subject_token": self.session,
            "subject_token_type": "urn:nostr:params:oauth:token-type:nip-fa-session",
            "requested_token_type": "urn:nostr:params:oauth:token-type:nip-fi-agent-grant", "agent_pubkey": agent.pubkey,
            "owner_attestation": json.dumps(["auth", self.keys.pubkey, "", self.keys.sign(msg).hex()])}),
            agent, "application/x-www-form-urlencoded")
        return j.get("access_token")

    def agent_assertion(self, agent, grant):
        return self.signed_post("/v1/nip-fi/agent-assertion", json.dumps(
            {"relay_url": self.w.relays[0].url, "nostr_pubkey": agent.pubkey}), agent, "application/json", grant)[0]

    def join(self):
        """Signs in and links the key."""
        assert self.sign_in() is None
        assert self.assertion() == 200
        return self


def okta_person(name, external, active=True, **more):
    return {"schemas": [CORE], "userName": name, "name": {"givenName": "Test", "familyName": "User"},
            "emails": [{"primary": True, "value": name, "type": "work"}], "displayName": "Test User", "locale": "en-US",
            "externalId": external, "groups": [], "password": "1mz050nq", "active": active, **more}


def part_scim(args):
    w = World(args, relays=1, extra='trusted_proxies = ["10.0.0.0/8"]\n[rate_limits]\nfailed_credentials = { burst = 12, per_minute = 600 }')
    w.start()
    missing = str(uuid.uuid4())
    refused = {json.dumps(w.scim(m, p, b, token=t)) for t in (None, "wrong", w.tokens[0][:-1], w.tokens[0] + "x")
               for m, p, b in [("GET", "/Users", None), ("POST", "/Users", "{"), ("GET", "/nothing", None)]}
    note("without the token every path gives one and the same 401", 1, len(refused), str(refused))
    note("and it is a SCIM error with 401", (401, "401"), (lambda r: (r[0], r[1]["status"]))(json.loads(refused.pop())))
    time.sleep(0.3)
    many = [w.scim("GET", "/Users", token=f"guess-{i}")[0] for i in range(20)]
    note("too many wrong tokens from one address are refused like other failed credentials", True, 429 in many, str(many))
    both = [(w.scim("GET", "/Users", token=f"more-{i}")[0], w.scim("GET", "/Users")[0]) for i in range(20)]
    note("the right one is good all the while", (True, {200}), (429 in [b[0] for b in both], {b[1] for b in both}), str(both))
    note("both tokens are good", [200, 200], [w.scim("GET", "/Users", token=i)[0] for i in (0, 1)])

    # Okta: its connection test, then a person's life.
    s, j = w.scim("GET", "/Users?startIndex=1&count=2")
    note("Okta's connection test: an empty list", (200, 0, 1, []), (s, j["totalResults"], j["startIndex"], j["Resources"]))
    note("Okta looks for the user name first and finds nobody", None, w.find("kim@team.test"))
    phone, street = "+1 555 013 7788", "17 Hidden Lane"
    s, j = w.scim("POST", "/Users", okta_person("kim@team.test", "00u1abcd", phoneNumbers=[{"value": phone}],
                                                addresses=[{"streetAddress": street}]))
    kim = j["id"]
    note("Okta creates a person", (201, "kim@team.test", "00u1abcd", True, f"{w.server}/scim/v2/Users/{kim}"),
         (s, j["userName"], j["externalId"], j["active"], j["meta"]["location"]))
    note("and finds them, in any case", kim, w.find("KIM@Team.test"))
    s, j = w.scim("PUT", f"/Users/{kim}", {"schemas": [CORE], "id": kim, "userName": "kim@team.test", "active": False,
                                         "name": {"givenName": "Another", "familyName": "User"}, "groups": []})
    note("a PUT without externalId switches them off, and the externalId stays", (200, False, "00u1abcd"),
         (s, j["active"], j.get("externalId")))
    s, j = w.scim("PATCH", f"/Users/{kim}", {"schemas": [PATCHOP], "Operations": [{"op": "replace", "value": {"active": True}}]})
    note("and on again with a PATCH", (200, True), (s, j["active"]))
    s, j = w.scim("GET", "/Groups?startIndex=1&count=100")
    note("groups: an empty list, and none can be made", (200, 0, 501), (s, j["totalResults"], w.scim("POST", "/Groups", {})[0]))

    # Entra: its connection test, then a person's life.
    s, j = w.scim("GET", f"/Users?filter={quote(f'userName eq {chr(34)}{uuid.uuid4()}{chr(34)}')}")
    note("Entra's connection test: an unknown user name is an empty list", (200, 0), (s, j["totalResults"]))
    entra = {"schemas": [CORE, ENTERPRISE], "externalId": "oid-1", "userName": "Lee@team.test", "active": True,
             "addresses": None, "displayName": "Lee", "emails": [{"primary": True, "type": "work", "value": "lee@team.test"}],
             "meta": {"resourceType": "User"}, "name": {"formatted": "Lee", "familyName": "L", "givenName": "L"}, "roles": [],
             ENTERPRISE: {"department": "Secret Projects", "manager": None}}
    s, j = w.scim("POST", "/Users", entra)
    lee = j["id"]
    note("Entra creates a person", (201, "oid-1"), (s, j["externalId"]))
    for f in ("externalId eq oid-1", 'externalId eq "oid-1"', 'userName eq "lee@team.test"',
              f'id eq "{lee}" and active eq true'):
        s, j = w.scim("GET", f"/Users?filter={quote(f)}")
        note(f"filter {f}", (200, [lee]), (s, [r["id"] for r in j["Resources"]]))
    ops = [{"op": "Replace", "path": "displayName", "value": "Lee K"}, {"op": "Add", "path": 'emails[type eq "work"].value', "value": "x@y"},
           {"op": "Add", "path": f"{ENTERPRISE}:manager", "value": [{"$ref": "x", "value": "y"}]},
           {"op": "Replace", "path": "userName", "value": "lee.k@team.test"}]
    s, j = w.scim("PATCH", f"/Users/{lee}", {"schemas": [PATCHOP], "Operations": ops})
    note("Entra's patch with attributes that aren't kept", (200, "lee.k@team.test", True), (s, j["userName"], j["active"]))
    s, j = w.scim("PATCH", f"/Users/{lee}", {"schemas": [PATCHOP], "Operations": [{"op": "Replace", "path": "active", "value": "False"}]})
    note('Entra switches them off with "False" as text', (200, False), (s, j["active"]))
    s, j = w.scim("GET", f"/Users/{lee}")
    note("they are still listed", (200, False), (s, j["active"]))
    note("Entra deletes them", (204, 404, 404, 404), (w.scim("DELETE", f"/Users/{lee}")[0], w.scim("GET", f"/Users/{lee}")[0],
                                                     w.scim("DELETE", f"/Users/{lee}")[0], w.scim("PATCH", f"/Users/{missing}", {"Operations": []})[0]))

    # One externalId, one person.
    s, j = w.scim("POST", "/Users", okta_person("other@team.test", "00u1abcd"))
    note("a second person with the same externalId: 409", (409, "uniqueness"), (s, j.get("scimType")))
    note("and with the same user name", 409, w.scim("POST", "/Users", okta_person("KIM@team.test", "z"))[0])
    s, j = w.scim("POST", "/Users", okta_person("other@team.test", "00u2"))
    other = j["id"]
    note("nor by PUT or PATCH", (409, 409), (w.scim("PUT", f"/Users/{other}", okta_person("other@team.test", "00u1abcd"))[0],
         w.scim("PATCH", f"/Users/{other}", {"Operations": [{"op": "replace", "path": "externalId", "value": "00u1abcd"}]})[0]))
    w.scim("PATCH", f"/Users/{other}", {"Operations": [{"op": "replace", "path": "active", "value": False}]})
    s, j = w.scim("POST", "/Users", okta_person("OTHER@team.test", "00u3"))
    note("the user name of somebody switched off can pass to a newcomer", (201, j.get("id")), (s, w.find("other@team.test")))
    s, old = w.scim("GET", f"/Users/{other}")
    note("whose old entry stays", (200, "other@team.test", "00u2", False), (s, old.get("userName"), old.get("externalId"), old.get("active")))
    note("also through a change of something else", 200, w.scim("PATCH", f"/Users/{other}", {"Operations": [
        {"op": "replace", "path": "externalId", "value": "00u2b"}]})[0])
    note("and can't be switched on under that name", 409,
         w.scim("PATCH", f"/Users/{other}", {"Operations": [{"op": "replace", "path": "active", "value": True}]})[0])
    note("but under another", (200, other), (w.scim("PATCH", f"/Users/{other}", {"Operations": [
        {"op": "replace", "value": {"active": True, "userName": "other2@team.test"}}]})[0], w.find("other2@team.test")))
    w.scim("DELETE", f"/Users/{j.get('id')}")
    s, j = w.scim("POST", "/Users", okta_person("none@team.test", None))
    note("a person may have no externalId, and two may", (201, False, 201),
         (s, "externalId" in j, w.scim("POST", "/Users", okta_person("none2@team.test", ""))[0]))
    everyone = [r["id"] for i in range(1, 9, 3) for r in w.scim("GET", f"/Users?startIndex={i}&count=3")[1]["Resources"]]
    note("pages have everyone once, in one order", (4, 4), (len(everyone), len(set(everyone))))
    bad = {"not JSON": ("POST", "/Users", "{"), "no user name": ("POST", "/Users", {"externalId": "q"}),
           "a NUL": ("POST", "/Users", {"userName": "a\u0000b"}), "a wrong active": ("POST", "/Users", {"userName": "q", "active": "x"}),
           "a wrong filter": ("GET", "/Users?filter=" + quote("userName is x"), None), "a wrong count": ("GET", "/Users?count=x", None)}
    note("what can't be read gets 400", {k: 400 for k in bad}, {k: w.scim(*v)[0] for k, v in bad.items()})
    note("a NUL in a filter is nobody", (200, 0), (lambda r: (r[0], r[1].get("totalResults")))(
        w.scim("GET", "/Users?filter=" + quote('userName eq "a\\u0000"'))))
    note("a body over 1 MiB gets 413", 413, w.announce((1 << 20) + 1))
    note("the documents about the service", [200] * 5, [w.scim("GET", p)[0] for p in (
        "/ServiceProviderConfig", "/ResourceTypes", "/ResourceTypes/User", "/Schemas", f"/Schemas/{CORE}")])
    time.sleep(0.2)  # until this address may fail once more, after the guesses above
    note("only the token's holder sees people", 401, w.scim("GET", f"/Users/{kim}", token=None)[0])
    note("nothing else that was sent is stored or logged, nor a token or the operator's key", [],
         w.leaked("1mz050nq", phone, street, "Secret Projects", *w.tokens, w.relays[0].keys.secret_hex))
    note("status counts them", "directory: 4 active, 0 inactive", w.status()[0])

    # Configuration.
    code, out, _ = w.cli("check-config")
    note("check-config asks the operator API", (0, True), (code, f"member list {w.relays[0].url}: OK" in out), out[-300:])
    w.relay_settings = "\n".join(x for x in w.relays[0].settings().splitlines() if "operator_key_file" not in x)
    w.configure()
    code, _, err = w.cli("check-config")
    note("check-config says what is missing", (True, True), (code != 0, "missing operator_key_file" in err), err[-300:])
    w.kill(signal.SIGTERM)
    w.start(wait=False)
    note("and the server doesn't start", True, w.proc.wait(10) != 0)
    w.relay_settings, w.directory = None, False
    w.configure()
    w.start()
    note("without [directory] there is no /scim/v2, for any token", (404, 404), tuple(
        request("GET", f"{w.server}/scim/v2/Users", headers={"Authorization": f"Bearer {t}"})[0] for t in (w.tokens[0], "x")))
    note("and status has no line about it", [], w.status())
    w.close()


def part_people(args):
    w = World(args).start()  # no comparison that could make up for a change that got lost
    a, b = w.relays
    guest, stranger = nostr.Keys(), Person(w, "stranger")
    for r in w.relays:
        r.members[guest.pubkey] = "member"
        r.members[stranger.keys.pubkey] = "member"

    # Joining.
    kim = w.list_person(Person(w, "kim"))
    kim.sign_in()
    note("listed and signed in, without a key: on no list", ("00", []), (w.on(kim.keys), w.record()))
    s = kim.assertion()
    note("with the first assertion they are already on that relay's list", (200, True), (s, kim.keys.pubkey in a.members))
    t = took(lambda: w.on(kim.keys) == "11", 5)
    note("and on the other within seconds", True, t is not None, f"{t} s")
    ann = Person(w, "ann").join()
    note("signed in and not listed: on no list", "00", w.on(ann.keys))
    w.list_person(ann)
    t = took(lambda: w.on(ann.keys) == "11", 5)
    note("listed later, with a known key: on the lists at once", True, t is not None, f"{t} s")
    agent, by_hand = nostr.Keys(), nostr.Keys()
    grants = {k: kim.grant(k) for k in (agent, by_hand)}
    a.members[by_hand.pubkey] = "member"
    note("their agents work, and none is put on a list", (200, 200, "00"),
         (*(kim.agent_assertion(k, g) for k, g in grants.items()), w.on(agent)))

    # Leaving, as Okta and as Entra say it, and by deletion.
    t0 = time.time()
    s, _ = w.switch(kim, False)
    note("the directory gets its answer at once", (200, True), (s, time.time() - t0 < 1), f"{time.time() - t0:.2f} s")
    note("their session and their agent's grant have ended", (401, 401),
         (kim.session_status(), kim.agent_assertion(agent, grants[agent])))
    t = took(lambda: w.on(kim.keys) == "00" and by_hand.pubkey not in a.members, 5)
    note("their key and their agent's are off every list", True, t is not None, f"{t} s")
    t = took(lambda: all(kim.keys.pubkey in [d[1] for d in r.dropped] for r in w.relays), 5)
    note("and each relay was told to disconnect them", True, t is not None, f"{t} s")
    note("they can't sign in", "access_denied", kim.sign_in())
    time.sleep(2.5)
    note("the guest and the stranger are still on the lists", ("11", "11"), (w.on(guest), w.on(stranger.keys)))
    w.switch(kim, True)
    note("listed as active again: back on the lists", True, bool(until(lambda: w.on(kim.keys) == "11", 5)))
    note("and they can sign in", (None, 200), (kim.sign_in(), kim.assertion()))
    note("their agent's key was not put back", "00", w.on(by_hand))
    a.members[by_hand.pubkey] = "member"  # by an admin's hand
    w.switch(kim, False, "entra")
    note("a second leave, in Entra's words, takes both off again", True,
         bool(until(lambda: w.on(kim.keys) == "00" and by_hand.pubkey not in a.members, 5)))
    w.scim("DELETE", f"/Users/{ann.id}")
    note("a deleted person has left too", (True, 401, "access_denied"),
         (bool(until(lambda: w.on(ann.keys) == "00", 5)), ann.session_status(), ann.sign_in()))
    w.list_person(ann)
    note("until they are listed again", (True, None), (bool(until(lambda: w.on(ann.keys) == "11", 5)), ann.sign_in()))
    new = w.list_person(Person(w, "new"), active=False)
    note("somebody who never signed in can't, once listed as inactive", "access_denied", new.sign_in())
    gone = w.list_person(Person(w, "gone"))
    w.scim("DELETE", f"/Users/{gone.id}")
    note("nor when deleted before they ever did", "access_denied", gone.sign_in())

    # Matching.
    joe = Person(w, "joe").join()
    w.scim("POST", "/Users", okta_person(joe.email, "somebody-else"))
    time.sleep(0.5)
    note("the same email with another externalId is somebody else", ("00", 200), (w.on(joe.keys), joe.session_status()))
    pat = w.list_person(Person(w, "pat")).join()
    s, _ = w.scim("PATCH", f"/Users/{pat.id}", {"Operations": [{"op": "Replace", "path": "externalId", "value": "changed"}]})
    # The leave comes while the join is still on its way, and a relay can take
    # the join last. The removal goes out again after five seconds.
    note("whoever signed in with the old externalId has left", (200, True, 401, "access_denied"),
         (s, bool(until(lambda: w.on(pat.keys) == "00", 10)), pat.session_status(), pat.sign_in()))
    # As the real Okta says it: it reads the entry and sends it back whole, with
    # `active` changed. When a user name passes to somebody else, it switches the
    # old entry on like that, reads it again, and writes the new person into it.
    def sent_back(entry, **changes):
        _, j = w.scim("GET", f"/Users/{entry}")
        return w.scim("PUT", f"/Users/{entry}", {**j, **changes})

    lou = w.list_person(Person(w, "lou")).join()
    until(lambda: w.on(lou.keys) == "11", 5)
    sent_back(lou.id, active=False)
    note("a leave as Okta sends it", (True, 401), (bool(until(lambda: w.on(lou.keys) == "00", 5)), lou.session_status()))
    rob = Person(w, "rob")
    note("the user name passes on: Okta finds the old entry by it", lou.id, w.find(lou.email))
    sent_back(lou.id, active=True)
    # Okta sends the second 0.2 seconds later, when the relays have confirmed
    # the first. `late` and `races` have changes that overtake each other.
    until(lambda: all(x["done_at"] for x in w.record() if x["pubkey"] == lou.keys.pubkey), 5)
    s, j = sent_back(lou.id, externalId=rob.external, name={"givenName": "Rob", "familyName": "User"}, displayName="Rob User")
    note("and makes it the new person's", (200, rob.external, True), (s, j["externalId"], j["active"]))
    note("who can sign in and is put on the lists", (None, 200, True),
         (rob.sign_in(), rob.assertion(), bool(until(lambda: w.on(rob.keys) == "11", 5))))
    note("while the one before stays out", (True, "access_denied"),
         (bool(until(lambda: w.on(lou.keys) == "00", 5)), lou.sign_in()))
    out = w.list_person(Person(w, "out"))
    out.at_provider(email="out@elsewhere.test")
    note("the access rules still decide who may sign in", "access_denied", out.sign_in())

    # Renamed at the directory while switched off: the way out that
    # OPERATORS.md names.
    eve = w.list_person(Person(w, "eve")).join()
    w.switch(eve, False)
    anew = okta_person("eve-renamed@team.test", eve.external)
    note("somebody back under a new name gets a 409 while their old entry is there", 409, w.scim("POST", "/Users", anew)[0])
    s, j = w.scim("GET", "/Users?filter=" + quote(f'externalId eq "{eve.external}"'))
    note("which is found by its externalId", [eve.id], [x["id"] for x in j["Resources"]])
    # The delete takes the key off once more. That request can reach a relay
    # after the join, which is why the join goes out again after five seconds.
    w.scim("DELETE", f"/Users/{eve.id}")
    note("and once it is deleted they are back", (201, True, None),
         (w.scim("POST", "/Users", anew)[0], bool(until(lambda: w.on(eve.keys) == "11", 10)), eve.sign_in()))

    # Block, unlink, a refused refresh.
    w.list_person(sam := Person(w, "sam")).join()
    until(lambda: w.on(sam.keys) == "11", 5)
    bot = nostr.Keys()
    grant = sam.grant(bot)
    a.members[bot.pubkey] = "member"
    w.cli("agents", "revoke", bot.pubkey)
    time.sleep(1)
    note("an agent revoked alone has no access and is left on the list", (401, True),
         (sam.agent_assertion(bot, grant), bot.pubkey in a.members))
    w.cli("users", "block", sam.sub)
    note("a block takes them off the lists, and that agent's key as well", True,
         bool(until(lambda: w.on(sam.keys) == "00" and bot.pubkey not in a.members, 5)))
    w.switch(sam, False), w.switch(sam, True)
    time.sleep(2.5)
    note("which the directory can't undo", ("00", "access_denied"), (w.on(sam.keys), sam.sign_in()))
    w.cli("users", "unblock", sam.sub)
    note("an unblock puts them back", (True, None), (bool(until(lambda: w.on(sam.keys) == "11", 5)), sam.sign_in()))
    w.cli("users", "block", sam.sub), w.switch(sam, False), w.cli("users", "unblock", sam.sub)
    time.sleep(2.5)
    note("but can't undo a leave", ("00", "access_denied"), (w.on(sam.keys), sam.sign_in()))
    w.cli("users", "revoke", ann.sub)
    time.sleep(1)
    note("a revoke is no leave", "11", w.on(ann.keys))
    ann.sign_in()
    ann.at_provider(end_tokens=True)
    w.sql(f"update accounts set last_check_at = 0, signin_hold_until = null, signin_mark = null, signin_mark_at = null "
          f"where provider_subject = '{ann.sub}'")
    ended = until(lambda: ann.session_status() == 401, 15)
    time.sleep(1)
    note("a refused refresh ends the session and is no leave", (True, "11"), (ended, w.on(ann.keys)))
    ann.sign_in()
    old, ann.keys = ann.keys, nostr.Keys()
    time.sleep(1.1)
    w.cli("users", "unlink", ann.sub)
    note("after an unlink the old key comes off", True, bool(until(lambda: w.on(old) == "00", 5)))
    time.sleep(1.1)
    note("and the new one goes on with the next sign-in", (None, 200, True),
         (ann.sign_in(), ann.assertion(), bool(until(lambda: w.on(ann.keys) == "11", 5))))
    note("the old one stays off", "00", w.on(old))

    # Back on a list by an admin's hand, and then out once more.
    def put_back(p, *more):
        until(lambda: w.on(p.keys) == "00", 5)
        for r in w.relays:
            r.members.update({k.pubkey: "member" for k in (p.keys, *more)})

    for name, out in (("deleted", lambda p: w.scim("DELETE", f"/Users/{p.id}")), ("switched off", lambda p: w.switch(p, False, "entra")),
                      ("blocked", lambda p: w.cli("users", "block", p.sub)), ("unlinked", lambda p: w.cli("users", "unlink", p.sub))):
        p, agent = w.list_person(Person(w, name.replace(" ", ""))).join(), nostr.Keys()
        assert p.grant(agent)
        until(lambda: w.on(p.keys) == "11", 5)
        w.switch(p, False)
        put_back(p, agent)
        out(p)
        t = took(lambda: w.on(p.keys) == w.on(agent) == "00", 10)
        note(f"a leaver whose key is back by hand is off again when {name}, and so is their agent", True, t is not None and t < 5, f"{t} s")

    # An owner.
    boss = w.list_person(Person(w, "boss"))
    boss.keys = w.owner
    boss.join()
    w.switch(boss, False)
    line = f"owner {a.url}: {boss.email} has left but owns the community, so name another owner"
    note("an owner who left: status says so", True, bool(until(lambda: line in w.status(), 5, 0.3)), str(w.status()))
    note("isn't counted as waiting", True, f"member list {a.url}: 0 waiting" in w.status())
    note("and has no access", (401, "access_denied"), (boss.session_status(), boss.sign_in()))

    w.cli("users", "block", boss.sub), w.switch(boss, True)
    line = f"owner {a.url}: {boss.email} is blocked or has a new key but owns the community, so name another owner"
    note("an owner who is only blocked isn't said to have left", True, bool(until(lambda: line in w.status(), 5, 0.3)), str(w.status()))

    # In step.
    w.switch(kim, True)
    until(lambda: w.on(kim.keys) == "11" and all("0 waiting" in x for x in w.status() if x.startswith("member list")), 5)
    w.kill()
    w.every = 2
    w.configure()
    w.start()
    time.sleep(2.5)
    a.members = {w.owner.pubkey: "owner", guest.pubkey: "member", pat.keys.pubkey: "member", by_hand.pubkey: "member",
                 stranger.keys.pubkey: "member"}
    note("a relay restored from an old backup is put right", (True, True),
         (bool(until(lambda: kim.keys.pubkey in a.members and pat.keys.pubkey not in a.members, 6)), guest.pubkey in a.members))
    time.sleep(2.5)
    note("guests, strangers and an agent an admin put back stay", (True, True, True),
         tuple(k in a.members for k in (guest.pubkey, stranger.keys.pubkey, by_hand.pubkey)))
    a.broken_after = 2
    a.members = {k: "member" for k in sorted(x for x in a.members if x != kim.keys.pubkey)}
    # A join or leave from before may go out once more meanwhile (`late`).
    asked, known = len(a.asked), w.record()
    failed = bool(until(lambda: any(x.startswith(f"comparing {a.url} failed") for x in w.status()), 8, 0.3))
    before, after = ([x[1:] for x in part] for part in (a.asked[:asked], a.asked[asked:]))
    note("a list that breaks off is compared with nothing, and status says so", (True, [], []),
         (failed, [x for x in w.record() if x not in known], [x for x in after if x not in before]))
    a.broken_after = None
    note("and compared once it can be read", True, bool(until(lambda: kim.keys.pubkey in a.members, 8)))

    # The record.
    log = w.record()
    mine = [(x["event"], x["relay"]) for x in log if x["pubkey"] == by_hand.pubkey]
    note("the record names an agent under its owner", {kim.email}, {x["user_name"] for x in log if x["pubkey"] == by_hand.pubkey}, str(mine))
    note("each line has the fields the design names, in order",
         {("event", "user_name", "external_id", "pubkey", "relay", "due_at", "done_at", "problem")}, {tuple(x) for x in log})
    note("every line but the owner's is done or overtaken", [], [x for x in log if not x["done_at"] and "owns" not in (x["problem"] or "")
                                                                 and "overtook" not in (x["problem"] or "")])
    note("nobody the directory never listed is in it", [], [x for x in log if x["pubkey"] in (
        joe.keys.pubkey, guest.pubkey, stranger.keys.pubkey)])
    note("status has a line for each relay", 2, len([x for x in w.status() if x.startswith("member list")]), str(w.status()))
    w.close()


def part_outages(args):
    w = World(args, every=3600).start()
    a, b = w.relays
    dan = w.list_person(Person(w, "dan"))
    dan.sign_in()
    a.mode = "hang"
    t0 = time.time()
    s = dan.assertion()
    t = time.time() - t0
    note("a relay that doesn't answer holds the first assertion up for five seconds", (200, True), (s, 4.5 < t < 6), f"{t:.2f} s")
    note("the other relay has the person by then", True, dan.keys.pubkey in b.members)
    t0 = time.time()
    w.switch(dan, False)
    note("the directory doesn't wait for it", True, time.time() - t0 < 1, f"{time.time() - t0:.2f} s")
    note("nor does the other relay", True, bool(until(lambda: dan.keys.pubkey not in b.members, 5)))
    waiting = until(lambda: [x for x in w.record() if not x["done_at"] and x["event"] == "left" and "answer" in (x["problem"] or "")], 20, 0.5)
    note("the record says what is in the way", [a.url], [x["relay"] for x in waiting or []], str(waiting))
    a.mode = "ok"
    a.members[dan.keys.pubkey] = "member"
    t = took(lambda: dan.keys.pubkey not in a.members, 60)
    note("within a minute of answering again it has the leave", True, t is not None, f"{t} s")

    w.close()


def part_restart(args):
    w = World(args, every=3600).start()
    a, b = w.relays
    may = w.list_person(Person(w, "may"))
    may.sign_in()
    a.delay, got = 3, []
    waits = threading.Thread(target=lambda: got.append(may.signed_post("/v1/identity/assertions", json.dumps(
        {"relay_url": a.url, "nostr_pubkey": may.keys.pubkey}), may.keys, "application/json", may.session)))
    waits.start()
    until(lambda: a.asked, 5)
    w.switch(may, False)
    waits.join()
    a.delay = 0
    note("an app whose person leaves while it waits for the join gets no assertion", (401, "session_required"),
         (got[0][0], got[0][1].get("error")))

    # An agent on both lists, and a relay that is down while its owner is off.
    kai, agent = w.list_person(Person(w, "kai")).join(), nostr.Keys()
    until(lambda: w.on(kai.keys) == "11", 5)
    assert kai.grant(agent)
    for r in w.relays:
        r.members[agent.pubkey] = "member"
    a.down()
    w.switch(kai, False)
    until(lambda: w.on(kai.keys) == "10", 5)
    w.switch(kai, True)
    until(lambda: w.on(kai.keys) == "11", 5)
    a.up()
    note("an agent's key comes off every list with its owner, also off one that was down until the owner was back", True,
         bool(until(lambda: w.on(agent) == "00", 45)), w.on(agent))
    note("where the owner stays", "11", w.on(kai.keys))
    a.down()
    eve = w.list_person(Person(w, "eve"))
    eve.sign_in()
    t0 = time.time()
    note("a relay that is down holds nobody up", (200, True), (eve.assertion(), time.time() - t0 < 2), f"{time.time() - t0:.2f} s")
    note("status counts what waits", True, f"member list {a.url}: 1 waiting" in w.status(), str(w.status()))
    w.kill()
    a.no_list = True  # so that only the queue can bring it there
    a.up()
    w.start()
    t = took(lambda: eve.keys.pubkey in a.members, 60)
    note("after a kill and a restart the change goes on", True, t is not None, f"{t} s")

    w.close()


def part_killed(args):
    w = World(args).start()
    a, b = w.relays
    eve = w.list_person(Person(w, "eve")).join()
    until(lambda: w.on(eve.keys) == "11", 5)
    a.mode, a.delay = "ok", 3
    n = len(a.asked)
    w.switch(eve, False)
    until(lambda: len(a.asked) > n, 5)
    w.kill()
    a.delay = 0
    time.sleep(3.2)
    a.members[eve.keys.pubkey] = "member"  # as if that request had been lost
    a.no_list = True  # so that only the queue can take it off
    w.start()
    t = took(lambda: eve.keys.pubkey not in a.members, 60)
    note("killed with the request under way: it is sent again", True, t is not None, f"{t} s")

    w.close()


def part_answers(args):
    w = World(args).start()
    a, b = w.relays
    eve = w.list_person(Person(w, "eve")).join()
    until(lambda: w.on(eve.keys) == "11", 5)
    w.switch(eve, False)
    until(lambda: w.on(eve.keys) == "00", 5)
    for mode, words in (("error", "500"), ("other", "something other"), ("swallow", "broke off")):
        a.mode = mode
        w.switch(eve, True)
        got = until(lambda: [x for x in w.record() if not x["done_at"] and words in (x["problem"] or "")], 10, 0.3)
        note(f"an answer that is no confirmation ({mode}) doesn't count as one", 1, len(got or []), str(w.record()[-2:]))
        a.mode = "ok"
        w.switch(eve, False)
        until(lambda: eve.keys.pubkey not in a.members and eve.keys.pubkey not in b.members, 60)
        note(f"after {mode}: off both lists", "00", w.on(eve.keys))

    w.note_wrong(b)
    b.keys = nostr.Keys()  # not this server's operator any more
    w.switch(eve, True)
    note("a refused operator key is named in the record", True, bool(until(
        lambda: any("operator" in (x["problem"] or "") and x["relay"] == b.url for x in w.record()), 10, 0.3)))
    b.wrong.clear()
    b.keys = nostr.Keys((w.dir / f"operator-{b.port}").read_text().strip())
    w.close()


def part_late(args):
    w = World(args).start()
    a, b = w.relays
    eve = w.list_person(Person(w, "eve")).join()
    until(lambda: w.on(eve.keys) == "11", 5)
    w.switch(eve, False)
    until(lambda: w.on(eve.keys) == "00", 5)

    # A join that got lost on the way arrives after the leave.
    a.mode, a.delay = "late", 13
    w.switch(eve, True)
    until(lambda: a.asked[-1][1] == "add", 5)
    time.sleep(0.3)
    a.mode, a.delay = "ok", 0
    w.switch(eve, False)
    until(lambda: a.asked[-1][1] == "remove", 40)
    back = until(lambda: eve.keys.pubkey in a.members, 15)
    t = took(lambda: eve.keys.pubkey not in a.members, 40)
    note("a join that arrives late, after the leave, doesn't last", (True, True), (bool(back), t is not None), f"{t} s")
    note("one is recorded as overtaken", True, any("overtook" in (x["problem"] or "") for x in w.record()))

    # Back soon after: the leave, still due to be sent again, must not be.
    w.switch(eve, True)
    until(lambda: w.on(eve.keys) == "11", 10)
    fell_off = until(lambda: w.on(eve.keys) != "11", 20)
    note("whoever is back isn't taken off by the resend of their leave", False, fell_off)
    w.switch(eve, False)
    until(lambda: w.on(eve.keys) == "00", 10)

    # Its last resend may be due only when the relay fails or much else waits.
    def resend():
        w.sql("update member_changes set stray_until = floor(extract(epoch from now()))::bigint - 100, next_attempt_at = 0 "
              f"where id = (select max(id) from member_changes where pubkey = '{eve.keys.pubkey}' and relay_url = '{a.url}')")
    a.mode = "error"
    n = len(a.asked)
    resend()
    until(lambda: len(a.asked) > n, 10)
    a.members[eve.keys.pubkey] = "member"
    a.mode = "ok"
    note("a resend that failed, long past its time, is still made", True, bool(until(lambda: eve.keys.pubkey not in a.members, 40)))
    left = "select count(*) from member_changes where stray_until is not null and overtaken_at is null"
    note("and then is over", True, bool(until(lambda: w.sql(left) == "0", 5)), w.sql(left))

    # Confirmed although it had been overtaken meanwhile.
    a.delay = 2
    n = len(a.asked)
    w.switch(eve, True)
    until(lambda: len(a.asked) > n, 5)
    w.switch(eve, False)
    until(lambda: w.on(eve.keys) == "00" and len(a.asked) > n + 1, 15)
    a.delay = 0
    time.sleep(2.5)
    row = [x for x in w.record() if x["relay"] == a.url and x["event"] == "joined"][-1]
    note("a change overtaken under way and confirmed is recorded as done", (True, None), (bool(row["done_at"]), row["problem"]), str(row))
    w.close()


def part_restore(args):
    # A leaver whose claim value is another one now, and a reused user name.
    w = World(args, match="oid").start()
    a, b = w.relays
    lou = Person(w, "lou", external="oid-lou", oid="oid-lou")
    w.list_person(lou).join()
    until(lambda: w.on(lou.keys) == "11", 5)
    w.switch(lou, False)
    lou.at_provider(extra={"oid": "oid-lou-2"})
    note("a leaver with a new claim value stays out", "access_denied", lou.sign_in())
    w.scim("PUT", f"/Users/{lou.id}", {"schemas": [CORE], "userName": lou.email, "active": True})
    note("an entry switched on again is in the log, by its id alone", (True, False),
         (f"{lou.id}" in w.log.read_text() and "active again" in w.log.read_text(), lou.email in w.log.read_text()))
    w.switch(lou, False)

    # A restored backup.
    people = {n: w.list_person(Person(w, n, external=f"oid-{n}", oid=f"oid-{n}")).join() for n in ("stays", "goes", "off", "vic", "back")}
    stays, goes, off, vic, back = people.values()
    until(lambda: all(w.on(p.keys) == "11" for p in people.values()), 5)
    w.switch(off, False), w.switch(back, False)
    until(lambda: w.on(off.keys) == w.on(back.keys) == "00", 5)
    copy = w.db + "_copy"
    w.kill()
    w.admin_sql(f"create database {copy} template {w.db}")
    try:
        w.start()
        w.switch(goes, False), w.switch(vic, False), w.switch(off, True), w.switch(back, True)
        until(lambda: [w.on(p.keys) for p in (goes, vic, off, back)] == ["00", "00", "11", "11"], 5)
        w.kill()
        w.admin_sql(f"drop database {w.db} with (force)")
        w.admin_sql(f"alter database {copy} rename to {w.db}")
    finally:
        w.admin_sql(f"drop database if exists {copy} with (force)")
    code, out, err = w.cli("recover")
    note("recover runs on the restored database", 0, code, err[-300:])
    for r in w.relays:
        r.members.pop(stays.keys.pubkey)  # so a comparison would have something to do
    w.start()
    time.sleep(3)
    note("then the old data changes no list", ["00", "00", "00", "11"], [w.on(p.keys) for p in (goes, vic, stays, off)])
    note("nor when they sign in", (None, "00"), (goes.sign_in(), (goes.assertion(), w.on(goes.keys))[1]))
    note("status says how many wait", True, any(x.startswith("restored database: 6 people") for x in w.status()), str(w.status()))
    for p in (goes, off):  # neither says whether the person is active
        w.scim("PATCH", f"/Users/{p.id}", {"schemas": [PATCHOP], "Operations": [{"op": "Replace", "path": "displayName", "value": "X"}]})
        w.scim("PATCH", f"/Users/{p.id}", {"schemas": [PATCHOP], "Operations": [{"op": "Replace", "path": "userName", "value": "x" + p.email}]})
        w.scim("PUT", f"/Users/{p.id}", {"schemas": [CORE], "userName": p.email})
    time.sleep(2)
    note("a change of something else changes no list and frees nobody", ("00", "11", True),
         (w.on(goes.keys), w.on(off.keys), any(x.startswith("restored database: 6 people") for x in w.status())))
    w.cli("users", "block", back.sub)
    note("a block takes off whom the old data has as gone already", True, bool(until(lambda: w.on(back.keys) == "00", 5)))
    w.switch(goes, False)
    note("a leave still counts", ("access_denied", 401), (goes.sign_in(), goes.session_status()))
    w.switch(off, True), w.switch(stays, True)
    note("whom the directory names again is put right", True, bool(until(lambda: w.on(stays.keys) == "11", 5)), w.on(stays.keys))
    w.cli("users", "block", vic.sub)
    code, _, err = w.cli("directory", "confirm")
    note("confirm wants --yes", (True, "00"), (code != 0 and "--yes" in err, w.on(vic.keys)))
    for r in w.relays:
        r.members[vic.keys.pubkey] = "member"
    code, out, err = w.cli("directory", "confirm", "--yes")
    note("confirm puts the rest right within seconds", (0, True),
         (code, bool(until(lambda: w.on(vic.keys) == "00" and w.on(off.keys) == "11", 8))), out + err)
    note("and nobody waits any more", [], [x for x in w.status() if x.startswith("restored")])

    # The two commands OPERATORS.md gives, for a leaver who never signed in.
    never = w.list_person(Person(w, "never", external="oid-never", oid="oid-never"))
    curl = ["curl", "-s", "-H", f"Authorization: Bearer {w.tokens[0]}"]
    found = json.loads(subprocess.run([*curl, "-G", "--data-urlencode", f'filter=userName eq "{never.email}"',
                                       f"{w.server}/scim/v2/Users"], capture_output=True, text=True).stdout)
    gone = subprocess.run([*curl, "-X", "DELETE", "-w", "%{http_code}", f"{w.server}/scim/v2/Users/{found['Resources'][0]['id']}"],
                          capture_output=True, text=True).stdout
    note("curl finds an entry and deletes it, and the person is out", ([never.id], "204", "access_denied"),
         ([x["id"] for x in found["Resources"]], gone, never.sign_in()))

    # A relay taken out for a while.
    w.kill()
    both, w.relay_settings = w.relays, a.settings()
    w.configure()
    w.start()
    w.switch(off, False)
    until(lambda: off.keys.pubkey not in a.members, 5)
    note("a relay out of the configuration gets nothing", "01", w.on(off.keys))
    w.kill()
    w.relay_settings = None
    w.configure()
    w.start()
    note("and is put right when it is back", True, bool(until(lambda: w.on(off.keys) == "00", 8)))

    # Another match_claim.
    w.kill()
    w.match = "employee"
    w.configure()
    w.start()
    line = "not matched: "
    note("with another match_claim status counts whom it can't match yet", True, any(x.startswith(line) for x in w.status()), str(w.status()))
    stays.external = "e-1"
    stays.at_provider(extra={"oid": "oid-stays", "employee": "e-1"})
    w.scim("PATCH", f"/Users/{stays.id}", {"Operations": [{"op": "replace", "path": "externalId", "value": "e-1"}]})
    w.cli("users", "revoke", stays.sub)
    time.sleep(1.1)
    note("after a revoke and a new sign-in they are matched", (401, None), (stays.session_status(), stays.sign_in()))
    w.switch(stays, False)
    note("and a leave counts", True, bool(until(lambda: w.on(stays.keys) == "00", 5)))
    w.close()


def part_races(args):
    w = World(args).start()
    a, b = w.relays
    people = [w.list_person(Person(w, f"r{i}")).join() for i in range(6)]
    pool = ThreadPoolExecutor(32)

    # The last answer the directory got is what counts.
    def flip(p):
        for i in range(12):
            w.switch(p, i % 2 == 0, ("okta", "entra")[i % 2])
        p.last = secrets.randbelow(2) == 1
        s, j = w.switch(p, p.last)
        return s, j["active"] == p.last

    note("quick changes one after another all succeed", {(200, True)}, set(pool.map(flip, people)))
    settled = until(lambda: all(w.on(p.keys) == ("11" if p.last else "00") for p in people), 20)
    note("and the last one holds on both lists", True, bool(settled))
    p = people[0]
    got = list(pool.map(lambda i: w.switch(p, i % 2 == 0)[0], range(40)))
    s, j = w.scim("GET", f"/Users/{p.id}")
    note("forty at once: each is answered", {200}, set(got))
    note("and the lists say what the directory reads back", True,
         bool(until(lambda: w.on(p.keys) == ("11" if j["active"] else "00"), 20)))
    got = sorted(pool.map(lambda i: w.scim("POST", "/Users", okta_person(f"same{i}@team.test", "one-id"))[0], range(12)))
    note("one externalId for twelve at once: one gets it", [201] + [409] * 11, got)
    ids = [w.scim("POST", "/Users", okta_person(f"swap{i}@team.test", f"swap{i}"))[1]["id"] for i in range(4)]
    got = set(pool.map(lambda i: w.scim("PATCH", f"/Users/{ids[i % 4]}", {"Operations": [
        {"op": "replace", "path": "externalId", "value": f"swap{(i * 7) % 5}"}]})[0], range(60)))
    note("externalIds changing hands at once never fail otherwise", True, got <= {200, 409}, str(got))
    # The entry of somebody who is switched off is busy, and three more come
    # for it: the directory switches it on, it sends the same person as a new
    # one, and they sign in. None may wait for one that waits for it. The
    # times make the sign-in the first that Postgres would end for that.
    q = w.list_person(Person(w, "queue")).join()
    w.switch(q, False)
    busy = pool.submit(w.sql, f"begin; select 1 from directory_people where id = '{q.id}' for update; select pg_sleep(1.6); commit")
    time.sleep(0.15)
    on = pool.submit(w.switch, q, True)
    time.sleep(0.15)
    anew = pool.submit(w.scim, "POST", "/Users", okta_person(q.email, q.external))
    time.sleep(0.8)
    got = q.sign_in()
    note("a sign-in between two changes of one person gets its answer", True, got in (None, "access_denied"), str(got))
    busy.result()
    note("and so do they", (200, 409), (on.result()[0], anew.result()[0]))

    # A leave against a sign-in and a first assertion.
    bad = []

    def against(i):
        q = w.list_person(Person(w, f"x{i}"))
        go = threading.Event()

        def leave():
            go.wait()
            time.sleep(i % 10 * 0.004)
            w.switch(q, False)

        t = threading.Thread(target=leave, daemon=True)  # or a failing sign-in below would leave it waiting for ever
        t.start()
        # A third during the sign-in, the others with the first assertion.
        if i % 3 == 0:
            go.set()
        error = q.sign_in()
        go.set()
        if error is None:
            q.signed_post("/v1/identity/assertions", json.dumps({"relay_url": a.url, "nostr_pubkey": q.keys.pubkey}),
                          q.keys, "application/json", q.session)
        t.join()
        time.sleep(0.2)
        if q.session and q.session_status() != 401:
            bad.append((q.sub, "session"))
        if q.sign_in() != "access_denied":
            bad.append((q.sub, "sign-in"))
        return q

    out = list(pool.map(against, range(60)))
    linked = [q for q in out if w.sql(f"select 1 from key_roles where pubkey = '{q.keys.pubkey}'")]
    note("a leave during a sign-in leaves no session behind", [], bad, f"{len(linked)} of 60 had linked a key")
    note("some leaves came before the key and some after", True, 0 < len(linked) < 60, str(len(linked)))
    note("and no key on a list", True, bool(until(lambda: all(w.on(q.keys) == "00" for q in out), 20)))
    q = w.list_person(Person(w, "code"))
    got = q.code()
    w.switch(q, False), w.switch(q, True)
    note("a code from before a leave is worth nothing after it", True, "session_token" not in q.exchange(got["code"]))
    for q in (w.list_person(Person(w, "first")), w.list_person(Person(w, "again")).join()):
        at_callback = q.code(stop=f"{w.server}/oidc/callback")
        w.switch(q, False), w.switch(q, True)
        name = q.sub.split("-")[0]
        note(f"nor is a sign-in begun before it ({name})", "access_denied", q.browse(at_callback).get("error"))
        note(f"and one begun after it is good ({name})", None, q.sign_in())
    note("nothing failed inside the server", [],
         re.findall(r".*(?:directory request failed|panicked|deadlock).*", w.log.read_text())[:3])
    w.close()


def part_load(args):
    n = 3000
    w = World(args).start()
    a, b = w.relays
    a.check_signatures = b.check_signatures = False
    w.sql("insert into accounts (id, provider_issuer, provider_subject, email, created_at, nostr_pubkey, match_claim, match_value) "
          f"select gen_random_uuid(), '{w.provider}', 's' || i, 's' || i || '@team.test', 0, md5('a' || i) || md5('b' || i), 'sub', 's' || i "
          f"from generate_series(1, {n}) i")
    w.sql("insert into key_roles (pubkey, role, account_id, created_at) select nostr_pubkey, 'person', id, 0 from accounts")
    kim = Person(w, "kim")
    w.list_person(kim)
    ids, statuses, slow = {}, {}, []

    def create(i):
        t = time.time()
        w.find(f"s{i}@team.test", keep=True)
        s, j = w.scim("POST", "/Users", okta_person(f"s{i}@team.test", f"s{i}"), keep=True)
        ids[i], statuses[s] = j.get("id"), statuses.get(s, 0) + 1
        slow.append(time.time() - t)

    t0 = time.time()
    with ThreadPoolExecutor(20) as pool:
        jobs = [pool.submit(create, i) for i in range(1, n + 1)]
        time.sleep(2)
        t = time.time()
        error, s = kim.sign_in(), kim.assertion()
        note("somebody signs in meanwhile and is on the list with their assertion", (None, 200, True),
             (error, s, kim.keys.pubkey in a.members), f"{time.time() - t:.2f} s")
        for j in jobs:
            j.result()
    note(f"{n} people in one go, twenty at a time, each looked up and created", {201: n}, statuses,
         f"{time.time() - t0:.1f} s, slowest {max(slow):.2f} s")
    t = time.time()
    w.switch(kim, False)
    gone = took(lambda: w.on(kim.keys) == "00", 10)
    waiting = [x for x in w.status() if "waiting" in x]
    note("a leave doesn't wait behind their joins", True, gone is not None and gone < 5, f"{gone} s with {waiting}")
    done = took(lambda: len(a.members) >= n + 1 and len(b.members) >= n + 1, 60)
    note("all of them are on both lists", True, done is not None, f"{done} s more")
    s, j = w.scim("GET", "/Users?startIndex=2901&count=500")
    note("the last page", (200, n + 1, 101), (s, j["totalResults"], j["itemsPerPage"]))
    w.kill()
    lost = list(a.members)[1:1200]
    for k in lost:
        del a.members[k]
    w.start()
    back = took(lambda: len(a.members) >= n + 1, 60)
    note("a list of several pages is compared at start, and 1,199 lost keys go back", True, back is not None, f"{back} s")
    note("the record has a line for each", True, len(w.record()) >= 2 * n + 1199)
    w.close()


def part_upgrade(args):
    if not args.old:
        raise SystemExit("--old PATH: the 0.1.0 program")
    for match in ("sub", "oid"):
        w = World(args, match=match, directory=False, binary=args.old)
        full, plain = w.relay_settings, "\n".join(
            x for r in w.relays for x in r.settings().splitlines() if not x.startswith(("community_id", "operator_")))
        w.relay_settings = plain
        w.configure()
        w.start()
        kim, lee = Person(w, "kim", oid="oid-kim").join(), Person(w, "lee", oid="oid-lee").join()
        agent = nostr.Keys()
        grant = kim.grant(agent)
        w.kill(signal.SIGTERM)
        w.binary, w.relay_settings, w.directory = args.bin, full, True
        w.configure()
        w.start()
        note(f"{match}: people and agents from 0.1.0 stay signed in", (200, 200, 200, 200),
             (kim.session_status(), kim.assertion(), kim.agent_assertion(agent, grant), lee.session_status()))
        if match == "oid":
            kim.external, lee.external = "oid-kim", "oid-lee"
        w.list_person(kim), w.list_person(lee, active=False)
        if match == "oid":
            time.sleep(1)
            note("oid: nobody is matched before their next sign-in", ("00", 200), (w.on(kim.keys), lee.session_status()))
            note("oid: then they are", (None, True), (kim.sign_in(), bool(until(lambda: w.on(kim.keys) == "11", 5))))
            note("oid: and who has left is out, old session too", ("access_denied", 401), (lee.sign_in(), lee.session_status()))
        else:
            note("sub: they are matched at once", (True, 401),
                 (bool(until(lambda: w.on(kim.keys) == "11", 5)), lee.session_status()))
        w.close()


def part_buzz(args):
    real = json.loads(Path(args.buzz).read_text())
    w = World(args, relays=1, every=2)
    w.file("operator-buzz", real["operator_key"])
    w.relay_settings = w.relays[0].settings() + (
        f'\n[[relays]]\nurl = "{real["url"]}"\ncommand_url = "{real["command_url"]}"\ncommunity_id = "{real["community_id"]}"\n'
        f'operator_origin = "{real["operator_origin"]}"\noperator_key_file = "KEYS/operator-buzz"\n')
    w.configure()
    operator = nostr.Keys(real["operator_key"])

    def ask(method, query="", body=None):
        raw = json.dumps(body) if body else None
        tags = [["u", real["operator_origin"] + MEMBERS + query], ["method", method], ["nonce", secrets.token_hex(8)]]
        if raw:
            tags.append(["payload", hashlib.sha256(raw.encode()).hexdigest()])
        auth = "Nostr " + base64.b64encode(json.dumps(nostr.event(operator, 27235, "", tags)).encode()).decode()
        s, _, b = request(method, real["command_url"] + MEMBERS + query, raw,
                          {"Authorization": auth, "Content-Type": "application/json"})
        return s, json.loads(b)

    def members():
        s, j = ask("GET", f"?community_id={real['community_id']}&limit=500")
        assert s == 200, (s, j)
        return {m["pubkey"]: m["role"] for m in j["members"]}

    def change(key, action):
        return ask("POST", body={"community_id": real["community_id"], "pubkey": key, "action": action})[0]

    before, mine, guest = members(), set(), nostr.Keys()
    code, out, _ = w.cli("check-config")
    note("check-config reaches the real operator API", True, f"member list {real['url']}: OK" in out, out[-200:])
    w.start()
    try:
        change(guest.pubkey, "add")
        mine.add(guest.pubkey)
        kim, lee = w.list_person(Person(w, "kim")), w.list_person(Person(w, "lee"))
        mine |= {kim.keys.pubkey, lee.keys.pubkey}
        kim.sign_in()
        s, _ = kim.signed_post("/v1/identity/assertions", json.dumps({"relay_url": real["url"], "nostr_pubkey": kim.keys.pubkey}),
                               kim.keys, "application/json", kim.session)
        note("on the real member list with the first assertion", (200, "member"), (s, members().get(kim.keys.pubkey)))
        lee.join()
        note("and with one for the other relay, seconds later", True, bool(until(lambda: lee.keys.pubkey in members(), 5)))
        w.switch(kim, False)
        t = took(lambda: kim.keys.pubkey not in members(), 5)
        note("a leave takes them off it", True, t is not None, f"{t} s")
        change(kim.keys.pubkey, "add")
        change(lee.keys.pubkey, "remove")
        note("whatever differs is put right", True, bool(until(
            lambda: (lambda m: kim.keys.pubkey not in m and lee.keys.pubkey in m)(members()), 8, 0.3)))
        # The owner's secret key isn't here, so the account gets the public one.
        boss = w.list_person(Person(w, "boss"))
        boss.sign_in()
        w.sql(f"insert into key_roles (pubkey, role, account_id, created_at) select '{real['owner']}', 'person', id, 0 "
              f"from accounts where provider_subject = '{boss.sub}'")
        w.sql(f"update accounts set nostr_pubkey = '{real['owner']}' where provider_subject = '{boss.sub}'")
        w.switch(boss, False)
        line = f"owner {real['url']}: {boss.email} has left but owns the community, so name another owner"
        note("the real owner stays, and status says so", (True, "owner"),
             (bool(until(lambda: line in w.status(), 8, 0.3)), members().get(real["owner"])), str(w.status()))
        w.switch(boss, True)
        time.sleep(1.5)
        note("listed as active again, the owner is still the owner", ("owner", []),
             (members().get(real["owner"]), [x for x in w.status() if x.startswith("owner")]))
        w.switch(boss, False)
        until(lambda: line in w.status(), 8, 0.3)
        note("the guest was left alone", "member", members().get(guest.pubkey))
        log = [x for x in w.record() if x["relay"] == real["url"]]
        note("the record: confirmed changes, and the owner's with its problem", (True, 1),
             (all(x["done_at"] for x in log if x["pubkey"] != real["owner"]),
              len([x for x in log if not x["done_at"] and "owns the community" in (x["problem"] or "")])), str(log[-1]))
    finally:
        w.close()
        for k in mine:
            change(k, "remove")
        note("the real member list is as it was", before, members())


PARTS = ["late", "outages", "answers", "restart", "people", "load", "races", "killed", "restore", "scim"]  # the longest first
PORTS = 6  # as many as one part needs, in a row


def free_ports(n):
    """The first of `n` free ports in a row."""
    while True:
        base = 20000 + secrets.randbelow(12000)
        held = []
        try:
            for i in range(n):
                held.append(socket.socket())
                held[-1].bind(("127.0.0.1", base + i))
            return base
        except OSError:
            continue
        finally:
            for x in held:
                x.close()


def own_postgres():
    """A Postgres of this run's own, gone when it ends. Returns its address."""
    places = [Path(p) for p in os.environ["PATH"].split(os.pathsep) if p]
    for near, pattern in (("/usr/lib/postgresql", "*/bin"), ("/opt/homebrew/opt", "postgresql*/bin"), ("/usr/local/opt", "postgresql*/bin")):
        places += sorted(Path(near).glob(pattern), reverse=True)
    programs = next((p for p in places if all(os.access(p / x, os.X_OK) for x in ("initdb", "postgres", "psql"))), None)
    if not programs:
        raise SystemExit("These checks need Postgres: install it, or name one where they may make databases, as "
                         "DIRECTORY_CHECKS_DB=postgres://user:password@127.0.0.1:5432/postgres")
    os.environ["PATH"] = f"{programs}{os.pathsep}{os.environ['PATH']}"
    folder, port = Path(tempfile.mkdtemp(prefix="directory-checks-pg-")), free_ports(1)
    made = subprocess.run(["initdb", "-D", folder / "data", "-U", "checks", "--auth=trust", "-E", "UTF8", "--locale=C",
                           "--no-sync"], capture_output=True, text=True)
    if made.returncode:
        shutil.rmtree(folder)
        raise SystemExit(made.stderr)
    with open(folder / "log", "wb") as log:
        proc = subprocess.Popen(["postgres", "-D", folder / "data", "-p", str(port), "-c", "fsync=off",
                                 "-c", "listen_addresses=127.0.0.1", "-c", "unix_socket_directories=", "-c", "max_connections=400"],
                                stdout=log, stderr=log, env={**os.environ, "LC_ALL": "C"})  # on a Mac it needs one

    def end():
        proc.send_signal(signal.SIGINT)  # its fast shutdown
        proc.wait(20)
        shutil.rmtree(folder)

    atexit.register(end)
    url = f"postgres://checks@127.0.0.1:{port}/postgres"
    ready = ["psql", url, "-tAqc", "select 1"]
    until(lambda: proc.poll() is not None or subprocess.run(ready, capture_output=True).returncode == 0, 30, 0.1)
    if proc.poll() is not None:
        raise SystemExit((folder / "log").read_text())
    return url


def all_parts(args):
    """Runs the parts side by side, each as a program of its own."""
    ports = free_ports(PORTS * len(PARTS))  # chosen here, so that no two parts take the same

    def one(i, part):
        began = time.time()
        r = subprocess.run([sys.executable, "-B", __file__, part, "--base", str(ports + PORTS * i), "--db", args.db,
                            "--bin", args.bin], capture_output=True, text=True)
        lines = r.stdout.splitlines()
        shown = r.stdout + r.stderr if r.returncode else lines[-1]
        with LOCK:
            COUNTS["FAIL" if r.returncode else "PASS"] += 1
            print(shown if lines else f"{part}: {time.time() - began:.0f} s, exit code {r.returncode}\n{shown}", flush=True)

    with ThreadPoolExecutor(args.jobs) as pool:
        list(pool.map(one, range(len(PARTS)), PARTS))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("part", choices=["all", *PARTS, "upgrade", "buzz"])
    parser.add_argument("--base", type=int, help="the first of its ports, which are free and in a row")
    parser.add_argument("--db", default=os.environ.get("DIRECTORY_CHECKS_DB"))
    parser.add_argument("--bin", default=str(ROOT / "target/debug/buzz-signin"))
    parser.add_argument("--jobs", type=int, default=max(2, os.cpu_count() or 2))
    parser.add_argument("--old")
    parser.add_argument("--buzz")
    options = parser.parse_args()
    options.base = options.base or free_ports(PORTS)
    options.db = options.db or own_postgres()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))  # so that what it started ends too
    began = time.time()
    try:
        (all_parts if options.part == "all" else globals()[f"part_{options.part}"])(options)
    finally:
        for world in list(World.open):
            print(f"stopped early; the server's log is {world.log}")
            world.close()
    words = "parts passed" if options.part == "all" else "PASS"
    print(f"{options.part}: {COUNTS['PASS']} {words}, {COUNTS['FAIL']} FAIL in {time.time() - began:.0f} s")
    sys.exit(1 if COUNTS["FAIL"] else 0)
