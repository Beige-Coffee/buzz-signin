"""A small NIP-FA client for the test stack: signs a test person in
through buzz-signin and Keycloak the way an app does (login start, the
provider's form, the callback to the app, code exchange, session check), and
asks for relay assertions with NIP-98 proofs.

Every step the browser would take is scripted with aiohttp; nothing is
opened in a real browser. The test people are in ../keycloak/team-test-realm.json
and their passwords, new for every stack, in ../state (test_secrets.py).

The relay's owner is the community admin's own key (people.make("relay-owner"),
RELAY_OWNER_PUBKEY), held by the test person `owner`, who signs in like
anyone else. `owner_publish` has that person sign member list changes
(kinds 9030 and 9031) over their own connection; the server holds no key.
"""
import asyncio
import base64
import hashlib
import html
import json
import os
import re
import secrets
import sys
import time
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

import aiohttp

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "testbed" / "lib"))
sys.path.insert(0, str(HERE.parent / "testbed"))
import nostr  # noqa: E402
import relay as rc  # noqa: E402
import test_secrets  # noqa: E402
from people import make  # noqa: E402

# The server's public_url. The Google run sets it to http://localhost:9445
# (signin-google.toml, compose.google.yml).
BASE = os.environ.get("BSITEST_SIGNIN_BASE", "https://signin.test:9444")
KEYCLOAK = "https://keycloak.test:9444"
RELAY = "wss://relay.test:9444"
COMMUNITY = "https://relay.test:9444"
DOMAIN = "team.test"
SECRETS = test_secrets.read()
TARGET = rc.Target(name="stack", connect="https://relay.test:9444", relay_url=RELAY,
                   canonical=COMMUNITY, ssl=rc.test_ssl(), resolver=rc.TestNames())
LOOPBACK = "http://127.0.0.1:53682/callback"
# The app callbacks stack/signin.toml lists.
PHONE_CALLBACK = "xyz.block.buzz.mobile:/auth/callback"
WEB_CALLBACK = "https://app.team.test/buzz/callback"

# Test people made during runs (make_person), with their generated test
# passwords; local Keycloak only. Kept out of git (.gitignore: /stack/state/).
PEOPLE_FILE = HERE.parent / "state" / "test-people.json"


def _made():
    try:
        return json.loads(PEOPLE_FILE.read_text())
    except (OSError, ValueError):
        return {}


def password(username):
    return {**_made(), **SECRETS["passwords"]}[username]


async def make_person(username):
    """A new Keycloak test user `username`@team.test with a random test password."""
    pw = secrets.token_urlsafe(18)
    st, _ = await keycloak_admin("POST", "/users", {
        "username": username, "email": f"{username}@{DOMAIN}", "emailVerified": True, "enabled": True,
        "firstName": username.capitalize(), "lastName": "Test",
        "credentials": [{"type": "password", "value": pw, "temporary": False}]})
    if st != 201:
        raise RuntimeError(f"make_person {username}: HTTP {st}")
    made = _made()
    made[username] = pw
    PEOPLE_FILE.parent.mkdir(parents=True, exist_ok=True)
    PEOPLE_FILE.write_text(json.dumps(made, indent=1))
    PEOPLE_FILE.chmod(0o600)
    return f"{username}@{DOMAIN}"


def admin_client_secret():
    return SECRETS["client_secrets"]["team-test-admin"]


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def session():
    return aiohttp.ClientSession(connector=aiohttp.TCPConnector(resolver=rc.TestNames(), ssl=rc.test_ssl()),
                                 cookie_jar=aiohttp.CookieJar())


class Login:
    """What one sign-in produced, with the steps' details for the record."""

    def __init__(self):
        self.steps = {}
        self.session_token = None
        self.email = None
        self.expires_at = None
        self.code = None
        self.secret = None
        # The "Continue as ...?" page, when the server showed it (continue_page).
        self.page = None


def _params(url):
    return {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}


async def start_only(return_to, *, state="app-state", extra=None):
    """Only the login start, for return addresses the server should refuse.
    Returns (status, Location header, body text)."""
    challenge = b64u(hashlib.sha256(b"x" * 43).digest())
    q = {"return_to": return_to, "handoff_challenge": challenge, "handoff_challenge_method": "S256",
         "state": state}
    q.update(extra or {})
    async with session() as s:
        async with s.get(f"{BASE}/v1/login/start?{urlencode(q)}", allow_redirects=False) as r:
            return r.status, r.headers.get("location", ""), (await r.text())[:200]


async def _at_provider(s, url, username, steps, label, knows_password=True):
    """The browser at Keycloak: signs the person in at the login form, or
    follows Keycloak straight back when it still knows the person (its own
    session cookie, no form). Returns where Keycloak sent the browser, or
    None. Someone who does not know the password stops at the form."""
    async with s.get(url, allow_redirects=False) as r:
        if r.status in (302, 303):
            steps[label] = "skipped"
            return r.headers.get("location", "")
        page = await r.text()
        steps[label] = r.status
    m = re.search(r'<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"', page)
    if not m:
        steps["error"] = f"no login form ({label})"
        return None
    if not knows_password:
        steps["error"] = f"stopped at the login form ({label}): the password is needed"
        return None
    form = {"username": username, "password": password(username), "credentialId": ""}
    async with s.post(html.unescape(m.group(1)), data=form, allow_redirects=False) as r:
        steps[label + "_post"] = r.status
        return r.headers.get("location", "")


async def continue_page(r):
    """The server's "Continue as ...?" page (DESIGN.md 6.1), when the answer
    `r` is one: its heading, the form's action and hidden fields, the
    answer's headers and the page's text. None for any other answer."""
    if r.status != 200 or not r.headers.get("content-type", "").startswith("text/html"):
        return None
    text = await r.text()
    action = re.search(r'<form method="post" action="([^"]+)">', text)
    if not action:
        return None
    heading = re.search(r"<h1>(.*?)</h1>", text)
    fields = re.findall(r'<input type="hidden" name="([a-z]+)" value="([^"]*)">', text)
    return {"action": html.unescape(action.group(1)),
            "fields": {k: html.unescape(v) for k, v in fields},
            "heading": html.unescape(heading.group(1)) if heading else None,
            "headers": {k.lower(): v for k, v in r.headers.items()},
            "text": text}


async def answer_page(s, page, steps, choice):
    """Answers the page in the browser `s` as the person would: posts its
    form with `choice`, "continue" or "cancel". With no choice it stops
    there. Returns where the server then sent the browser, or None."""
    steps["continue_page"] = sorted(page["fields"])
    if choice is None:
        steps["stopped_at"] = "the Continue page"
        return None
    async with s.post(BASE + page["action"], data=dict(page["fields"], choice=choice),
                      allow_redirects=False) as r:
        steps["continue_post"] = r.status
        return r.headers.get("location", "")


async def sign_in(username, *, state=None, return_to=LOOPBACK, prompt=None, tamper_callback=None,
                  extra=None, browser=None, exchange=True, knows_password=True, confirm="continue"):
    """Signs `username` in. Returns a Login. `return_to` is where the server
    sends the browser back: a loopback address or a listed app callback.
    `tamper_callback`, if given, may change the callback's query before the
    app looks at it; `extra` adds query parameters to the login start.
    `browser` is an aiohttp session to reuse, so the provider's own session
    cookie carries over from an earlier sign-in in it, as in a real browser;
    a provider that still knows the person then shows no form at all. With
    `exchange` off, the app stops before the exchange and the Login keeps
    the code and the handoff secret. With `knows_password` off, whoever holds
    the browser stops at any login form, as someone with a stolen device
    would who does not know the person's password. If the server shows its
    "Continue as ...?" page, the person answers it with `confirm`: continue,
    cancel, or None to stop there (Login.page has it)."""
    out = Login()
    state = state or "app-" + secrets.token_hex(8)
    out.secret = secret = b64u(secrets.token_bytes(32))
    challenge = b64u(hashlib.sha256(secret.encode()).digest())
    q = {"return_to": return_to, "handoff_challenge": challenge, "handoff_challenge_method": "S256",
         "state": state}
    if prompt:
        q["prompt"] = prompt
    q.update(extra or {})
    t0 = time.perf_counter()
    s = browser or session()
    try:
        async with s.get(f"{BASE}/v1/login/start?{urlencode(q)}", allow_redirects=False) as r:
            out.steps["start"] = r.status
            to_provider = r.headers.get("location", "")
        if to_provider.startswith(return_to):
            params = _params(to_provider)
            out.steps.update(back_to_app=return_to, error=params.get("error"), iss=params.get("iss"),
                             state_back=params.get("state") == state, callback_params=sorted(params))
            return out
        if not to_provider.startswith(f"{KEYCLOAK}/"):
            out.steps["error"] = f"start went to {to_provider[:80]!r}"
            return out
        out.steps["provider_request"] = sorted(f"{k}={v}" for k, v in _params(to_provider).items()
                                              if k in ("prompt", "max_age"))
        callback = await _at_provider(s, to_provider, username, out.steps, "provider_form", knows_password)
        if callback is None:
            return out
        if not callback.startswith(f"{BASE}/oidc/callback"):
            out.steps["error"] = f"provider sent us to {callback[:60]!r}"
            return out
        async with s.get(callback, allow_redirects=False) as r:
            out.steps["callback"] = r.status
            back = r.headers.get("location", "")
            out.page = await continue_page(r)
        if back.startswith(f"{KEYCLOAK}/"):
            # The server sent the browser back to the provider once more (a second trip).
            out.steps["second_trip"] = sorted(f"{k}={v}" for k, v in _params(back).items()
                                              if k in ("prompt", "max_age"))
            callback = await _at_provider(s, back, username, out.steps, "second_form", knows_password)
            if callback is None:
                return out
            async with s.get(callback, allow_redirects=False) as r:
                out.steps["callback_2"] = r.status
                back = r.headers.get("location", "")
                out.page = await continue_page(r)
        if out.page:
            back = await answer_page(s, out.page, out.steps, confirm)
            if back is None:
                return out
        out.steps["back_to_app"] = back.split("?")[0]
        params = _params(back)
        if tamper_callback:
            params = tamper_callback(params)
        out.steps["callback_params"] = sorted(params)
        out.steps["iss"] = params.get("iss")
        out.steps["state_back"] = params.get("state") == state
        # The app's checks before the exchange (block/buzz#10475, change 1).
        if params.get("iss") != BASE or params.get("state") != state:
            out.steps["refused_by_app"] = "iss or state does not match"
            return out
        if "error" in params:
            out.steps["error"] = params["error"]
            return out
        out.code = params.get("code")
        if not exchange:
            return out
        body = json.dumps({"code": params["code"], "handoff_secret": secret})
        async with s.post(f"{BASE}/v1/login/exchange", data=body,
                          headers={"Content-Type": "application/json"}) as r:
            out.steps["exchange"] = r.status
            ex = await r.json()
        if r.status != 200:
            out.steps["error"] = ex
            return out
        out.session_token, out.email, out.expires_at = ex["session_token"], ex.get("email"), ex["expires_at"]
        async with s.get(f"{BASE}/v1/session", headers={"Authorization": f"Bearer {out.session_token}"}) as r:
            out.steps["session"] = r.status
            chk = await r.json()
        out.steps["same_expiry"] = chk.get("expires_at") == out.expires_at
    finally:
        if browser is None:
            await s.close()
    out.steps["ms"] = round((time.perf_counter() - t0) * 1000)
    return out


async def exchange_code(code, handoff_secret):
    st, j, _ = await post_json("/v1/login/exchange", {"code": code, "handoff_secret": handoff_secret})
    return st, j


# The community admin: the test person `owner` with the relay owner's key.
OWNER_KEY = make("relay-owner")
_owner = {"token": None}


async def owner_publish(kind, pubkey):
    """Has the community admin sign a member list change (9030 adds, 9031
    removes) and send it over their own connection. Returns (accepted,
    relay message). Signs the admin in again when their session has ended."""
    for attempt in range(2):
        if _owner["token"] is None:
            login = await sign_in("owner")
            _owner["token"] = login.session_token
            if login.session_token is None:
                return False, f"admin sign-in failed: {login.steps}"
        st, j, _ = await assertion(_owner["token"], OWNER_KEY)
        if st == 401 and attempt == 0:
            _owner["token"] = None
            continue
        if st != 200:
            return False, f"admin assertion: {st} {j.get('error')}"
        conn = await rc.connect(TARGET, OWNER_KEY, j["assertion"], who="admin")
        if not conn.admitted:
            return False, f"admin not admitted: {conn.refusal}"
        try:
            ev = nostr.event(OWNER_KEY, kind, "", [["p", pubkey]])
            seen = len(conn.frames)
            await conn.ws.send_str(json.dumps(["EVENT", ev]))
            end = time.time() + 10
            while time.time() < end:
                for _, d in conn.frames[seen:]:
                    f = json.loads(d)
                    if f[0] == "OK" and f[1] == ev["id"]:
                        return f[2], f[3]
                await asyncio.sleep(0.05)
            return False, "no OK from the relay"
        finally:
            await rc.close(conn)
    return False, "admin session ended twice"


def proof(keys, url, body: bytes, nonce=True, at=None):
    tags = [["u", url], ["method", "POST"], ["payload", hashlib.sha256(body).hexdigest()]]
    if nonce:
        tags.append(["nonce", secrets.token_hex(16)])
    ev = nostr.event(keys, 27235, "", tags, at)
    return "Nostr " + base64.b64encode(json.dumps(ev).encode()).decode()


async def post_json(path, body: dict, headers=None, raw: bytes = None):
    data = raw if raw is not None else json.dumps(body).encode()
    h = {"Content-Type": "application/json"}
    h.update(headers or {})
    async with session() as s:
        async with s.post(f"{BASE}{path}", data=data, headers=h, allow_redirects=False) as r:
            try:
                j = await r.json(content_type=None)
            except Exception:  # noqa: BLE001
                j = {"raw": (await r.text())[:200]}
            return r.status, j, dict(r.headers)


async def assertion(token, keys, relay=RELAY, nonce=True, retry=True):
    """Asks for a relay assertion. Like the apps, waits out a 503's
    Retry-After (up to 10 s, twice), unless `retry` is off."""
    body = json.dumps({"relay_url": relay, "nostr_pubkey": keys.pubkey}).encode()
    url = f"{BASE}/v1/identity/assertions"
    for attempt in range(3):
        st, j, h = await post_json("/v1/identity/assertions", None, raw=body, headers={
            "Authorization": f"Bearer {token}", "Nostr-Authorization": proof(keys, url, body, nonce)})
        if st != 503 or not retry or attempt == 2:
            return st, j, h
        await asyncio.sleep(min(10, int(h.get("Retry-After", h.get("retry-after", "5")))))


async def other_app_login(browser, username):
    """Signs `username` in at Keycloak for another app in `browser`: the
    realm's own account console, a client every Keycloak realm has. A
    laptop's browser is usually signed in at the company's provider for
    more than one app. Keycloak 26.4 ends a browser session whose only app
    is buzz-signin when the server redeems the code, which asks for
    offline_access (removal_checks.py, part A, records it), so a lost
    laptop holds a live provider session only when another app shares it.
    The code is not redeemed: Keycloak adds the app to the session when it
    issues the code. Returns the steps."""
    verifier = b64u(secrets.token_bytes(32))
    q = {"client_id": "account-console", "redirect_uri": f"{KEYCLOAK}/realms/team-test/account/",
         "response_type": "code", "scope": "openid", "state": secrets.token_hex(8),
         "nonce": secrets.token_hex(8), "code_challenge": b64u(hashlib.sha256(verifier.encode()).digest()),
         "code_challenge_method": "S256"}
    steps = {}
    back = await _at_provider(browser, f"{KEYCLOAK}/realms/team-test/protocol/openid-connect/auth?{urlencode(q)}",
                              username, steps, "other_app_form")
    steps["other_app_back"] = (back or "").split("?")[0]
    return steps


async def provider_logout(username):
    """Ends the person's sessions at Keycloak (admin API), so a check starts
    from a browser state it sets up itself. Returns the HTTP status."""
    st, users = await keycloak_admin("GET", f"/users?username={username}&exact=true")
    if st != 200 or not users:
        return st
    st, _ = await keycloak_admin("POST", f"/users/{users[0]['id']}/logout")
    return st


async def provider_sessions(username):
    """The person's live sessions at Keycloak: for each, the apps in it."""
    st, users = await keycloak_admin("GET", f"/users?username={username}&exact=true")
    if st != 200 or not users:
        return None
    st, found = await keycloak_admin("GET", f"/users/{users[0]['id']}/sessions")
    return sorted(sorted(x.get("clients", {}).values()) for x in found) if st == 200 else None


async def logout(token):
    async with session() as s:
        async with s.post(f"{BASE}/v1/auth/logout", headers={"Authorization": f"Bearer {token}"}) as r:
            return r.status


async def check_session(token):
    async with session() as s:
        async with s.get(f"{BASE}/v1/session", headers={"Authorization": f"Bearer {token}"}) as r:
            return r.status, await r.json(content_type=None)


def claims(jws):
    p = jws.split(".")
    pad = lambda x: x + "=" * (-len(x) % 4)  # noqa: E731
    return json.loads(base64.urlsafe_b64decode(pad(p[0]))), json.loads(base64.urlsafe_b64decode(pad(p[1])))


async def keycloak_admin(method, path, body=None):
    """Keycloak's admin API through the test-scripts client (realm seed)."""
    tok_url = f"{KEYCLOAK}/realms/team-test/protocol/openid-connect/token"
    async with session() as s:
        async with s.post(tok_url, data={"grant_type": "client_credentials", "client_id": "team-test-admin",
                                         "client_secret": admin_client_secret()}) as r:
            tok = (await r.json())["access_token"]
        url = f"{KEYCLOAK}/admin/realms/team-test{path}"
        async with s.request(method, url, json=body, headers={"Authorization": f"Bearer {tok}"}) as r:
            try:
                return r.status, await r.json(content_type=None)
            except Exception:  # noqa: BLE001
                return r.status, None


async def ensure_person(username):
    """`username` as a Keycloak test user, made if Keycloak lacks it: a reset
    stack's Keycloak (start-dev, no volume) keeps only the realm seed's users."""
    st, found = await keycloak_admin("GET", f"/users?username={username}&exact=true")
    if st == 200 and found:
        return f"{username}@{DOMAIN}"
    return await make_person(username)


async def end_tokens(username):
    """Ends the refresh tokens Keycloak gave buzz-signin for this person, and
    their sessions there. They stay enabled and can sign in again."""
    _, users = await keycloak_admin("GET", f"/users?username={username}&exact=true")
    uid = users[0]["id"]
    st1, _ = await keycloak_admin("DELETE", f"/users/{uid}/consents/buzz-signin")
    st2, _ = await keycloak_admin("POST", f"/users/{uid}/logout")
    return st1, st2


async def set_enabled(username, enabled: bool):
    st, users = await keycloak_admin("GET", f"/users?username={username}&exact=true")
    uid = users[0]["id"]
    st, _ = await keycloak_admin("PUT", f"/users/{uid}", {"enabled": enabled})
    return st
