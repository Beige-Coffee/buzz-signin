#!/usr/bin/env python3
"""`dev_insecure` (DESIGN.md sections 13 and 14): a sign-in over plain http on one
machine.

Three throwaway containers share one network namespace, so 127.0.0.1 is the
same machine for all of them: Keycloak in dev mode with the stack's realm,
answering on http://127.0.0.1:8080 with no fixed host name; Postgres on a
tmpfs; and the server from the stack's build volume, at
http://127.0.0.1:8443 with dev_insecure on and no allow_private_provider.
`buzz-signin login` runs beside them, and this script plays the browser with
curl in the same namespace.

Run with the test stack stopped, since this is a second Keycloak (one
stack at a time):

    $PY -B dev_checks.py
"""
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import signin_client as sc  # noqa: E402  (the test people's passwords)
import test_secrets  # noqa: E402
from removal_checks import note, observe, RECORD, COUNTS, RUN  # noqa: E402

KC, DB, SRV = "bsdev-kc", "bsdev-db", "bsdev-signin"
TARGET = os.environ.get("SIGNIN_TARGET_VOLUME", "bsitest-target")
SERVER = "http://127.0.0.1:8443"
ISSUER = "http://127.0.0.1:8080/realms/team-test"
PERSON = "ada"


def sh(*cmd, timeout=120):
    return subprocess.run(list(cmd), capture_output=True, text=True, timeout=timeout)


def curl(*args):
    """curl on the shared machine, with a cookie jar, as a browser."""
    return sh("docker", "exec", SRV, "curl", "-s", "-c", "/tmp/jar", "-b", "/tmp/jar", *args).stdout


def headers(url, *extra):
    out = curl("-o", "/dev/null", "-D", "-", *extra, url)
    return out.replace("\r", "")


def location(h):
    m = re.search(r"^location: (.+)$", h, re.M | re.I)
    return m.group(1).strip() if m else ""


def config(tmp, **changes):
    """The stack's configuration, moved onto the one machine."""
    text = (HERE.parent / "signin.toml").read_text()
    text = re.sub(r'^public_url = .*$', f'public_url = "{changes.get("public_url", SERVER)}"', text, flags=re.M)
    text = re.sub(r'^listen = .*$', 'listen = "127.0.0.1:8443"', text, flags=re.M)
    text = re.sub(r'^issuer = .*$', f'issuer = "{ISSUER}"', text, flags=re.M)
    text = re.sub(r'^ca_file = .*\n', '', text, flags=re.M)
    text = re.sub(r'^allow_private_provider = .*\n', '', text, flags=re.M)
    text = re.sub(r'^trusted_proxies = .*\n', '', text, flags=re.M)
    text = re.sub(r'^(public_url = .*)$', r'\1\ndev_insecure = true', text, count=1, flags=re.M)
    name = changes.get("name", "dev.toml")
    (Path(tmp) / name).write_text(text)
    (Path(tmp) / "oidc-client-secret").write_text(sc.SECRETS["client_secrets"]["buzz-signin"])
    return name


def realm(tmp):
    """The stack's realm, with this server's callback allowed."""
    r = json.loads((test_secrets.STATE / "keycloak" / "team-test-realm.json").read_text())
    for c in r["clients"]:
        if c["clientId"] == "buzz-signin":
            c["redirectUris"] = list(c.get("redirectUris", [])) + [f"{SERVER}/oidc/callback"]
    d = Path(tmp) / "import"
    d.mkdir()
    (d / "team-test-realm.json").write_text(json.dumps(r))
    return d


def main(tmp):
    pg = secrets.token_hex(12)
    r = sh("docker", "run", "-d", "--rm", "--pull", "never", "--name", KC, "-v", f"{realm(tmp)}:/opt/keycloak/data/import:ro",
           "-e", "KC_HTTP_ENABLED=true", "-e", "KC_HEALTH_ENABLED=true",
           "quay.io/keycloak/keycloak:26.4", "start-dev", "--import-realm")
    note("Keycloak started", 0, r.returncode, r.stderr[-200:])
    r = sh("docker", "run", "-d", "--rm", "--pull", "never", "--name", DB, "--network", f"container:{KC}",
           "--tmpfs", "/var/lib/postgresql/data:rw,size=256m", "-e", "POSTGRES_USER=dev", "-e", "POSTGRES_DB=dev",
           "-e", f"POSTGRES_PASSWORD={pg}", "postgres:17-alpine")
    note("Postgres started", 0, r.returncode, r.stderr[-200:])
    ready = False
    for _ in range(90):
        logs = sh("docker", "logs", KC)
        if "Listening on: http://0.0.0.0:8080" in logs.stdout + logs.stderr:
            ready = True
            break
        time.sleep(2)
    note("Keycloak answers on 127.0.0.1:8080", True, ready)
    cfg = config(tmp)
    r = sh("docker", "run", "-d", "--rm", "--pull", "never", "--name", SRV, "--network", f"container:{KC}",
           "-v", f"{TARGET}:/target:ro", "-v", f"{tmp}:/etc/buzz-signin:ro", "--tmpfs", "/data",
           "-e", f"BSI_CONFIG=/etc/buzz-signin/{cfg}", "-e", f"BSI_DATABASE_URL=postgres://dev:{pg}@127.0.0.1:5432/dev",
           "-e", "BSI_MASTER_SECRET_FILES=/data/master.bin", "-e", "RUST_LOG=buzz_signin=info",
           "rust:1.98.1-bookworm", "sh", "-c",
           "/target/release/buzz-signin new-master-secret /data/master.bin >/dev/null && "
           "until /target/release/buzz-signin migrate >/dev/null 2>&1; do sleep 1; done && "
           "exec /target/release/buzz-signin serve")
    note("the server started", 0, r.returncode, r.stderr[-200:])
    up = False
    for _ in range(60):
        if sh("docker", "exec", SRV, "curl", "-fs", f"{SERVER}/healthz").returncode == 0:
            up = True
            break
        time.sleep(1)
    note("the server answers on http://127.0.0.1:8443", True, up)
    log = re.sub(r"\x1b\[[0-9;]*m", "", sh("docker", "logs", SRV).stderr)
    note("it warns at start that dev_insecure is on", True, "dev_insecure is on" in log)

    # The key in use waits out its publication time before it may sign; a
    # sign-in does not need it, so the check goes on at once.
    login = subprocess.Popen(["docker", "exec", SRV, "/target/release/buzz-signin", "login", "--server", SERVER,
                              "--out", "/tmp/session", "--no-browser"],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    start = next((l.strip() for l in login.stderr if l.startswith(f"{SERVER}/v1/login/start?")), "")
    note("the login helper takes a plain-http server on this machine", True, bool(start))
    h = headers(start)
    cookie = next((l for l in h.splitlines() if l.lower().startswith("set-cookie:")), "")
    observe("the login cookie's attributes", re.sub(r"=[^;]+;", "=...;", cookie, count=1))
    note("the login cookie has no __Host- prefix and no Secure", (True, False),
         (cookie.lower().startswith("set-cookie: bsi-login-"), "secure" in cookie.lower()))
    to_provider = location(h)
    note("the browser goes to the provider over plain http on 127.0.0.1", True,
         to_provider.startswith(f"{ISSUER}/protocol/openid-connect/auth?"))
    page = curl(to_provider)
    m = re.search(r'<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"', page)
    note("the provider shows its login form", True, bool(m))
    action = m.group(1).replace("&amp;", "&") if m else ""
    h = headers(action, "--data-urlencode", f"username={PERSON}", "--data-urlencode", f"password={sc.password(PERSON)}",
                "--data", "credentialId=")
    callback = location(h)
    note("the provider sends the browser to the server's callback", True, callback.startswith(f"{SERVER}/oidc/callback?"))
    back = location(headers(callback))
    note("the server sends the browser back to the helper", True, back.startswith("http://127.0.0.1:") and "code=" in back)
    curl(back)
    out, err = login.communicate(timeout=60)
    observe("helper", (out or err).strip().splitlines()[:1])
    note("the helper signed the person in over plain http", (0, True), (login.returncode, f"signed in as {PERSON}@" in out))
    st = sh("docker", "exec", SRV, "sh", "-c",
            f"curl -s -o /dev/null -w '%{{http_code}}' -H \"Authorization: Bearer $(cat /tmp/session)\" {SERVER}/v1/session").stdout
    note("the session check accepts the token", "200", st)

    # No trusted_proxies here, so failed credential checks are not counted
    # per address (DESIGN.md section 14; failed_checks.py has the stack, where they are).
    line = next((l for l in sh("docker", "exec", SRV, "/target/release/buzz-signin", "status").stdout.splitlines()
                 if l.startswith("failed credential checks")), None)
    observe("status", line)
    note("status: with no trusted_proxies, failed credential checks are not counted",
         "failed credential checks per client address: not counted, since trusted_proxies is empty", line)
    codes = sh("docker", "exec", SRV, "sh", "-c",
               f"for i in $(seq 150); do curl -s -o /dev/null -w '%{{http_code}} ' "
               f"-H \"Authorization: Bearer made-up-$i\" {SERVER}/v1/session; done").stdout.split()
    observe("150 made-up session tokens from one address", {c: codes.count(c) for c in set(codes)})
    note("with no trusted_proxies, 150 made-up session tokens from one address all get 401", ["401"] * 150, codes)

    # Before there is a database: `check-config` asks the provider, `print`
    # reads the file alone, and neither looks for the database.
    away = ["-e", "BSI_DATABASE_URL=postgres://dev@127.0.0.1:9/none"]
    r = sh("docker", "exec", *away, SRV, "/target/release/buzz-signin", "check-config")
    note("check-config works with no database at its address", (0, True),
         (r.returncode, f"provider: {ISSUER} (discovery OK)" in r.stdout), r.stderr[-200:])
    for what in ("relay-env", "desktop-descriptor"):
        r = sh("docker", "exec", *away, "-e", "BSI_MASTER_SECRET_FILES=/data/none", SRV,
               "/target/release/buzz-signin", "print", what)
        note(f"print {what} works with neither a database nor a master secret", (0, True),
             (r.returncode, SERVER in r.stdout), r.stderr[-200:])

    # Refused at start: dev_insecure where the public URL is not this machine.
    for label, url in [("a private address", "http://10.0.0.5:8443"), ("a public name", "https://signin.example.com")]:
        name = config(tmp, public_url=url, name="bad.toml")
        r = sh("docker", "exec", "-e", f"BSI_CONFIG=/etc/buzz-signin/{name}", SRV, "/target/release/buzz-signin", "check-config")
        observe(f"check-config with dev_insecure and {label}", r.stderr.strip().splitlines()[:1])
        note(f"dev_insecure with {label} is refused", (True, True),
             (r.returncode != 0, "public_url" in r.stderr))


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="bsdev-") as tmp:
        try:
            main(tmp)
        finally:
            sh("docker", "rm", "-f", SRV, DB, KC)
    out = HERE / "logs" / f"dev-{RUN}.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps({"started": RUN, "counts": COUNTS, "steps": RECORD}, indent=1, default=str))
    print(f"\n{COUNTS['PASS']} PASS, {COUNTS['FAIL']} FAIL. Record: {out}")
    sys.exit(1 if COUNTS["FAIL"] else 0)
