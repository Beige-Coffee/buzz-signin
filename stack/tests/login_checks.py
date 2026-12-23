#!/usr/bin/env python3
"""`buzz-signin login` (DESIGN.md sections 12 and 14) on the test stack.

The helper runs in a container of the server's own image, which reaches the
server through the proxy as a person's machine would. This script plays the
browser: it follows the address the helper prints through Keycloak, and
delivers the last redirect, to the helper's loopback listener, inside that
container with curl, as the browser on that machine would.

1. A sign-in: the helper must exchange the code, replace an older file at
   --out with one only its owner can read, and the token must pass the
   session check.
2. Answers the helper must refuse, saving nothing: another issuer (the
   mix-up of RFC 9207), another attempt's state, and an error.

Run with the stack up:

    $PY -B login_checks.py
"""
import asyncio
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import signin_client as sc  # noqa: E402
from removal_checks import note, observe, wait_for_signing_key, RECORD, COUNTS, RUN  # noqa: E402

BOX = "bsitest-login"
TARGET = os.environ.get("SIGNIN_TARGET_VOLUME", "bsitest-target")
BIN = "/target/release/buzz-signin"


def sh(*cmd, timeout=60):
    return subprocess.run(list(cmd), capture_output=True, text=True, timeout=timeout)


def in_box(script):
    return sh("docker", "exec", BOX, "sh", "-c", script)


class Helper:
    """`buzz-signin login` running in the box, with the address it printed."""

    def __init__(self, out):
        self.p = subprocess.Popen(["docker", "exec", BOX, BIN, "login", "--server", sc.BASE, "--out", out,
                                   "--ca-file", "/pki/ca.crt", "--no-browser"],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.start = None
        for line in self.p.stderr:
            if line.startswith(f"{sc.BASE}/v1/login/start?"):
                self.start = line.strip()
                break
        q = {k: v[0] for k, v in parse_qs(urlsplit(self.start or "").query).items()}
        self.state = q.get("state")
        self.return_to = q.get("return_to")

    def deliver(self, query):
        """The browser's last step, on the helper's machine."""
        return in_box(f"curl -s '{self.return_to}?{query}'")

    def finish(self):
        out, err = self.p.communicate(timeout=60)
        return self.p.returncode, out.strip(), (self.p.stderr and err or "").strip()


async def browser_to_loopback(start, username):
    """Follows the helper's address through Keycloak to the server's
    callback, and returns where the server sends the browser back."""
    steps = {}
    async with sc.session() as s:
        async with s.get(start, allow_redirects=False) as r:
            to_provider = r.headers.get("location", "")
        callback = await sc._at_provider(s, to_provider, "login", steps, "provider_form")
        async with s.get(callback, allow_redirects=False) as r:
            return r.headers.get("location", ""), steps


async def main():
    await wait_for_signing_key()
    await sc.ensure_person("login")
    sh("docker", "rm", "-f", BOX)
    r = sh("docker", "run", "-d", "--rm", "--pull", "never", "--name", BOX, "--network", "bsitest_public",
           "--add-host", "signin.test:11.231.19.10", "-v", f"{TARGET}:/target:ro", "-v", "bsitest-pki:/pki:ro",
           "rust:1.98.1-bookworm", "sleep", "900")
    note("the helper's machine started", 0, r.returncode, r.stderr.strip()[-200:])
    try:
        # 1. A sign-in, over an older file that others could read.
        in_box("mkdir -p /out && printf older > /out/session && chmod 644 /out/session")
        h = Helper("/out/session")
        note("the helper printed where to sign in, with a loopback return address", True,
             bool(h.start and re.fullmatch(r"http://127\.0\.0\.1:\d+/callback", h.return_to or "")))
        back, steps = await browser_to_loopback(h.start, "login")
        observe("browser steps", steps)
        note("the server sent the browser back to the helper", True, back.startswith(h.return_to or "-"))
        page = h.deliver(urlsplit(back).query)
        note("the helper's listener answered the browser", True, "came back to buzz-signin" in page.stdout)
        rcode, out, err = h.finish()
        observe("helper output", out.splitlines()[:1] + [err[-200:]] if rcode else out.splitlines()[:1])
        note("the helper finished", 0, rcode)
        note("it names the person", True, f"signed in as login@{sc.DOMAIN}" in out)
        note("the file is its owner's alone", "600", in_box("stat -c %a /out/session").stdout.strip())
        note("the older file was replaced and nothing else left beside it", "session", in_box("ls -A /out").stdout.strip())
        st = in_box("curl -s -o /dev/null -w '%{http_code}' --cacert /pki/ca.crt "
                    "-H \"Authorization: Bearer $(cat /out/session)\" " + sc.BASE + "/v1/session").stdout
        note("the saved token passes the session check", "200", st)

        # 2. Answers to refuse.
        for label, make, expect in [
            ("another issuer", lambda h: {"code": "x", "state": h.state, "iss": "https://evil.test"}, "another issuer"),
            ("another attempt's state", lambda h: {"code": "x", "state": "0" * 32, "iss": sc.BASE}, "not for this sign-in"),
            ("an error", lambda h: {"error": "access_denied", "error_description": "no", "state": h.state, "iss": sc.BASE},
             "refused: access_denied"),
        ]:
            h = Helper("/out/refused")
            h.deliver(urlencode(make(h)))
            rcode, out, err = h.finish()
            observe(f"helper on {label}", err.splitlines()[-1:] if err else rcode)
            note(f"the helper refuses {label}", (1, True), (rcode, expect in err))
            note(f"nothing saved after {label}", "session", in_box("ls -A /out").stdout.strip())
    finally:
        sh("docker", "rm", "-f", BOX)


if __name__ == "__main__":
    asyncio.run(main())
    out = HERE / "logs" / f"login-{RUN}.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps({"started": RUN, "counts": COUNTS, "steps": RECORD}, indent=1, default=str))
    print(f"\n{COUNTS['PASS']} PASS, {COUNTS['FAIL']} FAIL. Record: {out}")
    sys.exit(1 if COUNTS["FAIL"] else 0)
