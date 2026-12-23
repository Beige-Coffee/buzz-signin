#!/usr/bin/env python3
"""The client address behind a proxy, and the rate limit it is counted under
(DESIGN.md section 14), on the test stack.

The stack names its proxy, 10.231.19.10, in `trusted_proxies`, and also
10.231.19.250, a stand-in proxy this script plays (../signin.toml). Each
client below is a short-lived container from a local image with a fixed
address, so the script knows the address the server should count:

  A, B   on the public network at 11.231.19.50 and .51, through the proxy,
         the way people reach the server;
  C      on the inside network at 10.231.19.60, straight to the server, an
         address the server does not trust;
  P      on the inside network at 10.231.19.250, straight to the server,
         the stand-in proxy.

Each client floods the login start past its allowance and then, in the same
curl run, before the allowance can refill, sends the request that shows
whose allowance the flood was counted against: A with a forged header, C
naming a fresh address, P naming a fresh address, itself, and the flooded
address again. B shows that a neighbour behind the same proxy is counted
on its own. P's requests with no usable header must show in `status`. Last,
the key set from B, as a relay would fetch it.

A login start over its limit goes back to the app with
`temporarily_unavailable` (limited_login_checks.py), so such an answer, a 303
back to the loopback address, counts as limited here, as a 429 does.

Run with the stack up:

    $PY -B proxy_checks.py
"""
import hashlib
import json
import re
import secrets
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlencode

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import signin_client as sc  # noqa: E402
from removal_checks import note, observe, stack, RECORD, COUNTS, RUN  # noqa: E402

IMAGE = "rust:1.98.1-bookworm"  # the server's own image, which has curl
A, B, C, P = "11.231.19.50", "11.231.19.51", "10.231.19.60", "10.231.19.250"
PROXY_PUBLIC = "11.231.19.10"


def start_query():
    challenge = sc.b64u(hashlib.sha256(secrets.token_bytes(32)).digest())
    return urlencode({"return_to": sc.LOOPBACK, "handoff_challenge": challenge,
                      "handoff_challenge_method": "S256", "state": secrets.token_hex(8)})


def client(address, url, groups):
    """Sends GETs from a container at `address`, in one curl run so that
    each group follows the last within milliseconds, before an allowance
    used up by one group can refill (5 a second for login starts). `groups`
    is a list of (times, headers). Returns the status codes, one list a group."""
    network = "bsitest_public" if address.startswith("11.") else "bsitest_inside"
    curl = ["curl"]
    for i, (times, headers) in enumerate(groups):
        if i:
            curl.append("--next")
        curl += ["-s", "-w", f"CODE{i}:%{{http_code}}:%{{redirect_url}}\\n", "--cacert", "/pki/ca.crt"]
        for h in headers:
            curl += ["-H", h]
        for _ in range(times):
            curl += [url, "-o", "/dev/null"]  # one -o for each URL, or later bodies go to stdout
    cmd = ["docker", "run", "--rm", "--pull", "never", "--network", network, "--ip", address,
           "--add-host", f"signin.test:{PROXY_PUBLIC}", "-v", "bsitest-pki:/pki:ro", IMAGE, *curl]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    if r.returncode != 0:
        observe(f"client {address} failed", r.stderr.strip()[-300:])
    return [[limited_or_code(int(c), url) for c, url in re.findall(rf"CODE{i}:(\d{{3}}):(.*)", r.stdout)]
            for i in range(len(groups))]


def limited_or_code(code, url):
    """A 429, or a login start sent back to the app with
    temporarily_unavailable, is "limited"; anything else is its status."""
    if code == 429 or (code == 303 and "error=temporarily_unavailable" in url):
        return "limited"
    return code


def counts(codes):
    out = {}
    for c in codes:
        out[str(c)] = out.get(str(c), 0) + 1
    return out


FLOOD = 400  # more than the 300 at once the login start allows each address


def main():
    observe("trusted proxies in ../signin.toml",
            re.search(r"^trusted_proxies.*$", (HERE.parent / "signin.toml").read_text(), re.M).group(0))
    via_proxy = f"{sc.BASE}/v1/login/start?{start_query()}"
    direct = f"http://signin:8080/v1/login/start?{start_query()}"
    xff = "X-Forwarded-For: "

    # A, through the proxy, uses up its allowance, then names another
    # address in a forged header. The proxy passes A's real address on, and
    # the server reads the rightmost address it does not trust.
    flood, forged = client(A, via_proxy, [(FLOOD, []), (1, [xff + "198.51.100.99"])])
    observe(f"A, {FLOOD} login starts through the proxy", counts(flood))
    note("A, through the proxy, is limited within the flood", True, "limited" in flood)
    note("A's forged X-Forwarded-For right after is still counted as A: limited", ["limited"], forged)

    # B, behind the same proxy, has an allowance of its own.
    note("B, behind the same proxy, is counted on its own: 303", [[303]], client(B, via_proxy, [(1, [])]))

    # C is not a trusted proxy: its headers are ignored, so a flood that
    # names one address and a request that names another both count as C.
    flood, other = client(C, direct, [(FLOOD, [xff + "198.51.100.88"]), (1, [xff + "198.51.100.89"])])
    observe(f"C, {FLOOD} login starts naming 198.51.100.88", counts(flood))
    note("C, not trusted, is limited under its own address", True, "limited" in flood)
    note("C naming a fresh address right after is still counted as C: limited", ["limited"], other)

    # P is trusted: the header is read. A flood naming one address uses up
    # that address alone; another named address, and P itself, still pass.
    before = faults()
    flood, fresh, bare, bad, again, behind = client(P, direct, [
        (FLOOD, [xff + "198.51.100.77"]),
        (1, [xff + "198.51.100.78"]),
        (1, []),
        (1, [xff + "not-an-address"]),
        (1, [xff + "198.51.100.77"]),
        (1, [xff + "198.51.100.79, 10.231.19.10"]),
    ])
    observe(f"P, {FLOOD} login starts naming 198.51.100.77", counts(flood))
    note("P, trusted, flooding in the name of one address: limited within the flood", True, "limited" in flood)
    note("P naming a fresh address right after is counted as that address: 303", [303], fresh)
    note("P with no X-Forwarded-For is counted as P: 303", [303], bare)
    note("P with a malformed X-Forwarded-For is counted as P: 303", [303], bad)
    note("P naming the flooded address again is counted as it: limited", ["limited"], again)
    note("P naming an address behind another trusted proxy is counted as that address: 303", [303], behind)
    time.sleep(7)  # the counters are written every five seconds
    after = faults()
    observe("status: requests from a trusted proxy with no usable client address, before and after", [before, after])
    note("status counts P's two requests with no usable client address", 2, after - before)

    # The key set from B, as a relay fetches it, is not touched by the floods.
    note("the key set from B answers 200", [[200]], client(B, f"{sc.BASE}/.well-known/jwks.json", [(1, [])]))


def faults():
    rcode, out = stack("signin", "status")
    found = [int(n) for n in re.findall(r"requests from a trusted proxy with no usable client address (\d+)", out)]
    return sum(found)


if __name__ == "__main__":
    main()
    out = HERE / "logs" / f"proxy-{RUN}.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps({"started": RUN, "counts": COUNTS, "steps": RECORD}, indent=1, default=str))
    print(f"\n{COUNTS['PASS']} PASS, {COUNTS['FAIL']} FAIL. Record: {out}")
    sys.exit(1 if COUNTS["FAIL"] else 0)
