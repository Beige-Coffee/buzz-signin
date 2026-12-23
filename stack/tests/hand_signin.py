#!/usr/bin/env python3
"""Sign-ins by hand against a real provider (Okta, Entra ID), in your browser,
as the desktop app does them: a page on http://127.0.0.1:53682/ lists the
steps the tests have queued. Its Start link opens the server's login start
with this page's loopback callback as the return address, the person signs
in at the provider, and the server sends the browser back here. This
script then makes the app's checks (iss and state), exchanges the code with
the handoff secret, checks the session, and keeps the session token in
../state/hand/<label>.sess, readable only by its owner, for the checks
that follow. Nothing here prints a token or opens the client secret.

    $PY -B hand_signin.py serve                       # the page, until stopped
    $PY -B hand_signin.py add okta-a-1 "Okta person A" "first sign-in" [--prompt login]
    $PY -B hand_signin.py action okta-b-off "Okta admin console" "deactivate person B"
    $PY -B hand_signin.py list

Results, without tokens, go to ../state/hand/results.jsonl.
"""
import asyncio
import hashlib
import html
import json
import os
import secrets
import sys
import time
from pathlib import Path
from urllib.parse import urlencode

from aiohttp import web

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import signin_client as sc  # noqa: E402

DIR = HERE.parent / "state" / "hand"
STEPS = DIR / "steps.json"
RESULTS = DIR / "results.jsonl"
PENDING = {}  # state -> (label, handoff secret)


def steps():
    try:
        return json.loads(STEPS.read_text())
    except (OSError, ValueError):
        return []


def results():
    out = {}
    try:
        for line in RESULTS.read_text().splitlines():
            r = json.loads(line)
            out[r["label"]] = r
    except OSError:
        pass
    return out


def record(r):
    DIR.mkdir(parents=True, exist_ok=True)
    with RESULTS.open("a") as f:
        f.write(json.dumps(r) + "\n")


def page(body, refresh=False):
    meta = '<meta http-equiv="refresh" content="10">' if refresh else ""
    return web.Response(content_type="text/html", text=(
        f"<!doctype html><html><head><meta charset=utf-8>{meta}<title>buzz-signin hand sign-ins</title>"
        "<style>body{font:16px system-ui;margin:2em;max-width:44em}td{padding:.3em .8em}"
        ".done{color:#555}.next{font-weight:600}</style></head>"
        f"<body><h1>Sign-ins by hand</h1>{body}</body></html>"))


async def index(request):
    done = results()
    rows, nxt = [], None
    for s in steps():
        r = done.get(s["label"])
        if r:
            what = ("answered " + html.escape(r["answer"]) if r.get("answer") else
                    "done" if r.get("ok") else f"ended: {html.escape(str(r.get('error'))[:120])}")
            rows.append(f"<tr class=done><td>{html.escape(s['who'])}</td><td>{html.escape(s['note'])}</td><td>{what}</td></tr>")
        elif nxt is None:
            nxt = s
            if s.get("choices"):
                link = " ".join(f"<a href='/done/{html.escape(s['label'])}?answer={html.escape(c)}'>{html.escape(c)}</a>"
                                for c in s["choices"])
            elif s.get("action"):
                link = f"<a href='/done/{html.escape(s['label'])}'>Done</a>"
            else:
                link = f"<a href='/go/{html.escape(s['label'])}'>Start</a>"
            rows.append(f"<tr class=next><td>{html.escape(s['who'])}</td><td>{html.escape(s['note'])}</td><td>{link}</td></tr>")
        else:
            rows.append(f"<tr><td>{html.escape(s['who'])}</td><td>{html.escape(s['note'])}</td><td>later</td></tr>")
    how = ("Press the answer here." if nxt and nxt.get("choices") else
           "Do it there, then press Done here." if nxt and nxt.get("action")
           else "Press Start, sign in at the provider, and this page comes back.")
    head = ("<p>Next: <b>" + html.escape(nxt["who"]) + "</b>, " + html.escape(nxt["note"])
            + (" " if nxt["note"].endswith("?") else ". ") + how + "</p>") if nxt else \
        "<p>Nothing to do yet. This page looks again every 10 seconds.</p>"
    return page(head + "<table>" + "".join(rows) + "</table>", refresh=nxt is None)


async def go(request):
    label = request.match_info["label"]
    step = next((s for s in steps() if s["label"] == label), None)
    if not step or label in results():
        raise web.HTTPFound("/")
    state = "hand-" + secrets.token_hex(8)
    secret = sc.b64u(secrets.token_bytes(32))
    PENDING[state] = (label, secret)
    q = {"return_to": sc.LOOPBACK, "handoff_challenge": sc.b64u(hashlib.sha256(secret.encode()).digest()),
         "handoff_challenge_method": "S256", "state": state}
    if step.get("prompt"):
        q["prompt"] = step["prompt"]
    raise web.HTTPFound(f"{sc.BASE}/v1/login/start?{urlencode(q)}")


async def done(request):
    label = request.match_info["label"]
    step = next((s for s in steps() if s["label"] == label), None)
    answer = request.query.get("answer")
    if step and step.get("choices") and answer in step["choices"] and label not in results():
        record({"label": label, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "ok": True, "answer": answer})
    elif step and step.get("action") and not step.get("choices") and label not in results():
        record({"label": label, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "ok": True})
    raise web.HTTPFound("/")


async def callback(request):
    q = dict(request.query)
    state = q.get("state", "")
    if state not in PENDING:
        return page("<p>This sign-in was not started from this page, or was already finished. "
                    "<a href='/'>Back to the list</a></p>")
    label, secret = PENDING.pop(state)
    r = {"label": label, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "ok": False,
         "callback_params": sorted(q), "iss_ok": q.get("iss") == sc.BASE}
    # The app's checks before the exchange (block/buzz#10475, change 1).
    if q.get("iss") != sc.BASE:
        r["error"] = "iss does not match"
    elif "error" in q:
        r["error"] = q["error"]
        r["error_description"] = q.get("error_description")
    else:
        async with sc.session() as s:
            async with s.post(f"{sc.BASE}/v1/login/exchange",
                              data=json.dumps({"code": q.get("code", ""), "handoff_secret": secret}),
                              headers={"Content-Type": "application/json"}) as resp:
                r["exchange"] = resp.status
                ex = await resp.json(content_type=None)
            if resp.status == 200:
                tok = ex["session_token"]
                DIR.mkdir(parents=True, exist_ok=True)
                f = DIR / f"{label}.sess"
                fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w") as out:
                    out.write(tok)
                r.update(email=ex.get("email"), expires_at=ex.get("expires_at"))
                async with s.get(f"{sc.BASE}/v1/session", headers={"Authorization": f"Bearer {tok}"}) as resp:
                    r["session"] = resp.status
                r["ok"] = r["session"] == 200
            else:
                r["error"] = ex.get("error") if isinstance(ex, dict) else str(ex)[:200]
    record(r)
    said = f"Signed in{(' as ' + html.escape(r['email'])) if r.get('email') else ''}." if r["ok"] else \
        f"The sign-in ended: {html.escape(str(r.get('error')))}."
    return page(f"<p>{said} <a href='/'>Back to the list</a></p>")


def serve():
    app = web.Application()
    app.add_routes([web.get("/", index), web.get("/go/{label}", go), web.get("/done/{label}", done),
                    web.get("/callback", callback)])
    print("the page is on http://127.0.0.1:53682/", flush=True)
    web.run_app(app, host="127.0.0.1", port=53682, print=None)


def add(label, who, note, prompt=None, action=False, choices=None):
    s = [x for x in steps() if x["label"] != label]
    s.append({"label": label, "who": who, "note": note, **({"prompt": prompt} if prompt else {}),
              **({"action": True} if action else {}), **({"choices": list(choices)} if choices else {})})
    DIR.mkdir(parents=True, exist_ok=True)
    STEPS.write_text(json.dumps(s, indent=1))


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "serve":
        serve()
    elif cmd == "add" and len(sys.argv) >= 5:
        prompt = sys.argv[sys.argv.index("--prompt") + 1] if "--prompt" in sys.argv else None
        add(sys.argv[2], sys.argv[3], sys.argv[4], prompt)
    elif cmd == "action" and len(sys.argv) >= 5:
        add(sys.argv[2], sys.argv[3], sys.argv[4], action=True)
    elif cmd == "list":
        done = results()
        for s in steps():
            r = done.get(s["label"], {})
            print(s["label"], s["who"], "|", s["note"], "|", {k: v for k, v in r.items() if k != "label"} or "waiting")
    else:
        print(__doc__)
        sys.exit(2)
