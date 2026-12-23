#!/usr/bin/env python3
"""Agent checks, on the server side. Run with the stack up (../stack.sh up).

    $PY -B agent_checks.py

The owner signs in with a key on the device and signs each agent's owner
attestation (NIP-OA) with it, as stock Buzz does. Agent 1 gets a grant and an
assertion, connects and posts in the owner's channel. Agent 2 gets no grant on
a proof ten minutes old, and one on a new proof. That grant is close to its
final expiry, and its assertion ends with the grant. Agent 2 is revoked by
the owner (POST /v1/nip-fi/agent-revoke): its connection closes, its grant
stops working and it cannot be enrolled again. Last, the owner is revoked
(`users revoke`): agent 1's connection closes with the owner's and its grant
stops working. The record goes to logs/agents-<UTC>.json.
"""
import asyncio
import hashlib
import json
import subprocess
import sys
import time
import uuid
from pathlib import Path
from urllib.parse import urlencode

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import signin_client as sc  # noqa: E402
import nostr  # noqa: E402
import relay as rc  # noqa: E402
from removal_checks import fresh_start, key, note, observe, signin, wait_for_signing_key, RECORD, COUNTS, RUN  # noqa: E402
from signin_checks import send, fetch  # noqa: E402

GRANT = "urn:ietf:params:oauth:grant-type:token-exchange"
SUBJECT = "urn:nostr:params:oauth:token-type:nip-fa-session"
REQUESTED = "urn:nostr:params:oauth:token-type:nip-fi-agent-grant"


def attestation(owner: nostr.Keys, agent_pubkey: str, conditions=""):
    msg = hashlib.sha256(f"nostr:agent-auth:{agent_pubkey}:{conditions}".encode()).digest()
    return json.dumps(["auth", owner.pubkey, conditions, owner.sign(msg).hex()])


async def form_post(path, fields: dict, headers=None):
    body = urlencode(fields).encode()
    h = {"Content-Type": "application/x-www-form-urlencoded"}
    h.update(headers or {})
    async with sc.session() as s:
        async with s.post(f"{sc.BASE}{path}", data=body, headers=h) as r:
            try:
                return r.status, await r.json(content_type=None), body
            except Exception:  # noqa: BLE001
                return r.status, {}, body


async def grant(session_token, owner, agent, at=None):
    fields = {"grant_type": GRANT, "subject_token": session_token, "subject_token_type": SUBJECT,
              "requested_token_type": REQUESTED, "agent_pubkey": agent.pubkey,
              "owner_attestation": attestation(owner, agent.pubkey)}
    body = urlencode(fields).encode()
    proof = sc.proof(agent, f"{sc.BASE}/v1/nip-fi/agent-grant", body, at=at)
    st, j, _ = await form_post("/v1/nip-fi/agent-grant", fields, {"Nostr-Authorization": proof})
    return st, j


async def agent_assertion(grant_token, agent):
    body = json.dumps({"relay_url": sc.RELAY, "nostr_pubkey": agent.pubkey}).encode()
    proof = sc.proof(agent, f"{sc.BASE}/v1/nip-fi/agent-assertion", body)
    st, j, _ = await sc.post_json("/v1/nip-fi/agent-assertion", None, raw=body, headers={
        "Authorization": f"Bearer {grant_token}", "Nostr-Authorization": proof})
    return st, j


def ends_in(grant_token, seconds):
    """Moves a grant's final expiry to `seconds` from now, and returns it."""
    r = subprocess.run(["docker", "exec", "bsitest-signin-db-1", "psql", "-U", "signin", "-d", "signin", "-tAqc",
                        "update agent_grants set final_expiry = floor(extract(epoch from clock_timestamp()))::bigint + "
                        f"{seconds} where grant_hash = '\\x{hashlib.sha256(grant_token.encode()).hexdigest()}' "
                        "returning final_expiry"], capture_output=True, text=True, timeout=60)
    return int(r.stdout.strip() or 0)


async def main():
    p = "agents"
    await wait_for_signing_key()
    await fresh_start(f"cy@{sc.DOMAIN}", "cy")
    cy = await sc.sign_in("cy")
    owner = key("cy-owner")
    st, j, _ = await sc.assertion(cy.session_token, owner)
    ok, msg = await sc.owner_publish(9030, owner.pubkey)
    note(f"{p}: the community admin adds cy's key (9030)", True, ok, msg)
    oc = await rc.connect(sc.TARGET, owner, j.get("assertion"), who="cy-owner")
    note(f"{p}: owner connected", True, oc.admitted, oc.refusal)
    chan = str(uuid.uuid4())
    ok, msg = await send(oc, nostr.event(owner, 9007, "", [["h", chan], ["name", f"agents-{RUN}"],
                                                          ["visibility", "private"], ["channel_type", "stream"]]))
    note(f"{p}: owner makes a private channel (9007)", True, ok, msg)

    a1, a2 = key("agent-1"), key("agent-2")
    st, g1 = await grant(cy.session_token, owner, a1)
    note(f"{p}: agent 1 grant", 200, st, g1.get("error", ""))
    observe(f"{p}: grant answer fields", sorted(g1))
    note(f"{p}: grant names the owner's key", owner.pubkey, g1.get("nostr_owner_pubkey"))
    st, j = await agent_assertion(g1.get("access_token"), a1)
    note(f"{p}: agent 1 assertion", 200, st, j.get("error", ""))
    if st == 200:
        hdr, cl = sc.claims(j["assertion"])
        note(f"{p}: agent assertion typ", "nip-fi-agent+jwt", hdr.get("typ"))
        note(f"{p}: agent assertion names its owner", owner.pubkey, cl.get("nostr_owner_pubkey"))
        note(f"{p}: agent assertion is for the agent's key", a1.pubkey, cl.get("nostr_pubkey"))
    c1 = await rc.connect(sc.TARGET, a1, j.get("assertion"), who="agent-1")
    note(f"{p}: agent 1 connects (not a member itself)", True, c1.admitted, c1.refusal)
    ok, msg = await send(oc, nostr.event(owner, 9000, "", [["h", chan], ["p", a1.pubkey]]))
    note(f"{p}: owner adds agent 1 to the channel (9000)", True, ok, msg)
    post = nostr.event(a1, 9, f"agent 1 posts, run {RUN}", [["h", chan]])
    ok, msg = await send(c1, post)
    note(f"{p}: agent 1 posts", True, ok, msg)
    got = await fetch(oc, {"kinds": [9], "#h": [chan], "limit": 5})
    note(f"{p}: the owner reads agent 1's post", True, any(e["id"] == post["id"] for e in got))

    st, j = await grant(cy.session_token, owner, a2, at=int(time.time()) - 600)
    note(f"{p}: agent 2 gets no grant on a proof ten minutes old, with the owner's session live", (400, None),
         (st, j.get("access_token")), j.get("error", ""))
    st, g2 = await grant(cy.session_token, owner, a2)
    ends = ends_in(g2.get("access_token", ""), 600)
    st, j = await agent_assertion(g2.get("access_token"), a2)
    note(f"{p}: ten minutes before its grant's final expiry, agent 2's assertion ends with the grant", (200, ends, ends),
         (st, j.get("expires_at"), sc.claims(j["assertion"])[1].get("exp") if st == 200 else None))
    c2 = await rc.connect(sc.TARGET, a2, j.get("assertion"), who="agent-2")
    note(f"{p}: agent 2 connects", True, c2.admitted, c2.refusal)
    async with sc.session() as s:
        async with s.post(f"{sc.BASE}/v1/nip-fi/agent-revoke", data=urlencode({"agent_pubkey": a2.pubkey}),
                          headers={"Authorization": f"Bearer {cy.session_token}",
                                   "Content-Type": "application/x-www-form-urlencoded"}) as r:
            st, j = r.status, await r.json(content_type=None)
    note(f"{p}: the owner revokes agent 2", (200, {"revoked": True}), (st, j))
    t0 = time.time()
    await rc.wait_closed([c2], 30)
    note(f"{p}: agent 2's connection closed", False, c2.open, f"{round(time.time() - t0, 1)} s; code {c2.close_code}")
    note(f"{p}: agent 1 is still connected", True, c1.open)
    st, j = await agent_assertion(g2.get("access_token"), a2)
    note(f"{p}: agent 2's grant stopped working", (401, "invalid_grant"), (st, j.get("error")))
    st, j = await grant(cy.session_token, owner, a2)
    note(f"{p}: agent 2 cannot be enrolled again", 400, st, j.get("error", ""))

    rcode, out = signin("agents", "list")
    observe(f"{p}: operator: agents list", out)
    rcode, out = signin("users", "revoke", f"cy@{sc.DOMAIN}")
    note(f"{p}: users revoke the owner", True, rcode == 0 and out.startswith("revoked"), out)
    t0 = time.time()
    await rc.wait_closed([oc, c1], 30)
    note(f"{p}: the owner's connection closed", False, oc.open, f"code {oc.close_code}")
    note(f"{p}: agent 1's connection closed with its owner's", False, c1.open,
         f"{round(time.time() - t0, 1)} s; code {c1.close_code}")
    st, j = await agent_assertion(g1.get("access_token"), a1)
    note(f"{p}: agent 1's grant stopped working", (401, "invalid_grant"), (st, j.get("error")))
    for c in (oc, c1, c2):
        await rc.close(c)

    out = HERE / "logs" / f"agents-{RUN}.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps({"started": RUN, "counts": COUNTS, "steps": RECORD}, indent=1, default=str))
    print(f"\n{COUNTS['PASS']} PASS, {COUNTS['FAIL']} FAIL. Record: {out}")


if __name__ == "__main__":
    asyncio.run(main())
    sys.exit(1 if COUNTS['FAIL'] else 0)
