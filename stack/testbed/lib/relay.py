"""A small Buzz relay client for the stack's tests.

Beyond a plain client it has `auth_extra_tags`, extra tags for the NIP-42
AUTH event (such as a NIP-OA `auth` tag), and `sign`, to have the AUTH event
signed somewhere other than by a local key.

It opens a WebSocket with an assertion in `Nostr-Federated-Identity`, answers
the relay's NIP-42 challenge, and then just listens, recording when and how
the relay closes the connection. It also posts disconnect commands and reads
`/info`.

A target relay is described by settings, not code (see `Target`), so the same
scripts can be pointed at a different relay.
"""

import asyncio
import json
import time
from dataclasses import dataclass, field

import aiohttp

import nostr


CA_FILE = __import__("pathlib").Path(__file__).resolve().parents[2] / "pki/out/bsitest-test-ca.crt"


def test_ssl():
    """A TLS context that trusts the test stack's authority only."""
    import ssl
    return ssl.create_default_context(cafile=str(CA_FILE))


class TestNames(aiohttp.abc.AbstractResolver):
    """Sends every *.test name to 127.0.0.1, where the stack's proxy listens,
    whatever the system's resolver says."""

    async def resolve(self, host, port=0, family=0):
        import socket
        if host.endswith(".test"):
            return [{"hostname": host, "host": "127.0.0.1", "port": port,
                     "family": socket.AF_INET, "proto": 0, "flags": socket.AI_NUMERICHOST}]
        return await aiohttp.ThreadedResolver().resolve(host, port, family or socket.AF_INET)

    async def close(self):
        pass


@dataclass
class Target:
    name: str
    # Where to send bytes: a base URL such as http://127.0.0.1:3410. The
    # WebSocket uses the same address with ws:// or wss://.
    connect: str
    # The relay's own URL (RELAY_URL), used in the NIP-42 `relay` tag.
    relay_url: str
    # The community's canonical URI: the assertion `aud` and the command `aud`.
    canonical: str
    # Host header to send; defaults to the canonical URI's authority.
    host: str = ""
    ssl: object = None  # an ssl.SSLContext for https/wss, or None
    # An aiohttp resolver, so names such as relay.test reach a chosen address;
    # None uses the system's.
    resolver: object = None

    def session(self):
        if self.resolver is None:
            return aiohttp.ClientSession()
        return aiohttp.ClientSession(connector=aiohttp.TCPConnector(resolver=self.resolver))

    def __post_init__(self):
        if not self.host:
            self.host = self.canonical.split("://", 1)[1]

    def ws_url(self):
        return self.connect.replace("http://", "ws://").replace("https://", "wss://") + "/"


@dataclass
class Conn:
    who: str
    ws: object = None
    session: object = None
    opened_at: float = 0.0
    admitted: bool = False
    refusal: str = ""
    closed_at: float = 0.0
    close_code: object = None
    close_reason: str = ""
    frames: list = field(default_factory=list)
    reader: object = None

    @property
    def open(self):
        return self.admitted and not self.closed_at

    def summary(self):
        if not self.admitted:
            return f"{self.who}: refused ({self.refusal})"
        if self.closed_at:
            return (f"{self.who}: closed after {self.closed_at - self.opened_at:.1f}s "
                    f"code={self.close_code} reason={self.close_reason!r}")
        return f"{self.who}: open for {time.time() - self.opened_at:.1f}s"


async def _reader(conn: Conn):
    try:
        while True:
            msg = await conn.ws.receive()
            if msg.type == aiohttp.WSMsgType.TEXT:
                conn.frames.append((time.time(), msg.data))
            elif msg.type in (aiohttp.WSMsgType.CLOSE, aiohttp.WSMsgType.CLOSING,
                              aiohttp.WSMsgType.CLOSED, aiohttp.WSMsgType.ERROR):
                conn.closed_at = time.time()
                if msg.type == aiohttp.WSMsgType.CLOSE:
                    conn.close_reason = str(msg.extra or "")
                break
    except Exception as e:  # noqa: BLE001 - record whatever ended it
        conn.close_reason = f"reader error: {e!r}"
    conn.closed_at = conn.closed_at or time.time()
    conn.close_code = conn.ws.close_code
    if conn.ws.close_code is not None and not conn.close_reason:
        conn.close_reason = str(getattr(conn.ws, "_close_message", "") or "")
    await conn.session.close()


async def connect(target: Target, keys: nostr.Keys, token: str, who: str = "",
                  timeout: float = 10.0, auth_extra_tags=None, sign=None) -> Conn:
    """Open a connection and complete NIP-42. Returns a Conn either way.

    `sign`, when given, is an async function (kind, content, tags) -> event
    that signs the AUTH event elsewhere, such as in a key service; `keys`
    then needs only a `pubkey`."""
    conn = Conn(who=who or keys.pubkey[:8])
    headers = {"Host": target.host}
    if token is not None:
        headers["Nostr-Federated-Identity"] = f"Bearer {token}"
    conn.session = target.session()
    try:
        conn.ws = await conn.session.ws_connect(
            target.ws_url(), headers=headers, ssl=target.ssl, heartbeat=None,
            timeout=aiohttp.ClientWSTimeout(ws_receive=None, ws_close=5),
            autoping=True)
    except aiohttp.WSServerHandshakeError as e:
        conn.refusal = f"upgrade refused: HTTP {e.status} {e.message}"
        await conn.session.close()
        return conn
    except Exception as e:  # noqa: BLE001
        conn.refusal = f"connect failed: {e!r}"
        await conn.session.close()
        return conn
    conn.opened_at = time.time()
    deadline = time.time() + timeout
    challenge = None
    try:
        while time.time() < deadline:
            msg = await conn.ws.receive(timeout=max(0.1, deadline - time.time()))
            if msg.type != aiohttp.WSMsgType.TEXT:
                when = ("after AUTH was sent, before its result" if challenge is not None
                        else "before the AUTH challenge")
                conn.refusal = f"socket ended {when}: {msg.type.name} {msg.data!r} {msg.extra!r}"
                await conn.session.close()
                return conn
            conn.frames.append((time.time(), msg.data))
            frame = json.loads(msg.data)
            if frame[0] == "AUTH" and challenge is None:
                challenge = frame[1]
                auth_tags = ([["relay", target.relay_url], ["challenge", challenge]]
                             + list(auth_extra_tags or []))
                if sign is not None:
                    try:
                        ev = await sign(22242, "", auth_tags)
                    except Exception as e:  # noqa: BLE001
                        conn.refusal = f"AUTH not signed: {e}"
                        await conn.ws.close()
                        await conn.session.close()
                        return conn
                else:
                    ev = nostr.event(keys, 22242, "", auth_tags)
                await conn.ws.send_str(json.dumps(["AUTH", ev]))
            elif frame[0] == "OK" and challenge is not None:
                if frame[2] is True:
                    conn.admitted = True
                    conn.reader = asyncio.create_task(_reader(conn))
                    return conn
                conn.refusal = f"AUTH refused: {frame[3]!r}"
                await conn.ws.close()
                await conn.session.close()
                return conn
            elif frame[0] in ("CLOSED", "NOTICE"):
                conn.frames.append((time.time(), msg.data))
        conn.refusal = "no AUTH result in time"
    except Exception as e:  # noqa: BLE001
        conn.refusal = f"handshake error: {e!r}; frames={[f for _, f in conn.frames]}"
    await conn.session.close()
    return conn


async def close(conn: Conn):
    if conn.ws is not None and not conn.ws.closed:
        await conn.ws.close()
    if conn.session is not None and not conn.session.closed:
        await conn.session.close()


async def wait_closed(conns, seconds: float):
    """Wait up to `seconds` for every connection in `conns` to be closed."""
    end = time.time() + seconds
    while time.time() < end and any(c.open for c in conns):
        await asyncio.sleep(0.2)


async def request(target: Target, method: str, path: str, *, headers=None, body=None,
                  host=None):
    """One HTTP request with the target's Host. Returns (status, headers, text)."""
    h = {"Host": host if host is not None else target.host}
    h.update(headers or {})
    async with target.session() as s:
        async with s.request(method, target.connect + path, headers=h, data=body,
                             ssl=target.ssl, allow_redirects=False) as r:
            return r.status, dict(r.headers), await r.text()


async def probe_upgrade(target: Target, token, extra_headers=None):
    """Send a bare WebSocket upgrade request and report the relay's answer
    (status, headers, body) without completing NIP-42. Shows what the relay
    says when it refuses at the upgrade."""
    import base64
    import os
    import ssl as _ssl
    from urllib.parse import urlsplit
    u = urlsplit(target.connect)
    port = u.port or (443 if u.scheme == "https" else 80)
    if u.scheme == "https":
        ctx = target.ssl or _ssl.create_default_context()
        reader, writer = await asyncio.open_connection(u.hostname, port, ssl=ctx,
                                                       server_hostname=target.host.split(":")[0])
    else:
        reader, writer = await asyncio.open_connection(u.hostname, port)
    lines = [
        "GET / HTTP/1.1",
        f"Host: {target.host}",
        "Connection: Upgrade",
        "Upgrade: websocket",
        "Sec-WebSocket-Version: 13",
        "Sec-WebSocket-Key: " + base64.b64encode(os.urandom(16)).decode(),
    ]
    if token is not None:
        lines.append(f"Nostr-Federated-Identity: Bearer {token}")
    for k, v in (extra_headers or {}).items():
        lines.append(f"{k}: {v}")
    writer.write(("\r\n".join(lines) + "\r\n\r\n").encode())
    await writer.drain()
    head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 10)
    text = head.decode(errors="replace")
    status_line, *hdr_lines = text.split("\r\n")
    status = int(status_line.split()[1])
    headers = {}
    for ln in hdr_lines:
        if ":" in ln:
            k, v = ln.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    body = b""
    if status != 101:
        n = int(headers.get("content-length", "0") or 0)
        if n:
            body = await asyncio.wait_for(reader.readexactly(n), 10)
    writer.close()
    return status, headers, body.decode(errors="replace")


async def disconnect(target: Target, token: str, pubkey: str, *, body=None):
    payload = body if body is not None else json.dumps({"pubkey": pubkey})
    return await request(target, "POST", "/api/nip-fi/disconnect", headers={
        "Nostr-Federated-Identity": f"Bearer {token}",
        "Content-Type": "application/json",
    }, body=payload)
