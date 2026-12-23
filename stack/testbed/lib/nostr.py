"""Minimal Nostr keys and events for the tests: BIP-340 Schnorr over secp256k1.

Pure Python, written from BIP-340's definitions. Slow but small, and enough
for a few hundred signatures in a test run.
"""

import hashlib
import json
import secrets
import time

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def _add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    if p1[0] == p2[0] and p1[1] != p2[1]:
        return None
    if p1 == p2:
        lam = (3 * p1[0] * p1[0] * pow(2 * p1[1], P - 2, P)) % P
    else:
        lam = ((p2[1] - p1[1]) * pow(p2[0] - p1[0], P - 2, P)) % P
    x3 = (lam * lam - p1[0] - p2[0]) % P
    return (x3, (lam * (p1[0] - x3) - p1[1]) % P)


def _mul(pt, n):
    r = None
    for i in range(256):
        if (n >> i) & 1:
            r = _add(r, pt)
        pt = _add(pt, pt)
    return r


# Multiples of G, for keys and signatures: a table of 2^i * G, summed in
# Jacobian coordinates with one inversion at the end (a = 0 curve formulas,
# "Guide to Elliptic Curve Cryptography", algorithms 3.21 and 3.22). About
# 30 times faster than _mul(G, n), which load tests need.
_G_TABLE = []


def _jac_double(X, Y, Z):
    if Z == 0 or Y == 0:
        return (0, 1, 0)
    YY = Y * Y % P
    S = 4 * X * YY % P
    M = 3 * X * X % P
    X3 = (M * M - 2 * S) % P
    return (X3, (M * (S - X3) - 8 * YY * YY) % P, 2 * Y * Z % P)


def _jac_add_affine(X1, Y1, Z1, x2, y2):
    if Z1 == 0:
        return (x2, y2, 1)
    ZZ = Z1 * Z1 % P
    H = (x2 * ZZ - X1) % P
    R = (y2 * Z1 * ZZ - Y1) % P
    if H == 0:
        return _jac_double(X1, Y1, Z1) if R == 0 else (0, 1, 0)
    HH = H * H % P
    HHH = H * HH % P
    V = X1 * HH % P
    X3 = (R * R - HHH - 2 * V) % P
    return (X3, (R * (V - X3) - Y1 * HHH) % P, Z1 * H % P)


def _mul_g(n):
    if not _G_TABLE:
        pt = G
        for _ in range(256):
            _G_TABLE.append(pt)
            pt = _add(pt, pt)
    n %= N
    acc = (0, 1, 0)
    for i in range(n.bit_length()):
        if (n >> i) & 1:
            acc = _jac_add_affine(*acc, *_G_TABLE[i])
    X, Y, Z = acc
    if Z == 0:
        return None
    zi = pow(Z, -1, P)
    zi2 = zi * zi % P
    return (X * zi2 % P, Y * zi2 * zi % P)


def _tagged(tag, msg):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + msg).digest()


def _b32(x):
    return x.to_bytes(32, "big")


def _lift_x(x):
    if x >= P:
        return None
    y_sq = (pow(x, 3, P) + 7) % P
    y = pow(y_sq, (P + 1) // 4, P)
    if pow(y, 2, P) != y_sq:
        return None
    return (x, y if y % 2 == 0 else P - y)


class Keys:
    def __init__(self, secret_hex=None):
        d = int(secret_hex, 16) if secret_hex else secrets.randbelow(N - 1) + 1
        self.d = d
        pt = _mul_g(d)
        self.pub = pt
        self.secret_hex = _b32(d).hex()
        self.pubkey = _b32(pt[0]).hex()

    def sign(self, msg32: bytes) -> bytes:
        d = self.d if self.pub[1] % 2 == 0 else N - self.d
        aux = secrets.token_bytes(32)
        t = (d ^ int.from_bytes(_tagged("BIP0340/aux", aux), "big")).to_bytes(32, "big")
        k0 = int.from_bytes(_tagged("BIP0340/nonce", t + _b32(self.pub[0]) + msg32), "big") % N
        if k0 == 0:
            raise RuntimeError("bad nonce")
        rpt = _mul_g(k0)
        k = k0 if rpt[1] % 2 == 0 else N - k0
        e = int.from_bytes(_tagged("BIP0340/challenge", _b32(rpt[0]) + _b32(self.pub[0]) + msg32), "big") % N
        return _b32(rpt[0]) + _b32((k + e * d) % N)


def verify(pubkey_hex: str, msg32: bytes, sig: bytes) -> bool:
    pt = _lift_x(int(pubkey_hex, 16))
    r = int.from_bytes(sig[:32], "big")
    s = int.from_bytes(sig[32:], "big")
    if pt is None or r >= P or s >= N:
        return False
    e = int.from_bytes(_tagged("BIP0340/challenge", sig[:32] + _b32(pt[0]) + msg32), "big") % N
    rr = _add(_mul_g(s), _mul(pt, N - e))
    return rr is not None and rr[1] % 2 == 0 and rr[0] == r


def event(keys: Keys, kind: int, content: str = "", tags=None, created_at=None) -> dict:
    tags = tags or []
    created_at = int(created_at if created_at is not None else time.time())
    ser = json.dumps([0, keys.pubkey, created_at, kind, tags, content],
                     separators=(",", ":"), ensure_ascii=False)
    eid = hashlib.sha256(ser.encode()).digest()
    return {
        "id": eid.hex(),
        "pubkey": keys.pubkey,
        "created_at": created_at,
        "kind": kind,
        "tags": tags,
        "content": content,
        "sig": keys.sign(eid).hex(),
    }


if __name__ == "__main__":
    for n in [1, 2, 3, N - 1, N - 2] + [secrets.randbelow(N - 1) + 1 for _ in range(20)]:
        assert _mul_g(n) == _mul(G, n), n
    # BIP-340's first test vector (secret key 3, aux all zero, message all zero).
    k = Keys("03")
    assert k.pubkey.upper() == "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9"
    k = Keys()
    ev = event(k, 1, "hello")
    assert verify(k.pubkey, bytes.fromhex(ev["id"]), bytes.fromhex(ev["sig"]))
    print("ok", k.pubkey)
