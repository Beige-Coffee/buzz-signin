"""Throwaway test keys for the stack's tests, made from labels.

Each private key is SHA-256 of this stack's own random seed and a label
(test_secrets.py), so the scripts of one run can make the same keys again,
and nobody without the seed can. `./stack.sh up` makes a new seed.

    python -B people.py owner-pubkey   # the relay owner's public key: the
                                       # community admin's key (`owner` in
                                       # the test realm), for RELAY_OWNER_PUBKEY
"""
import hashlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "lib"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import nostr  # noqa: E402
import test_secrets  # noqa: E402


def make(label: str) -> nostr.Keys:
    seed = test_secrets.read()["people_seed"]
    digest = hashlib.sha256(f"buzz-signin test stack/{seed}/{label}".encode()).digest()
    d = int.from_bytes(digest, "big") % (nostr.N - 1) + 1
    return nostr.Keys(format(d, "064x"))


if __name__ == "__main__":
    if sys.argv[1:] == ["owner-pubkey"]:
        print(make("relay-owner").pubkey)
    else:
        sys.exit("usage: people.py owner-pubkey")
