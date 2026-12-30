"""The test stack's passwords and keys, made on this machine.

The repository holds none, not even test ones. `./stack.sh up` runs this
file, which makes a new random set for every fresh stack and writes it to
../state/. Git ignores that folder, and only its owner can open it:

    secrets.json                    everything below, for the test scripts
    compose.env                     what compose.yml needs
    oidc-client-secret              the sign-in server's client secret file
    keycloak/team-test-realm.json   ../keycloak/team-test-realm.json with the
                                    test people's passwords and the clients'
                                    secrets put in

    python -B test_secrets.py       # make a new set
"""
import json
import os
import secrets
import sys
from pathlib import Path

STACK = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(STACK / "testbed" / "lib"))
import nostr  # noqa: E402

STATE = STACK / "state"
FILE = STATE / "secrets.json"
REALM = STACK / "keycloak" / "team-test-realm.json"


def read() -> dict:
    try:
        return json.loads(FILE.read_text())
    except OSError:
        raise SystemExit("no test stack on this machine yet: run ./stack.sh up first") from None


def _write(path: Path, text: str, mode=0o600):
    """Writes a file that is never open to others, not even for a moment."""
    tmp = path.with_name(path.name + ".new")
    tmp.unlink(missing_ok=True)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    tmp.chmod(mode)
    tmp.replace(path)


def new():
    realm = json.loads(REALM.read_text())
    people = [u["username"] for u in realm["users"] if "serviceAccountClientId" not in u]
    s = {
        # Every test key comes from this seed and a label (people.py).
        "people_seed": secrets.token_hex(32),
        "passwords": {p: secrets.token_urlsafe(18) for p in people},
        "client_secrets": {c["clientId"]: secrets.token_urlsafe(24) for c in realm["clients"]},
        "relay_db_password": secrets.token_hex(16),
        "signin_db_password": secrets.token_hex(16),
        "s3_secret_key": secrets.token_hex(16),
        "git_hook_secret": secrets.token_hex(32),
        "relay_private_key": secrets.token_hex(32),
        # Directory sync: this server's key at the relay's operator API, and
        # the directory's token here.
        "operator_key": secrets.token_hex(32),
        "directory_token": secrets.token_hex(32),
        # authentik's own secrets (compose.authentik.yml), all the same one.
        "authentik_key": secrets.token_hex(32),
    }
    s["operator_pubkey"] = nostr.Keys(s["operator_key"]).pubkey
    STATE.mkdir(exist_ok=True)
    STATE.chmod(0o700)
    _write(FILE, json.dumps(s, indent=1) + "\n")
    _write(STATE / "compose.env", "".join(f"BSITEST_{k.upper()}={s[k]}\n" for k in (
        "relay_db_password", "signin_db_password", "s3_secret_key", "git_hook_secret", "relay_private_key", "operator_pubkey",
        "authentik_key")))
    _write(STATE / "oidc-client-secret", s["client_secrets"]["buzz-signin"] + "\n")
    for u in realm["users"]:
        if u["username"] in s["passwords"]:
            u["credentials"] = [{"type": "password", "value": s["passwords"][u["username"]], "temporary": False}]
    for c in realm["clients"]:
        c["secret"] = s["client_secrets"][c["clientId"]]
    # Keycloak runs as a user of its own and has to read this file through
    # the mount, so it is open inside a folder that is not.
    (STATE / "keycloak").mkdir(exist_ok=True)
    (STATE / "keycloak").chmod(0o755)
    _write(STATE / "keycloak" / REALM.name, json.dumps(realm, indent=1) + "\n", 0o644)


if __name__ == "__main__":
    new()
    print(f"new test passwords and keys in {STATE}")
