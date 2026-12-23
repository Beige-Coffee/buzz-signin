#!/bin/sh
# buzz-signin's local test stack: Postgres, Keycloak, a Buzz relay, a TLS
# proxy and the server. Compose project bsitest, on 127.0.0.1:9444. The
# relay's owner is the community admin's own key, and the admin signs in
# like anyone else.
#
#   ./stack.sh pki          make the test authority and server certificate (once)
#   ./stack.sh build        build the server's release binary into the volume
#                           bsitest-target (cargo caches in bsitest-cargo-*)
#   ./stack.sh up           fresh data, with new random passwords and keys
#                           (testbed/test_secrets.py): the relay, Keycloak and
#                           the sign-in server
#   ./stack.sh signin ARGS  run a buzz-signin command against the stack
#   ./stack.sh relay        recreate the relay with the current settings
#   ./stack.sh exec SVC CMD run a command in a running service
#   ./stack.sh stop-signin, start-signin   stop or start the sign-in server
#   ./stack.sh recreate-signin  recreate the sign-in server with the caller's
#                           BSI_MASTER_SECRET_FILES and BSI_WATCH_SIGNED_OUT, or
#                           the stack's own, and wait until it is healthy
#                           (tests/rewrap_checks.py, tests/watch_checks.py)
#   ./stack.sh restart SVC  restart a service
#   ./stack.sh logs SVC [N] last N log lines of one service
#   ./stack.sh ps           the stack's containers
#   ./stack.sh stop         stop the containers, keep the data
#   ./stack.sh down         delete the stack's containers and volumes; the test
#                           authority and the build volumes stay
#
# PULL_POLICY=never uses local images only, here and in pki.sh.
# RELAY_IMAGE=ghcr.io/block/buzz:0.3.0 ./stack.sh up runs the release relay
# in place of the pinned main-branch build. PY names a Python with the
# packages in tests/requirements.txt. The relay's settings (the admin's
# public key and the issuer's settings, all public values) are kept in
# state/relay-settings.json, so later commands recreate the relay the same
# way. Git ignores state/, and only its owner can open it.
set -eu
cd "$(dirname "$0")"
PY=${PY:-python3}
STATE=state/relay-settings.json
# The passwords and keys compose.yml needs, made by `up`.
SECRETS=state/compose.env
# The server's log, kept before `recreate-signin` replaces its container, so
# that tests/log_leak_checks.py can search the whole run's log. `up` and
# `down` start it afresh.
KEPT_LOG=state/signin-kept.log
CA=pki/out/bsitest-test-ca.crt
mkdir -p state
chmod 700 state

compose() { docker compose -p bsitest --env-file "$SECRETS" -f compose.yml "$@"; }

# Deletes the stack's containers, networks and data by the project's name
# alone, from outside this folder, so it works when state/ is gone too.
remove() {
  (cd / && docker compose -p bsitest down -v --remove-orphans)
  rm -f "$STATE" "$KEPT_LOG" state/test-people.json
}

# A run against a real provider: PROVIDER=okta, entra or google, with
# compose.provider.yml. PROVIDER_CLIENT_SECRET_FILE names the file that holds
# the provider's client secret; keep it outside this repository. It stays
# where it is, and only the server reads it, mounted read-only; this script
# only checks that it is there. Keep both set for every command of the run.
if [ -n "${PROVIDER:-}" ]; then
  case "$PROVIDER" in okta|entra|google) ;; *) echo "PROVIDER must be okta, entra or google" >&2; exit 2 ;; esac
  export PROVIDER_CLIENT_SECRET_FILE="${PROVIDER_CLIENT_SECRET_FILE:?set it to the full path of the file with the client secret for $PROVIDER}"
  # Your own settings (your organization's address, a client ID, a domain)
  # go in signin-$PROVIDER.local.toml, which git ignores; it wins when it is
  # there.
  export PROVIDER_TOML="./signin-$PROVIDER.toml"
  if [ -f "signin-$PROVIDER.local.toml" ]; then PROVIDER_TOML="./signin-$PROVIDER.local.toml"; fi
  [ -f "$PROVIDER_CLIENT_SECRET_FILE" ] || { echo "no client secret file for $PROVIDER at $PROVIDER_CLIENT_SECRET_FILE" >&2; exit 2; }
  # A provider that needs more of the stack has a file of its own as well,
  # compose.$PROVIDER.yml (compose.google.yml).
  PROVIDER_COMPOSE=""
  if [ -f "compose.$PROVIDER.yml" ]; then PROVIDER_COMPOSE="compose.$PROVIDER.yml"; fi
  # Against Google public_url is http://localhost:9445 (compose.google.yml).
  # The relay fetches the server's keys at {public_url}/.well-known/jwks.json
  # (src/main.rs, print_relay_env), but inside its container localhost is
  # the relay itself, and it refuses a plain-http key address ("invalid
  # JWKS source contract"). It gets the stack's https name for the same keys.
  if [ "$PROVIDER" = google ]; then RELAY_JWKS_URI="${RELAY_JWKS_URI:-https://signin.test:9444/.well-known/jwks.json}"; fi
  compose() { docker compose -p bsitest --env-file "$SECRETS" -f compose.yml -f compose.provider.yml ${PROVIDER_COMPOSE:+-f "$PROVIDER_COMPOSE"} "$@"; }
fi

load() {
  [ -f "$SECRETS" ] || { echo "no test stack on this machine yet: run ./stack.sh up first" >&2; exit 2; }
  if [ -f "$STATE" ]; then
    eval "$("$PY" -B -c '
import json, shlex, sys
s = json.load(open(sys.argv[1]))
for k in ("RELAY_OWNER_PUBKEY", "RELAY_NIP_FI_ISSUERS", "RELAY_NIP_FI_COMMUNITIES", "RELAY_IMAGE"):
    if s.get(k):
        print("export %s=%s" % (k, shlex.quote(s[k])))
' "$STATE")"
  else
    export RELAY_OWNER_PUBKEY=unset RELAY_NIP_FI_ISSUERS=unset RELAY_NIP_FI_COMMUNITIES=unset
  fi
}

save() { # owner issuers communities
  "$PY" -B -c '
import json, os, sys
o, i, c = sys.argv[1:4]
json.dump({"RELAY_OWNER_PUBKEY": o, "RELAY_NIP_FI_ISSUERS": i, "RELAY_NIP_FI_COMMUNITIES": c,
           "RELAY_IMAGE": os.environ.get("RELAY_IMAGE", "")}, open(sys.argv[4], "w"), indent=2)
' "$@" "$STATE"
}

signin() { compose run --rm -T signin /target/release/buzz-signin "$@"; }

keep_signin_log() { compose logs --no-log-prefix signin >>"$KEPT_LOG" 2>&1 || true; }

wait_https() { # url, what
  i=0
  until why=$(curl -fsS --cacert "$CA" --resolve signin.test:9444:127.0.0.1 \
      --resolve relay.test:9444:127.0.0.1 --resolve keycloak.test:9444:127.0.0.1 "$1" 2>&1 >/dev/null); do
    i=$((i + 1)); [ $i -gt 120 ] && { echo "timed out waiting for $2: $why" >&2; return 1; }
    sleep 2
  done
}

case "${1:-}" in
  pki) shift; ./pki.sh "$@" ;;
  build)
    # CARGO_NET_OFFLINE=true builds from the caches alone. The build sees
    # only what it compiles, read-only: a build script of a dependency can
    # reach neither .git nor this stack's secrets.
    src=$(cd .. && pwd)
    for v in bsitest-cargo-registry bsitest-cargo-git bsitest-target; do docker volume create "$v" >/dev/null; done
    docker run --rm --pull "${PULL_POLICY:-missing}" --name bsitest-build -e CARGO_NET_OFFLINE="${CARGO_NET_OFFLINE:-false}" \
      -v "$src/Cargo.toml:/src/Cargo.toml:ro" -v "$src/Cargo.lock:/src/Cargo.lock:ro" \
      -v "$src/src:/src/src:ro" -v "$src/migrations:/src/migrations:ro" \
      -v bsitest-cargo-registry:/usr/local/cargo/registry \
      -v bsitest-cargo-git:/usr/local/cargo/git -v bsitest-target:/target -w /src \
      "${RUST_IMAGE:-rust:1.98.1-bookworm}" cargo build --release --locked -j "${JOBS:-4}" --target-dir /target
    ;;
  up)
    export RELAY_OWNER_PUBKEY=unset RELAY_NIP_FI_ISSUERS=unset RELAY_NIP_FI_COMMUNITIES=unset
    # Everything goes before the new passwords and keys are made: a database
    # keeps the password it was made with.
    remove
    "$PY" -B testbed/test_secrets.py
    compose up -d --wait signin-db keycloak
    signin new-master-secret /data/master.bin
    envs=$(signin print relay-env)
    issuers=$(printf '%s\n' "$envs" | sed -n 's/^BUZZ_NIP_FI_ISSUERS=//p')
    # RELAY_JWKS_URI: where the relay fetches the server's keys, when the
    # address the server prints is out of the relay's reach (above).
    if [ -n "${RELAY_JWKS_URI:-}" ]; then
      issuers=$(printf '%s' "$issuers" | "$PY" -I -c 'import json, sys; d = json.load(sys.stdin); [i.update(jwks_uri=sys.argv[1]) for i in d]; print(json.dumps(d))' "$RELAY_JWKS_URI")
    fi
    communities=$(printf '%s\n' "$envs" | sed -n 's/^BUZZ_NIP_FI_COMMUNITIES=//p')
    owner=$("$PY" -B testbed/people.py owner-pubkey)
    save "$owner" "$issuers" "$communities"
    load
    compose up -d signin proxy relay
    wait_https https://signin.test:9444/readyz "the sign-in server"
    wait_https https://relay.test:9444/health "the relay"
    compose ps --format '{{.Service}} {{.Image}} {{.State}} {{.Status}}'
    ;;
  signin) shift; load; signin "$@" ;;
  relay) load; compose up -d --force-recreate --no-deps relay; wait_https https://relay.test:9444/health "the relay" ;;
  exec) shift; load; compose exec -T "$@" ;;
  restart) shift; load; compose restart "$@" ;;
  stop-signin) load; compose stop signin ;;
  start-signin) load; compose start signin; wait_https https://signin.test:9444/healthz "the sign-in server" ;;
  recreate-signin) load; keep_signin_log; compose up -d --force-recreate --no-deps --wait --wait-timeout 90 signin ;;
  logs) load; compose logs --no-log-prefix --tail "${3:-80}" "$2" ;;
  ps) load; compose ps --format '{{.Service}} {{.Image}} {{.State}} {{.Status}}' ;;
  stop) load; compose stop ;;
  down) remove ;;
  *) sed -n 2,30p "$0"; exit 2 ;;
esac
