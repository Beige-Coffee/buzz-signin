#!/bin/sh
# Every stack check, run together on fresh data.
#
#   PY=/path/to/python tests/run_all.sh          # relay release 0.5.0
#   RELAY_IMAGE=ghcr.io/block/buzz:0.3.0 PY=... tests/run_all.sh
#   PY=... tests/run_all.sh up signin leaks         # only the parts named
#
# Needs the test authority (./stack.sh pki) and the server's build volume
# (./stack.sh build). `./stack.sh up` deletes and remakes the stack's data.
# Each part's console goes to tests/logs/all-<UTC>-<part>.txt, which git
# ignores; a part fails on a non-zero exit or on any FAIL line.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
STACK="$HERE/.."
PY=${PY:-python3}
export PY
RUN=$(date -u +%Y%m%dT%H%M%SZ)
# tests/log_leak_checks.py also searches this run's records.
export BSITEST_ALL_RUN="$RUN"
LOG="$HERE/logs"
mkdir -p "$LOG"
ONLY="$*"
fails=0

part() { # name, then the command
  name=$1; shift
  if [ -n "$ONLY" ]; then case " $ONLY " in *" $name "*) ;; *) return 0 ;; esac; fi
  echo "== $name"
  if "$@" >"$LOG/all-$RUN-$name.txt" 2>&1 && ! grep -q '^FAIL' "$LOG/all-$RUN-$name.txt"; then
    echo "   ok: $(grep -E 'PASS, [0-9]+ FAIL' "$LOG/all-$RUN-$name.txt" | tail -1)"
  else
    echo "   FAILED: $(grep -E 'PASS, [0-9]+ FAIL|^FAIL ' "$LOG/all-$RUN-$name.txt" | tail -3 | tr '\n' ' ')"
    fails=$((fails + 1))
  fi
}

echo "relay image: ${RELAY_IMAGE:-ghcr.io/block/buzz:0.5.0}"
part up "$STACK/stack.sh" up
if [ "$fails" -ne 0 ]; then
  echo "the stack did not start, so nothing was checked: see $LOG/all-$RUN-up.txt"
  exit 1
fi
part signin "$PY" -B "$HERE/signin_checks.py"
# Agents and directory before removal: removal ends with `recover`, which
# disconnects every key the restored data knows, the community admin's among
# them, and relay 0.3.0 blocks a whole key until the block's `until`
# (DESIGN.md section 11). There both parts need the admin. Agents and removal
# reset the person they share (removal_checks.fresh_start).
# A run starts with `up`, which deletes the data, so no earlier removal
# carries over. Parts run by hand on 0.3.0 without `up`: agents and directory
# fail for up to an hour after a removal, the assertion lifetime
# (signin.toml), since the server sends the blocks again to a restarted relay
# (src/delivery.rs).
part agents "$PY" -B "$HERE/agent_checks.py"
part directory "$PY" -B "$HERE/directory_relay_checks.py"
part removal "$PY" -B "$HERE/removal_checks.py"
part mixup "$PY" -B "$HERE/mixup.py"
part allow-login "$PY" -B "$HERE/allow_login_checks.py"
part rules "$PY" -B "$HERE/rules_change_checks.py"
part proxy "$PY" -B "$HERE/proxy_checks.py"
part limited-login "$PY" -B "$HERE/limited_login_checks.py"
part failed "$PY" -B "$HERE/failed_checks.py"
part db "$PY" -B "$HERE/db_checks.py"
part login "$PY" -B "$HERE/login_checks.py"
part watch "$PY" -B "$HERE/watch_checks.py"
part pool "$PY" -B "$HERE/pool_checks.py"
part rewrap "$PY" -B "$HERE/rewrap_checks.py"
part continue "$PY" -B "$HERE/continue_checks.py"
# Last while the stack is up: the server's whole log, searched for secrets.
part leaks "$PY" -B "$HERE/log_leak_checks.py"
# These two run a server, a provider and a database of their own on one
# machine, so the stack stops first (one stack at a time).
part stop "$STACK/stack.sh" stop
part dev "$PY" -B "$HERE/dev_checks.py"
part session "$PY" -B "$HERE/session_checks.py"
echo "run $RUN: $fails part(s) failed"
[ "$fails" -eq 0 ]
