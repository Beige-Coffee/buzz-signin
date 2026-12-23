#!/bin/sh
# Makes the stack's test authority and server certificate inside the Docker
# volume bsitest-pki, and copies out only its public root certificate to
# stack/pki/out/bsitest-test-ca.crt (git-ignored). The test scripts trust that
# file alone; nothing is added to the machine's trust settings.
#
#   stack/pki.sh        authority (if none) and server certificate
#   stack/pki.sh leaf   server certificate only, from the same authority
set -eu
cd "$(dirname "$0")"
img=rust:1.98.1-bookworm
docker volume create bsitest-pki >/dev/null
docker run --rm --pull "${PULL_POLICY:-missing}" --network none -v bsitest-pki:/pki \
  -v "$PWD/pki/make-ca.sh:/make-ca.sh:ro" "$img" sh /make-ca.sh "${1:-all}"
mkdir -p pki/out
docker run --rm --pull "${PULL_POLICY:-missing}" --network none -v bsitest-pki:/pki:ro "$img" \
  cat /pki/ca.crt > pki/out/bsitest-test-ca.crt
docker run --rm --pull "${PULL_POLICY:-missing}" --network none -v bsitest-pki:/pki:ro "$img" \
  openssl x509 -in /pki/ca.crt -noout -subject -enddate -fingerprint -sha256 -ext nameConstraints
