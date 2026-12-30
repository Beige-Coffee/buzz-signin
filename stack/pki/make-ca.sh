#!/bin/sh
# Runs inside a throwaway container with the Docker volume bsitest-pki at
# /pki. Use stack/pki.sh, never this directly: the private keys stay in that
# volume and are never written to a folder on the machine.
#
#   make-ca.sh all    new authority (if none) and a new server certificate
#   make-ca.sh leaf   a new server certificate from the existing authority
#
# The authority can vouch only for the stack's four names and names under
# them (RFC 5280 name constraints), and for no IP address at all.
# The test scripts trust it through one file and nothing else. Certificates are
# short-lived: 120 days for the authority, 90 for the server certificate.
set -eu
umask 077
cd /pki
NAMES="signin.test relay.test keycloak.test authentik.test"
STAMP=$(date -u +%Y-%m-%d)

if [ ! -f ca.key ]; then
  cat > ca.cnf <<CNF
[req]
distinguished_name = dn
prompt = no
[dn]
CN = buzz-signin test CA $STAMP
O = buzz-signin local test stack, not for real sites
[v3_ca]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
nameConstraints = critical,@nc
[nc]
permitted;DNS.0 = signin.test
permitted;DNS.1 = relay.test
permitted;DNS.2 = keycloak.test
permitted;DNS.3 = authentik.test
excluded;IP.0 = 0.0.0.0/0.0.0.0
excluded;IP.1 = ::/::
CNF
  openssl ecparam -name prime256v1 -genkey -noout -out ca.key
  openssl req -x509 -new -key ca.key -sha256 -days 120 \
    -extensions v3_ca -config ca.cnf -out ca.crt
  rm -f bundle.crt
fi

san=""
for n in $NAMES; do san="${san:+$san,}DNS:$n"; done
cat > server.cnf <<CNF
[req]
distinguished_name = dn
prompt = no
[dn]
CN = signin.test
[ext]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = $san
authorityKeyIdentifier = keyid
CNF
openssl ecparam -name prime256v1 -genkey -noout -out server.key
openssl req -new -key server.key -config server.cnf -out server.csr
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -days 90 -sha256 -extfile server.cnf -extensions ext -out server.crt
# The relay's HTTP client reads SSL_CERT_FILE in place of the system store,
# so its bundle is Debian's roots plus this authority.
cat /etc/ssl/certs/ca-certificates.crt ca.crt > bundle.crt
# Public files readable by the containers that mount them; keys stay 0600.
chmod 644 ca.crt server.crt bundle.crt
chmod 600 ca.key server.key
openssl verify -CAfile ca.crt server.crt
openssl x509 -in server.crt -noout -enddate -ext subjectAltName
