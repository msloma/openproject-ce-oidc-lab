#!/bin/sh
# Generates a local CA and one TLS certificate for the lab hosts, then a CA bundle
# (public CAs + lab CA) that OpenProject uses for its back-channel calls.
# Runs in the one-shot "certs" compose service (OpenProject base image: has openssl
# and the public CA bundle, so no network is needed); output goes to ./certs on the host.
# Existing files are kept, so the CA you imported in your browser stays valid.
# Delete ./certs to start over.
set -eu

OUT=/certs
DAYS_CA=3650
DAYS_LEAF=825   # browsers reject leaf certs valid for longer
HOSTS="localhost keycloak.localhost"

cd "$OUT"

if [ ! -s lab-ca.key ] || [ ! -s lab-ca.crt ]; then
  echo "[certs] creating lab CA"
  openssl req -x509 -newkey rsa:3072 -nodes -sha256 -days "$DAYS_CA" \
    -keyout lab-ca.key -out lab-ca.crt \
    -subj "/CN=OpenProject OIDC lab local CA" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign"
  rm -f lab.crt lab.key
fi

if [ ! -s lab.key ] || [ ! -s lab.crt ]; then
  echo "[certs] creating certificate for: $HOSTS"
  SAN="IP:127.0.0.1"
  for h in $HOSTS; do SAN="DNS:$h,$SAN"; done
  openssl req -newkey rsa:2048 -nodes -sha256 \
    -keyout lab.key -out lab.csr -subj "/CN=localhost"
  printf 'subjectAltName=%s\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n' "$SAN" > lab.ext
  openssl x509 -req -sha256 -days "$DAYS_LEAF" -in lab.csr \
    -CA lab-ca.crt -CAkey lab-ca.key -CAcreateserial \
    -extfile lab.ext -out lab.crt
  rm -f lab.csr lab.ext lab-ca.srl
fi

# Public CAs (needed for Entra ID) + the lab CA (needed for Keycloak behind the proxy)
cat /etc/ssl/certs/ca-certificates.crt lab-ca.crt > ca-bundle.pem

chmod 644 lab-ca.crt lab.crt ca-bundle.pem
chmod 640 lab.key lab-ca.key
# nginx workers run as uid 101 in nginx:alpine and only read lab.key through the
# master process (root), so 640 is enough.
echo "[certs] ready: import $(pwd)/lab-ca.crt -> ./certs/lab-ca.crt in your browser/OS to trust the lab"
