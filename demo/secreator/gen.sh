#!/bin/sh
# Generates demo input for secreator into demo/secreator/local/ (git-ignored).
# All data is made up; the sealing key stands in for a sealed-secrets
# controller's, so the demo SealedSecrets can be unsealed again
# (kubeseal --recovery-unseal --recovery-private-key sealing.key).
#
#   sh demo/secreator/gen.sh      (needs openssl)
set -eu

out="$(cd "$(dirname "$0")" && pwd)/local"
mkdir -p "$out"
cd "$out"

# A sealed-secrets controller's key pair: RSA 4096, self-signed, as the
# controller makes it (CN=sealed-secret, O=sealed-secret).
openssl req -x509 -newkey rsa:4096 -nodes -keyout sealing.key -out sealing.crt \
  -days 3650 -subj "/O=sealed-secret/CN=sealed-secret" 2>/dev/null

# The same, expired: still seals, with a warning.
openssl req -x509 -key sealing.key -out sealing-expired.crt \
  -not_before 20200101000000Z -not_after 20200201000000Z \
  -subj "/O=sealed-secret/CN=sealed-secret" 2>/dev/null

# The controller certificate as DER (binary): detected like PEM.
openssl x509 -in sealing.crt -outform der -out sealing.der

# A TLS pair: a demo CA, a leaf for www.dvool.demo signed by it, and a key
# that does not belong to the leaf.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout ca.key -out ca.crt -days 3650 -subj "/CN=dvool Demo CA" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout tls.key -out leaf.csr -subj "/CN=www.dvool.demo" 2>/dev/null
openssl x509 -req -in leaf.csr -CA ca.crt -CAkey ca.key -days 365 \
  -extfile /dev/stdin -out tls.crt 2>/dev/null <<'EXT'
subjectAltName=DNS:www.dvool.demo
EXT
rm leaf.csr
# The whole TLS setup in one file, in any order (key first here), and as a
# PKCS#12 keystore (password "demo"): for Fill from one file / -bundle.
cat tls.key ca.crt tls.crt > bundle.pem
openssl pkcs12 -export -in tls.crt -inkey tls.key -certfile ca.crt \
  -passout pass:demo -out keystore.p12
# A keystore without the CA, and a Java truststore with it (trust marker
# from -jdktrust, its own password trust): Fill / -bundle takes both, ca.crt
# from the truststore.
openssl pkcs12 -export -in tls.crt -inkey tls.key \
  -passout pass:demo -out keystore-noca.p12
openssl pkcs12 -export -nokeys -in ca.crt -jdktrust anyExtendedKeyUsage \
  -passout pass:trust -out truststore.p12
# Both as base64, one line each, one after the other: what you copy from a
# server (an empty line between works too).
{ base64 -w0 keystore-noca.p12; echo; base64 -w0 truststore.p12; echo; } > stores.b64
openssl genpkey -algorithm ec -pkeyopt ec_paramgen_curve:P-256 -out other.key 2>/dev/null

# Values for an Opaque Secret: a password file (no newline), an env file,
# and a small binary file.
printf 'correct-horse-battery-staple' > password.txt
cat > db.env <<'ENV'
# database settings
DB_USER=app
DB_HOST=db.prod.svc
DB_PASSWORD=s3cr3t-demo
ENV
printf '\000\001\002\003binary\377' > blob.bin

echo "demo files in $out"
