#!/bin/sh
# Generates dummy certificates for the sslxplorer demo endpoints (serve.sh).
# All names are fake ("dvool Demo ... CA", localhost) and the keys are
# throwaway. The demo root is not in your trust store, so every endpoint is
# "Not trusted": that is expected.
#
#   sh demo/sslxplorer/gen.sh
#
# Needs: openssl 3.4+ (for -not_before/-not_after).
set -eu

out="$(cd "$(dirname "$0")" && pwd)/local"
mkdir -p "$out"
cd "$out"
rm -f ./*.pem ./*.key ./*.ext ./*.csr

key() { openssl genpkey -quiet -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1"; }
key root.key
key int.key
key leaf.key

cat > int.ext <<'X'
basicConstraints = critical, CA:true, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
X
leafext() {
  cat > leaf.ext <<X
basicConstraints = CA:false
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
subjectAltName = $1
X
}

openssl req -x509 -new -key root.key -days 3650 -sha256 \
  -subj "/O=dvool Demo/CN=dvool Demo Root CA" \
  -addext "basicConstraints=critical,CA:true" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -out root.pem

# sign <key> <subject> <ext-file> <issuer-cert> <issuer-key> <out> [x509 date opts...]
sign() {
  k=$1 subj=$2 ext=$3 ca=$4 cakey=$5 o=$6; shift 6
  openssl req -new -key "$k" -subj "$subj" -out req.csr
  openssl x509 -req -in req.csr -CA "$ca" -CAkey "$cakey" -set_serial "0x$(openssl rand -hex 8)" \
    -sha256 -extfile "$ext" "$@" -out "$o" 2>/dev/null
}

sign int.key "/O=dvool Demo/CN=dvool Demo Intermediate CA" int.ext root.pem root.key int.pem -days 1825
leafext "DNS:localhost, IP:127.0.0.1"
sign leaf.key "/O=dvool Demo/CN=localhost" leaf.ext int.pem int.key leaf.pem -days 90
sign leaf.key "/O=dvool Demo/CN=localhost (expired)" leaf.ext int.pem int.key expired.pem \
  -not_before 20240101000000Z -not_after 20250101000000Z
leafext "DNS:other.dvool.demo"
sign leaf.key "/O=dvool Demo/CN=other.dvool.demo" leaf.ext int.pem int.key othername.pem -days 90
rm -f req.csr ./*.ext

echo "written to $out; start the endpoints with: sh demo/sslxplorer/serve.sh"
