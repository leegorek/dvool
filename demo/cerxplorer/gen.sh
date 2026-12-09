#!/bin/sh
# Generates dummy certificates for demoing cerxplorer. All names are fake
# (*.dvool.demo, "dvool Demo ... CA") and the keys are throwaway.
#
# Re-run it before a presentation: the "valid" and "expiring soon" samples
# are relative to the day you run it.
#
#   sh demo/cerxplorer/gen.sh
#
# Needs: openssl 3.4+ (for -not_before/-not_after), base64.
set -eu

out="$(cd "$(dirname "$0")" && pwd)/local"
mkdir -p "$out"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

key() { openssl genpkey -quiet -algorithm "$@"; }

# --- keys -------------------------------------------------------------------
key RSA -pkeyopt rsa_keygen_bits:4096 -out root.key
key RSA -pkeyopt rsa_keygen_bits:2048 -out int.key
key EC  -pkeyopt ec_paramgen_curve:P-256 -out leaf.key

# --- extensions ---------------------------------------------------------------
cat > int.ext <<'EOF'
basicConstraints = critical, CA:true, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
crlDistributionPoints = URI:http://crl.dvool.demo/root.crl
authorityInfoAccess = OCSP;URI:http://ocsp.dvool.demo, caIssuers;URI:http://pki.dvool.demo/root.crt
EOF
cat > leaf.ext <<'EOF'
basicConstraints = CA:false
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth, clientAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
subjectAltName = DNS:www.dvool.demo, DNS:dvool.demo, DNS:api.dvool.demo, IP:10.0.0.10
authorityInfoAccess = OCSP;URI:http://ocsp.dvool.demo, caIssuers;URI:http://pki.dvool.demo/int.crt
EOF

# --- root (self-signed, 10 years) ----------------------------------------------
openssl req -x509 -new -key root.key -days 3650 -sha256 \
  -subj "/C=PL/O=dvool Demo/CN=dvool Demo Root CA" \
  -addext "basicConstraints=critical,CA:true" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -out root.pem

# sign <csr-key> <subject> <ext-file> <issuer-cert> <issuer-key> <out> [x509 date opts...]
sign() {
  k=$1 subj=$2 ext=$3 ca=$4 cakey=$5 o=$6; shift 6
  openssl req -new -key "$k" -subj "$subj" -out req.csr
  openssl x509 -req -in req.csr -CA "$ca" -CAkey "$cakey" -set_serial "0x$(openssl rand -hex 8)" \
    -sha256 -extfile "$ext" "$@" -out "$o" 2>/dev/null
}

sign int.key  "/C=PL/O=dvool Demo/CN=dvool Demo Intermediate CA" int.ext root.pem root.key int.pem -days 1825
sign leaf.key "/C=PL/O=dvool Demo/CN=www.dvool.demo"             leaf.ext int.pem int.key leaf.pem -days 90
sign leaf.key "/C=PL/O=dvool Demo/CN=soon.dvool.demo"            leaf.ext int.pem int.key soon.pem -days 10
sign leaf.key "/C=PL/O=dvool Demo/CN=old.dvool.demo"             leaf.ext int.pem int.key expired.pem \
  -not_before 20240101000000Z -not_after 20250101000000Z

# --- demo files -------------------------------------------------------------------
# Start clean so renamed/removed samples don't linger.
rm -f "$out"/[0-9][0-9]-*

cat leaf.pem int.pem root.pem      > "$out/01-valid-chain.pem"
cat root.pem leaf.pem int.pem      > "$out/02-wrong-order.pem"
cat leaf.pem                       > "$out/03-incomplete-chain.pem"
cat soon.pem int.pem root.pem      > "$out/04-expiring-soon.pem"
cat expired.pem int.pem root.pem   > "$out/05-expired.pem"

# Private key checks: the leaf's own key (matches #1), and an unrelated key
# of the same type (matches nothing).
key EC -pkeyopt ec_paramgen_curve:P-256 -out other.key
cat leaf.pem int.pem root.pem leaf.key  > "$out/06-chain-and-key.pem"
cat leaf.pem int.pem root.pem other.key > "$out/07-key-mismatch.pem"

# Kubernetes TLS secret value: base64 of the PEM chain, one line.
base64 < "$out/01-valid-chain.pem" | tr -d '\n' > "$out/08-k8s-tls-crt.b64"

# PKCS#7 bundle (.p7b): base64 of DER, binary DER (open/drop it in the UI),
# and PEM ("-----BEGIN PKCS7-----", pasteable).
openssl crl2pkcs7 -nocrl -certfile "$out/01-valid-chain.pem" -outform DER \
  | base64 | tr -d '\n' > "$out/09-bundle-p7b.b64"
openssl crl2pkcs7 -nocrl -certfile "$out/01-valid-chain.pem" -outform DER -out "$out/10-bundle.p7b"
openssl crl2pkcs7 -nocrl -certfile "$out/01-valid-chain.pem" -outform PEM -out "$out/11-bundle-p7b.pem"

# A single binary DER certificate (open/drop it in the UI).
openssl x509 -in leaf.pem -outform DER -out "$out/12-leaf.der"

# --- Kubernetes Secrets -------------------------------------------------------------
# tls.crt = leaf + intermediate, ca.crt = root, tls.key = leaf key, as
# cert-manager writes them, plus keystore.p12 / truststore.p12 (password
# "demo") and a server.der entry (listed as ignored). The YAML mimics
# `kubectl get secret -o yaml`, including a label called "name" and
# managedFields, to show the parser picks the right fields.
b64() { base64 < "$1" | tr -d '\n'; }
cat leaf.pem int.pem > tls.crt
openssl pkcs12 -export -in leaf.pem -inkey leaf.key -certfile int.pem -name www -passout pass:demo -out keystore.p12
# Java truststore: trusted certificates only, marked as trust anchors.
openssl pkcs12 -export -nokeys -in root.pem -jdktrust anyExtendedKeyUsage -passout pass:demo -out truststore.p12

secret_yaml() { # <name> <key-file> [ca-file]
  cat <<EOF
apiVersion: v1
data:
  ca.crt: $(b64 "${3:-root.pem}")
  server.der: MIIBAAAAAAAA
  keystore.p12: $(b64 keystore.p12)
  tls.crt: $(b64 tls.crt)
  tls.key: $(b64 "$2")
  truststore.p12: $(b64 truststore.p12)
kind: Secret
metadata:
  annotations:
    cert-manager.io/certificate-name: $1
    cert-manager.io/issuer-name: dvool-demo-issuer
  creationTimestamp: "2026-11-01T10:00:00Z"
  labels:
    name: web-frontend
    app.kubernetes.io/name: dvool-demo
  managedFields:
  - apiVersion: v1
    fieldsType: FieldsV1
    fieldsV1:
      f:data:
        f:ca.crt: {}
        f:tls.crt: {}
        f:tls.key: {}
    manager: cert-manager
    operation: Update
  name: $1
  namespace: dvool-demo
  resourceVersion: "12345"
  uid: 0b6f6a2e-0000-4000-8000-000000000000
type: kubernetes.io/tls
EOF
}
secret_yaml www-dvool-demo-tls leaf.key  > "$out/13-k8s-secret.yaml"
secret_yaml broken-dvool-demo-tls other.key > "$out/16-k8s-secret-key-mismatch.yaml"

# ca.crt that does not belong to tls.crt:
#  17: an unrelated CA (different name)      → "Issuer does not match subject of #3"
#  18: a CA with the same name but a new key  → "Signature does not verify against #3"
#      (what you see after a CA was rotated but the secret was not updated)
key RSA -pkeyopt rsa_keygen_bits:2048 -out other-root.key
openssl req -x509 -new -key other-root.key -days 3650 -sha256 \
  -subj "/C=PL/O=dvool Demo/CN=dvool Other Root CA" \
  -addext "basicConstraints=critical,CA:true" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -out other-root.pem
openssl req -x509 -new -key other-root.key -days 3650 -sha256 \
  -subj "/C=PL/O=dvool Demo/CN=dvool Demo Root CA" \
  -addext "basicConstraints=critical,CA:true" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -out rotated-root.pem
secret_yaml wrong-ca-dvool-demo-tls   leaf.key other-root.pem   > "$out/17-k8s-secret-wrong-ca.yaml"
secret_yaml rotated-ca-dvool-demo-tls leaf.key rotated-root.pem > "$out/18-k8s-secret-rotated-ca.yaml"
# During a CA rotation ca.crt holds the new root and the old one, new first:
# both roots stand on their own, the intermediate links to the old one (#4).
cat rotated-root.pem root.pem > rotation-ca.pem
secret_yaml rotating-ca-dvool-demo-tls leaf.key rotation-ca.pem > "$out/30-k8s-secret-ca-rotation.yaml"

# OpenSSL's TRUSTED CERTIFICATE (as in Fedora / RHEL ca-bundle.trust.crt):
# the chain with the root carrying trust settings for TLS servers.
openssl x509 -in root.pem -trustout -addtrust serverAuth -out trusted-root.pem
cat leaf.pem int.pem trusted-root.pem > "$out/31-trusted-root.pem"

# A paste cut off in the middle of the intermediate: an error, not a leaf alone.
cat leaf.pem int.pem | head -n "$(( $(wc -l < leaf.pem) + 5 ))" > "$out/32-cut-off-chain.pem"

# One byte over the 4 MiB input limit: refused before it is read.
head -c $((4 * 1024 * 1024 + 1)) /dev/zero > "$out/33-too-large.bin"

cat > "$out/14-k8s-secret.json" <<EOF
{
    "apiVersion": "v1",
    "data": {
        "ca.crt": "$(b64 root.pem)",
        "tls.crt": "$(b64 tls.crt)",
        "tls.key": "$(b64 leaf.key)"
    },
    "kind": "Secret",
    "metadata": {
        "labels": {
            "name": "web-frontend"
        },
        "name": "api-dvool-demo-tls",
        "namespace": "dvool-demo"
    },
    "type": "kubernetes.io/tls"
}
EOF

# Just the data lines, as copied out of a terminal: no name or namespace.
cat > "$out/15-k8s-secret-snippet.txt" <<EOF
  tls.crt: $(b64 tls.crt)
  tls.key: $(b64 leaf.key)
EOF

# The same Secret written by hand with stringData: plain PEM, indented in
# YAML "|" blocks (as in ConfigMaps and Helm values too).
{
  printf 'apiVersion: v1\nkind: Secret\nmetadata:\n  name: handwritten-dvool-demo-tls\n  namespace: dvool-demo\ntype: kubernetes.io/tls\nstringData:\n'
  printf '  tls.crt: |\n'; sed 's/^/    /' tls.crt
  printf '  ca.crt: |\n';  sed 's/^/    /' root.pem
  printf '  tls.key: |\n'; sed 's/^/    /' leaf.key
} > "$out/28-k8s-secret-stringdata.yaml"

# Vault's PKI answer (vault write -format=json pki/issue/...): PEM inside
# JSON strings, line breaks written as "\n".
jsonpem() { awk '{ printf "%s\\n", $0 }' "$1"; }
cat > "$out/29-vault-pki-issue.json" <<EOF
{
  "request_id": "6f1c0d2e-0000-4000-8000-000000000000",
  "data": {
    "certificate": "$(jsonpem leaf.pem)",
    "issuing_ca": "$(jsonpem int.pem)",
    "ca_chain": ["$(jsonpem int.pem)", "$(jsonpem root.pem)"],
    "private_key": "$(jsonpem leaf.key)",
    "private_key_type": "ec",
    "serial_number": "demo"
  }
}
EOF

# A self-signed leaf (CA:false), as made for local development: classified
# as a self-signed end-entity, no missing issuer reported.
openssl req -x509 -new -key leaf.key -days 90 -sha256 \
  -subj "/C=PL/O=dvool Demo/CN=dev.dvool.demo" \
  -addext "basicConstraints=critical,CA:false" \
  -addext "subjectAltName=DNS:dev.dvool.demo,DNS:localhost" \
  -out "$out/19-self-signed-leaf.pem"

# A certificate signed by the leaf (not a CA): the signature verifies, but
# the issuer may not sign certificates → "Signed by #2, but #2 is not a CA".
key EC -pkeyopt ec_paramgen_curve:P-256 -out child.key
sign child.key "/C=PL/O=dvool Demo/CN=child.dvool.demo" leaf.ext leaf.pem leaf.key child.pem -days 90
cat child.pem leaf.pem > "$out/20-issuer-not-ca.pem"

# The same stores as files on their own (password "demo"): open or drop them.
cp keystore.p12 "$out/22-keystore.p12"
cp truststore.p12 "$out/23-truststore.p12"

# Java KeyStore (JKS) versions of the same stores, if keytool (Java) is
# installed: converted from keystore.p12, and the root as a trusted entry.
# keytool wants at least 6 characters, so these use "changeit" (its default).
if command -v keytool >/dev/null 2>&1; then
  keytool -importkeystore -noprompt -srckeystore keystore.p12 -srcstoretype PKCS12 -srcstorepass demo \
    -destkeystore "$out/24-keystore.jks" -deststoretype JKS -deststorepass changeit -destkeypass changeit 2>/dev/null
  keytool -importcert -noprompt -alias root -file root.pem \
    -keystore "$out/25-truststore.jks" -storetype JKS -storepass changeit 2>/dev/null
  cat > "$out/26-k8s-secret-jks.yaml" <<EOF
apiVersion: v1
data:
  keystore.jks: $(b64 "$out/24-keystore.jks")
  truststore.jks: $(b64 "$out/25-truststore.jks")
kind: Secret
metadata:
  name: legacy-java-app-stores
  namespace: dvool-demo
type: Opaque
EOF
else
  echo "keytool not found: skipping the .jks samples (24-26)"
fi

# tls.crt renewed, keystore.p12 / truststore.p12 not: the keystore still
# holds last year's www certificate (same key), the truststore another CA.
sign leaf.key "/C=PL/O=dvool Demo/CN=www.dvool.demo" leaf.ext int.pem int.key www-old.pem \
  -not_before 20250101000000Z -not_after 20260101000000Z
openssl pkcs12 -export -in www-old.pem -inkey leaf.key -certfile int.pem -name www -passout pass:demo -out stale-keystore.p12
openssl pkcs12 -export -nokeys -in other-root.pem -jdktrust anyExtendedKeyUsage -passout pass:demo -out stale-truststore.p12
cat > "$out/27-k8s-secret-stale-stores.yaml" <<EOF
apiVersion: v1
data:
  ca.crt: $(b64 root.pem)
  keystore.p12: $(b64 stale-keystore.p12)
  tls.crt: $(b64 tls.crt)
  tls.key: $(b64 leaf.key)
  truststore.p12: $(b64 stale-truststore.p12)
kind: Secret
metadata:
  name: stale-dvool-demo-tls
  namespace: dvool-demo
type: kubernetes.io/tls
EOF

# A Java app's Secret: only keystore.p12 + truststore.p12, same password.
cat > "$out/21-k8s-secret-java-stores.yaml" <<EOF
apiVersion: v1
data:
  keystore.p12: $(b64 keystore.p12)
  truststore.p12: $(b64 truststore.p12)
kind: Secret
metadata:
  name: java-app-stores
  namespace: dvool-demo
type: Opaque
EOF

echo "demo files written to $out"
