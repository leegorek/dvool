#!/bin/sh
# Runs the sslxplorer demo endpoints on localhost with openssl s_server
# (and starttls.py for the STARTTLS ones),
# until Ctrl+C (or a TERM signal). Run gen.sh first.
#
#   127.0.0.1:9441  leaf + intermediate (a complete chain, private root)
#   127.0.0.1:9442  leaf only (the intermediate is missing)
#   127.0.0.1:9443  expired leaf
#   127.0.0.1:9444  certificate for another name (other.dvool.demo)
#   127.0.0.1:9445  leaf + intermediate + root (root sent too)
#   127.0.0.1:9446  requires a client certificate from the demo root (mutual TLS)
#   127.0.0.1:9447  asks for a client certificate, but it is optional
#   127.0.0.1:9448  SMTP with STARTTLS (starttls.py)
#   127.0.0.1:9449  PostgreSQL with SSLRequest (starttls.py)
#
#   sh demo/sslxplorer/serve.sh
set -eu
cd "$(dirname "$0")/local" 2>/dev/null || { echo "run demo/sslxplorer/gen.sh first" >&2; exit 2; }

cat int.pem          > chain-int.pem
cat int.pem root.pem > chain-int-root.pem

serve() {
  port=$1 cert=$2; shift 2
  openssl s_server -quiet -www -accept "127.0.0.1:$port" -key leaf.key -cert "$cert" "$@" </dev/null >/dev/null 2>&1 &
}
trap 'kill $(jobs -p) 2>/dev/null' EXIT INT TERM
serve 9441 leaf.pem      -cert_chain chain-int.pem
serve 9442 leaf.pem
serve 9443 expired.pem   -cert_chain chain-int.pem
serve 9444 othername.pem -cert_chain chain-int.pem
serve 9445 leaf.pem      -cert_chain chain-int-root.pem
serve 9446 leaf.pem      -cert_chain chain-int.pem -Verify 1 -CAfile root.pem
serve 9447 leaf.pem      -cert_chain chain-int.pem -verify 1 -CAfile root.pem
python3 -I ../starttls.py >/dev/null 2>&1 &
echo "sslxplorer demo endpoints on 127.0.0.1:9441-9449; Ctrl+C stops them"
wait
