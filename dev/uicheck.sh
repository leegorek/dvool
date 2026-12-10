#!/bin/sh
# UI check in one command: builds dvool, starts it on 127.0.0.1:8099, runs
# dev/uishot.py at desktop and phone width (390), light and dark, then the
# tool's scenarios tools/NAME/uitest/*.json with dev/uitest.py (desktop and
# phone), then stops dvool. Screenshots: screenshot/<name>-{desktop,phone}[-dark].png
# and screenshot/<scenario>-<shot>-<width>.png.
#
# usage: dev/uicheck.sh NAME [uishot args, e.g. --input FILE --password PW]
# NAME is the tool: the page is /NAME/ (unless --url is given).
#
# demo/NAME/serve.sh, if there is one, runs while the checks do (demo
# endpoints for the scenarios; run demo/NAME/gen.sh first).
#
# Runs outside the Claude Code sandbox (Chromium needs a Unix socket):
# `excludedCommands` in .claude/settings.json names this script.
# Exit status 1 when any run reported errors or sideways scroll, or a
# scenario failed.
set -u
cd "$(dirname "$0")/.." || exit 2
[ $# -ge 1 ] || { echo "usage: dev/uicheck.sh NAME [uishot args]" >&2; exit 2; }
name=$1
shift

pid=""
spid=""
tmp=$(mktemp -d) || exit 2
trap '[ -n "$pid" ] && kill "$pid" 2>/dev/null; [ -n "$spid" ] && kill "$spid" 2>/dev/null; rm -rf "$tmp"' EXIT
CGO_ENABLED=0 go build -trimpath -o "$tmp/dvool" . || exit 2
"$tmp/dvool" -addr 127.0.0.1:8099 >/dev/null 2>&1 &
pid=$!
if [ -f "demo/$name/serve.sh" ]; then
  sh "demo/$name/serve.sh" >/dev/null 2>&1 &
  spid=$!
fi
for _ in 1 2 3 4 5 6 7 8 9 10; do
  curl -s -o /dev/null http://127.0.0.1:8099/ && break
  sleep 0.3
done

mkdir -p screenshot
status=0
for v in desktop phone desktop-dark phone-dark; do
  args=""
  case $v in phone*) args="--width 390" ;; esac
  case $v in *dark) args="$args --dark" ;; esac
  # shellcheck disable=SC2086
  python3 dev/uishot.py "screenshot/$name-$v.png" --url "http://127.0.0.1:8099/$name/" $args "$@" >"$tmp/out" 2>&1 || status=1
  echo "$v: $(tail -1 "$tmp/out")"
done

set -- tools/"$name"/uitest/*.json
if [ -e "$1" ]; then
  for w in 1280 390; do
    echo "scenarios at width $w:"
    python3 dev/uitest.py --width "$w" "$@" || status=1
  done
fi
exit $status
