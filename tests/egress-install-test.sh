#!/usr/bin/env bash
# egress-install-test.sh — checks units/egress-install.sh's choice of trust source in dry-run mode, without
# root or docker (a fake docker answers the network inspect). Why: "give exactly one of --keyring and
# --machines-dir" was a precedence bug (A && B || C && D) that let NEITHER pass the dry run, and the door
# then refused to start on the day. Neither and both must exit 2 before anything is printed; each one alone
# must plan the matching env line.
# Run: tests/egress-install-test.sh   (make test runs it)
set -u
here="$(cd "$(dirname "$0")/.." && pwd)"; ins="$here/units/egress-install.sh"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
fail=0 n=0
t() { local name="$1"; shift; n=$((n+1)); if "$@" >/dev/null 2>&1; then echo "ok $n - $name"; else echo "not ok $n - $name"; fail=1; fi; }
mkdir -p "$tmp/bin"
cat > "$tmp/bin/docker" <<'D'
#!/bin/sh
case "$*" in
  *IPAM*) echo "172.31.250.1 ";;
  *.Id*) echo "0123456789abcdef0123";;
  *bridge.name*) echo "br-ccsbxdoors";;
esac
D
chmod +x "$tmp/bin/docker"
dry() { PATH="$tmp/bin:$PATH" "$ins" "$@" >"$tmp/out" 2>"$tmp/err"; echo $? >"$tmp/rc"; }
rc() { [ "$(cat "$tmp/rc")" = "$1" ]; }

dry
t "neither --keyring nor --machines-dir: refused (exit 2), not a dry run the door would fail on" rc 2
t "...and it says to give exactly one" grep -q "exactly one of --keyring and --machines-dir" "$tmp/err"
t "...and plans nothing" test ! -s "$tmp/out"

dry --keyring /k --machines-dir /m
t "both: refused (exit 2), the door would not know which to trust" rc 2
t "...and plans nothing" test ! -s "$tmp/out"

dry --keyring /k
t "--keyring alone: the dry run passes" rc 0
t "...and the door is told the installed keyring" grep -q "CCSBX_EGRESS_KEYRING=/etc/ccsbx/egress.keyring" "$tmp/out"
t "...and not a machines dir" bash -c '! grep -q CCSBX_EGRESS_MACHINES_DIR "$1"' _ "$tmp/out"

dry --machines-dir /srv/machines
t "--machines-dir alone: the dry run passes" rc 0
t "...and the door is told that directory" grep -q "CCSBX_EGRESS_MACHINES_DIR=/srv/machines" "$tmp/out"
t "...and not a keyring" bash -c '! grep -q CCSBX_EGRESS_KEYRING "$1"' _ "$tmp/out"

echo "1..$n"; exit $fail
