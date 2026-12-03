#!/usr/bin/env bash
# policy-install-test.sh — checks units/policy-install.sh and units/systemd/ccsbx-policy.service against
# `ccsbx-policy serve --help`, without root. Why: the installer, the unit and the binary must agree on names (env vars,
# paths, the user), and a drift would only show on install day. Run: tests/policy-install-test.sh (make test runs it).
set -u
here="$(cd "$(dirname "$0")/.." && pwd)"
GO="${GO:-$HOME/.local/go/bin/go}"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
fail=0 n=0
t() { local name="$1"; shift; n=$((n+1)); if "$@" >/dev/null 2>&1; then echo "ok $n - $name"; else echo "not ok $n - $name"; fail=1; fi; }

(cd "$here/policy" && CGO_ENABLED=0 "$GO" build -o "$tmp/ccsbx-policy" ./cmd/ccsbx-policy) || { echo "not ok - build"; exit 1; }
(cd "$here" && CGO_ENABLED=0 "$GO" build -o "$tmp/ccsbx-hostd" ./cmd/ccsbx-hostd) || { echo "not ok - build hostd"; exit 1; }
"$tmp/ccsbx-policy" serve --help > "$tmp/help"
ins="$here/units/policy-install.sh"; unit="$here/units/systemd/ccsbx-policy.service"
"$ins" --bin "$tmp/ccsbx-policy" > "$tmp/dry" 2>&1
"$ins" --bin "$tmp/ccsbx-policy" --decide nosuchuser-xyz > "$tmp/dry-nodecide" 2>&1

t "--help runs nothing and exits 0" bash -c '"$1" --help | grep -q "dry run"' _ "$ins"
t "the dry run prints the user it would create and changes nothing" bash -c 'grep -q "^useradd .*ccsbx-policy\|# user ccsbx-policy exists" "$1"' _ "$tmp/dry"
t "--apply without root is refused" bash -c '[ "$(id -u)" = 0 ] && exit 0; ! "$1" --apply' _ "$ins"
t "every CCSBX_POLICY_* the installer writes is a flag serve --help lists" bash -c '
  for v in $(grep -o "CCSBX_POLICY_[A-Z_]*=" "$1" | sort -u | sed "s/=\$//; s/^CCSBX_POLICY_//"); do
    f="--$(echo "$v" | tr "A-Z_" "a-z-")"; grep -q -- "$f " "$2" || { echo "missing $f"; exit 1; }
  done' _ "$tmp/dry" "$tmp/help"
t "the k8s-ops and db-ops entity mappings are on by default, so a policy can name App::\"<app>\" and Db::\"<name>\" (docs/k8s-ops.md, docs/db-ops.md)" grep -qx "  CCSBX_POLICY_ENTITIES=k8s-ops=App:app,db-ops=Db:name" "$tmp/dry"
t "--entities \"\" writes no mapping" bash -c '"$1" --bin "$2" --entities "" 2>&1 | grep -q CCSBX_POLICY_ENTITIES && exit 1; exit 0' _ "$ins" "$tmp/ccsbx-policy"
t "the binary accepts the installer's entity mapping" bash -c 'd=$(mktemp -d); timeout 2 "$1" serve --store "$d/s" --socket "$d/p.sock" --admin-uids "$(id -u)" --propose-uids "$(id -u)" --decide-uids none --entities k8s-ops=App:app 2>"$d/err"; rc=$?; rm -rf "$d"; [ $rc = 124 ]' _ "$tmp/ccsbx-policy"
t "a missing endpoint user means nobody may decide (deny all), not a start failure" grep -qx "  CCSBX_POLICY_DECIDE_UIDS=none" "$tmp/dry-nodecide"
t "the binary starts with decide-uids none" bash -c 'd=$(mktemp -d); timeout 2 "$1" serve --store "$d/s" --socket "$d/p.sock" --admin-uids "$(id -u)" --propose-uids "$(id -u)" --decide-uids none 2>"$d/err"; rc=$?; rm -rf "$d"; [ $rc = 124 ]' _ "$tmp/ccsbx-policy"
t "the unit runs as ccsbx-policy with the installer's env file" bash -c 'grep -qx "User=ccsbx-policy" "$1" && grep -qx "EnvironmentFile=/etc/ccsbx/policy.env" "$1" && grep -qx "ExecStart=/usr/local/bin/ccsbx-policy serve" "$1"' _ "$unit"
t "the unit's store and socket dirs are the ones the env file names" bash -c 'grep -qx "StateDirectory=ccsbx-policy" "$2" && grep -qx "StateDirectoryMode=0700" "$2" && grep -qx "RuntimeDirectory=ccsbx-policy" "$2" && grep -q "STORE=/var/lib/ccsbx-policy$" "$1" && grep -q "SOCKET=/run/ccsbx-policy/policy.sock$" "$1"' _ "$tmp/dry" "$unit"
t "the unit has no network and no capabilities" bash -c 'grep -qx "PrivateNetwork=yes" "$1" && grep -qx "RestrictAddressFamilies=AF_UNIX" "$1" && grep -qx "CapabilityBoundingSet=" "$1" && grep -qx "UMask=0077" "$1"' _ "$unit"
t "the installer names both Owner: tomas steps (TOTP enroll, hostd drop-in)" bash -c 'grep -q "totp enroll" "$1" && grep -q "CCSBX_POLICY_SOCKET=/run/ccsbx-policy/policy.sock" "$1"' _ "$tmp/dry"
t "hostd has the --policy-socket flag the drop-in's CCSBX_POLICY_SOCKET sets" bash -c '"$1" run --help 2>&1 | grep -q -- "policy-socket"' _ "$tmp/ccsbx-hostd"
echo "1..$n"
exit $fail
