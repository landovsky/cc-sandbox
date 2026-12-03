#!/bin/sh
# Twin runner for rules.toml: tests/twin-go.sh <package> <TestName>
# Runs exactly that Go test and fails unless it ran AND passed. A bare `go test -run X` exits 0
# when X matches nothing, which would turn a renamed test into a green rule. A package inside a
# nested module (policy/, its own go.mod) is run from that module's directory.
#   GO=/path/to/go tests/twin-go.sh ./internal/settings TestDenyUnderBypassBlock
#   tests/twin-go.sh ./policy/server TestMustDenyBlock
#   tests/twin-go.sh --help
case "${1:-}" in -h|--help|"")
  sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'; exit 0;; esac
GO="${GO:-$HOME/.local/go/bin/go}"
pkg="$1" dir=.
d="${pkg#./}"
while [ "$d" != "." ] && [ -n "$d" ]; do
  if [ -f "$d/go.mod" ]; then dir="$d"; pkg="./${pkg#./$d/}"; [ "$pkg" = "./${1#./}" ] && pkg=.; break; fi
  d=$(dirname "$d")
done
out=$(cd "$dir" && "$GO" test -count=1 -v -run "^$2\$" "$pkg" 2>&1); rc=$?
printf '%s\n' "$out" | tail -15
[ $rc -eq 0 ] || exit 1
printf '%s\n' "$out" | grep -q -- "^--- PASS: $2 " || { echo "twin-go: $2 did not run (no PASS line)"; exit 1; }
# A skipped Go test (or subtest) passes `go test`; report it so the run counts it as skipped.
. "$(dirname "$0")/twin-lib.sh"
sk=$(printf '%s\n' "$out" | sed -n 's/^ *--- SKIP: \([^ ]*\).*/\1/p' | head -5 | tr '\n' ' ')
[ -z "$sk" ] || twin_skip "go test skipped: $sk"
