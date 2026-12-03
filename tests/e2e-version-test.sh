#!/usr/bin/env bash
# tests/e2e-version-test.sh — e2e/version-check.sh against stub binaries in a scratch git repo (no build, no docker).
# Why: an e2e run on a stale bin/ccsbx failed for reasons that were not in the code under test (#566a: "profile e2e-mcp is
# not approved in this build"), and could as easily pass for code that is not HEAD. The guard must refuse a stale or
# unversioned binary, name it, and point at `make build`; and every e2e script that runs our binaries must call it.
# Run: tests/e2e-version-test.sh   (make test runs it)
set -u
case "${1:-}" in -h|--help) sed -n '2,6p' "$0" | sed 's/^# \{0,1\}//'; exit 0;; esac
here="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"; trap 'rm -rf -- "$tmp"' EXIT
fail=0
ok()  { echo "ok   - $1"; }
bad() { echo "FAIL - $1"; [ -n "${2:-}" ] && echo "       $2"; fail=1; }
# shellcheck disable=SC1091
. "$here/e2e/version-check.sh"

r="$tmp/repo"; mkdir -p "$r" "$tmp/bin"
git -C "$r" init -q && git -C "$r" -c user.name=t -c user.email=t@t commit -q --allow-empty -m one && old="$(git -C "$r" rev-parse --short HEAD)"
git -C "$r" -c user.name=t -c user.email=t@t commit -q --allow-empty -m two && new="$(git -C "$r" rev-parse --short HEAD)"
stub() { printf '#!/bin/sh\n[ "$1" = version ] && echo %s\n' "$2" > "$tmp/bin/$1"; chmod +x "$tmp/bin/$1"; echo "$tmp/bin/$1"; }

out="$(e2e_require_head "$r" "$(stub ccsbx "ccsbx $new")" "$(stub ccsbx-policy "$new")")" \
  && ok "a build of HEAD passes (both 'name <ver>' and bare '<ver>' outputs)" || bad "HEAD build passes" "$out"
out="$(e2e_require_head "$r" "$(stub ccsbx "ccsbx $new-dirty")")" \
  && ok "a -dirty build of HEAD passes (a doc edit in the checkout must not block a run)" || bad "dirty HEAD build passes" "$out"
if out="$(e2e_require_head "$r" "$(stub ccsbx "ccsbx $new")" "$(stub ccsbx-hostd "ccsbx-hostd $old")")"; then bad "an older commit's build is refused" "returned 0"
else grep -q "ccsbx-hostd=$old" <<<"$out" && ! grep -q "ccsbx=" <<<"$out" && grep -q "make build" <<<"$out" \
  && ok "a build of an older commit is refused, naming only the stale binary and saying run make build" || bad "the refusal names the stale binary" "$out"; fi
out="$(e2e_require_head "$r" "$(stub ccsbx "ccsbx v1.0-2-g$new")")" \
  && ok "describe's tag form (v1.0-2-g<sha>, once a tag exists) of HEAD passes" || bad "tag-form HEAD build passes" "$out"
out="$(e2e_require_head "$r" "$(stub ccsbx "ccsbx dev")")" && bad "an unversioned (go build) binary is refused" "returned 0" \
  || ok "an unversioned binary (plain go build: 'dev') is refused"
out="$(e2e_require_head "$r" "$(stub ccsbx "ccsbx --output=$tmp/x")")"; rc=$?
[ $rc = 1 ] && [ ! -e "$tmp/x" ] && ok "a version that looks like a git option is refused, never passed to git" || bad "an option-shaped version is refused" "rc=$rc"
out="$(e2e_require_head "$r" "$tmp/bin/none")" && bad "a missing binary is refused" "returned 0" || ok "a missing binary is refused (no-version)"
err="$(E2E_ALLOW_STALE=1 e2e_require_head "$r" "$(stub ccsbx "ccsbx $old")" 2>&1 >/dev/null)" && grep -q "E2E_ALLOW_STALE=1: binaries not built from HEAD" <<<"$err" \
  && ok "E2E_ALLOW_STALE=1 runs anyway but still says, on stderr, which binaries are stale" || bad "E2E_ALLOW_STALE=1 passes with a note" "$err"

for s in 07-workday 08-policy-call workday-installed policy-call-installed; do
  grep -q 'version-check.sh' "$here/e2e/$s" && grep -q 'e2e_require_head ' "$here/e2e/$s" \
    && ok "e2e/$s checks its binaries against HEAD" || bad "e2e/$s calls e2e_require_head"
done
exit $fail
