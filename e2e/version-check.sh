# e2e/version-check.sh — e2e_require_head: refuse a run whose binaries were not built from this checkout's HEAD.
# Why: a stale bin/ccsbx has stale built-in profiles, routes and flags, so a run against it fails for reasons that are not in
# the code under test (#566a: an old build said "profile e2e-mcp is not approved in this build" on 8 lines), or worse,
# passes for code that is not HEAD. Sourced by e2e/07-workday, e2e/08-policy-call and both installed twins; runs nothing.
#
#   e2e_require_head REPO BIN...   0 when every BIN's `version` names REPO's HEAD commit (a -dirty build of HEAD counts);
#                                  else 1, and one line on stdout naming each stale binary and its version, and the fix.
# The version is what `make build` / `make dist-linux` stamp (-X main.version=$(git describe --always --dirty)).
# E2E_ALLOW_STALE=1 turns the refusal into a note (return 0, the same line on stderr): for a docs-only commit after an
# install. Say so in the report: the run then proves the binaries' commit, not HEAD.
e2e_require_head() {
  local repo="$1"; shift
  local head b v h full bad=""
  head="$(git -C "$repo" rev-parse -q --verify HEAD 2>/dev/null)" || { echo "e2e: cannot read HEAD of $repo"; return 1; }
  for b in "$@"; do
    v="$("$b" version 2>/dev/null | head -1 | awk '{print $NF}')"; h="${v%-dirty}"; h="${h##*-g}"; full=""   # describe's tag form vX-N-g<sha>
    [[ "$h" =~ ^[0-9a-f]{7,40}$ ]] && full="$(git -C "$repo" rev-parse -q --verify "$h^{commit}" 2>/dev/null)"
    [ -n "$full" ] && [ "$full" = "$head" ] || bad="$bad $(basename "$b")=${v:-no-version}"
  done
  [ -z "$bad" ] && return 0
  local msg="binaries not built from HEAD ${head:0:7}:$bad (run make build; installed: re-install from this main, or E2E_ALLOW_STALE=1)"
  if [ "${E2E_ALLOW_STALE:-}" = 1 ]; then echo "e2e: E2E_ALLOW_STALE=1: $msg" >&2; return 0; fi
  echo "$msg"; return 1
}
