#!/usr/bin/env bash
# dbops-policy-test.sh — the whole db-ops path with real parts: an agent's tools/call goes to the REAL MCP endpoint
# (`ccsbx mcp serve`), which asks the REAL policy server (`ccsbx-policy serve --entities db-ops=Db:name`), then reaches
# `ccsbx mcp wrap db-ops`, whose child is the REAL `ccsbx-dbops serve`. Why: the entity a policy names (Db::"<name>") is
# read by the policy server from arguments.name and acted on by db-ops from the same key; three binaries in two Go
# modules must agree, and the sample Cedar in docs/db-ops.md must parse and mean what the doc says.
#   No database: db-ops points at a closed loopback port, so a call the policy ALLOWS comes back from db-ops as
#   connect_failed, and a call the policy DENIES comes back from the endpoint as "denied by policy". No root, no network.
# Run: tests/dbops-policy-test.sh   (make test runs it; GO=/path/to/go picks the toolchain)
set -u
case "${1:-}" in -h|--help) sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'; exit 0;; esac
here="$(cd "$(dirname "$0")/.." && pwd)"
GO="${GO:-$HOME/.local/go/bin/go}"
tmp="$(mktemp -d)"
pids=()
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null; done; wait 2>/dev/null; [ -n "$tmp" ] && [ -d "$tmp" ] && rm -rf -- "$tmp"; }
trap cleanup EXIT
fail=0 n=0
ok() { n=$((n+1)); echo "ok $n - $1"; }
bad() { n=$((n+1)); echo "not ok $n - $1"; [ -n "${2:-}" ] && printf '#   %s\n' "$2"; fail=1; }
check() { # check NAME PATTERN TEXT
  case "$3" in *$2*) ok "$1";; *) bad "$1" "$3";; esac; }

(cd "$here" && CGO_ENABLED=0 "$GO" build -o "$tmp/ccsbx" ./cmd/ccsbx) || { echo "not ok - build ccsbx"; exit 1; }
(cd "$here/policy" && CGO_ENABLED=0 "$GO" build -o "$tmp/ccsbx-policy" ./cmd/ccsbx-policy) || { echo "not ok - build ccsbx-policy"; exit 1; }
(cd "$here/dbops" && CGO_ENABLED=0 "$GO" build -o "$tmp/ccsbx-dbops" ./cmd/ccsbx-dbops) || { echo "not ok - build ccsbx-dbops"; exit 1; }
port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'; }
waitfor() { for _ in $(seq 100); do eval "$1" && return 0; sleep 0.05; done; return 1; }
me="$(id -u)"
closed="$(port)"  # bound then released: nothing listens there

# ---- db-ops: config (no secrets), key file (0600, this uid), registry entry, the wrapper
umask 077
cat > "$tmp/db-ops.json" <<EOF
{"dbs":{"app":{"host":"127.0.0.1","port":$closed,"dbname":"appdb","user":"ccsbx_ro_app","sslmode":"disable"},
        "prod":{"host":"127.0.0.1","port":$closed,"dbname":"proddb","user":"ccsbx_ro_prod","sslmode":"disable"}},
 "connect_timeout_ms":2000}
EOF
printf 'app=pw-app&prod=pw-prod\n' > "$tmp/db-ops.key"
mkdir -p "$tmp/reg" "$tmp/run/ccsbx-mcp-wrap-db-ops"
"$tmp/ccsbx" mcp add db-ops --registry "$tmp/reg" --key-file "$tmp/db-ops.key" --key-env DBOPS_PASSWORDS -- "$tmp/ccsbx-dbops" serve --config "$tmp/db-ops.json" >/dev/null 2>&1 \
  || { echo "not ok - mcp add db-ops"; exit 1; }
"$tmp/ccsbx" mcp wrap db-ops --allow-uid "$me" --registry "$tmp/reg" --socket "$tmp/run/ccsbx-mcp-wrap-db-ops/mcp.sock" --home "$tmp" 2>>"$tmp/wrap.log" & pids+=("$!")
waitfor "test -S '$tmp/run/ccsbx-mcp-wrap-db-ops/mcp.sock'" || { echo "not ok - wrapper up"; cat "$tmp/wrap.log"; exit 1; }

# ---- the policy server with the entity mapping the installer writes
PS="$tmp/p.sock" ST="$tmp/store"
"$tmp/ccsbx-policy" totp enroll --store "$ST" > /dev/null 2>&1 || { echo "not ok - enroll"; exit 1; }
"$tmp/ccsbx-policy" serve --socket "$PS" --store "$ST" --admin-uids "$me" --propose-uids "$me" --decide-uids "$me" --entities db-ops=Db:name 2>>"$tmp/policy.log" & pids+=("$!")
waitfor "test -S '$PS'" || { echo "not ok - policy server up"; cat "$tmp/policy.log"; exit 1; }

# ---- the endpoint
EP="$(port)"
"$tmp/ccsbx" mcp serve --listen-local "127.0.0.1:$EP" --registry "$tmp/reg" --wrap-run-dir "$tmp/run" --policy-socket "$PS" --log "$tmp/mcp.log" 2>>"$tmp/mcp.err" & pids+=("$!")
waitfor "python3 -c 'import socket; socket.create_connection((\"127.0.0.1\", $EP))' 2>/dev/null" || { echo "not ok - endpoint up"; cat "$tmp/mcp.err"; exit 1; }

post() { curl -s -m 15 -X POST "http://127.0.0.1:$EP/mcp/db-ops" -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' --data-binary "$1"; }
call() { post '{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"'"$1"'","arguments":'"$2"'}}'; }
step=-1
code() { # TOTP codes for step-1, step, step+1 in turn: three single-use codes inside one 30 s window (skew 1)
  python3 -I - "$ST/totp.seed" "$step" <<'EOF'
import base64, hmac, hashlib, struct, sys, time
s = open(sys.argv[1]).read().strip(); s += "=" * (-len(s) % 8)
key = base64.b32decode(s); msg = struct.pack(">Q", int(time.time()) // 30 + int(sys.argv[2]))
h = hmac.new(key, msg, hashlib.sha1).digest(); o = h[-1] & 15
print("%06d" % ((struct.unpack(">I", h[o:o+4])[0] & 0x7fffffff) % 1000000))
EOF
}
# don't start within 5 s of a step boundary, so the three codes stay inside the skew window
while [ $(( $(date +%s) % 30 )) -gt 24 ]; do sleep 1; done
approve() { # approve FILE: propose for hp-host, approve with a code; sets $pid (no subshell: $step must advance)
  local pr id dg c
  pr="$("$tmp/ccsbx-policy" propose-host --file "$1" --why "db-ops test" --socket "$PS")"
  id="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])' <<<"$pr" 2>/dev/null)"
  dg="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["digest"])' <<<"$pr" 2>/dev/null)"
  c="$(code)"; step=$((step+1))
  printf '%s\n' "$c" | "$tmp/ccsbx-policy" approve "$id" --digest "$dg" --socket "$PS" >"$tmp/approve.out" 2>&1 || { echo "approve failed: $(cat "$tmp/approve.out") $pr" >&2; return 1; }
  pid="$id"; }

r="$(post '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}')"
check "initialize reaches db-ops through the wrapper" '"name":"db-ops"' "$r"
r="$(post '{"jsonrpc":"2.0","id":2,"method":"tools/list"}')"
case "$r" in *'"query_readonly"'*'"can"'*) ok "tools/list: query_readonly and can";; *) bad "tools/list" "$r";; esac

r="$(call query_readonly '{"name":"app","sql":"SELECT 1"}')"
check "no policy: query_readonly is denied before db-ops (no_policy)" "denied by policy: no_policy" "$r"

# the sample template parses as a template (with a code), and its filled form is approvable
tpl="$here/dbops/cedar/db-readonly.template.cedar"
c="$(code)"; step=$((step+1))
out="$(printf '%s\n' "$c" | "$tmp/ccsbx-policy" template add db-readonly --profile dev-default --file "$tpl" --socket "$PS" 2>&1)"
"$tmp/ccsbx-policy" template ls --socket "$PS" 2>&1 | grep -q db-readonly && ok "the sample template db-readonly is accepted by the policy server" || bad "template add" "$out"
sed 's/?resource/Db::"app"/g' "$tpl" > "$tmp/filled.cedar"
approve "$tmp/filled.cedar" && id1="$pid" && ok "the template filled with Db::\"app\" is approved" || bad "approve filled template"

r="$(call query_readonly '{"name":"app","sql":"SELECT 1"}')"
check "template bound to Db::\"app\": query_readonly on app is allowed and reaches db-ops (connect_failed: no DB here)" 'connect_failed' "$r"
r="$(call can '{"action":"query_readonly","name":"app"}')"
check "can on app is allowed by the template (resource Db::\"app\") and answered by db-ops: unverified, no DB here" 'unverified*connect_failed' "$r"
r="$(call can '{"action":"query_readonly","name":"prod"}')"
check "can on prod is another entity: denied" "denied by policy" "$r"
r="$(call query_readonly '{"name":"prod","sql":"SELECT 1"}')"
check "the same template: prod is another entity, denied (not_permitted)" "denied by policy: not_permitted" "$r"
r="$(call query_readonly '{"NAME":"app","sql":"SELECT 1"}')"
check "a case variant of the entity key is no entity to the policy: denied" "denied by policy" "$r"
"$tmp/ccsbx-policy" revoke "$id1" --reason test --socket "$PS" >/dev/null 2>&1

# the broad example: everything but Db::"prod"
approve "$here/dbops/cedar/db-any-but-prod.example.cedar" && ok "the example policy (all but prod) is approved" || bad "approve example"
r="$(call query_readonly '{"name":"app","sql":"SELECT 1"}')"
check "example: app is allowed" 'connect_failed' "$r"
r="$(call query_readonly '{"name":"prod","sql":"SELECT 1"}')"
check "example: the forbid on Db::\"prod\" denies prod" "denied by policy" "$r"
r="$(call query_readonly '{"NAME":"prod","sql":"SELECT 1"}')"
case "$r" in *"denied by policy"*) ok "example: {\"NAME\":\"prod\"} has no entity to the policy, so no permit (resource is Db) matches: denied";;
  *) bad "a case-variant entity key must be refused by db-ops" "$r";; esac
r="$(call query_readonly '{"sql":"SELECT 1"}')"
check "example: no entity at all is denied by the policy (resource is Db)" "denied by policy" "$r"

# logs: no SQL text, no value
grep -q '"tool":"query_readonly"' "$tmp/wrap.log" && ! grep -q 'SELECT' "$tmp/wrap.log" && ok "db-ops logged its calls (via the wrapper's stderr) without the SQL" || bad "db-ops log" "$(tail -3 "$tmp/wrap.log")"
! grep -q '"db":"prod"' "$tmp/wrap.log" && ok "no call on prod ever reached db-ops" || bad "prod reached db-ops" "$(grep prod "$tmp/wrap.log")"
echo "1..$n"
exit $fail
