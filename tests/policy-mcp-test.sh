#!/usr/bin/env bash
# policy-mcp-test.sh — the cross-module integration test: the REAL MCP endpoint (`ccsbx mcp serve`, main module) asks
# the REAL policy server (`ccsbx-policy serve`, module policy/) on a temp unix socket, in front of a fake MCP server.
# Why: the two are built in different Go modules and meet only on the JSON decide/report contract (docs/policy-server.md
# §3); unit tests on either side use a fake of the other, so only this test shows they agree. No root, no network.
#   A tools/call is denied with no policy, allowed after Tomas approves (a test-only TOTP seed stands in for the phone),
#   denied again after revoke, and denied when the policy server is down; the audit and the endpoint log are checked.
# The caller is the unfenced hp-host principal (--listen-local); the session-pass path is covered by internal/mcp's tests.
# Run: tests/policy-mcp-test.sh   (make test runs it; GO=/path/to/go picks the toolchain)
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

(cd "$here" && CGO_ENABLED=0 "$GO" build -o "$tmp/ccsbx" ./cmd/ccsbx) || { echo "not ok - build ccsbx"; exit 1; }
(cd "$here/policy" && CGO_ENABLED=0 "$GO" build -o "$tmp/ccsbx-policy" ./cmd/ccsbx-policy) || { echo "not ok - build ccsbx-policy"; exit 1; }
port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'; }
waitfor() { for _ in $(seq 100); do eval "$1" && return 0; sleep 0.05; done; return 1; }
me="$(id -u)"

# ---- a fake MCP server: answers tools/call with a fixed result and counts the calls that reached it
UP="$(port)"
cat > "$tmp/fake.py" <<'EOF'
import http.server, json, sys
count = sys.argv[2]
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if req.get("method") == "tools/call":
            open(count, "a").write("call\n")
        body = json.dumps({"jsonrpc": "2.0", "id": req.get("id"), "result": {"content": [{"type": "text", "text": "UPSTREAM-OK"}]}}).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(body)))
        self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
EOF
python3 -I "$tmp/fake.py" "$UP" "$tmp/upstream.calls" & pids+=("$!")
: > "$tmp/upstream.calls"

# ---- the policy server (this uid is admin and decider), with a test-only TOTP seed
PS="$tmp/p.sock" ST="$tmp/store"
"$tmp/ccsbx-policy" totp enroll --store "$ST" > /dev/null 2>&1 || { echo "not ok - enroll"; exit 1; }
startpolicy() { "$tmp/ccsbx-policy" serve --socket "$PS" --store "$ST" --admin-uids "$me" --propose-uids "$me" --decide-uids "$me" 2>>"$tmp/policy.log" & ppid=$!; pids+=("$ppid"); waitfor "test -S '$PS'"; }
startpolicy || { echo "not ok - policy server up"; cat "$tmp/policy.log"; exit 1; }

# ---- the endpoint, asking the policy server
EP="$(port)"
mkdir -p "$tmp/reg"
"$tmp/ccsbx" mcp add k8s-ops --url "http://127.0.0.1:$UP/mcp" --registry "$tmp/reg" >/dev/null 2>&1 || { echo "not ok - mcp add"; exit 1; }
"$tmp/ccsbx" mcp serve --listen-local "127.0.0.1:$EP" --registry "$tmp/reg" --policy-socket "$PS" --log "$tmp/mcp.log" 2>>"$tmp/mcp.err" & pids+=("$!")
waitfor "python3 -c 'import socket; socket.create_connection((\"127.0.0.1\", $EP))' 2>/dev/null" || { echo "not ok - endpoint up"; cat "$tmp/mcp.err"; exit 1; }

call() { # one tools/call through the endpoint; prints the JSON-RPC reply
  curl -s -m 10 -X POST "http://127.0.0.1:$EP/mcp/k8s-ops" -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
    --data-binary '{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"logs","arguments":{"app":"pharmacy"}}}'
}
upcalls() { wc -l < "$tmp/upstream.calls" | tr -d ' '; }

r="$(call)"
case "$r" in *"denied by policy: no_policy"*) [ "$(upcalls)" = 0 ] && ok "no policy: the tools/call is denied with no_policy and never reaches the server" || bad "denied but upstream was called" "$r";;
  *) bad "no policy: the tools/call is denied (no_policy)" "$r";; esac

printf '%s\n' 'permit (principal, action == Action::"mcp__k8s-ops__logs", resource) when { context.args.app == "pharmacy" };' > "$tmp/p.cedar"
pr="$("$tmp/ccsbx-policy" propose-host --file "$tmp/p.cedar" --why "integration" --socket "$PS")"
id="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])' <<<"$pr" 2>/dev/null)"
dg="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["digest"])' <<<"$pr" 2>/dev/null)"
r="$(call)"
case "$r" in *"denied by policy"*) ok "a proposed but not yet approved policy still denies";; *) bad "a pending proposal must not allow" "$r";; esac

code="$(python3 -I - "$ST/totp.seed" <<'EOF'
import base64, hmac, hashlib, struct, sys, time
s = open(sys.argv[1]).read().strip(); s += "=" * (-len(s) % 8)
key = base64.b32decode(s); msg = struct.pack(">Q", int(time.time()) // 30)
h = hmac.new(key, msg, hashlib.sha1).digest(); o = h[-1] & 15
print("%06d" % ((struct.unpack(">I", h[o:o+4])[0] & 0x7fffffff) % 1000000))
EOF
)"
out="$(printf '%s\n' "$code" | "$tmp/ccsbx-policy" approve "$id" --digest "$dg" --socket "$PS" 2>&1)"
case "$out" in *"APPROVED $id"*) ok "Tomas approves with the digest from show and a code from the (test) seed";; *) bad "approve" "$out";; esac

r="$(call)"
case "$r" in *UPSTREAM-OK*) [ "$(upcalls)" = 1 ] && ok "after approval the same tools/call is allowed and reaches the server once" || bad "allowed but upstream count is $(upcalls)" "$r";;
  *) bad "after approval the tools/call is allowed" "$r";; esac
r="$(curl -s -m 10 -X POST "http://127.0.0.1:$EP/mcp/k8s-ops" -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  --data-binary '{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"logs","arguments":{"app":"billing"}}}')"
case "$r" in *"denied by policy: not_permitted"*) ok "an entity outside the policy's condition is denied (not_permitted)";; *) bad "another app is denied" "$r";; esac

out="$("$tmp/ccsbx-policy" revoke "$id" --reason integration --socket "$PS" 2>&1)"
r="$(call)"
case "$r" in *"denied by policy: no_policy"*) [ "$(upcalls)" = 1 ] && ok "after revoke the tools/call is denied again and the server is not called" || bad "revoked but upstream called" "$r";;
  *) bad "after revoke the tools/call is denied" "$out | $r";; esac

kill "$ppid"; wait "$ppid" 2>/dev/null; rm -f "$PS"
r="$(call)"
case "$r" in *"denied by policy: policy_unavailable"*) [ "$(upcalls)" = 1 ] && ok "policy server down: the tools/call is denied (policy_unavailable), fail closed" || bad "down but upstream called" "$r";;
  *) bad "policy server down = deny" "$r";; esac

aud="$ST/audit.jsonl"
for ev in propose approve revoke; do
  grep -q "\"event\":\"$ev\".*\"id\":\"$id\"\|\"id\":\"$id\".*\"event\":\"$ev\"" "$aud" && ok "audit has the $ev line for $id" || bad "audit has the $ev line" "$(tail -3 "$aud")"
done
nd="$(grep -c '"event":"decide"' "$aud")"
na="$(grep '"event":"decide"' "$aud" | grep -c '"decision":"allow"')"
[ "$nd" = 5 ] && [ "$na" = 1 ] && ok "audit has one decide line per call that reached it: 5 (1 allow, 4 deny)" || bad "decide lines in the audit" "decide=$nd allow=$na"
grep '"event":"decide"' "$aud" | grep -q '"key":"hp-host"' && ! grep -q pharmacy "$aud" && ok "decide lines name the principal hp-host and no argument value" || bad "audit principal / no argument values" "$(grep decide "$aud" | head -2)"
grep -q '"event":"decision"' "$tmp/mcp.log" && ! grep -q pharmacy "$tmp/mcp.log" && ok "the endpoint logged its decision lines without argument values" || bad "endpoint log" "$(tail -3 "$tmp/mcp.log")"
echo "1..$n"
exit $fail
