#!/usr/bin/env bash
# mcp-install-test.sh — checks units/mcp-install.sh and units/systemd/ccsbx-mcp.service against `ccsbx mcp --help`,
# without root. Why: the installer, the unit and the binary are three files that must agree on names (env vars, paths,
# the user), and a drift would only show on install day.
# Run: tests/mcp-install-test.sh   (make test runs it; GO=/path/to/go to pick the toolchain)
set -u
here="$(cd "$(dirname "$0")/.." && pwd)"
GO="${GO:-$HOME/.local/go/bin/go}"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
fail=0 n=0
t() { local name="$1"; shift; n=$((n+1)); if "$@" >/dev/null 2>&1; then echo "ok $n - $name"; else echo "not ok $n - $name"; fail=1; fi; }

CGO_ENABLED=0 "$GO" build -o "$tmp/ccsbx" "$here/cmd/ccsbx" || { echo "not ok - build"; exit 1; }
"$tmp/ccsbx" mcp --help > "$tmp/help"
ins="$here/units/mcp-install.sh"; unit="$here/units/systemd/ccsbx-mcp.service"
"$ins" > "$tmp/dry" 2>&1
"$ins" --local-uids 1000 --policy-socket /run/ccsbx-policy/policy.sock > "$tmp/dry-full" 2>&1

t "--help runs nothing and exits 0" bash -c '"$1" --help | grep -q "dry run"' _ "$ins"
t "the dry run changes nothing and needs no root" bash -c '[ "$(id -u)" != 0 ] || exit 0; grep -q "^useradd .*ccsbx-mcp" "$1" || grep -q "user ccsbx-mcp exists" "$1"' _ "$tmp/dry"
t "--apply without root is refused" bash -c '[ "$(id -u)" = 0 ] && exit 0; ! "$1" --apply' _ "$ins"
t "the local listener is loopback only, port 8094" grep -qx "  CCSBX_MCP_LISTEN_LOCAL=127.0.0.1:8094" "$tmp/dry"
t "without a policy socket the dry run says every call is denied (deny-all default)" bash -c '! grep -q POLICY_SOCKET= "$1" && grep -q "every tools/call is denied" "$1"' _ "$tmp/dry"
t "the dev allow-all switch is never written by the installer" bash -c '! grep -qi "allow.all" "$1" "$2" "$3"' _ "$tmp/dry-full" "$ins" "$unit"
t "every CCSBX_MCP_* the installer writes is a flag ccsbx mcp --help lists" bash -c '
  for v in $(grep -o "CCSBX_MCP_[A-Z_]*=" "$1" | sort -u | sed "s/=\$//; s/^CCSBX_MCP_//"); do
    f="--$(echo "$v" | tr "A-Z_" "a-z-")"; grep -q -- "$f " "$2" || { echo "missing $f"; exit 1; }
  done' _ "$tmp/dry-full" "$tmp/help"
t "the registry dir is root-owned and not writable by the endpoint's user" grep -qx "install -d -o root -g root -m 0755 /etc/ccsbx/mcp" "$tmp/dry"
t "the unit runs as ccsbx-mcp with the installer's env file" bash -c 'grep -qx "User=ccsbx-mcp" "$1" && grep -qx "EnvironmentFile=/etc/ccsbx/mcp.env" "$1" && grep -qx "ExecStart=/usr/local/bin/ccsbx mcp serve" "$1"' _ "$unit"
t "the unit keeps state and log dirs private (0700) and holds no capabilities" bash -c 'grep -qx "StateDirectoryMode=0700" "$1" && grep -qx "LogsDirectoryMode=0700" "$1" && grep -qx "CapabilityBoundingSet=" "$1" && grep -qx "UMask=0077" "$1"' _ "$unit"
t "the log path sits in the unit's own Logs directory" bash -c 'grep -q "LOG=/var/log/ccsbx-mcp/" "$1" && grep -qx "LogsDirectory=ccsbx-mcp" "$2"' _ "$tmp/dry" "$unit"
t "bad --local-uids is refused before anything runs" bash -c '! "$1" --local-uids "1000;rm"' _ "$ins"
"$ins" --wrap k8s-ops > "$tmp/dry-wrap" 2>&1
wunit="$here/units/systemd/ccsbx-mcp-wrap@.service"
t "--wrap makes the server its own user, never the endpoint's" grep -q "useradd .*--user-group ccsbx-mcp-k8s-ops$" "$tmp/dry-wrap"
t "--wrap lets only the endpoint's uid connect (the variable ccsbx mcp wrap --help names)" bash -c 'grep -q "^  CCSBX_MCP_WRAP_ALLOW_UID=" "$1" && grep -q "CCSBX_MCP_WRAP_ALLOW_UID" "$2" && grep -q -- "--allow-uid " "$2"' _ "$tmp/dry-wrap" "$tmp/help"
t "the wrap unit runs as ccsbx-mcp-NAME and runs ccsbx mcp wrap NAME" bash -c 'grep -qx "User=ccsbx-mcp-%i" "$1" && grep -qx "ExecStart=/usr/local/bin/ccsbx mcp wrap %i" "$1" && grep -qx "EnvironmentFile=/etc/ccsbx/mcp-wrap.env" "$1"' _ "$wunit"
t "the socket dir is the one the endpoint dials (/run/ccsbx-mcp-wrap-NAME)" bash -c 'grep -qx "RuntimeDirectory=ccsbx-mcp-wrap-%i" "$1" && grep -q "/run/ccsbx-mcp-wrap-NAME/mcp.sock" "$2"' _ "$wunit" "$tmp/help"
t "the wrap unit holds no capabilities" bash -c 'grep -qx "CapabilityBoundingSet=" "$1" && grep -qx "NoNewPrivileges=yes" "$1"' _ "$wunit"
t "a --wrap name that isn't a server name, or too long for a user name, is refused" bash -c '! "$1" --wrap "a;b" && ! "$1" --wrap abcdefghijklmnopqrstuvw' _ "$ins"
mkdir -p "$tmp/bin"
cat > "$tmp/bin/docker" <<'EOD'
#!/bin/sh
case "$*" in
  *IPAM*) echo "172.31.250.1 fd00::1 ";;
  *.Id*) echo "0123456789abcdef0123";;
  *bridge.name*) echo "br-ccsbxdoors";;
esac
EOD
chmod +x "$tmp/bin/docker"
PATH="$tmp/bin:$PATH" "$ins" --fenced --keyring /dev/null > "$tmp/dry-fenced" 2>&1
t "--fenced listens on the ccsbx-doors IPv4 gateway, port 8083" grep -qx "  CCSBX_MCP_LISTEN=172.31.250.1:8083" "$tmp/dry-fenced"
t "--fenced: the only inbound hole is the bridge to the gateway port" grep -qx "ufw allow in on br-ccsbxdoors to 172.31.250.1 port 8083 proto tcp comment ccsbx-doors -> MCP endpoint (step 7)" "$tmp/dry-fenced"
t "--fenced: revocations come in on loopback 8093, which hostd's revoke_doors must list" bash -c 'grep -qx "  CCSBX_MCP_OWNER_LISTEN=127.0.0.1:8093" "$1" && grep -q "revoke_doors += http://127.0.0.1:8093" "$1"' _ "$tmp/dry-fenced"
t "--fenced: state sits in the unit's own StateDirectory" bash -c 'grep -q "STATE=/var/lib/ccsbx-mcp/" "$1" && grep -qx "StateDirectory=ccsbx-mcp" "$2"' _ "$tmp/dry-fenced" "$unit"
t "--fenced: every CCSBX_MCP_* it writes is a flag ccsbx mcp --help lists" bash -c '
  for v in $(grep -o "CCSBX_MCP_[A-Z_]*=" "$1" | sort -u | sed "s/=\$//; s/^CCSBX_MCP_//"); do
    f="--$(echo "$v" | tr "A-Z_" "a-z-")"; grep -q -- "$f " "$2" || { echo "missing $f"; exit 1; }
  done' _ "$tmp/dry-fenced" "$tmp/help"
t "--fenced says what the root config, signer and hostd need (aud ccsbx-mcp)" grep -q "docker_audiences += ccsbx-mcp" "$tmp/dry-fenced"
t "--fenced without a key source is refused" bash -c '! "$1" --fenced' _ "$ins"
echo "1..$n"
exit $fail
