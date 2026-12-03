#!/bin/sh
# mcp-install.sh — install the MCP endpoint (docs/mcp-layer-path.md step 1) as a host service on hp, under its own uid.
# Why: decision 2bv6 puts doors on hp as host services, each under a uid no session runs as; the MCP endpoint is
# where tool credentials will live, so it gets the same treatment. This is the one place that says what that takes.
#
# Usage: units/mcp-install.sh [--apply] [--local-port N] [--local-uids LIST] [--policy-socket PATH] [--wrap NAME]
#                              [--fenced (--keyring FILE | --machines-dir DIR) [--port N] [--owner-port N] [--network NAME]]
#   (default)          dry run: print every command it would run, change nothing
#   --apply            run them (as root; NOT before Tomas's install sitting)
#   --local-port N     loopback port for unfenced hp agents (127.0.0.1:N)   (default 8094; CCSBX_MCP_LOCAL_PORT)
#   --local-uids LIST  only these uids may call the local port, e.g. $(id -u tomas)  (default: any uid, D4)
#   --policy-socket P  the policy server's socket (default: none, so every tools/call is denied until it exists;
#                      the policy server's unit puts it at /run/ccsbx-policy/policy.sock)
#   --wrap NAME        also set up wrapped stdio server NAME (step 2): user ccsbx-mcp-NAME, ccsbx-mcp-wrap@NAME.service,
#                      /etc/ccsbx/mcp-wrap.env (the endpoint's uid may connect). The registry entry and the key are
#                      yours: `ccsbx mcp add NAME [--key-file /etc/ccsbx/mcp/NAME.key --key-env VAR] -- /abs/cmd ...` and
#                      `install -o ccsbx-mcp-NAME -g ccsbx-mcp-NAME -m 0600 /dev/stdin /etc/ccsbx/mcp/NAME.key` (type it, ^D)
#   --fenced           also serve fenced sessions (step 7): CCSBX_MCP_LISTEN=<gateway of --network>:<port>, the pass's
#                      keys, state /var/lib/ccsbx-mcp/state.json, the owner (revoke) listener, and
#                      `ufw allow in on <bridge> to <gw> port <port>`, the only inbound path from the fences
#   --keyring FILE     --fenced: public keyring (copied to /etc/ccsbx/mcp.keyring, 0640 root:ccsbx-mcp)
#   --machines-dir DIR --fenced: the trusted-key list instead; give one of the two
#   --port N           --fenced: port on the ccsbx-doors gateway                (default 8083; CCSBX_MCP_PORT)
#   --owner-port N     --fenced: loopback port for hostd's revoke                 (default 8093; CCSBX_MCP_OWNER_PORT)
#   --network NAME     --fenced: the docker network fwd reaches doors on         (default ccsbx-doors)
#   --help             this text (runs nothing)
# Steps: the ccsbx-mcp system user (no shell, no home) · the registry dir /etc/ccsbx/mcp (0755 root; entries are
# written by root with `ccsbx mcp add`) · /etc/ccsbx/mcp.env (0640 root:ccsbx-mcp) with CCSBX_MCP_LISTEN_LOCAL,
# CCSBX_MCP_REGISTRY, CCSBX_MCP_LOG and the optional ones · the unit units/systemd/ccsbx-mcp.service.
# No ufw rule: the local port is loopback only. The fenced listener (step 7) adds the ccsbx-doors hole.
# After it: `ccsbx mcp ls`, then `claude mcp add --transport http NAME http://127.0.0.1:<port>/mcp/NAME`.
# After --fenced, three things outside this script: ccsbx-root.toml docker_doors gets mcp=http://<gw>:<port> and
# docker_audiences gets ccsbx-mcp (ccsbx-root refuses an mcp door without it), the signer's --audiences gets
# ccsbx-mcp, and hostd's revoke_doors lists http://127.0.0.1:<owner-port>. A profile then grants servers with "mcp".
set -eu
case "${1:-}" in -h|--help) sed -n '2,34p' "$0" | sed 's/^# \{0,1\}//'; exit 0;; esac
APPLY=0 PORT="${CCSBX_MCP_LOCAL_PORT:-8094}" UIDS="" PSOCK="" WRAP=""
FENCED=0 FPORT="${CCSBX_MCP_PORT:-8083}" OPORT="${CCSBX_MCP_OWNER_PORT:-8093}" NET=ccsbx-doors KEYRING="" MDIR=""
while [ $# -gt 0 ]; do
  case "$1" in
    --apply) APPLY=1;;
    --local-port) PORT="$2"; shift;;
    --local-uids) UIDS="$2"; shift;;
    --policy-socket) PSOCK="$2"; shift;;
    --wrap) WRAP="$2"; shift;;
    --fenced) FENCED=1;;
    --keyring) KEYRING="$2"; shift;;
    --machines-dir) MDIR="$2"; shift;;
    --port) FPORT="$2"; shift;;
    --owner-port) OPORT="$2"; shift;;
    --network) NET="$2"; shift;;
    *) echo "mcp-install: unknown argument $1 (see --help)" >&2; exit 2;;
  esac
  shift
done
case "$PORT" in ''|*[!0-9]*) echo "mcp-install: --local-port must be a number" >&2; exit 2;; esac
case "$FPORT" in *[!0-9]*|'') echo "mcp-install: --port must be a number" >&2; exit 2;; esac
case "$OPORT" in *[!0-9]*|'') echo "mcp-install: --port and --owner-port must be numbers" >&2; exit 2;; esac
if [ "$FENCED" = 1 ]; then
  case "$MDIR" in *"
"*) echo "mcp-install: --machines-dir must be one line" >&2; exit 2;; esac
  if { [ -z "$KEYRING" ] && [ -z "$MDIR" ]; } || { [ -n "$KEYRING" ] && [ -n "$MDIR" ]; }; then
    echo "mcp-install: --fenced needs exactly one of --keyring and --machines-dir" >&2; exit 2
  fi
fi
case "$UIDS" in *[!0-9,]*) echo "mcp-install: --local-uids must be numbers separated by commas" >&2; exit 2;; esac
case "$WRAP" in ''|[a-z0-9]|[a-z0-9][a-z0-9-]*) ;; *) echo "mcp-install: --wrap NAME must be a server name ([a-z0-9-])" >&2; exit 2;; esac
case "$WRAP" in *[!a-z0-9-]*) echo "mcp-install: --wrap NAME must be a server name ([a-z0-9-])" >&2; exit 2;; esac
[ "${#WRAP}" -le 22 ] || { echo "mcp-install: --wrap NAME is at most 22 characters (user ccsbx-mcp-NAME must fit 32)" >&2; exit 2; }
[ "$APPLY" = 0 ] || [ "$(id -u)" = 0 ] || { echo "mcp-install: --apply needs root" >&2; exit 2; }
HERE=$(cd "$(dirname "$0")" && pwd)

run() { if [ "$APPLY" = 1 ]; then "$@"; else printf '%s\n' "$*"; fi; }
ENV="CCSBX_MCP_LISTEN_LOCAL=127.0.0.1:$PORT
CCSBX_MCP_REGISTRY=/etc/ccsbx/mcp
CCSBX_MCP_LOG=/var/log/ccsbx-mcp/mcp.log"
[ -z "$UIDS" ] || ENV="$ENV
CCSBX_MCP_LOCAL_UIDS=$UIDS"
[ -z "$PSOCK" ] || ENV="$ENV
CCSBX_MCP_POLICY_SOCKET=$PSOCK"
if [ "$FENCED" = 1 ]; then
  # first IPv4 gateway of the doors network, and its bridge (the egress installer's probe)
  GW=$(docker network inspect "$NET" -f '{{range .IPAM.Config}}{{.Gateway}} {{end}}' 2>/dev/null | tr ' ' '\n' | grep -m1 '^[0-9.]*$' || true)
  NID=$(docker network inspect "$NET" -f '{{.Id}}' 2>/dev/null || true)
  BR=$(docker network inspect "$NET" -f '{{index .Options "com.docker.network.bridge.name"}}' 2>/dev/null || true)
  [ -n "$BR" ] && [ "$BR" != "<no value>" ] || BR="br-$(printf %s "$NID" | cut -c1-12)"
  if [ -z "$GW" ] || [ -z "$NID" ]; then
    [ "$APPLY" = 1 ] && { echo "mcp-install: docker network $NET not found (FD1/root creates it)" >&2; exit 1; }
    GW='<gateway of '"$NET"'>' BR='<bridge of '"$NET"'>'
    echo "# note: docker network $NET not found; placeholders below"
  fi
  if [ -n "$KEYRING" ]; then KEYLINE="CCSBX_MCP_KEYRING=/etc/ccsbx/mcp.keyring"; else KEYLINE="CCSBX_MCP_MACHINES_DIR=$MDIR"; fi
  ENV="$ENV
CCSBX_MCP_LISTEN=$GW:$FPORT
$KEYLINE
CCSBX_MCP_OWNER_LISTEN=127.0.0.1:$OPORT
CCSBX_MCP_STATE=/var/lib/ccsbx-mcp/state.json"
fi

getent passwd ccsbx-mcp >/dev/null 2>&1 && echo "# user ccsbx-mcp exists" ||
  run useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --user-group ccsbx-mcp
run install -d -o root -g root -m 0755 /etc/ccsbx
run install -d -o root -g root -m 0755 /etc/ccsbx/mcp
[ "$FENCED" = 0 ] || [ -z "$KEYRING" ] || run install -o root -g ccsbx-mcp -m 0640 "$KEYRING" /etc/ccsbx/mcp.keyring
if [ "$APPLY" = 1 ]; then
  umask 027; printf '%s\n' "$ENV" > /etc/ccsbx/.mcp.env.tmp; chown root:ccsbx-mcp /etc/ccsbx/.mcp.env.tmp; chmod 0640 /etc/ccsbx/.mcp.env.tmp
  mv -f /etc/ccsbx/.mcp.env.tmp /etc/ccsbx/mcp.env
else
  printf 'write /etc/ccsbx/mcp.env (0640 root:ccsbx-mcp):\n%s\n' "$ENV" | sed 's/^/  /;1s/^  //'
fi
run install -o root -g root -m 0644 "$HERE/systemd/ccsbx-mcp.service" /etc/systemd/system/ccsbx-mcp.service
run systemctl daemon-reload
run systemctl enable --now ccsbx-mcp.service
[ "$FENCED" = 0 ] || run ufw allow in on "$BR" to "$GW" port "$FPORT" proto tcp comment 'ccsbx-doors -> MCP endpoint (step 7)'
[ "$FENCED" = 0 ] || echo "# next: docker_doors += mcp=http://$GW:$FPORT and docker_audiences += ccsbx-mcp (ccsbx-root.toml), signer --audiences += ccsbx-mcp, hostd revoke_doors += http://127.0.0.1:$OPORT"
[ -n "$PSOCK" ] || echo "# no --policy-socket: every tools/call is denied (no_policy_server) until the policy server is installed and this is re-run with it"

if [ -n "$WRAP" ]; then
  W="ccsbx-mcp-$WRAP"
  getent passwd "$W" >/dev/null 2>&1 && echo "# user $W exists" ||
    run useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --user-group "$W"
  MCPUID=$(id -u ccsbx-mcp 2>/dev/null || echo '<uid of ccsbx-mcp>')
  WENV="CCSBX_MCP_WRAP_ALLOW_UID=$MCPUID"
  if [ "$APPLY" = 1 ]; then
    umask 022; printf '%s\n' "$WENV" > /etc/ccsbx/.mcp-wrap.env.tmp; chmod 0644 /etc/ccsbx/.mcp-wrap.env.tmp
    mv -f /etc/ccsbx/.mcp-wrap.env.tmp /etc/ccsbx/mcp-wrap.env
  else
    printf 'write /etc/ccsbx/mcp-wrap.env (0644 root):\n%s\n' "$WENV" | sed 's/^/  /;1s/^  //'
  fi
  run install -o root -g root -m 0644 "$HERE/systemd/ccsbx-mcp-wrap@.service" /etc/systemd/system/ccsbx-mcp-wrap@.service
  run systemctl daemon-reload
  [ -e "/etc/ccsbx/mcp/$WRAP.json" ] || echo "# /etc/ccsbx/mcp/$WRAP.json missing: register it first (ccsbx mcp add $WRAP ... -- /abs/cmd ...), or the unit fails at start"
  run systemctl enable --now "ccsbx-mcp-wrap@$WRAP.service"
fi
