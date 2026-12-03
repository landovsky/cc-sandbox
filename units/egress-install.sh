#!/bin/sh
# egress-install.sh — install the egress door's web route (FD4) as a host service on hp, under its own uid.
# Why: decision 2bv6 puts doors on hp as host services, each under a uid no session runs as; this is the
# one place that says what that takes, including the ufw hole from the ccsbx-doors bridge to the door.
#
# Usage: units/egress-install.sh [--apply] [--port N] [--network NAME] (--keyring FILE | --machines-dir DIR)
#   (default)        dry run: print every command it would run, change nothing
#   --apply          run them (as root; NOT before gate M)
#   --port N         door port on the ccsbx-doors gateway             (default 8081; CCSBX_EGRESS_PORT)
#   --network NAME   the --internal docker network fwd reaches doors on (default ccsbx-doors)
#   --owner-port N   loopback port for hostd's revoke (POST /_ccsbx/revoke) (default 8091; CCSBX_EGRESS_OWNER_PORT)
#   --keyring FILE   public keyring the door trusts (copied to /etc/ccsbx/egress.keyring, 0640 root:ccsbx-egress)
#   --machines-dir DIR  the trusted-key list instead (plan M9); give one of the two
#   --help           this text (runs nothing)
# Steps: the ccsbx-egress system user (no shell, no home) · /etc/ccsbx/egress.env with CCSBX_EGRESS_LISTEN=<gw>:<port>,
# state /var/lib/ccsbx-egress (0700), log /var/log/ccsbx-egress/egress.log (0600) · the unit
# units/systemd/ccsbx-egress.service · `ufw allow in on <bridge> to <gw> port <port> proto tcp`, the only inbound
# path to the door. After it: `ccsbx egress --check example.com`, the root config line docker_doors egress=http://<gw>:<port>,
# and hostd's revoke_doors must list http://127.0.0.1:<owner-port> (without it a dead generation's tunnels live to token expiry).
# Gate M probe first: the bridge must carry the gateway IP (`ip -4 addr show dev <bridge>`); if Docker gives an --internal
# network none, run the door as a container on the network instead (docker_doors egress=http://<container>:8081).
set -eu
case "${1:-}" in -h|--help) sed -n '2,21p' "$0" | sed 's/^# \{0,1\}//'; exit 0;; esac
APPLY=0 PORT="${CCSBX_EGRESS_PORT:-8081}" OWNER_PORT="${CCSBX_EGRESS_OWNER_PORT:-8091}" NET=ccsbx-doors KEYRING="" MDIR=""
while [ $# -gt 0 ]; do
  case "$1" in
    --apply) APPLY=1;;
    --port) PORT="$2"; shift;;
    --network) NET="$2"; shift;;
    --owner-port) OWNER_PORT="$2"; shift;;
    --keyring) KEYRING="$2"; shift;;
    --machines-dir) MDIR="$2"; shift;;
    *) echo "egress-install: unknown argument $1 (see --help)" >&2; exit 2;;
  esac
  shift
done
# grouped on purpose: sh reads `A && B || C && D` as `((A && B) || C) && D`, which let "neither" through
if { [ -z "$KEYRING" ] && [ -z "$MDIR" ]; } || { [ -n "$KEYRING" ] && [ -n "$MDIR" ]; }; then
  echo "egress-install: give exactly one of --keyring and --machines-dir" >&2; exit 2
fi
case "$PORT" in ''|*[!0-9]*) echo "egress-install: --port must be a number" >&2; exit 2;; esac
[ "$APPLY" = 0 ] || [ "$(id -u)" = 0 ] || { echo "egress-install: --apply needs root" >&2; exit 2; }
HERE=$(cd "$(dirname "$0")" && pwd)

# The door listens on the network's gateway IP and nowhere else; the ufw rule names the bridge interface.
# First IPv4 gateway only (a dual-stack network has an IPv6 one too).
GW=$(docker network inspect "$NET" -f '{{range .IPAM.Config}}{{.Gateway}} {{end}}' 2>/dev/null | tr ' ' '\n' | grep -m1 '^[0-9.]*$' || true)
NID=$(docker network inspect "$NET" -f '{{.Id}}' 2>/dev/null || true)
BR=$(docker network inspect "$NET" -f '{{index .Options "com.docker.network.bridge.name"}}' 2>/dev/null || true)
[ -n "$BR" ] && [ "$BR" != "<no value>" ] || BR="br-$(printf %s "$NID" | cut -c1-12)"
if [ -z "$GW" ] || [ -z "$NID" ]; then
  [ "$APPLY" = 1 ] && { echo "egress-install: docker network $NET not found (FD1/root creates it)" >&2; exit 1; }
  GW='<gateway of '"$NET"'>' BR='<bridge of '"$NET"'>'
  echo "# note: docker network $NET not found; placeholders below"
fi

run() { if [ "$APPLY" = 1 ]; then "$@"; else printf '%s\n' "$*"; fi; }
if [ -n "$KEYRING" ]; then KEYLINE="CCSBX_EGRESS_KEYRING=/etc/ccsbx/egress.keyring"; else KEYLINE="CCSBX_EGRESS_MACHINES_DIR=$MDIR"; fi
ENV="CCSBX_EGRESS_LISTEN=$GW:$PORT
$KEYLINE
CCSBX_EGRESS_OWNER_LISTEN=127.0.0.1:$OWNER_PORT
CCSBX_EGRESS_STATE=/var/lib/ccsbx-egress/state.json
CCSBX_EGRESS_LOG=/var/log/ccsbx-egress/egress.log"

getent passwd ccsbx-egress >/dev/null 2>&1 && echo "# user ccsbx-egress exists" ||
  run useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --user-group ccsbx-egress
run install -d -o root -g root -m 0755 /etc/ccsbx
[ -z "$KEYRING" ] || run install -o root -g ccsbx-egress -m 0640 "$KEYRING" /etc/ccsbx/egress.keyring
if [ "$APPLY" = 1 ]; then
  umask 027; printf '%s\n' "$ENV" > /etc/ccsbx/egress.env; chown root:ccsbx-egress /etc/ccsbx/egress.env; chmod 0640 /etc/ccsbx/egress.env
else
  printf 'write /etc/ccsbx/egress.env (0640 root:ccsbx-egress):\n%s\n' "$ENV" | sed 's/^/  /;1s/^  //'
fi
run install -o root -g root -m 0644 "$HERE/systemd/ccsbx-egress.service" /etc/systemd/system/ccsbx-egress.service
run systemctl daemon-reload
run systemctl enable --now ccsbx-egress.service
run ufw allow in on "$BR" to "$GW" port "$PORT" proto tcp comment 'ccsbx-doors -> egress door (FD4)'
