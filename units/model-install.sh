#!/bin/sh
# model-install.sh — install the model door (FD2, `ccsbx model`) as a host service on hp, under its own uid,
# and (separately) put its credential in place. Why: decision 2bv6 puts doors on hp as host services, each under
# a uid no session runs as; this is the one place that says what that takes, including the credential file.
#
# Usage: units/model-install.sh [--apply] [--port N] [--network NAME] [--billing B] (--keyring FILE | --machines-dir DIR)
#        units/model-install.sh --credential subscription|api [--apply]
#   (default)        dry run: print every command it would run, change nothing
#   --apply          run them (as root; NOT before gate M)
#   --port N         door port on the ccsbx-doors gateway             (default 8082; CCSBX_MODEL_PORT)
#   --network NAME   the --internal docker network fwd reaches doors on (default ccsbx-doors)
#   --owner-port N   loopback port for hostd's revoke (POST /_ccsbx/revoke) (default 8092; CCSBX_MODEL_OWNER_PORT)
#   --billing B      subscription | api | both: which credential files the door is told about (default subscription)
#   --keyring FILE   public keyring the door trusts (copied to /etc/ccsbx/model.keyring, 0640 root:ccsbx-model)
#   --machines-dir DIR  the trusted-key list instead (plan M9); give one of the two
#   --credential B   ONLY install the credential for billing B: reads it from stdin with echo off (a tty) or from a
#                    pipe, writes /etc/ccsbx/model/setup-token (subscription) or /etc/ccsbx/model/api-key (api),
#                    0600 ccsbx-model:ccsbx-model in a 0700 ccsbx-model dir, atomically (temp file + rename). The value
#                    never goes on a command line, into a log or to the terminal. Needs the user (run the install first).
#   --help           this text (runs nothing)
# Steps: the ccsbx-model system user (no shell, no home) · /etc/ccsbx/model/ (0700 ccsbx-model) · /etc/ccsbx/model.env
# with CCSBX_MODEL_LISTEN=<gw>:<port>, state /var/lib/ccsbx-model (0700), log /var/log/ccsbx-model/model.log (0600) ·
# the unit units/systemd/ccsbx-model.service · `ufw allow in on <bridge> to <gw> port <port> proto tcp`, the only
# inbound path to the door. After it: the credential (--credential), `sudo -u ccsbx-model ccsbx model --check-credential
# --setup-token-file /etc/ccsbx/model/setup-token`, then `--probe subscription` (one tiny real call), the root config line
# docker_doors model=http://<gw>:<port>, and hostd's revoke_doors must list http://127.0.0.1:<owner-port>.
# Get the setup-token on a machine with a browser: `claude setup-token` (it prints the token once; paste it here).
set -eu
case "${1:-}" in -h|--help) sed -n '2,27p' "$0" | sed 's/^# \{0,1\}//'; exit 0;; esac
APPLY=0 PORT="${CCSBX_MODEL_PORT:-8082}" OWNER_PORT="${CCSBX_MODEL_OWNER_PORT:-8092}" NET=ccsbx-doors KEYRING="" MDIR=""
BILLING=subscription CRED=""
while [ $# -gt 0 ]; do
  case "$1" in
    --apply) APPLY=1;;
    --port) PORT="$2"; shift;;
    --network) NET="$2"; shift;;
    --owner-port) OWNER_PORT="$2"; shift;;
    --billing) BILLING="$2"; shift;;
    --keyring) KEYRING="$2"; shift;;
    --machines-dir) MDIR="$2"; shift;;
    --credential) CRED="$2"; shift;;
    *) echo "model-install: unknown argument $1 (see --help)" >&2; exit 2;;
  esac
  shift
done
[ "$APPLY" = 0 ] || [ "$(id -u)" = 0 ] || { echo "model-install: --apply needs root" >&2; exit 2; }
DIR=/etc/ccsbx/model

# --- credential only ---------------------------------------------------------------------------------------------
if [ -n "$CRED" ]; then
  case "$CRED" in subscription) F=$DIR/setup-token;; api) F=$DIR/api-key;; *) echo "model-install: --credential subscription|api" >&2; exit 2;; esac
  if [ "$APPLY" = 0 ]; then
    cat <<EOF
# dry run: --credential $CRED --apply would
install -d -o ccsbx-model -g ccsbx-model -m 0700 $DIR
read the $CRED credential from stdin (echo off on a tty; prompt on stderr), one line, never echoed or put on argv
write it to a temp file in $DIR (umask 077), chown ccsbx-model:ccsbx-model, chmod 0600, rename to $F
sudo -u ccsbx-model /usr/local/bin/ccsbx model --check-credential --$( [ "$CRED" = api ] && echo api-key-file || echo setup-token-file) $F
EOF
    exit 0
  fi
  getent passwd ccsbx-model >/dev/null 2>&1 || { echo "model-install: user ccsbx-model missing; run the install first" >&2; exit 1; }
  install -d -o ccsbx-model -g ccsbx-model -m 0700 "$DIR"
  umask 077
  TTY=0; [ -t 0 ] && TTY=1
  if [ "$TTY" = 1 ]; then
    trap 'stty echo 2>/dev/null; exit 130' INT TERM HUP
    stty -echo
    printf 'paste the %s credential (input hidden), then Enter: ' "$CRED" >&2
  fi
  IFS= read -r V || true
  if [ "$TTY" = 1 ]; then stty echo; echo >&2; trap - INT TERM HUP; fi
  [ -n "$V" ] || { echo "model-install: nothing read; nothing written" >&2; exit 1; }
  TMP=$(mktemp "$DIR/.cred.XXXXXX")
  printf '%s\n' "$V" > "$TMP"   # printf is a shell builtin: the value is never on a command line
  V=""
  chown ccsbx-model:ccsbx-model "$TMP"; chmod 0600 "$TMP"; mv -f "$TMP" "$F"
  echo "model-install: wrote $F (0600 ccsbx-model)" >&2
  if [ "$CRED" = api ]; then FLAG=--api-key-file; else FLAG=--setup-token-file; fi
  if [ -x /usr/local/bin/ccsbx ]; then runuser -u ccsbx-model -- /usr/local/bin/ccsbx model --check-credential "$FLAG" "$F"; fi
  exit 0
fi

# --- the door ----------------------------------------------------------------------------------------------------
if [ -z "$KEYRING" ] && [ -z "$MDIR" ] || [ -n "$KEYRING" ] && [ -n "$MDIR" ]; then
  echo "model-install: give exactly one of --keyring and --machines-dir" >&2; exit 2
fi
case "$PORT" in ''|*[!0-9]*) echo "model-install: --port must be a number" >&2; exit 2;; esac
case "$OWNER_PORT" in ''|*[!0-9]*) echo "model-install: --owner-port must be a number" >&2; exit 2;; esac
case "$BILLING" in
  subscription) CREDLINES="CCSBX_MODEL_SETUP_TOKEN_FILE=$DIR/setup-token";;
  api) CREDLINES="CCSBX_MODEL_API_KEY_FILE=$DIR/api-key";;
  both) CREDLINES="CCSBX_MODEL_SETUP_TOKEN_FILE=$DIR/setup-token
CCSBX_MODEL_API_KEY_FILE=$DIR/api-key";;
  *) echo "model-install: --billing subscription|api|both" >&2; exit 2;;
esac
HERE=$(cd "$(dirname "$0")" && pwd)

# The door listens on the network's gateway IP and nowhere else; the ufw rule names the bridge interface.
GW=$(docker network inspect "$NET" -f '{{range .IPAM.Config}}{{.Gateway}} {{end}}' 2>/dev/null | tr ' ' '\n' | grep -m1 '^[0-9.]*$' || true)
NID=$(docker network inspect "$NET" -f '{{.Id}}' 2>/dev/null || true)
BR=$(docker network inspect "$NET" -f '{{index .Options "com.docker.network.bridge.name"}}' 2>/dev/null || true)
[ -n "$BR" ] && [ "$BR" != "<no value>" ] || BR="br-$(printf %s "$NID" | cut -c1-12)"
if [ -z "$GW" ] || [ -z "$NID" ]; then
  [ "$APPLY" = 1 ] && { echo "model-install: docker network $NET not found (FD1/root creates it)" >&2; exit 1; }
  GW='<gateway of '"$NET"'>' BR='<bridge of '"$NET"'>'
  echo "# note: docker network $NET not found; placeholders below"
fi

run() { if [ "$APPLY" = 1 ]; then "$@"; else printf '%s\n' "$*"; fi; }
if [ -n "$KEYRING" ]; then KEYLINE="CCSBX_MODEL_KEYRING=/etc/ccsbx/model.keyring"; else KEYLINE="CCSBX_MODEL_MACHINES_DIR=$MDIR"; fi
ENV="CCSBX_MODEL_LISTEN=$GW:$PORT
$KEYLINE
CCSBX_MODEL_OWNER_LISTEN=127.0.0.1:$OWNER_PORT
$CREDLINES
CCSBX_MODEL_STATE=/var/lib/ccsbx-model/state.json
CCSBX_MODEL_LOG=/var/log/ccsbx-model/model.log"

getent passwd ccsbx-model >/dev/null 2>&1 && echo "# user ccsbx-model exists" ||
  run useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --user-group ccsbx-model
run install -d -o root -g root -m 0755 /etc/ccsbx
run install -d -o ccsbx-model -g ccsbx-model -m 0700 "$DIR"
[ -z "$KEYRING" ] || run install -o root -g ccsbx-model -m 0640 "$KEYRING" /etc/ccsbx/model.keyring
if [ "$APPLY" = 1 ]; then
  umask 027; printf '%s\n' "$ENV" > /etc/ccsbx/model.env; chown root:ccsbx-model /etc/ccsbx/model.env; chmod 0640 /etc/ccsbx/model.env
else
  printf 'write /etc/ccsbx/model.env (0640 root:ccsbx-model):\n%s\n' "$ENV" | sed 's/^/  /;1s/^  //'
fi
run install -o root -g root -m 0644 "$HERE/systemd/ccsbx-model.service" /etc/systemd/system/ccsbx-model.service
run systemctl daemon-reload
run systemctl enable --now ccsbx-model.service
run ufw allow in on "$BR" to "$GW" port "$PORT" proto tcp comment 'ccsbx-doors -> model door (FD2)'
echo "# next: sudo $0 --credential $( [ "$BILLING" = api ] && echo api || echo subscription ) --apply   (paste with echo off)"
