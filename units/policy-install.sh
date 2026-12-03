#!/bin/sh
# policy-install.sh — install the policy server (`ccsbx-policy serve`, docs/policy-server.md) as a host service on hp under
# its own uid. Why: P2 puts the policy store and the TOTP seed under a uid no session runs as, reachable only through its
# unix socket; this is the one place that says what that takes. NOT before Tomas's sitting: no --apply until then.
#
# Usage: units/policy-install.sh [--apply] [--bin FILE] [--admin USER] [--propose USER] [--decide USER] [--escalate LIST]
#                                [--entities LIST]
#   (default)       dry run: print every command it would run, change nothing
#   --apply         run them (as root)
#   --bin FILE      the ccsbx-policy binary to install            (default dist/ccsbx-policy; `make dist-linux` builds it)
#   --admin USER    who may list/show/approve/deny/revoke/template/bind (with a TOTP code for granting) (default tomas)
#   --propose USER  hostd's user, the only proposer for sessions  (default ccsbx)
#   --decide USER   the MCP endpoint's user (decide, report)      (default ccsbx-mcp; if that user does not exist yet:
#                   none, so nothing can be decided = everything is denied until the endpoint is installed)
#   --escalate LIST PROFILE=human|reject,... for proposals that match no template (default *=human)
#   --entities LIST SERVER=Type:arg,... the argument a server's tools act on, as the Cedar resource, so a policy can
#                   name it (App::"pharmacy", Db::"pharmacy") (default k8s-ops=App:app,db-ops=Db:name, docs/k8s-ops.md, docs/db-ops.md; "" for none)
#   --help          this text (runs nothing)
# Steps: the ccsbx-policy system user (no shell, no home) · /usr/local/bin/ccsbx-policy (0755 root) · /etc/ccsbx/policy.env
# (0640 root:ccsbx-policy) · the unit units/systemd/ccsbx-policy.service (store /var/lib/ccsbx-policy 0700, socket
# /run/ccsbx-policy/policy.sock, no network). After it, two Owner: tomas steps:
#   1. enroll the phone:  sudo -u ccsbx-policy /usr/local/bin/ccsbx-policy totp enroll --store /var/lib/ccsbx-policy | qrencode -t ansiutf8
#   2. hostd proposes there: a drop-in for ccsbx-hostd.service with Environment=CCSBX_POLICY_SOCKET=/run/ccsbx-policy/policy.sock
#      (until then grant.request stays error/not_built).
set -eu
case "${1:-}" in -h|--help) sed -n '2,25p' "$0" | sed 's/^# \{0,1\}//'; exit 0;; esac
HERE=$(cd "$(dirname "$0")" && pwd)
APPLY=0 BIN="$HERE/../dist/ccsbx-policy" ADMIN=tomas PROPOSE=ccsbx DECIDE=ccsbx-mcp ESC='*=human' ENTS='k8s-ops=App:app,db-ops=Db:name'
while [ $# -gt 0 ]; do
  case "$1" in
    --apply) APPLY=1;;
    --bin) BIN="$2"; shift;;
    --admin) ADMIN="$2"; shift;;
    --propose) PROPOSE="$2"; shift;;
    --decide) DECIDE="$2"; shift;;
    --escalate) ESC="$2"; shift;;
    --entities) ENTS="$2"; shift;;
    *) echo "policy-install: unknown argument $1 (see --help)" >&2; exit 2;;
  esac
  shift
done
[ "$APPLY" = 0 ] || [ "$(id -u)" = 0 ] || { echo "policy-install: --apply needs root" >&2; exit 2; }
for u in "$ADMIN" "$PROPOSE"; do
  if ! getent passwd "$u" >/dev/null 2>&1; then
    [ "$APPLY" = 0 ] || { echo "policy-install: user $u missing" >&2; exit 1; }
    echo "# note: user $u does not exist here; the server will refuse to start until it does"
  fi
done
if ! getent passwd "$DECIDE" >/dev/null 2>&1; then
  echo "# note: user $DECIDE does not exist yet: decide-uids none (every decide is refused until the endpoint is installed)"
  DECIDE=none
fi
[ "$APPLY" = 0 ] || [ -x "$BIN" ] || { echo "policy-install: $BIN is not an executable (make dist-linux)" >&2; exit 1; }
run() { if [ "$APPLY" = 1 ]; then "$@"; else printf '%s\n' "$*"; fi; }
ENV="CCSBX_POLICY_SOCKET=/run/ccsbx-policy/policy.sock
CCSBX_POLICY_STORE=/var/lib/ccsbx-policy
CCSBX_POLICY_ADMIN_UIDS=$ADMIN
CCSBX_POLICY_PROPOSE_UIDS=$PROPOSE
CCSBX_POLICY_DECIDE_UIDS=$DECIDE
CCSBX_POLICY_ESCALATE=$ESC"
[ -z "$ENTS" ] || ENV="$ENV
CCSBX_POLICY_ENTITIES=$ENTS"

if getent passwd ccsbx-policy >/dev/null 2>&1; then echo "# user ccsbx-policy exists"; else
  run useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --user-group ccsbx-policy; fi
run install -d -o root -g root -m 0755 /etc/ccsbx
run install -o root -g root -m 0755 "$BIN" /usr/local/bin/ccsbx-policy
if [ "$APPLY" = 1 ]; then
  umask 027; printf '%s\n' "$ENV" > /etc/ccsbx/policy.env; chown root:ccsbx-policy /etc/ccsbx/policy.env; chmod 0640 /etc/ccsbx/policy.env
else
  printf 'write /etc/ccsbx/policy.env (0640 root:ccsbx-policy):\n%s\n' "$ENV" | sed 's/^/  /;1s/^  //'
fi
run install -o root -g root -m 0644 "$HERE/systemd/ccsbx-policy.service" /etc/systemd/system/ccsbx-policy.service
run systemctl daemon-reload
run systemctl enable ccsbx-policy.service
run systemctl restart ccsbx-policy.service   # a re-run (e.g. after the MCP endpoint exists) picks up the new env
echo "# next (Owner: tomas): sudo -u ccsbx-policy /usr/local/bin/ccsbx-policy totp enroll --store /var/lib/ccsbx-policy | qrencode -t ansiutf8"
echo "# next: ccsbx-hostd.service drop-in Environment=CCSBX_POLICY_SOCKET=/run/ccsbx-policy/policy.sock, then restart hostd"
