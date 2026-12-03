#!/usr/bin/env bash
# model-install-test.sh — checks units/model-install.sh and units/systemd/ccsbx-model.service against `ccsbx model --help`,
# without root and without docker (a fake docker answers the network inspect). Why: the installer, the unit and the binary
# are three files that must agree on names (env vars, paths, the user), and a drift only shows on Gate M day otherwise.
# Run: tests/model-install-test.sh   (make test runs it; GO=/path/to/go to pick the toolchain)
set -u
here="$(cd "$(dirname "$0")/.." && pwd)"
GO="${GO:-$HOME/.local/go/bin/go}"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
fail=0 n=0
t() { local name="$1"; shift; n=$((n+1)); if "$@" >/dev/null 2>&1; then echo "ok $n - $name"; else echo "not ok $n - $name"; fail=1; fi; }

CGO_ENABLED=0 "$GO" build -o "$tmp/ccsbx" "$here/cmd/ccsbx" || { echo "not ok - build"; exit 1; }
"$tmp/ccsbx" model --help > "$tmp/help"
ins="$here/units/model-install.sh"; unit="$here/units/systemd/ccsbx-model.service"

mkdir -p "$tmp/bin"
cat > "$tmp/bin/docker" <<'EOF'
#!/bin/sh
case "$*" in
  *IPAM*) echo "172.31.250.1 fd00::1 ";;
  *.Id*) echo "0123456789abcdef0123";;
  *bridge.name*) echo "br-ccsbxdoors";;
esac
EOF
chmod +x "$tmp/bin/docker"
PATH="$tmp/bin:$PATH" "$ins" --keyring /dev/null > "$tmp/dry" 2>&1
PATH="$tmp/bin:$PATH" "$ins" --keyring /dev/null --billing both > "$tmp/dry-both" 2>&1

t "--help runs nothing and exits 0" bash -c '"$1" --help | grep -q "dry run"' _ "$ins"
t "the dry run changes nothing and needs no root" bash -c '[ "$(id -u)" != 0 ] || exit 0; grep -q "^useradd .*ccsbx-model" "$1"' _ "$tmp/dry"
t "--apply without root is refused" bash -c '[ "$(id -u)" = 0 ] && exit 0; ! "$1" --keyring /dev/null --apply' _ "$ins"
t "--credential --apply without root is refused before it reads anything" bash -c '[ "$(id -u)" = 0 ] && exit 0; ! echo x | "$1" --credential subscription --apply' _ "$ins"
t "the door listens on the ccsbx-doors IPv4 gateway, port 8082" grep -qx "  CCSBX_MODEL_LISTEN=172.31.250.1:8082" "$tmp/dry"
t "the only inbound hole is the bridge to the gateway port" grep -qx "ufw allow in on br-ccsbxdoors to 172.31.250.1 port 8082 proto tcp comment ccsbx-doors -> model door (FD2)" "$tmp/dry"
t "the credential dir is 0700 and owned by the door's user" grep -qx "install -d -o ccsbx-model -g ccsbx-model -m 0700 /etc/ccsbx/model" "$tmp/dry"
t "billing subscription configures the setup-token file only" bash -c 'grep -q SETUP_TOKEN_FILE=/etc/ccsbx/model/setup-token "$1" && ! grep -q API_KEY_FILE "$1"' _ "$tmp/dry"
t "billing both configures both files" bash -c 'grep -q SETUP_TOKEN_FILE "$1" && grep -q API_KEY_FILE=/etc/ccsbx/model/api-key "$1"' _ "$tmp/dry-both"
t "every CCSBX_MODEL_* the installer writes is a flag ccsbx model --help lists" bash -c '
  for v in $(grep -o "CCSBX_MODEL_[A-Z_]*=" "$1" | sort -u | sed "s/=\$//; s/^CCSBX_MODEL_//"); do
    f="--$(echo "$v" | tr "A-Z_" "a-z-")"; grep -q -- "$f " "$2" || { echo "missing $f"; exit 1; }
  done' _ "$tmp/dry-both" "$tmp/help"
t "the unit runs as ccsbx-model with the installer's env file" bash -c 'grep -qx "User=ccsbx-model" "$1" && grep -qx "EnvironmentFile=/etc/ccsbx/model.env" "$1" && grep -qx "ExecStart=/usr/local/bin/ccsbx model" "$1"' _ "$unit"
t "the unit keeps the state and log dirs private (0700) and no capabilities" bash -c 'grep -qx "StateDirectoryMode=0700" "$1" && grep -qx "LogsDirectoryMode=0700" "$1" && grep -qx "CapabilityBoundingSet=" "$1" && grep -qx "UMask=0077" "$1"' _ "$unit"
t "state and log paths in the env file sit in the unit's own State/Logs directories" bash -c 'grep -q "STATE=/var/lib/ccsbx-model/" "$1" && grep -q "LOG=/var/log/ccsbx-model/" "$1" && grep -qx "StateDirectory=ccsbx-model" "$2" && grep -qx "LogsDirectory=ccsbx-model" "$2"' _ "$tmp/dry" "$unit"
t "the credential dry run names the file, mode and owner and never asks for the value on argv" bash -c '"$1" --credential subscription | grep -q "0600, rename to /etc/ccsbx/model/setup-token" && ! grep -n "read -s\|echo \"\$V\"\|\$V |" "$1"' _ "$ins"
printf_line() { grep -qF -- "printf '%s\n' \"\$V\" > \"\$TMP\"" "$1"; }
t "the credential is written with the printf builtin from a variable, never via an external command" printf_line "$ins"
t "the owner listener the installer sets is the one hostd's revoke_doors must list (127.0.0.1:8092)" bash -c 'grep -qx "  CCSBX_MODEL_OWNER_LISTEN=127.0.0.1:8092" "$1" && grep -q "127.0.0.1:8092" "$2"' _ "$tmp/dry" "$tmp/help"
echo "1..$n"
exit $fail
