#!/usr/bin/env bash
# tests/hp-host-test.sh checks units/hp-host (the root jobs that replace tomas's docker use on hp at Gate M)
# without root or docker: docker, setpriv and the notifier are stubs that record their calls.
# It exists because these jobs are the HP guardian's eyes and the memory-store's only backup: a half-written
# dump, a neo4j left stopped, a "success" with no encrypted file, or root running a tomas-side command
# would each fail silently at night.
# Usage: tests/hp-host-test.sh [--help]
case "${1:-}" in -h|--help) sed -n 2,7p "$0" | sed 's/^# \{0,1\}//'; exit 0;; esac
set -u
here=$(cd "$(dirname "$0")" && pwd); H="$here/../units/hp-host"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
bin="$T/bin"; mkdir -p "$bin"; calls="$T/calls"; : >"$calls"
fail=0; ok() { echo "ok   $1"; }; bad() { echo "FAIL $1"; fail=1; }

# docker stub: FAKE_PS_FAIL / FAKE_DUMP_FAIL switch failures on
cat >"$bin/docker" <<EOF
#!/usr/bin/env bash
echo "docker \$*" >>"$calls"
case "\$1" in
  ps) [ -z "\${FAKE_PS_FAIL:-}" ] || exit 1
      printf '%s\n' '{"ID":"a1","Names":"x","State":"running"}' '{"ID":"b2","Names":"y \\"q\\"","State":"exited"}' ;;
  run) [ -z "\${FAKE_DUMP_FAIL:-}" ] || { echo "dump broke" >&2; exit 1; }; head -c 300000 /dev/urandom ;;
  inspect) if [ -e "$T/unhealthy" ]; then echo starting; else echo healthy; fi ;;
  exec) printf 'n.group_id\n"assistant"\n"global"\nns, kind, c\n"assistant", "entities", 3\n42\n' ;;
esac
exit 0
EOF
# setpriv stub: records the identity switch, then runs the command after --
cat >"$bin/setpriv" <<EOF
#!/usr/bin/env bash
a=(); while [ "\$1" != -- ]; do a+=("\$1"); shift; done; shift
# ONE write per record: the backup pipes \`docker run | setpriv age\`, so both stubs append at once;
# a record split over two writes let the docker line land inside it, off the line start (the flake).
rec="setpriv \${a[*]} :: \$*"; printf '%s\n' "\${rec//\$'\n'/ }" >>"$calls"
exec "\$@"
EOF
printf '#!/bin/sh\necho "notify $*" >>%s\n' "$calls" >"$bin/notify-tomas-telegram"
printf '#!/bin/sh\necho "push BACKUP_OFFBOX=$BACKUP_OFFBOX $*" >>%s\n[ ! -e %s ]\n' "$calls" "$T/push-fails" >"$bin/push"
chmod +x "$bin"/*
export PATH="$bin:$PATH"

echo "-- docker-ps-dump: the guardian reads this file every minute"
out="$T/run/ccsbx-docker-ps.json"; mkdir -p "$T/run"
( umask 077; CCSBX_DOCKER_PS_OUT="$out" "$H/docker-ps-dump" ) || bad "dump exits 0"
if cmp -s "$out" <(docker ps -a --format '{{json .}}'); then ok "file is byte-identical to docker ps -a --format '{{json .}}' (the guardian parses it as docker's own output)"; else bad "dump differs from docker output"; fi
[ "$(stat -c %a "$out")" = 644 ] && ok "mode 0644 even under umask 077 (the guardian is not root)" || bad "mode is $(stat -c %a "$out")"
[ -z "$(find "$T/run" -name '.ccsbx-docker-ps.*')" ] && ok "no temp file left behind" || bad "temp file left"
ino1=$(stat -c %i "$out"); CCSBX_DOCKER_PS_OUT="$out" "$H/docker-ps-dump"; ino2=$(stat -c %i "$out")
[ "$ino1" != "$ino2" ] && ok "each run replaces the file by rename (a reader never sees a half-written file)" || bad "file rewritten in place"
before=$(cat "$out")
if FAKE_PS_FAIL=1 CCSBX_DOCKER_PS_OUT="$out" "$H/docker-ps-dump" 2>/dev/null; then bad "docker failure exits 0"; else ok "docker failure exits non-zero"; fi
[ "$(cat "$out")" = "$before" ] && ok "docker failure keeps the last good file, so it goes stale and the guardian notices" || bad "file changed on failure"
[ -z "$(find "$T/run" -name '.ccsbx-docker-ps.*')" ] && ok "no temp file left after a failure" || bad "temp file left after failure"

echo "-- memstore backup: the memory graph's only off-box backup"
repo="$T/repo"; mkdir -p "$repo/data/neo4j" "$repo/data/neo4j-logs"
export MEMSTORE_OWNER="$(id -un)" MEMSTORE_REPO="$repo" MEMSTORE_PUSH="$bin/push" MEMSTORE_RETRY_DELAY=0 MEMSTORE_HEALTH_WAIT=0 \
       MEMSTORE_OWNER_PATH="$bin:/usr/local/bin:/usr/bin:/bin"
: >"$calls"
if "$H/memstore" backup 2>"$T/err"; then ok "a good night exits 0"; else bad "backup failed: $(tail -3 "$T/err")"; fi
enc=$(ls "$repo"/backups/neo4j-*.dump.age 2>/dev/null | head -1)
[ -n "$enc" ] && head -c 40 "$enc" | grep -q 'age-encryption.org' && ok "the dump lands only age-encrypted in the repo's backups/" || bad "no encrypted dump"
[ -z "$(ls "$repo"/backups/*.dump 2>/dev/null)" ] && ok "no plaintext dump on disk" || bad "plaintext dump on disk"
grep -q "^push BACKUP_OFFBOX=1 $enc" "$calls" && ok "the push gets that file with BACKUP_OFFBOX=1 (no local-only grace path)" || bad "push not called right: $(grep push "$calls")"
grep -q 'docker run .*--user 7474:7474 .*--network none .*--cap-drop ALL' "$calls" && ok "the dump container is never root and has no network (it mounts a dir tomas can write)" || bad "dump container flags: $(grep 'docker run' "$calls")"
order=$(grep -oE '^docker (stop|run|start)' "$calls" | awk '{print $2}' | tr '\n' ' ')
[ "$order" = "stop run start " ] && ok "neo4j is stopped for the dump and started again" || bad "docker order: $order"
grep -q 'compose' "$calls" && bad "root ran docker compose on tomas's compose file" || ok "no docker compose (its file is tomas's: root must not read it as config)"
grep -q '^setpriv .*--reuid=.* :: .*age ' "$calls" && grep -q '^setpriv .*:: .*direnv exec' "$calls" \
  && ok "age and the direnv/push half run through setpriv as the owner, not as root" || bad "owner side not via setpriv"

: >"$calls"; rm -f "$repo"/backups/*
if FAKE_DUMP_FAIL=1 "$H/memstore" backup 2>"$T/err"; then bad "a failed dump exits 0"; else ok "a failed dump exits non-zero (OnFailure pages devops)"; fi
[ "$(grep -c '^docker stop' "$calls")" = 2 ] && ok "it retries once, like the tschedule job's retries: 1" || bad "attempts: $(grep -c '^docker stop' "$calls")"
[ "$(grep -c '^docker start' "$calls")" = 2 ] && ok "neo4j is started again after each failed dump" || bad "starts: $(grep -c '^docker start' "$calls")"
[ -z "$(ls "$repo"/backups/ 2>/dev/null)" ] && ok "a failed dump leaves no .age that could pass for a backup" || bad "left: $(ls "$repo"/backups/)"
grep -q '^push' "$calls" && bad "pushed after a failed dump" || ok "nothing is pushed after a failed dump"

: >"$calls"
touch "$T/push-fails"
if "$H/memstore" backup 2>/dev/null; then bad "a failed push exits 0"; else ok "a failed push exits non-zero"; fi
ls "$repo"/backups/neo4j-*.dump.age >/dev/null 2>&1 && ok "after a failed push the encrypted dump stays local (as the original script did)" || bad "dump gone after failed push"
rm -f "$T/push-fails"

: >"$calls"; mv "$repo/data/neo4j" "$repo/data/real"; ln -s "$repo/data/real" "$repo/data/neo4j"
if "$H/memstore" backup 2>/dev/null; then bad "symlinked data dir accepted"; else ok "a symlinked data dir is refused (docker would follow it as root)"; fi
grep -q '^docker stop' "$calls" && bad "neo4j stopped before the refusal" || ok "refused before neo4j is touched"
rm "$repo/data/neo4j"; mv "$repo/data/real" "$repo/data/neo4j"
: >"$calls"; mv "$repo/data/neo4j-logs" "$repo/data/l"; ln -s /etc "$repo/data/neo4j-logs"
if "$H/memstore" backup 2>/dev/null; then bad "symlinked logs dir accepted"; else ok "a symlinked logs mount is refused too (the neo4j entrypoint chowns its mounts as root)"; fi
grep -q '^docker stop' "$calls" && bad "neo4j stopped despite the logs symlink" || ok "refused before neo4j is touched"
rm "$repo/data/neo4j-logs"; mv "$repo/data/l" "$repo/data/neo4j-logs"

: >"$calls"; rm -f "$repo"/backups/*; touch "$T/unhealthy"
if "$H/memstore" backup 2>"$T/err"; then bad "neo4j left unhealthy but the job exits 0"; else ok "neo4j not healthy after the dump fails the job, so devops is paged (tomas can't start it after Gate M)"; fi
grep -q '^push' "$calls" && ok "the dump is still pushed first (the backup itself is good)" || bad "no push when neo4j is unhealthy"
rm -f "$T/unhealthy"

orig="$HOME/git/claude-memory-store/scripts/backup-memory-store.sh"
if [ -r "$orig" ]; then
  if diff <(grep -oE 'age1[0-9a-z]{58}' "$orig") <(grep -oE 'age1[0-9a-z]{58}' "$H/memstore") >/dev/null; then ok "age recipients match claude-memory-store's backup script (a drift would make dumps unreadable for a key)"; else bad "age recipients differ from $orig"; fi
else echo "skip recipients check: $orig not here"; fi

echo "-- memstore daily-report and hc-sweep"
: >"$calls"
"$H/memstore" daily-report >"$T/out" 2>&1 || bad "daily-report failed: $(cat "$T/out")"
grep -q '^notify devops --pre .*daily report' "$calls" && ok "the report goes to devops as a monospace table, sent as the owner" || bad "notify: $(grep notify "$calls")"
grep -qE '^assistant +3 ' "$T/out" && grep -q 'Graph total: 42 nodes' "$T/out" && ok "same table as scripts/daily-report.sh" || bad "report: $(cat "$T/out")"
grep -E '^docker exec' "$calls" | grep -qE ' -p | --password' && bad "password on the docker argv (visible in ps)" || ok "the neo4j password never appears on a host command line"
: >"$calls"; "$H/memstore" hc-sweep 2>/dev/null && grep -q "group_id:'healthcheck'" "$calls" && ok "hc-sweep deletes only the healthcheck group" || bad "hc-sweep"
"$H/memstore" bogus 2>/dev/null; [ $? = 2 ] && ok "unknown subcommand is a usage error" || bad "bogus subcommand"
"$H/memstore" --help | grep -q 'Usage: memstore' && ok "--help prints usage" || bad "--help"

echo "-- memstore-offbox-push"
( unset BACKUP_S3_ENDPOINT; BACKUP_OFFBOX=1 "$H/memstore-offbox-push" "$bin/push" ) 2>/dev/null && bad "push without creds exits 0" || ok "missing S3 creds is a failure, not a local-only success"

echo "-- install"
uu="$T/userunits"; mkdir -p "$uu"
CCSBX_HP_USER_UNITDIR="$uu" "$H/install" >"$T/plan" || bad "dry run exit"
[ -z "$(ls -A "$uu")" ] && ok "the dry run changes nothing" || bad "dry run wrote $(ls -A "$uu")"
for u in "$H"/*.service "$H"/*.timer; do grep -q "$(basename "$u")" "$T/plan" || bad "plan misses $(basename "$u")"; done
ok "the plan installs every unit in units/hp-host"
CCSBX_HP_USER_UNITDIR="$uu" "$H/install" tschedule-off assistant/restic-hp-backup --apply >/dev/null
d="$uu/tschedule-assistant-restic-hp-backup.service.d/ccsbx-moved-to-root.conf"
grep -q '^ConditionPathExists=/nonexistent/' "$d" 2>/dev/null && ok "tschedule-off writes a never-true condition drop-in (survives tschedule reload)" || bad "no drop-in"
CCSBX_HP_USER_UNITDIR="$uu" "$H/install" tschedule-on assistant/restic-hp-backup --apply >/dev/null
[ ! -e "$d" ] && ok "tschedule-on removes it" || bad "drop-in still there"

[ "$fail" = 0 ] && echo "hp-host-test: all ok" || echo "hp-host-test: FAILED"
exit "$fail"
