#!/usr/bin/env bash
# dbops-pg-test.sh — db-ops against a REAL, throwaway postgres (docker): the read-only contract of
# docs/db-ops.md §4 holds at the database. Why a real server: read-only is enforced by Postgres (role,
# READ ONLY transaction, one statement per call), not by db-ops parsing SQL, so only a real server can
# show it; `make test` covers the rest with a pure-Go fake.
#   It starts postgres:16 on a random loopback port, creates an app role that owns a table of 2000 rows,
#   applies the read-only role SQL that `ccsbx-dbops role-sql` prints (the same text Tomas runs on prod),
#   plus a deliberately wrong role (INSERT granted), and runs the Go tests in dbops/server named
#   TestPG* (or only the ones given). The container is removed on exit.
# Run:  tests/dbops-pg-test.sh                       # every TestPG* test
#       tests/dbops-pg-test.sh TestPGReadOnlyBlock   # one test (rules.toml twins use this)
#       make test-dbops-pg
# Env:  GO=/path/to/go   DBOPS_PG_IMAGE (default postgres:16)
# No docker (or helper mode, where twins get no docker): the run reports a skip, never a pass.
set -u
case "${1:-}" in -h|--help) sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 0;; esac
here="$(cd "$(dirname "$0")/.." && pwd)"
. "$here/tests/twin-lib.sh"
GO="${GO:-$HOME/.local/go/bin/go}"
IMAGE="${DBOPS_PG_IMAGE:-postgres:16}"
run="${1:-TestPG}"

twin_direct_only "docker run $IMAGE"
export CCSBX_ROOT=direct
command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1 || twin_skip "no usable docker for a throwaway postgres"
docker image inspect "$IMAGE" >/dev/null 2>&1 || twin_skip "image $IMAGE is not present (docker pull $IMAGE first; this test never pulls)"

name="ccsbx-dbops-test-$$-$RANDOM"
adminpw="admin-$RANDOM$RANDOM"
cleanup() { docker rm -f "$name" >/dev/null 2>&1; }
trap cleanup EXIT
docker run -d --rm --name "$name" -e POSTGRES_PASSWORD="$adminpw" -p 127.0.0.1::5432 "$IMAGE" >/dev/null || { echo "not ok - start postgres"; exit 1; }
port="$(docker port "$name" 5432/tcp | sed -n 's/^127\.0\.0\.1:\([0-9]*\)$/\1/p' | head -1)"
[ -n "$port" ] || { echo "not ok - no published port"; exit 1; }
up=""
for _ in $(seq 120); do
  # the entrypoint restarts the server once after init; wait for a real TCP login
  if docker exec "$name" psql -h 127.0.0.1 -U postgres -tAc 'select 1' >/dev/null 2>&1; then up=1; break; fi
  sleep 0.25
done
[ -n "$up" ] || { echo "not ok - postgres up"; docker logs "$name" 2>&1 | tail -5; exit 1; }

psql_as() { docker exec -i -e PGPASSWORD="$adminpw" "$name" psql -q -h 127.0.0.1 -v ON_ERROR_STOP=1 "$@"; }
(cd "$here/dbops" && CGO_ENABLED=0 "$GO" build -o "$here/dbops/.ccsbx-dbops-test" ./cmd/ccsbx-dbops) || { echo "not ok - build ccsbx-dbops"; exit 1; }
dbops="$here/dbops/.ccsbx-dbops-test"
trap 'cleanup; rm -f "$dbops"' EXIT

psql_as -U postgres <<'EOF' || { echo "not ok - app role"; exit 1; }
CREATE ROLE app LOGIN PASSWORD 'apppw';
CREATE DATABASE appdb OWNER app;
EOF
docker exec -i -e PGPASSWORD=apppw "$name" psql -q -h 127.0.0.1 -U app -d appdb -v ON_ERROR_STOP=1 <<'EOF' || { echo "not ok - app data"; exit 1; }
CREATE TABLE users (id serial PRIMARY KEY, email text NOT NULL);
INSERT INTO users (email) SELECT 'u' || g || '@example.test' FROM generate_series(1, 2000) g;
CREATE TABLE secrets (id int, token text);
EOF
# the role exactly as Tomas would make it, then the password (\password's effect, set from here)
"$dbops" role-sql --role ccsbx_ro_app --dbname appdb --owner app | psql_as -U postgres -d appdb || { echo "not ok - role-sql applies"; exit 1; }
# a wrong role: same SQL, then a write grant; db-ops must refuse to run anything on it
"$dbops" role-sql --role ccsbx_ro_bad --dbname appdb | psql_as -U postgres -d appdb || { echo "not ok - bad role"; exit 1; }
"$dbops" role-sql --role ccsbx_ro_col --dbname appdb | psql_as -U postgres -d appdb || { echo "not ok - column-writer role"; exit 1; }
psql_as -U postgres -d appdb <<'EOF' || { echo "not ok - passwords"; exit 1; }
ALTER ROLE ccsbx_ro_app PASSWORD 'ro-app-pw';
ALTER ROLE ccsbx_ro_bad PASSWORD 'ro-bad-pw';
ALTER ROLE ccsbx_ro_col PASSWORD 'ro-col-pw';
GRANT UPDATE (email) ON users TO ccsbx_ro_col;
GRANT INSERT ON users TO ccsbx_ro_bad;
REVOKE SELECT ON secrets FROM ccsbx_ro_app;
EOF

export DBOPS_TEST_PG_PORT="$port" DBOPS_TEST_PG_ADMINPW="$adminpw"
out=$(cd "$here/dbops" && "$GO" test -count=1 -v -run "^$run" ./server 2>&1); rc=$?
printf '%s\n' "$out" | grep -E '^(=== RUN|--- |    |ok|FAIL|PASS)' | grep -v '^=== RUN' | tail -60
[ $rc -eq 0 ] || exit 1
printf '%s\n' "$out" | grep -q -- "^--- PASS: $run" || { echo "dbops-pg-test: no test matching $run ran"; exit 1; }
if printf '%s\n' "$out" | grep -q -- '--- SKIP'; then echo "dbops-pg-test: a test skipped"; exit 1; fi
echo "ok - dbops postgres tests ($run)"
