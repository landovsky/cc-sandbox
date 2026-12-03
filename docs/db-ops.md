---
class: living
type: reference
title: "db-ops: read-only SQL for agents over MCP (`ccsbx-dbops`, mcp-layer-path step 4, cc-sandbox:#4dvg)"
covers:
  - dbops/
  - tests/dbops-pg-test.sh
  - tests/dbops-policy-test.sh
  - units/policy-install.sh
last_verified: 2026-12-03
description: "What the db-ops MCP server does (built, not installed): query_readonly(name, sql) and can on read-only Postgres roles, how read-only holds at the database, the entity mapping Db::\"<name>\", sample Cedar, the candidate databases, and the Owner: tomas steps for roles and passwords."
---

[Index](README.md) · plan: [mcp-layer-path.md](mcp-layer-path.md) step 4 · endpoint: [mcp-endpoint.md](mcp-endpoint.md) · policy: [policy-server.md](policy-server.md)

# db-ops: read-only SQL for agents

What this is: the db-ops MCP server, `ccsbx-dbops`. It gives agents one tool, `query_readonly(name, sql)`,
plus the standard `can`. Why it exists: agents on hp can't reach a database, so Tomas passes their
queries to a Mac session that runs psql. db-ops replaces that helper. Every call goes through the
endpoint's policy check, and runs on a read-only role whose password only db-ops' own uid holds.

## 1. Status

| Part | State |
|---|---|
| `ccsbx-dbops` (module `dbops/`), tests, rule twins, sample Cedar | **built, not installed** |
| `--entities db-ops=Db:name` in `units/policy-install.sh` | built (dry run by default) |
| Read-only roles and passwords on the real databases | **not done: Owner: tomas** (§7) |
| The k3s databases reachable from hp | **_GAP:_** a k3s-side change (§6) |

Nothing on hp changed: no user, unit, config, key or role was created.

## 2. Shape

```
agent ─► ccsbx mcp serve ─decide─► ccsbx-policy (--entities db-ops=Db:name)
            │ allowed
            ▼ unix socket, SO_PEERCRED
         ccsbx mcp wrap db-ops   (uid ccsbx-mcp-db-ops; reads /etc/ccsbx/mcp/db-ops.key once)
            │ stdio, DBOPS_PASSWORDS in env
            ▼
         ccsbx-dbops serve --config /etc/ccsbx/db-ops.json
            │ one TCP connection per call, read-only role
            ▼
         postgres (pharmacy, hriste, …)
```

| Decision | Choice | Why |
|---|---|---|
| D-db1 Where | Its own binary `ccsbx-dbops` in its own Go module `dbops/` | It needs a Postgres driver (pgx v5, pinned in `dbops/go.sum`). The main module keeps zero third-party modules (P1's rule), so pgx runs only under uid `ccsbx-mcp-db-ops`, never in `ccsbx-root` or `ccsbx-hostd`. `dbops/` imports `internal/mcpserve` from the main module through a `replace`, which adds no outside code |
| D-db2 Protocol layer | `internal/mcpserve` (the shared action + entity convention, irreversible (c)) | The manager's call. k8s-ops uses the same code, so both servers name tools and answer `can` the same way |
| D-db3 Tools | `query_readonly(name, sql)` and `can(action="query_readonly", name)`. `name` is the Entity argument, with the configured databases as its enum | The plan names it `db.query_readonly(name, sql)`. Claude Code calls it `mcp__db-ops__query_readonly`, and policies name the database as `Db::"<name>"` |
| D-db4 Entity mapping | The policy server runs with `--entities db-ops=Db:name` (written by `policy-install.sh`, default) | A policy can then say `resource == Db::"pharmacy"`. mcpserve accepts only the declared keys, exactly spelled, so db-ops acts on the same key the policy read. `{"NAME":"prod"}` is "no entity" to the policy and an unknown argument to db-ops |
| D-db5 Passwords | One env var `DBOPS_PASSWORDS` = `name=<url-escaped>&name2=…`, from the 0600 key file the wrapper reads | The wrapper passes exactly one key as one env var (E15), and that key must be one printable token. URL-query form carries several passwords in one token, with any characters. `ccsbx-dbops key-set` writes the file, so nobody escapes by hand |
| D-db6 Everything else | `/etc/ccsbx/db-ops.json` (root, 0644, no secrets): host, port, dbname, role, sslmode and caps for each name | It can be reviewed and diffed. Strict: unknown fields, a dbname/host/role outside a plain charset, and `sslmode` prefer/allow (which can fall back to plaintext) all refuse the start |
| D-db7 One connection per call | Each call opens a connection, runs one transaction and closes it. No pool | One wrapped child serves every session. With no pool, nothing one caller sets (`SET`, `set_config`, advisory locks) can reach another caller's call. Calls are few, so the cost doesn't matter |

## 3. One call

1. mcpserve checks the arguments: only `name` and `sql`, both strings, and `name` must be in the enum.
   Anything else is a tool error, and the database is never touched.
2. db-ops looks up `name` in the config and the password set, and takes one of `--max-inflight`
   slots (default 4, across all callers; it gives up after 5 s with `busy`). The SQL may be at most 32 KiB
   and contain no NUL.
3. It connects with these startup parameters: `default_transaction_read_only=on`,
   `statement_timeout`, `lock_timeout=1000`, `idle_in_transaction_session_timeout` and
   `application_name=ccsbx-db-ops`. It replaces the parameters pgconn would take from the environment,
   so `PGOPTIONS` can't add `-c …=off`. All `PG*` variables are also cleared at start.
4. It sends `BEGIN READ ONLY; SET TRANSACTION READ ONLY; SET LOCAL statement_timeout = N; SET LOCAL lock_timeout = 1000`.
5. **The role check**, the transaction's first query: it reads the role from `pg_roles` and the
   privilege functions. The call is refused with `role_not_read_only` if the role is superuser,
   createrole, createdb, replication or bypassrls; is a member, directly or through other roles, of any
   role not in `allow_member_of`; may INSERT/UPDATE/DELETE/TRUNCATE/TRIGGER/REFERENCES any table, or
   INSERT/UPDATE/REFERENCES any column, or UPDATE any sequence; may CREATE in a schema or the database;
   owns anything; or if `transaction_read_only` is not `on`. It is also refused if the server has
   `max_prepared_transactions > 0`, because a `PREPARE TRANSACTION` would outlive the call and hold its
   locks. This query also
   takes the snapshot, after which Postgres refuses `SET TRANSACTION READ WRITE`.
6. It runs the caller's SQL as **one** extended-protocol statement (Parse/Bind/Execute), so Postgres
   refuses `COMMIT; DELETE …` as two commands. Values come back in Postgres's text format.
7. It reads rows until `max_rows` or `max_bytes` would be passed. A row is measured before it is
   copied. pgconn's own limit on one wire message is set to the byte cap plus 64 KiB (at least 1 MiB),
   so a single huge row is refused before it is buffered. Then it stops, drops the connection
   (which rolls back) and returns what it has, with `truncated: "rows"|"bytes"`.
8. It sends `ROLLBACK` and closes the connection. Nothing is ever committed.

The reply is JSON: `{"columns":[…],"rows":[[…]],"row_count":n,"bytes":n,"truncated":"rows","command":"SELECT 3"}`.
An error is a tool error with `{"error":"<code>","sqlstate":"…","message":"…"}`. The codes are `read_only`,
`permission_denied`, `timeout`, `lock_timeout`, `sql_error`, `role_not_read_only`, `connect_failed`,
`unknown_db`, `no_credential`, `busy` and `sql_too_long`. `message` is Postgres's own text about the
agent's own statement. A login failure gets only a fixed text, because Postgres's text can name the role.

**`can(action="query_readonly", name)`** runs steps 3–5 and also lists the tables the role may read
(at most 500). It answers `yes` (as `role@dbname`, with the caps and tables in the reason), `no`
(`role_not_read_only` and the problems), or `unverified` (unreachable, no password, busy). It never
runs the agent's SQL.

**Log** (stderr, which goes to the wrapper's journal): one JSON line per call, with tool, db, outcome,
sqlstate, rows, bytes, truncated, ms and `sql_sha256` (the first 12 hex digits) plus `sql_bytes`.
**Never the SQL or a value.** A test checks this.

## 4. Read-only holds at the database

There is no SQL parser. These layers each hold on their own, and the postgres test checks each one:

| Layer | Set by | Stops |
|---|---|---|
| A SELECT-only role: NOSUPERUSER … NOINHERIT, `GRANT SELECT` only, `CONNECTION LIMIT 4` | Tomas runs `ccsbx-dbops role-sql` (§7) | writes, DDL, `COPY … PROGRAM`, `pg_read_file`, `lo_import`, sequences, hidden tables |
| `ALTER ROLE … SET default_transaction_read_only = on`, `statement_timeout`, `lock_timeout` | the same SQL | a session that somehow skipped db-ops' own settings |
| The role check before every statement (§3 step 5) | db-ops | a role that was misconfigured or later widened (a GRANT INSERT, the app's own user, membership in a writer) |
| `BEGIN READ ONLY` + snapshot | db-ops | writes even by a role that may write (the test turns the role check off to prove it) |
| Extended protocol, one statement | db-ops | `COMMIT; …`, `ROLLBACK; BEGIN READ WRITE; …`, two statements |
| Startup parameters + a fresh connection per call | db-ops | state left by one call reaching the next |
| Caps: rows, bytes, `statement_timeout` | db-ops + the role | a large or slow result |

`tests/dbops-pg-test.sh` (`make test-dbops-pg`) runs `postgres:16` in docker on a random loopback
port. It applies the exact text `role-sql` prints, adds a deliberately wrong role (INSERT granted) and
a hidden table, and then checks:

- 22 write and escape attempts each fail with an SQLSTATE from Postgres. These include INSERT,
  UPDATE, DELETE, TRUNCATE, COMMIT/ROLLBACK escapes, two statements, SET TRANSACTION READ WRITE,
  `set_config('transaction_read_only')`, DO blocks, writable CTEs, temp and real tables, nextval, ALTER
  ROLE, GRANT, COPY TO PROGRAM, pg_read_file, lo_import, VACUUM and the hidden table.
- `default_transaction_read_only` set in one call is `on` again in the next.
- pg_sleep under a 1 s cap times out, and the row and byte caps truncate.
- The writer role and the app's owner role are refused by the role check. The writer's INSERT also
  fails in the transaction alone.
- The table, the catalog and the role's settings are unchanged afterwards.

## 5. Config and the role SQL

```json
{"defaults": {"max_rows": 500, "max_bytes": 262144, "statement_timeout_ms": 5000},
 "connect_timeout_ms": 5000,
 "dbs": {"pharmacy": {"host": "pharmacy-pg.example.ts.net", "dbname": "pharmacy_production",
                      "user": "ccsbx_ro_pharmacy", "sslmode": "disable"}}}
```

Bounds: rows ≤ 10000, bytes ≤ 4 MiB, timeout ≤ 60 s. A per-database value overrides `defaults`.
`sslmode` is `disable`, `require`, `verify-ca` or `verify-full` (with `sslrootcert`). `disable` is
acceptable only over the tailnet, where WireGuard encrypts the traffic.

`ccsbx-dbops role-sql --role ccsbx_ro_pharmacy --dbname pharmacy_production --owner <table owner>` prints:

```sql
BEGIN;
CREATE ROLE ccsbx_ro_pharmacy LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 4;
ALTER ROLE ccsbx_ro_pharmacy SET default_transaction_read_only = on;
ALTER ROLE ccsbx_ro_pharmacy SET statement_timeout = 5000;
ALTER ROLE ccsbx_ro_pharmacy SET lock_timeout = 1000;
ALTER ROLE ccsbx_ro_pharmacy SET idle_in_transaction_session_timeout = 10000;
GRANT CONNECT ON DATABASE pharmacy_production TO ccsbx_ro_pharmacy;
GRANT USAGE ON SCHEMA public TO ccsbx_ro_pharmacy;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO ccsbx_ro_pharmacy;
ALTER DEFAULT PRIVILEGES FOR ROLE <owner> IN SCHEMA public GRANT SELECT ON TABLES TO ccsbx_ro_pharmacy;
COMMIT;
```

`--drop` prints the rollback (`REASSIGN OWNED`, `DROP OWNED`, `DROP ROLE`). The names must be plain
identifiers, because nothing is quoted. To hide data, revoke a table and grant only some columns:
`REVOKE SELECT ON users FROM ccsbx_ro_pharmacy; GRANT SELECT (id, created_at) ON users TO ccsbx_ro_pharmacy;`.

## 6. Candidate databases (from ~/git, read-only, 2026-12-03)

Names are proposals. Each one becomes the tool's enum value and the Cedar id `Db::"<name>"`.

| Proposed name | Database | Where it runs | Reachable from hp today? |
|---|---|---|---|
| `pharmacy` | `pharmacy_production` (pgvector, about 80 GB) | k3s ns `pharmacy`, Deployment `pharmacy-postgres` | _GAP:_ ClusterIP only, as far as the manifests show |
| `chatwoot` | `chatwoot_production` | the same `pharmacy-postgres` | same |
| `hriste` | `hriste_production` (PostGIS, pgvector) | k3s ns `c-hriste-prod`, `postgres-prod` | _GAP:_ same |
| `hriste-staging` | `hriste_staging` | k3s ns `c-hriste`, `postgres-staging` | _GAP:_ same |
| `link-shortener` | `link_shortener` | shared `postgres-db` in ns `default` | probably: it has a Tailscale sidecar (`k3s/apps/postgres/tailscale.yaml`) |
| `vw-charging` | `vw_charging_production` | local PostgreSQL on hp itself | yes on `127.0.0.1`, but it uses peer auth. The role needs a `host … scram-sha-256` line in `pg_hba.conf` |

Not proposed for day one: `medicmee-pac`, `medicmee-doc` and `siposervis` (Dokku on DigitalOcean,
outside the tailnet), `messaging-hub` (prod location unknown), and the SQLite apps (bazarista,
kytara, devops-telegram, sucha-meter, coworking-praha, porter, …). db-ops speaks Postgres only.

Start with **`pharmacy`** and **`link-shortener`**. The Mac helper serves pharmacy most, and
link-shortener is the one already on the tailnet, so it can show the whole path first.

## 7. Owner: tomas steps (prod data; none done)

Do them per database, in this order. Steps 1–3 come before the install sitting's `mcp-install.sh --wrap db-ops`.

1. **Make the database reachable from hp** (k3s side, except vw-charging and link-shortener). Use a
   Tailscale sidecar like `postgres-db`'s, or a NodePort that only hp's tailnet IP may reach. Which
   one is the k3s repo's call. _GAP:_ not designed here.
2. **Create the role.** On the Mac (or wherever a DB-owner session exists):
   `ccsbx-dbops role-sql --role ccsbx_ro_pharmacy --dbname pharmacy_production --owner <owner> > ro.sql`.
   Read it, then run `psql -v ON_ERROR_STOP=1 -d pharmacy_production -f ro.sql` as the owner or a
   superuser, then `\password ccsbx_ro_pharmacy` (psql asks for it, and it lands in no file or history).
   Hide any column the agent should not see (§5). Rollback: `role-sql --drop`.
3. **Put the password in the key file on hp** (after `mcp-install.sh --wrap db-ops` has created the user):
   `sudo ccsbx-dbops key-set --key-file /etc/ccsbx/mcp/db-ops.key --owner-uid $(id -u ccsbx-mcp-db-ops) pharmacy`.
   It reads the password with echo off, and keeps the file 0600, owned by that uid.
4. **Config, binary, registry:** `make dist-dbops`, then
   `sudo install -m 0755 dist/ccsbx-dbops /usr/local/bin/`. Write `/etc/ccsbx/db-ops.json` (root,
   0644, §5). Then run
   `sudo ccsbx mcp add db-ops --key-file /etc/ccsbx/mcp/db-ops.key --key-env DBOPS_PASSWORDS -- /usr/local/bin/ccsbx-dbops serve --config /etc/ccsbx/db-ops.json`,
   `units/mcp-install.sh --wrap db-ops --apply` and `units/policy-install.sh --apply` (the latter
   writes `CCSBX_POLICY_ENTITIES=db-ops=Db:name`).
5. **Check as the server's uid:**
   `sudo -u ccsbx-mcp-db-ops env DBOPS_PASSWORDS="$(sudo cat /etc/ccsbx/mcp/db-ops.key)" ccsbx-dbops check --connect`.
   It must say `can query_readonly: yes` for each database. A `no` lists what is wrong with the role.
6. **Optional hardening:** a drop-in for `ccsbx-mcp-wrap@db-ops` with `IPAddressDeny=any` and
   `IPAddressAllow=<the DB IPs>`, so the db-ops uid can reach nothing else.
7. **A template** (§8) for the profiles that may query, added with a code.

## 8. Sample Cedar

Both files live in `dbops/cedar/`. `tests/dbops-policy-test.sh` runs them through the real endpoint,
the real policy server and the real wrapped db-ops.

**Template `db-readonly`.** Read-only SQL on the one database the task's starter binds, `can` on it,
and at most 200 queries for each session generation:

```cedar
permit (principal, action == Action::"mcp__db-ops__can", resource == ?resource);
permit (principal, action == Action::"mcp__db-ops__query_readonly", resource == ?resource)
when { !(context.tally.calls has "mcp__db-ops__query_readonly") || context.tally.calls["mcp__db-ops__query_readonly"] < 200 };
```

`ccsbx-policy template add db-readonly --profile <p> --file dbops/cedar/db-readonly.template.cedar`,
then for each task `ccsbx-policy bind --sid S --gen N --template db-readonly --resource 'Db::"pharmacy"'`.

**Example: every database but prod.** The `forbid` names the entity, so it holds whatever any permit says:

```cedar
permit (principal, action in [Action::"mcp__db-ops__query_readonly", Action::"mcp__db-ops__can"], resource is Db);
forbid (principal, action, resource == Db::"prod");
```

**Write permits as `resource is Db` (or `== Db::"…"`), never as a bare `resource`.** A call whose
entity the policy can't see has the resource `Tool::"db-ops/query_readonly"`, so it would get past a
forbid on `Db::"prod"`. That happens when the call has `{"NAME":"prod"}` or no `name`, or when the
policy server runs without `--entities db-ops=Db:name`. With `is Db`, no permit matches such a call
and the policy denies it. db-ops would refuse it anyway (unknown or missing argument), but the policy
shouldn't rely on that. The chain test checks both.

## 9. Irreversible, known limitations

**Irreversible:** none beyond accepted (c). The tool name `query_readonly`, the entity argument
`name`, the entity type `Db` and the database names are what policies and templates are written
against. Renaming any of them means rewriting those policies, so pick the names in §6 with care.
Everything else (config format, key format, caps, the module split) changes with a rebuild.

**Known limitations:**

- **What the role can read, the agent can read, and that includes PII.** Results go to the agent
  unredacted (as in the endpoint's limitations). The defence is the grants: column-level GRANTs, a
  role per purpose, a template per database.
- Functions granted to PUBLIC still run, as long as they don't write: `pg_sleep` (bounded by the
  timeout), `pg_advisory_lock` (released when the connection closes), and `pg_cancel_backend` on the
  role's own sessions. If `dblink` or `postgres_fdw` is installed, its functions can reach another
  server with credentials stored in the database. Check `SELECT extname FROM pg_extension` before
  granting.
- The TEMPORARY privilege (PUBLIC by default) is not revoked. The read-only transaction blocks
  `CREATE TEMP` anyway.
- A query that hits a cap has still made the server do the work up to `statement_timeout`.
- Only Postgres. SQLite apps are out of scope. Only Postgres 16 is tested. On 14 and older, PUBLIC
  holds CREATE on schema `public`, so the role check refuses every query (`create_in_schema:public`)
  until someone runs `REVOKE CREATE ON SCHEMA public FROM PUBLIC`. That also affects the apps. It
  fails closed.
- The log's `sql_sha256` is 48 bits of an unsalted hash. Anyone who reads the journal can confirm a
  guessed short query (for example, one with a single email literal). The journal is root/adm.
- `os.Unsetenv` doesn't remove the password from `/proc/<pid>/environ`. Only the same uid and root
  can read that.
- Until Gate M, `tomas` can read `/etc/ccsbx/mcp/db-ops.key` with sudo, as with every key on hp.
- db-ops has no JSON parser of its own. Duplicate keys and case variants are refused twice: by the
  endpoint (E2) and by mcpserve's strict parser (`internal/jsonstrict`). The unit tests check the
  second without the endpoint.
