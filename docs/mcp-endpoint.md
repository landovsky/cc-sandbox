---
class: living
type: reference
title: "The MCP endpoint (`ccsbx mcp`): contract, checker, decisions (cc-sandbox:#4x62)"
covers:
  - internal/mcp/registry.go
  - internal/mcp/jsonrpc.go
  - internal/mcp/decide.go
  - internal/mcp/endpoint.go
  - internal/mcp/peer.go
  - internal/mcp/main.go
  - internal/mcpserve/mcpserve.go
  - internal/jsonstrict/jsonstrict.go
  - internal/mcp/wrap.go
  - internal/mcp/session.go
  - internal/profile/profile.go
  - internal/settings/settings.go
  - internal/fwd/routes.go
  - internal/rootcmd/verbs.go
  - internal/mcp/peercred_linux.go
  - units/systemd/ccsbx-mcp-wrap@.service
  - units/mcp-install.sh
  - units/systemd/ccsbx-mcp.service
  - internal/mcp/oauth.go
  - internal/mcp/oauthlogin.go
  - internal/mcp/grants.go
last_verified: 2026-12-03
description: "What `ccsbx mcp` does today (built, not installed): the /mcp/<name> proxy, the policy check on every tools/call, the log, the decide API agreed with the policy server, and the build decisions with their reasons."
---

[Index](README.md) · plan: [mcp-layer-path.md](mcp-layer-path.md)

# The MCP endpoint (`ccsbx mcp`)

What this is: how the MCP endpoint works and what it promises, true of the code on main. Why it
exists: the plan ([mcp-layer-path.md](mcp-layer-path.md)) says what to build; this doc says what
was built, the decisions made while building it, and why.

## Status

| Step (plan §3) | State |
|---|---|
| 1. Endpoint core, checker, `ls`/`add`, unit + installer | **built, not installed** (installer is a dry run by default; nothing on hp changed) |
| 2. Wrapped stdio servers (`ccsbx mcp wrap`, `ccsbx-mcp-wrap@.service`, `mcp-install.sh --wrap`) | **built, not installed** |
| 5. Key injection, shape A (`--key-file --header --key-prefix`) | **built, not installed** |
| 6. OAuth custody, shape C (`add --oauth`, `login`, `logout`, the token store, refresh) | **built, not installed**; the real logins are Tomas's steps (below) |
| 9. Unfenced grants (`ccsbx mcp grants`, `--plan`, `--emit-jq`) | **built, not applied**: it writes nothing; the move is Tomas's steps (below) |
| 7. Fenced path: profile `mcp`, settings compile, fwd rule `mcp`, `ccsbx-root` checks, `--listen` with the session pass, `mcp-install.sh --fenced` | **built, not installed** |
| 8. Rule twins `mcp-*` in `tests/rules.toml` (unit backend) | **built**; a live fence run needs the install |

## What one request does

The full order is in the header of `internal/mcp/endpoint.go`. In short:

1. Only `/mcp/<name>` with POST, GET or DELETE, and no query. `GET /health` answers `ok`. A request
   that carries an `Origin` header, or whose `Host` isn't loopback, is refused (E11). A POST must say
   `Content-Type: application/json`, with no parameter other than `charset=utf-8`. Anything else
   gets 415 (E10).
2. **Who.** On the local listener (`--listen-local`, a loopback IP literal), every caller is the
   principal `hp-host` (D4). Its uid is read from `/proc/net/tcp` and logged; `--local-uids`
   narrows who may call.
3. **Which server.** `<registry>/<name>.json`, re-read on every request. Group- or other-writable
   files, unknown fields and plain `http://` to anything but a loopback IP are refused.
4. **What.** A POST body must be one JSON-RPC object (E2). Only `tools/call`, `initialize`, `ping`,
   the `*/list` methods, `logging/setLevel`, notifications and responses go on. Anything else
   (`resources/read`, `prompts/get`, `completion/complete`) is refused, because those can read or
   act and the policy covers tools only (E3).
5. **May it.** Each `tools/call` goes to the Decider. Anything but an explicit `allow` becomes a
   JSON-RPC error `-32001 "denied by policy: <reason>"`, and nothing goes upstream. The `decision`
   log line must be written first, or the call is refused with 503 (inv 17).
6. **Forward.** The body goes upstream byte for byte. Only `Content-Type`, `Accept`,
   `Mcp-Session-Id`, `Mcp-Protocol-Version` and `Last-Event-ID` go with it. An upstream
   401/403/407 becomes 502, with no `WWW-Authenticate` header (E4). An OAuth server gets its
   token here, after the decision. A 401 from it is refreshed and retried once (step 6).
7. **Reply and log.** The reply streams back (JSON or SSE, flushed per read). The endpoint reads
   the matching response's outcome as it passes, then writes the `done` line and sends the
   policy server a `report` with the reply size.

**Log lines** (JSON, stderr plus `--log`): `decision` (allowed/denied, why, decider, policy_id),
`done` (result `ok` / `tool-error` / `rpc-error` / `unknown` / `cut` / `upstream-*`, bytes_out,
bytes_in, status, ms) and `refused` (route, auth, server, parse, method). Every line carries
request_id, principal, uid (or sid/gen/profile, from step 7), server and tool. **Argument and
result values are never logged.** A test checks this.

## Wrapped stdio servers (step 2)

A registry entry with `run` (argv, `argv[0]` an absolute path) instead of `url` is a stdio
server. It can also have `key_file` and `key_env`. Everything about it is in the header of
`internal/mcp/wrap.go`; in short:

- `ccsbx mcp wrap NAME` runs under the server's own uid `ccsbx-mcp-NAME`, through
  `ccsbx-mcp-wrap@NAME.service`. It reads the key file once (0600, owned by that uid; the
  checks are `model.ReadCredential`'s) and starts the child. The child gets only `PATH`, `HOME`
  (the unit's state dir), `LANG` and `$KEY_ENV`. The key never passes the endpoint or the agent.
- It serves the child on `/run/ccsbx-mcp-wrap-NAME/mcp.sock`. Each connection's uid is checked
  with SO_PEERCRED against `--allow-uid` (the endpoint's), and any other uid is closed before
  HTTP is read. The endpoint reaches a `run` entry only there (`--wrap-run-dir`).
- One child serves every caller. Ids are renumbered so two callers' `"id":1` never meet. The
  first `initialize` is passed on, followed by the bridge's own `notifications/initialized`. Its
  result is kept for later callers, and the handshake is replayed to every restarted child, so
  callers that already initialized go on working. **Every caller notification is dropped.**
  One reason: `notifications/cancelled` names a request id in the child's numbering, so it would
  let one caller cancel another's call. Requests from the child (sampling, roots, elicitation)
  are refused at once, and its notifications are dropped. A dead child fails its pending calls
  and is restarted (1 s, doubling to 30 s). `GET` is 405: there is no server-initiated stream.
- Only one goroutine writes the child's stdin, and no lock is held across I/O. A child busy
  writing a large reply can't stall the bridge.

## The fenced path (step 7)

```
Claude Code (fence) ── managed mcpServers.<name> = http://fwd:8080/mcp/<name>
  └► fwd: door "mcp", rule POST|GET|DELETE /<one segment>, adds pass + proof (aud ccsbx-mcp)
      └► ccsbx mcp serve --listen <doors gateway>:8083: sees /<name>
          pass + proof (internal/token) → principal {session, sid, gen, profile}
          profile (built into the binary) must list <name> in "mcp", else 403
          → decider → upstream, and the open request is cut once the generation is revoked
```

- **Profile.** `"mcp": ["ccf", "k8s-ops"]` holds server names (`ccf` is allowed and means the
  in-image server, which is always there). Grants are Tomas's decision. Built in: `dev-mcp`
  (k8s-ops) and `dev-mcp-db` (k8s-ops, db-ops); `dev-default` grants nothing (#566a).
- **Settings compile.** Each granted server becomes `{"type":"http","url":"<mcp route>/<name>"}`
  in managed-mcp.json, with no header and no credential, and is added to `allowedMcpServers`.
  A grant with no mcp route is a compile error.
- **ccsbx-root.** The mcp route is the model route's origin plus `/mcp` when `docker_doors` has
  an `mcp=` door. That door also requires `ccsbx-mcp` in `docker_audiences`, or the config is
  refused. At start, every granted server must be in `mcp_registry` (default
  `/etc/ccsbx/mcp`), or the start is refused.
- **fwd.** A default rule for door `mcp` allows exactly one path segment. The deny segments
  (`decide`, `admin`, `keys`, …) can never be routed, and fwd's built-in rules apply only to
  doors the session has.
- **Endpoint.** `--listen` (an IP literal, not a wildcard), `--keyring` or `--machines-dir`,
  `--aud ccsbx-mcp`, `--state`, `--owner-listen` for hostd's revoke, and `--recheck` (5 s).
  A pass for another audience, a bad proof, or a revoked, superseded or expired generation gets
  401. A refused session never reaches the decider or a server. The generation is checked once
  more after the decision and before anything leaves, so a revoke that lands while the decider
  thinks still stops the call. An open stream is cut within `--recheck` (5 s).
- **ccsbx-root's registry read.** ccsbx-root reads the registry as root, so it trusts it only if
  the directory is root-owned and not writable by group or other. Entries are opened with
  `O_NOFOLLOW|O_NONBLOCK`, so a planted FIFO can't hang a start. Its error never quotes an entry.

**What the install needs** (the sitting's business, not done here): a fwd image rebuilt from
this code (the pinned `docker_fwd_image` carries the old rule list; an old image refuses every
`/mcp/` request, so it fails closed), `mcp-install.sh --fenced`, then `docker_doors += mcp=http://<gw>:8083` and
`docker_audiences += ccsbx-mcp` in ccsbx-root.toml, the signer's `--audiences += ccsbx-mcp`,
and hostd's `revoke_doors += http://127.0.0.1:8093`.

## Rule twins (step 8)

| Rule | Allow twin | Block twin |
|---|---|---|
| `mcp-tool-listed` | a granted server's tools are listed through the real fwd; no pass or proof reaches the server; the managed entry carries no header or credential | a non-granted server, an upstream auth challenge |
| `mcp-call-logged` | the call is decided under the pass's sid/gen/profile (the body's claims are ignored) and logged without values | no log line → no call; denied, parser-differential and charset tricks never reach the server |
| `mcp-server-outside-profile` | as above | a registered but non-granted server, a profile with no grants, no pass, a model-audience pass; ccsbx-root refuses an unregistered grant |
| `mcp-revoked-session-cut` | a live generation's call runs | a revoke cuts an open SSE stream (`cut-revoked` line), a call revoked while its decision is pending never runs, and the next request is 401 |

## Vendor keys, shape A (step 5)

A `url` entry with `key_file` and `header` (and an optional `key_prefix`, such as `"Bearer "`)
gets its key on every request. The endpoint re-reads the key file each time, so a new key
takes effect at once. The file must be a regular file, 0600, and owned by the endpoint's uid
(`ccsbx-mcp`); otherwise the request gets 503 before the decider is asked or anything goes
upstream. The key goes out only as `<header>: <key_prefix><key>` on the upstream request.
The agent's own value for that header is never forwarded, because only the allowlisted
headers pass. The key never appears in the log, and reply headers are allowlisted, so an
upstream echoing it in a header doesn't reach the agent. `header` can't be `Host`, `Accept*`,
`Content-*`, `Mcp-*`, `Proxy-*`, `X-Ccsbx-*`, `Sec-*`, `If-*`, `Cookie`, `Origin`, `Range`,
`Expect` or a hop-by-hop header. **A keyed server is `https` only** (E19).

## OAuth custody, shape C (step 6)

This is for vendor-hosted MCP servers that use OAuth (Magnific, gtm, whimsical). A human logs in
once with `ccsbx mcp login NAME`. From then on the endpoint holds the tokens, sends the access
token upstream and refreshes it. The agent never takes part: it never holds a token and never sees
a 401 or a `WWW-Authenticate` challenge, which would start an OAuth flow inside the fence. Code:
`internal/mcp/oauth.go` (store, refresh) and `internal/mcp/oauthlogin.go` (login, logout).

- **Registry.** `ccsbx mcp add NAME --url https://… --oauth` writes `"oauth": true`. The URL
  must be https, and the entry holds no key: `key_file`, `header` and `run` are refused with it.
- **Login** (`sudo -u ccsbx-mcp ccsbx mcp login NAME`) follows the MCP authorization spec:
  1. Discovery. An unauthenticated `initialize` gets a 401 that names the protected resource
     metadata (RFC 9728). If it doesn't, the command tries the well-known URL, and then the
     server's origin as its own authorization server (MCP 2025-03-26). Next comes the
     authorization server's metadata (RFC 8414, then OpenID).
  2. The client: dynamic client registration (RFC 7591) as a public client (`none`), or
     `--client-id` and `--client-secret-file` from the vendor's console.
  3. An authorization code with PKCE S256, a random state, `resource` (RFC 8707) and the scope
     from the challenge or the metadata.
  4. The command prints the URL. It takes the redirect from its own listener or from a pasted
     address, whichever comes first (O1). Then it exchanges the code and writes the store.
- **Endpoint.** For an oauth server, the endpoint takes the access token from the store after
  the decision, and sends `Authorization: Bearer …`. The generation is checked again after the
  token is fetched (a refresh can take seconds) and before a retry, so a revoke during a refresh
  still stops the call. The agent's own
  `Authorization` header is dropped by the header allowlist, as before. Refresh rules are in O3.
- **When there is no usable login**, the agent never gets a 401. This covers no login, an
  unreadable store, an expired token with no refresh token, a refused refresh, a fresh token the
  vendor still refuses, and a login made for another URL. A `tools/call` gets a tool result with
  `isError: true`. Any other request with an id gets the JSON-RPC error `-32002`. A GET or a
  notification gets 503. The text is the same each time: *"MCP server NAME needs a login (CODE).
  The fix is a human step: run `sudo -u ccsbx-mcp ccsbx mcp login NAME` on hp (Owner: tomas).
  Tell the user; do not try to log in yourself."* The `done` line says `needs-login` when a new
  login fixes it, or `oauth-failed` for a transient failure (such as an unreachable token
  endpoint), where trying again is the fix.
- **Logout** (`sudo -u ccsbx-mcp ccsbx mcp logout NAME [--no-revoke]`) revokes the refresh and
  access tokens at the vendor's revocation endpoint (RFC 7009), if it has one, and then deletes
  the store. The store is deleted even if the vendor can't be reached. The command prints each
  revocation's outcome.

**Tomas's steps** (Owner: tomas). These come after the install sitting has put
`ccsbx-mcp.service` on hp, not before. None of them has been run on hp.

```
# 1. the three OAuth servers' URLs as Claude Code has them today (names and URLs only)
jq -r '.projects[] | .mcpServers // {} | to_entries[] | select(.key=="magnific" or .key=="gtm" or .key=="whimsical") | "\(.key) \(.value.url)"' ~/.claude.json | sort -u
# 2. register each one (the registry belongs to root)
sudo ccsbx mcp add magnific --url <URL from 1> --oauth
sudo ccsbx mcp add gtm --url <URL from 1> --oauth
sudo ccsbx mcp add whimsical --url <URL from 1> --oauth
# 3. log in to each, one at a time: open the printed URL on the laptop and log in. The browser
#    lands on http://localhost:8096/callback?code=…, a page that won't load. Copy that address
#    and paste it into the terminal.
sudo -u ccsbx-mcp ccsbx mcp login magnific
sudo -u ccsbx-mcp ccsbx mcp login gtm
sudo -u ccsbx-mcp ccsbx mcp login whimsical
# 4. check: a tools/list through the endpoint, then the log
curl -s -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' http://127.0.0.1:8094/mcp/magnific | head -c 300; echo
sudo journalctl -u ccsbx-mcp --since -10min | grep -E 'oauth|needs-login'
```

If a vendor has no dynamic registration, `login` says so. In that case, register a client in the
vendor's console with the redirect URI `http://localhost:8096/callback`, then add `--client-id ID`
to the login. If the client has a secret, also add `--client-secret-file F`, a 0600 file owned by
`ccsbx-mcp`. Step 9 of the plan comes after this: it moves the unfenced agents onto the endpoint
and deletes Claude Code's own OAuth tokens ([Unfenced grants](#unfenced-grants-step-9)).

### Decisions (O = OAuth)

| # | Decision | Why |
|---|---|---|
| O1 | **The redirect target is loopback (`http://localhost:8096/callback`) plus a pasted address**, not a tailnet https URL through `tailscale serve`. The command also listens on 127.0.0.1:8096, so with `ssh -L 8096:127.0.0.1:8096` the login completes without a paste | There is no inbound route and no change to hp. `tailscale serve` is a host-wide change, and it would open an https callback to every tailnet peer. The vendor never learns hp's tailnet name. Vendors accept RFC 8252 loopback redirects from native clients (Claude Code registers `localhost` itself), so the redirect is unlikely to be refused. PKCE makes the code useless to anyone but this command, so whoever else binds 8096 or sees the pasted address gains nothing. The cost is one copy and paste per login |
| O2 | **One JSON file per server**: `/var/lib/ccsbx-mcp/oauth/NAME.json` in the unit's `StateDirectory` (0700). The file is 0600 and owned by `ccsbx-mcp`. It holds `v`, the registry URL the login was made for, the audience, the issuer, the endpoints, the client id, secret and auth method, the tokens, `expires_at` and timestamps. Writes are atomic (temp file, fsync, rename, fsync of the directory). A file with unknown fields, the wrong owner or mode, a symlink or a non-https URL is refused | It has the same shape and checks as the registry and key files. A crash can't leave half a file, which matters because losing a rotated refresh token means a new login. **The login is bound to the registry URL**: if the entry is pointed elsewhere, the token is not sent there (`login_for_other_url`) |
| O3 | **Refresh on demand.** The endpoint refreshes when a request arrives and the access token has under 60 s left (`--oauth-refresh-before`), or once when the vendor answers 401, followed by one retry. There is no background timer. A per-server mutex, an flock on `NAME.lock` and a re-read under the lock make each refresh single-flight across requests and across processes (login, logout). A refresh runs on its own context (`--oauth-timeout`, 15 s), so a caller that leaves doesn't drop the vendor's answer | With rotating refresh tokens, a second concurrent refresh presents a used token. Vendors treat that as theft and revoke the whole login, and the fake vendor in the tests does the same. A 401 means the vendor didn't run the call, so one retry is safe. A timer would refresh tokens nobody uses and add a goroutine per server for no gain |
| O4 | **Revocation is `ccsbx mcp logout NAME`.** It revokes the refresh token and then the access token (RFC 7009), then deletes the store, even if the vendor is unreachable. `--no-revoke` only deletes the store. Removing or repointing the registry entry also stops the token's use at once | Deleting the store is what stops the endpoint, so it must always work. The vendor-side revocation is best effort and reported, because not every vendor has a revocation endpoint |
| O5 | **What is logged**: the `done` line's result (`needs-login` or `oauth-failed`) with a fixed reason code, plus stderr lines for each refresh ("token refreshed (expires_in N, refresh token rotated: true/false)") and each refresh failure. **Never logged**: a token, a code, the verifier, a client secret, or the vendor's `error_description`. Only the vendor's `error` word is kept, and only if it matches `[a-z_]` | The tests give the vendor a token marked `SECRET` and an error description marked `LEAK`. They fail if either reaches the reply, its headers, the log or stderr. Login prints the authorization URL (the state and challenge, which are not secrets) and the outcome |
| O6 | **The agent's answer is a tool error that names the human fix**, never a 401 or a challenge. The decision still comes first: a denied call neither refreshes nor reaches the vendor | The agent can tell the user about a tool error. A 401 makes Claude Code start OAuth itself, inside the fence. The policy path is unchanged (docs/policy-server.md): OAuth only authenticates the forwarded call |
| O7 | **`login` runs as the endpoint's user** (`sudo -u ccsbx-mcp`) and writes the store itself. There is no IPC to the running endpoint, which reads the store on the next request | The store lives in `ccsbx-mcp`'s 0700 directory, and the endpoint has no way to accept files from another uid. The store is re-read per request (as keys are, E17), so a new login works with no restart |
| O8 | **Strict discovery.** Every URL must be https. The resource metadata's `resource` must be on the server's origin. The issuer must equal the URL it was found under (RFC 8414 §3.3). The redirect's `iss` is checked (RFC 9207), and is required if the server advertises it. Login is refused if the server lists PKCE methods without S256. Redirects are followed only for GET to https; a POST (registration, token, revoke) never follows one | A redirect on a POST would send the code, secret or refresh token wherever the vendor points. The checks stop a malicious resource from naming another resource's authorization server, and stop a mixed-up redirect |
| O9 | Port 8096 for the login callback (flag `--redirect-uri`) | It sits next to the endpoint's 8094 and is free on hp |

### Known limitations (step 6)

- **One vendor identity for every caller.** All principals (`hp-host` and every fenced session
  granted the server) act as Tomas's single vendor login. The policy server's decision is the
  only per-session control.
- A vendor whose refresh tokens expire when idle, or after a fixed lifetime, needs a new login
  at that point. There is no proactive refresh.
- If a refresh succeeds but the store can't be written (disk full), the endpoint keeps the
  refreshed login in memory, uses it, and retries the write on every request (review of step 6).
  This is logged loudly ("REFRESHED BUT NOT SAVED"). A restart before the write succeeds loses
  the rotated refresh token, and then a new login is needed.
- A refresh answer that is malformed (for example, no `token_type`) is discarded whole, even if
  it carried a rotated refresh token.
- A 401 in the middle of an open SSE stream is not retried. Step-up auth (a 403
  `insufficient_scope`) is not supported: it becomes a 502 `upstream-auth`.
- Each login registers a new client at the vendor (dynamic registration). Old clients are not
  deleted, because RFC 7592 isn't implemented. Revoke them in the vendor's console if that
  matters.
- There is no `ls` view of login state. The log is the view (`grep oauth`).
- The real vendors are untested: Magnific's, gtm's and whimsical's discovery, registration and
  redirect acceptance are tested only against the fake vendor. Tomas's first login is the test.
- Root on hp can read the tokens, as with every key file.

## Unfenced grants (step 9)

`ccsbx mcp grants` is how the unfenced agents on hp get their MCP servers from one place. The name
follows the plan's "unfenced grants": it renders what hp's Claude Code is *granted*, and `--plan`
says what that replaces. It is a subcommand of `mcp` because it reads the endpoint's registry and
uses the same flags and defaults (`--registry`, the loopback endpoint `127.0.0.1:8094`).

- `ccsbx mcp grants` prints the fragment: `mcpServers` (each registered server as
  `{"type":"http","url":"http://127.0.0.1:8094/mcp/NAME"}`) and `allowedMcpServers`. The shapes
  come from `internal/settings` (`HTTPServer`, `AllowedServer`), the same functions the fence's
  compile uses. A server's name is unchanged, so agents' `mcp__NAME__*` permission rules keep
  working. A registry file that doesn't load is named on stderr and left out (exit 1).
- `ccsbx mcp grants --plan` reads `~/.claude.json` and Claude Code's credentials file
  (`~/.claude/.credentials.json`) **read-only** and prints, per project: `REPLACED` (same name
  **and** the same URL as the registry: host, path and query, ignoring only case, a default port
  and a trailing slash; plain `http` transport; and, for an OAuth server, an entry with no headers
  or env of its own), `STAYS` with the reason (no endpoint equivalent; same name but another URL or
  query; an `sse` entry; an entry with its own account; a hand-run stdio entry named like an endpoint
  server). A URL is shown as its origin only, because vendors put keys in paths, and what would be deleted with a replaced entry:
  header names, env names, a query string or userinfo in the URL, and the OAuth logins Claude Code
  stored (`mcpOAuth`, keys `NAME|hash`). Values are never printed: the tests plant a canary in
  every header, env, query and token and fail if it appears.
- `--emit-jq claude` and `--emit-jq credentials` print a jq program that deletes exactly those
  entries and logins, nothing else. A login whose name a staying entry shares is kept, because the
  stay would lose it.
- **`allowedMcpServers` is an allowlist.** Once it exists, Claude Code loads nothing that is not
  on it, including the servers that stay in `~/.claude.json` and plugin servers. The plan ends
  with the staying names; pass them as `--also-allow` (and any plugin server you use).

**Tomas's steps** (Owner: tomas). After the install sitting's appendix A1–A4 (the endpoint and an
approved `hp-host` policy: until then every call is denied, and this move would break the agents)
and after the step 6 logins above. Nothing here has been run. Every command that changes
something is preceded by a backup, and the deletes come last, after a new session has used the
endpoint.

```
# 0. run all of this from a plain terminal (ssh), with NO unfenced Claude Code running on hp, this agent's
#    session included: a running one rewrites ~/.claude.json and the credentials file (token refresh) and
#    would put deleted entries back or overwrite the edit. Needs jq 1.7+ (jq --version).
# 1. BACKUP first. Keep it until a week of normal use has passed; it holds secrets, so 0700/0600.
B=~/mcp-grants-backup-$(date +%F-%H%M); mkdir -m 700 "$B"
cp -p ~/.claude.json ~/.claude/.credentials.json "$B"/
M=/etc/claude-code     # hp's managed files: managed-settings.json and managed-mcp.json
for f in managed-settings.json managed-mcp.json; do
  if sudo test -e "$M/$f"; then sudo cp -p "$M/$f" "$B/$f.orig" || echo "STOP: cannot back up $f"; else echo "$f does not exist (fine)"; fi
done
sudo chown -R "$USER" "$B"; chmod -R go-rwx "$B"; ls -la "$B"
cmp ~/.claude.json "$B"/.claude.json && cmp ~/.claude/.credentials.json "$B"/.credentials.json && echo backup-ok   # STOP if not backup-ok
# 2. read the plan. Everything under STAYS keeps working as it does now.
ccsbx mcp grants --plan
# 3. render the fragment; name the staying servers from the end of the plan in --also-allow
ccsbx mcp grants --also-allow graphiti,dub-local > "$B"/fragment.json; cat "$B"/fragment.json
jq -e '.mcpServers and .allowedMcpServers' "$B"/fragment.json >/dev/null && echo fragment-ok   # STOP if not fragment-ok
# 4. merge it into hp's managed files (the fence's split: servers in the MCP file, allowlist in settings).
#    Existing keys are kept; the allowlist is the union. A file that exists but cannot be read stops here.
for f in managed-settings.json managed-mcp.json; do
  if sudo test -e "$M/$f"; then sudo cat "$M/$f" > "$B/cur-$f" || echo "STOP: cannot read $f"; else echo '{}' > "$B/cur-$f"; fi
done
jq --slurpfile f "$B"/fragment.json '.mcpServers = ((.mcpServers // {}) + $f[0].mcpServers)' \
  "$B"/cur-managed-mcp.json > "$B"/new-managed-mcp.json
jq --slurpfile f "$B"/fragment.json '.allowedMcpServers = (((.allowedMcpServers // []) + $f[0].allowedMcpServers) | unique)' \
  "$B"/cur-managed-settings.json > "$B"/new-managed-settings.json
jq -e 'type == "object"' "$B"/new-managed-mcp.json "$B"/new-managed-settings.json >/dev/null && echo json-ok   # STOP if not json-ok
diff "$B"/cur-managed-mcp.json "$B"/new-managed-mcp.json; diff "$B"/cur-managed-settings.json "$B"/new-managed-settings.json   # read both diffs
jq -e 'type == "object"' "$B"/new-managed-mcp.json "$B"/new-managed-settings.json >/dev/null \
  && sudo install -m 644 -o root -g root "$B"/new-managed-mcp.json "$M"/managed-mcp.json \
  && sudo install -m 644 -o root -g root "$B"/new-managed-settings.json "$M"/managed-settings.json && echo managed-done
# 5. CHECK in a NEW unfenced session, before deleting anything: `claude mcp list` shows each NAME at
#    http://127.0.0.1:8094/mcp/NAME, and one tool call of each server you use works. The endpoint says so:
sudo journalctl -u ccsbx-mcp --since -10min | grep '"event":"done"' | grep hp-host
#    The per-project entries still exist, so a failure here loses nothing: restore with U below.
# 6. only now delete what the plan says it would. Close the check session first (step 0 applies again).
#    Read the plan once more: the programs are made from the registry as it is now, so if it changed
#    since step 3, redo step 3-4 first.
ccsbx mcp grants --plan
ccsbx mcp grants --emit-jq claude      > "$B"/del-claude.jq
ccsbx mcp grants --emit-jq credentials > "$B"/del-cred.jq
N0=$(jq '[.projects[].mcpServers // {} | length] | add' ~/.claude.json)   # servers before
jq -f "$B"/del-claude.jq ~/.claude.json > "$B"/new-claude.json \
  && jq -e '.projects' "$B"/new-claude.json >/dev/null \
  && echo "servers before $N0, after $(jq '[.projects[].mcpServers // {} | length] | add' "$B"/new-claude.json)  (the difference must equal the REPLACED lines)"
#    only if that difference is right:
install -m 600 "$B"/new-claude.json ~/.claude.json && echo claude-json-done
jq -f "$B"/del-cred.jq ~/.claude/.credentials.json > "$B"/new-cred.json \
  && jq -e 'type == "object"' "$B"/new-cred.json >/dev/null \
  && install -m 600 "$B"/new-cred.json ~/.claude/.credentials.json && echo credentials-done
# 7. verify: the plan now has no REPLACED line, and a new session still lists and calls the servers.
ccsbx mcp grants --plan | grep -c REPLACED      # → 0
```

**Undo (U):** `cp -p "$B"/.claude.json ~/.claude.json; cp -p "$B"/.credentials.json ~/.claude/.credentials.json`, and put the
two managed files back from `"$B"/managed-*.json.orig` with `sudo install -m 644 -o root -g root`, or, if there was no
original, `sudo rm` the file you created. The old per-project logins are then back as they were.

Notes: (1) the backup is the only copy of the deleted OAuth tokens; delete it after a week. If you
want the old Claude Code logins dead at the vendors too, revoke them in each vendor's console (the endpoint's
own login is a separate client). (2) If the plan says "none for a replaced server" for OAuth but
`claude mcp list` showed those servers as authenticated, the key format has changed: look at the key
names with `jq '.mcpOAuth | keys' ~/.claude/.credentials.json` (names only) before deleting by hand.
(3) **Unverified here:** whether Claude Code treats a present `managed-mcp.json` as exclusive control of MCP
(so that staying servers such as graphiti stop loading even when allowlisted). The check in step 5
(`claude mcp list`) shows it. If they vanish, add the staying servers to the same file, or put the
endpoint servers in settings only. (4) `.mcp.json` files in projects and plugin servers are not in
`~/.claude.json` and are not touched by the plan.

### Decisions (G = grants)

| # | Decision | Why |
|---|---|---|
| G1 | **Replace only on same name and same URL.** The same name at another URL, a stdio entry, and anything the registry doesn't have stay | Deleting a working config because its name collides is lost data. The cost is a manual step for the odd entry, and the plan says why it stays |
| G2 | **The tool writes nothing and prints no value.** It emits the fragment and a jq program; Tomas runs the deletes after a backup and after a new session has used the endpoint | The system managed files and `~/.claude.json` are Tomas's. A running Claude Code rewrites `~/.claude.json`, so a tool that wrote it would race the sessions. The jq program is exact (JSON-quoted names), so no pattern can delete a neighbour |
| G3 | **The allowlist includes the staying servers on request (`--also-allow`), never by guess** | A server we cannot see (plugin, `.mcp.json`) is unknown to the plan, and a wrong guess silently blocks or allows it |
| G4 | **A shared name keeps the OAuth login.** If any staying entry has the replaced entry's name, the login is listed as `kept` | Claude Code keys logins by name, so the stay would lose its token |

### Known limitations (step 9)

- Not applied on hp. The credentials file's key format (`NAME|hash`) and the managed-file split are
  from Claude Code's behaviour as known when this was written, and are checked by the plan (step 2)
  and the session check (step 5), not assumed.
- `.mcp.json`, plugin servers and local-scope servers added after the plan are not seen.
- Unfenced callers are one principal, `hp-host` (D4): after the move, every unfenced project reaches
  every registered server the policy allows. Per-project grants are gone; the policy is the control.

## The decide API (agreed with the policy server, #2g3s, 2026-12-03)

These are JSON calls over the policy server's unix socket (`--policy-socket`, on hp
`/run/ccsbx-policy/policy.sock`). The caller is identified by SO_PEERCRED: only the
`ccsbx-mcp` uid may call. The policy server's own doc (`docs/policy-server.md`, theirs) is the
frozen copy.

```
POST /v1/decide
{"v":1,
 "principal":{"kind":"session"|"hp-host","sid":"…","gen":3,"profile":"…","uid":-1},
 "action":"mcp__<server>__<tool>",
 "resource":{"server":"<server>","tool":"<tool>"},
 "arguments":{…params.arguments verbatim…},
 "context":{"bytes_out":<request body bytes>},
 "request_id":"<ulid>"}
→ 200 {"decision":"allow"|"deny","reason":"<code>","policy_id":"…"}

POST /v1/report   (after the reply, fire and forget, 1 s)
{"v":1,"request_id":"…","principal":{…same…},"bytes_in":<reply bytes>}
```

- **The principal comes from the verified session pass (step 7) or the socket, never from the
  request body.**
- **Tallies and quotas live in the policy server.** It charges a call only when it allows it, so
  check and charge are one step. The endpoint sends only the facts it measures.
- **Fail closed.** Anything other than HTTP 200 with `decision` exactly `allow` or `deny` is a
  deny with `policy_unavailable`: a refused connection, a timeout (`--policy-timeout`, 2 s), a bad
  body or an unknown word. A reason that is not a short `[a-z0-9_]` code is replaced with
  `not_permitted`, so no free text from the policy server reaches the agent or the log.
- **Deciders.** With no `--policy-socket`, the decider is `deny-all` (reason `no_policy_server`).
  `--dev-allow-all` is a flag only: there is no env var for it, it can't be combined with
  `--policy-socket`, and every log line then names it. Tests show that it is off by default and
  that the environment can't turn it on. The installer never writes it.

## Decisions made while building (E = endpoint)

| # | Decision | Why |
|---|---|---|
| E1 | The checker sits in the endpoint from step 1, with deny-all as the default | The brief: no tools/call is forwarded without an explicit allow, even before the policy server exists. Unfenced use before then needs `--dev-allow-all`, chosen on purpose |
| E2 | **Strict body parsing.** No batches. Duplicate keys are refused at any depth. Keys are compared by Unicode case-fold, and at the levels the checker reads, a key that folds to a known field must be spelled exactly like it | The check is only as good as the agreement between the checker's parser and the server's. Go's `encoding/json` matches fields case-insensitively, with Unicode folding (`ſ`→`s`, Kelvin sign→`k`), and keeps the last duplicate. So `{"Method":"tools/call"}` would be "no method" to an exact-key checker but a call to a Go server. Each case is a test |
| E3 | Method allowlist: non-tool methods that can act are refused, not passed | Fail closed. The policy contract covers tools only, and `resources/read` could read anything the server can |
| E4 | An upstream 401/403/407 becomes 502, with no challenge header | A `WWW-Authenticate` reaching Claude Code starts an OAuth flow inside the fence. OAuth custody is step 6's job (O3, O6: an oauth server's 401 is refreshed and retried once, then it becomes a tool error) |
| E5 | Two log lines per call (`decision` before, `done` after), not one | Inv 17: no action without a trace. The `decision` line is written before anything goes upstream, and the `done` line carries the result and bytes |
| E6 | The unfenced caller's uid is read from `/proc/net/tcp`, not trusted from a header | It is the only source of identity on loopback that the caller does not write. If it can't be read, the uid is `-1`. With `--local-uids` set, an unknown uid is refused |
| E7 | The registry is one file per server, re-read per request, and refuses unknown fields | `add` works at once with no reload. A file that uses a later step's field (a key, `--run`) fails closed on a build that lacks it, instead of being served without it |
| E8 | Reserved server names: `ccf` and the forwarder's deny segments (`admin`, `decide`, `keys`, …). No `_` | `ccf` is the in-image server. The forwarder never routes the deny segments. Claude Code names tools `mcp__<name>__<tool>` |
| E10 | **Only UTF-8 JSON.** A POST's `Content-Type` must be `application/json`, optionally with `charset=utf-8`, and upstream always gets a fixed `application/json` | Review of ae3748d, MUST. body-parser (Express, the MCP SDK's own example setup) decodes `charset=utf-7`. In UTF-7, `+ACI-` is a `"`, so bytes the checker reads as `tools/list` an Express server reads as `tools/call`, with no decision and no log line |
| E11 | Requests with an `Origin` header, or with a `Host` that isn't a loopback IP or `localhost`, are refused | Review, SHOULD. A browser page on hp (cross-site POST, DNS rebinding) would otherwise be a loopback caller with Tomas's uid. MCP clients that aren't browsers send no `Origin` |
| E12 | Parse refusals log a fixed reason, never the parser's message | Parser errors can quote a key from `arguments`, and a key can be data, such as an email address used as a map key |
| E13 | A wrapped server is its own systemd unit (`ccsbx-mcp-wrap@NAME`), not a child of the endpoint | The endpoint holds no capability, so it can't start a process as another uid. Giving it `CAP_SETUID` would let a bug in the proxy become any user. With its own unit, each server also restarts and logs on its own |
| E14 | The endpoint reaches a wrapped server on a unix socket gated by SO_PEERCRED, not on a loopback port | Any local user (`tomas`'s agents included) can connect to 127.0.0.1, which would skip the policy check. The kernel says who connected, so the caller can't fake it |
| E15 | The child's environment is built from nothing: `PATH`, `HOME`, `LANG`, the key. `key_env` may not be `PATH`, `HOME`, `LANG`, `SHELL`, or start with `LD_`, `LC_`, `NODE_`, `NPM_CONFIG_`, `PYTHON`, `PERL`, `RUBY`, `GIT_`, `JAVA_` and similar | Nothing of the wrapper's environment leaks into a third-party package, and the key variable can't choose what runs |
| E16 | One child per server, shared, with ids renumbered and `initialize` replayed | A stdio server expects one client and one handshake per process. One child per caller would mean a process per agent session for every server |
| E17 | The endpoint holds url servers' keys under its own uid, re-read per request, as the model door does | One reader per key, with the same file checks as the model door (`model.ReadCredential`). A swap works without a restart |
| E18 | Caller notifications never reach a shared child, and the bridge does the handshake itself (replayed after a restart) | Review of 6b1d786. `notifications/cancelled` let one caller cancel another's call. A restarted child was never initialized, and stdio SDKs refuse calls before the handshake |
| E19 | A key is sent only over https, never plain http to loopback | Review of 424e1d8. Whoever binds the loopback port while the real server is down (an unfenced agent can) would get the next request with the key |
| E20 | The grant check uses the profiles built into the endpoint's binary, keyed by the pass's signed `profile` claim | The pass proves the profile and the binary holds its content, which the agent can't edit, as `ccsbx-root` does. A profile change therefore means a rebuild of both, which keeps them in step |
| E21 | The endpoint checks the grant, not only the managed settings | Managed settings decide what Claude Code loads. A process in the fence could still name any server in a URL to fwd, so the server checks too |
| E22 | An `mcp` door requires `ccsbx-mcp` in `docker_audiences` (config error otherwise), but the default audiences are unchanged | Adding it by default would make every pass ask a signer whose installed `--audiences` lacks it, which would break every session at the sitting. It goes in on purpose, together with the door |
| E9 | Ports: local 127.0.0.1:8094; fenced listener 8083 and owner (revoke) 127.0.0.1:8093 are reserved for step 7 | The doors use 8081/8091 (egress) and 8082/8092 (model) |

## Known limitations

- `hp-host` is one principal (D4). Until Gate M, `tomas` can read any key file anyway.
- Tool results are not scanned or redacted. They go to the agent as the server sent them.
- Arguments that really do hold two keys differing only in case (`{"a":1,"A":2}`) are refused
  (400). This fails closed, but it may break a tool that needs such keys.
- `unknown` result: a JSON reply over 4 MiB, or an SSE stream that ends before the matching
  response.
- A vendor that echoes the key in its reply **body** gets it to the agent. Bodies are not
  scanned.
- A wrapped server's child writes its stderr to the wrapper's journal. A package that prints its
  own key would put it there, where `adm`/`systemd-journal` members can read it.
- The cached `initialize` result carries the first caller's protocol version, even for a later
  caller that asked for a different one.
- Wrapped servers are shared: a stateful stdio server (one that keeps per-client state) sees all
  callers as one client. Our own servers (steps 3, 4) must be stateless per call.
- A wrapped server name is at most 22 characters (`ccsbx-mcp-NAME` must fit a 32-character user name).
- Both listeners are one process. The unit starts after docker and retries forever
  (`StartLimitIntervalSec=0`), because a missing doors bridge stops the local listener too.
- Only docker sessions get the mcp route. `k8s_doors` (pod sessions) has no mcp wiring yet.
- The endpoint and ccsbx-root must be built from the same profiles. A profile changed in one
  binary only makes the endpoint refuse (fail closed) or allow by the old list.
- A wrapped or remote server that ignores `Mcp-Session-Id` scoping could mix sessions of
  different callers. Upstream sessions are not an auth boundary here: the principal is checked
  on every call.

## Irreversible

None of the step 1 choices is irreversible. The registry format, log fields and flags can all
change with a rebuild. The decide API is shared with the policy server, so changing it means a
`v:2` that both sides accept. That is a coordination cost, not a one-way door. Irreversibles
(a)–(d) in the plan still hold, and step 1 builds on (a) and (d).

Step 6 has one small one-way effect: every `ccsbx mcp login` with dynamic registration creates
a client at the vendor that this code can't delete. It can only be revoked in the vendor's
console. The token store format is local and can change with a rebuild, followed by a new login.

## Our own servers: action + entity, and `can`

Irreversible (c): our own servers (k8s-ops and db-ops, plan steps 3 and 4) name their tools as an
action on an entity, and each server has a `can` tool. `internal/mcpserve` is the small stdio
MCP server they are built on. It enforces the convention when the server starts, so a server
that breaks it doesn't run.

- **Tools.** A tool's name is the action (`rollout_restart`, `logs`, `get_pods`). Its arguments
  are typed (string with an optional enum, integer, boolean), and at least one is marked
  `Entity`: it names what the action acts on. A call with an undeclared argument, a wrong type,
  a value outside the enum or a missing required argument is a tool error, and the tool doesn't
  run. Tools say `readOnlyHint`/`destructiveHint`.
- **Exact reading.** The envelope, `params` and `arguments` are read with `internal/jsonstrict`.
  Keys must be exact. Duplicates at any depth are refused, compared by Unicode case-fold. An
  unknown envelope or `params` member is refused. A server behind any gateway reads a call the
  way the checker in front did (the endpoint's E2, again at the server). A peer review from the
  db-ops and k8s-ops builders asked for this.
- **`can`.** Every server lists `can` with `{"action": <one of its tool names>, <that tool's
  Entity arguments only, at the top level>}`, for example `{"action":"logs","app":"pharmacy"}`.
  The input is flat so the policy server maps a `can` call's entity the same way as the
  action's own (`action` is therefore a reserved argument name). It answers `structuredContent`
  `{"verdict": "yes"|"no"|"unverified", "reason", "as"}`. `as` is the identity checked (the
  service account, the DB role). A tool without a check answers `unverified`, and so does any
  answer other than yes/no. `can` never runs the action. In Tomas's note, the agent's planning
  skill calls it to propose a policy that grants no more than the user may do. What can't be
  checked is marked unverified in the plan. The policy server needs no downstream credential.
- **Behind the endpoint.** A server built on this runs as a wrapped stdio server (step 2) under
  its own uid. Its `can` calls go through the checker like any `tools/call`, as action
  `mcp__<server>__can`. The policy server's templates should allow `can` wherever they allow
  discovery.

