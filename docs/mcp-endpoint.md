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
   401/403/407 becomes 502, with no `WWW-Authenticate` header (E4).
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
  in-image server, which is always there). No profile grants anything yet: Tomas decides grants.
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
| E4 | An upstream 401/403/407 becomes 502, with no challenge header | A `WWW-Authenticate` reaching Claude Code starts an OAuth flow inside the fence. OAuth custody is step 6's job |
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

