---
class: living
type: design
title: "Policy server: agent-proposed Cedar policies, approved by Tomas outside the agent system (cc-sandbox:#2g3s)"
covers:
  - policy/
  - units/policy-install.sh
  - units/systemd/ccsbx-policy.service
  - cmd/ccsbx-hostd/grant.go
  - tests/policy-install-test.sh
  - internal/egress/tally.go
last_verified: 2026-12-04   # §3 web use from the egress door added (#5qvc); built and unit-tested, NOT installed on hp
description: "Design of ccsbx-policy: its own uid and Go module, Cedar (cedar-go) policies an agent proposes through hostd, approved only with a TOTP code from Tomas's phone, stored bound to the session pass (sid, gen), every step audited; the decide API the MCP endpoint asks; templates, escalation, quotas, fail-closed."
---

[Index](README.md)

# Policy server

What this is: the design of `ccsbx-policy`, the service that holds per-session tool permissions.
Why it exists: Tomas's spec (goal of #2f3e, from his [note](model/evidence/policy-server-input.md)
and [mcp-layer-path.md §4](mcp-layer-path.md)): an agent proposes a Cedar policy for its task, a
human approves it **outside the agent system**, it is stored bound to the session pass
`(sid, gen)`, and every decision is audited. It replaces the `grant: not_built` gap (2rvs).
Accepted inputs: mcp-layer-path D1–D6 and irreversibles (a)–(d).

Status: **built, not installed.** `units/policy-install.sh` is a dry run by default; nothing
changes on hp before Tomas's sitting.

## 1. Shape

```
fence ──grant.request──► hostd ──propose (peer uid = hostd)──┐
                                                             ▼
Tomas (tty, TOTP code) ──approve/deny/bind/template──► ccsbx-policy (uid ccsbx-policy)
                                                        /run/ccsbx-policy/policy.sock
MCP endpoint (uid ccsbx-mcp) ──decide / report─────────►   store /var/lib/ccsbx-policy (0700)
egress door (uid ccsbx-egress) ──report (web use only)──►   audit.jsonl (append, fsync)
```

| Decision | Choice | Why |
|---|---|---|
| P1 Binary and module | `ccsbx-policy`, its own Go module `policy/` (cedar-go v1.9.4 + its two modules, pinned in `policy/go.sum`). The main module stays at zero modules | The zero-module rule protects the binaries that run as root and as hostd. Cedar runs only in the policy uid, so third-party code never enters `ccsbx-root` or `ccsbx-hostd`. hostd talks JSON over the socket and needs no Cedar (the earlier area-B note reached the same split). The brief's `ccsbx policy` is therefore `ccsbx-policy` |
| P2 Uid and transport | uid `ccsbx-policy`; one unix socket `/run/ccsbx-policy/policy.sock` (0666 in a 0755 dir), every method gated by the caller's uid from SO_PEERCRED | A unix socket has no route from the fence: the fence has no host mounts of `/run/ccsbx-policy`, and fwd has no `policy` door (fwd also refuses any `decide` path). SO_PEERCRED gives the caller's uid with no token to steal |
| P3 Who may call what | `propose`: `--propose-uids` (hostd: `ccsbx`; direct mode `tomas`). `decide`, `report`: `--decide-uids` (`ccsbx-mcp`). `report` with web fields only: `--report-uids` (the egress door, `ccsbx-egress`; default `none`). `list`, `show`, `approve`, `deny`, `revoke`, `bind`, `template`: `--admin-uids` (`tomas`). Anything else: 403 | Each caller gets only the verbs it needs. hostd cannot approve; the endpoint cannot propose |
| P4 Approval factor | **TOTP** (RFC 6238, 6 digits, 30 s) from Tomas's phone on every verb that **grants**: approve, bind, template add/remove, host policy. The seed sits only in the store (0600, uid `ccsbx-policy`); enrollment is an `Owner: tomas` step run as that uid. Verbs that only take away (deny, revoke) need no code | Unfenced sessions run as `tomas`, so a CLI as `tomas` alone is no proof of a human. A TOTP code needs the phone, which no session holds. **Not Telegram**: it is a hosted service (his note: self-hostable only), and the devops bot's token is readable by `tomas` sessions, which could edit the shown message so Tomas approves something other than what he reads |
| P5 Store | Files under `/var/lib/ccsbx-policy` (0700): `state.json` (proposals, templates, bindings, the TOTP last used step and wrong-code times), `tallies.json`, `totp.seed` (0600), `audit.jsonl`; every write is temp + fsync + rename + dir fsync, under one mutex. A corrupt file stops the start (no guessing) | One process owns all state, and the volume is tens of proposals and one tally update per tool call. Redis (his note) would add a daemon, a uid, a network listener and no per-write fsync by default, for nothing a mutex doesn't give here. The store is behind one Go type, so a database later is a local change |
| P6 Audit | `audit.jsonl` (0600, append, fsync per line) plus stderr (journald): one line per propose, approve, deny, revoke, bind, template change, decide, report, failed code. Ids, principals, actions, decisions, reasons and digests; **never argument values or the TOTP code** | A line that can't be written refuses the call (as the doors do, inv 17): nothing is granted or allowed without a trace |
| P7 Fail closed | Server down, socket missing, timeout, non-200, bad JSON = **deny** (the endpoint) / `policy_unavailable` (hostd) | Outage impact: every policy-gated MCP tool call is refused and grant requests get an error until it is back. Sessions keep running; non-MCP work (model, git, egress) does not depend on it |

## 2. Identity and binding

- **Principal** comes from the caller, never from a body. For propose: hostd's stamped request
  (sid and gen from the outbox path, profile from hostd's session record). For decide: the
  endpoint's verified session pass (aud `ccsbx-mcp`). Unfenced callers on `127.0.0.1` are the one
  shared principal `Host::"hp-host"` (D4).
- Cedar entities: `Session::"<sid>/g<gen>"` with attributes `sid`, `gen`, `profile`;
  `Host::"hp-host"` with `uid`; actions `Action::"mcp__<server>__<tool>"`; resource: the entity
  the tool acts on when the server has a mapping (`--entities db-ops=Pharmacy:pharmacy` makes
  `{"pharmacy":"123"}` the resource `Pharmacy::"123"`, a child of the tool), else
  `Tool::"<server>/<tool>"`; `context.args` is the tool's arguments as a Cedar record,
  `context.tally` the session's counters (`calls["<action>"]`, `total_calls`, `bytes_in`,
  `bytes_out`; and the egress door's `web_requests`, `web_bytes_out`, `web_bytes_in`, §3), plus
  the endpoint's per-call facts (`bytes_out`).
- **Binding is storage, not text.** A proposal is stored under its `(sid, gen)`; decide evaluates
  only the approved, unexpired policies stored under the asking principal. So a policy cannot be
  used by another session, on purpose or by accident. To keep the render honest, a proposed
  policy's principal scope must be the bare `principal` (`principal == …` or `in …` is refused):
  the server, not the agent, says whose it is.
- A new generation is a new principal: after a resume the agent proposes again (a template makes
  that automatic). Approved policies also expire (`--policy-ttl`, default 24h).

## 3. APIs (HTTP/1.1 JSON on the socket, `v: 1`)

| Method | Caller | Body → answer |
|---|---|---|
| `POST /v1/propose` | hostd (session), admin (hp-host) | `{v, principal:{kind,sid,gen,profile}, policy:"<cedar>", why, template?}` → `{id, state: pending\|approved\|rejected, reason, digest}`. Parsed and checked (static `permit`/`forbid` only, bare principal scope, ≤ 16 KB, ≤ 32 statements); exact template match → `approved` (auto); else escalation per profile: `human` → `pending`, `reject` → `rejected` (`no_template_match`) |
| `POST /v1/status` | hostd | `{id, principal}` → its state; another session's id is 404 |
| `GET /v1/proposals[?state=]`, `GET /v1/proposals/<id>` | admin | the list; one proposal with its human-readable render and, when its profile has a template, a line diff against the template filled in for that session |
| `POST /v1/approve` | admin + TOTP | `{id, digest, code}`: the digest must be the one `show` displayed (sha256 of the canonical text) → the approved summary echoed back |
| `POST /v1/deny`, `POST /v1/revoke` | admin | `{id, reason}` |
| `GET /v1/templates`; `POST /v1/templates`, `POST /v1/templates/remove` | admin; add/remove + TOTP | a template: `{name, profile, policy}`; the text may contain the token `?resource` |
| `POST /v1/bind` | admin + TOTP | `{sid, gen, template, resource:"Type::\"id\""}`: the human who starts the task names the resource, never the agent |
| `POST /v1/decide` | endpoint | `{v, principal:{kind,sid,gen,profile,uid}, action, resource:{server,tool}, arguments, context, request_id}` → `{decision: allow\|deny, reason, policy_id?}`. Reasons are stable codes safe to show the agent: `no_policy`, `not_permitted`, `forbidden`, `quota`, `expired`, `arguments_not_checkable`, `bad_request`. Agreed with the endpoint session (45d462, #4x62) |
| `POST /v1/report` | endpoint; egress door | `{v, request_id, principal, bytes_in}` after an allowed call → 204. The egress door sends `bytes_in: 0` plus `web_requests`, `web_bytes_out`, `web_bytes_in` (increments, none negative; a `--report-uids` caller sending `bytes_in` gets 403) |

Any Cedar evaluation error denies: a `forbid` whose condition errors (an argument that is not
there) would otherwise be skipped and let a `permit` through.

`decide` never changes a policy. It does charge the tally: under the store's mutex it reads the
counters into `context.tally`, asks Cedar, and **only on allow** adds one call (total and per
action) and `bytes_out`, so two calls at 19 of 20 cannot both pass. `report` adds `bytes_in`
afterwards; byte limits **detect**, they cannot stop the call that crossed them (his note).
Quotas are ordinary Cedar conditions, approved with the actions:
`permit (principal, action == Action::"mcp__mail__send", resource) when { context.tally.calls.mcp__mail__send < 20 };`

### Web use from the egress door (#5qvc)

Tomas's note: "Byte counts come from the checker for MCP traffic and from the egress proxy for
everything else, all in the same per-session tally". With `ccsbx egress --policy-socket`, the door
reports to the session's tally (principal from its verified token, aud `ccsbx-egress`): one
`web_requests` when a tunnel opens, then the tunnel's new bytes at every progress line (60 s) and at
its end. Request ids are `eg-<tunnel>-<n>`, the tunnel id is on the door's log lines. A
`web_request` is a CONNECT tunnel the fence got (counted after the door's `200`): the door can't
see the HTTP requests inside the TLS. A `--report-uids` caller may report only for a `session`
principal, never `hp-host`.

**Decision: the door reports, it never asks `decide`.** Reasons:

1. *Open is the default (455v).* A decide per CONNECT with no approved policy answers `no_policy`,
   so every session would lose the web the day the policy server is configured, unless each one
   first got a web policy. That is a different product decision, not a counter.
2. *P7 says egress does not depend on the policy server.* A decide per CONNECT makes a policy
   server outage cut every fetch (fail closed is the only honest way to ask). Reporting keeps the
   outage to a gap in the tally, and every report that fails is logged by the door with its
   numbers (`"result":"report-fail"`), so nothing is lost: the door's log stays the full record.
   A `report-fail` means *possibly* not applied (a reply that timed out may have been counted):
   rebuild by deduping on `request_id` against the policy server's `report` audit lines.
3. *Where is decided by the profile's allow-list, not Cedar.* `profiles/<name>.json` `web`
   (`open` | `allowlist`) is in the root-owned, checksummed binary: the same trust as the MCP
   grant list. The door checks it on every CONNECT with no round trip.
4. *Bytes can only be detected.* A CONNECT's bytes are known after the tunnel carried them, so a
   decide at open could only stop the next tunnel, the same as the MCP `bytes_in` (above).
5. *Vocabulary.* An `Action::"web__connect"` would be new Cedar vocabulary (§7, costly to change).
   Three counters in `context.tally` are additive.

So a Cedar cap on web bytes acts on **MCP calls**: e.g. `forbid (principal, action, resource) when
{ context.tally.web_bytes_in > 500000000 };` stops a session's tool calls after it pulled 500 MB.
Stopping the web itself at a byte cap is **not built**: it needs a decide per CONNECT with a
default-allow web template per profile, which reverses reason 1. If wanted, it is the next step;
the counters and the report path stay as they are.

Arguments that are not checkable (a float, a null, deeper than 8, over 64 KB) deny with
`arguments_not_checkable` instead of being dropped, so a condition on them can't be skipped.

## 4. Templates and escalation

- A **template** is an admin-written Cedar text for one profile (agent type), added with a TOTP
  code and audited. `?resource` is replaced by the bound resource (`bind`, TOTP) or the template
  is used as is when it has no `?resource`. cedar-go has no native template slots, so the
  substitution is ours: the bound value must parse as one entity UID and is printed back by Cedar
  itself, never pasted as text.
- **Exact match** = the proposal's canonical Cedar (parsed, re-printed) equals the filled
  template's. It auto-approves, audited as `approved` by `template:<name>`.
- **Escalation** per profile, `--escalate PROFILE=human|reject,...` (default `*=human`):
  anything not an exact match waits for Tomas (`human`) or is refused (`reject`). The view for
  Tomas is the diff against the filled template.

## 5. Approving (the Tomas side)

```
ccsbx-policy list                       # pending first
ccsbx-policy show p-01J…                # render + diff + digest
ccsbx-policy approve p-01J… --digest 3f9a…   # then type the code from the phone (no echo, never argv)
```

The CLI fetches the render from the server and sends the digest it showed. The code is read from
the terminal with echo off; it is never on the command line or in a log. A code is single use
(the last used step is stored). Five wrong codes lock every code-gated verb for a round that
doubles each time (15 min, 30 min, … capped at a day; durable; forgotten after a week with no
wrong code), so a session that keeps guessing gets about five tries a day. Everything an agent
wrote (`why`, ids, the render) reaches the terminal only with control and format characters
shown as `\u{..}`: an ESC sequence or a bidi override can't redraw what Tomas reads (stored
sanitized, and escaped again by the CLI).

## 6. hostd

`ccsbx-hostd --policy-socket PATH` (`CCSBX_POLICY_SOCKET`) routes `grant.request` to propose:
the body's `data` is `{policy, why, template?}` (`{op:"status", id}` reads a proposal's state).
The principal is hostd's own stamp; anything identity-like in the body is ignored. Without the
flag, `grant.*` stays `error/not_built` as today, so the installed C25 run is unchanged until the
policy server is installed. Unreachable server: `error/policy_unavailable`.

## 7. Irreversible, known limitations, company tier

**Costly to change once Tomas writes templates** (follows from accepted (b) and (c), flagged):
the Cedar vocabulary of §2: `Session::"<sid>/g<gen>"`, `Host::"hp-host"`,
`Action::"mcp__<server>__<tool>"`, `Tool::"<server>/<tool>"`, `context.args`, `context.tally`
(including `web_requests`, `web_bytes_out`, `web_bytes_in`, #5qvc).
Everything else (store, factor, transport, module split) is reversible.

**Known limitations:**

- Until Gate M takes `sudo` from `tomas`, a `tomas` session can read the TOTP seed and the store,
  as it can every secret on hp.
- A `tomas` session that controls Tomas's terminal (a binary earlier in `PATH`, tmux keys) can
  show him one render and submit another proposal with his code. It can never approve without a
  fresh code from his phone. Mitigations: digest-bound approval, single-use codes, the server's
  echo of what was approved, the audit. Run it as `/usr/local/bin/ccsbx-policy`.
- A `tomas` session can deny or revoke (no code needed) and can burn the wrong-code budget:
  denial of service, never a grant.
- Direct mode (before Gate M) hostd runs as `tomas`, so `--propose-uids tomas` lets any `tomas`
  session propose for any sid, gen and profile; a proposal that exactly matches a template with
  no `?resource` (or one already bound) is then auto-approved for that session. Helper mode
  (hostd as `ccsbx`) closes it.
- With `--entities`, a call without the mapped argument has the tool as its resource; the entity
  given as anything but a string denies.
- Backlog (review of #2g3s): `report` does not refuse on an audit failure; a decide whose tally
  can't be saved leaves an `allow` audit line followed by an unkeyed `rollback`; one lockout for
  all code-gated verbs.
- No push notice for pending proposals: Tomas sees them with `list`. (hostd's question card is
  the later path.)
- Data flow (read under one permission, send under another) and steered plans are not solved by
  Cedar (his open questions 2, 3): the defences are narrow typed tools, templates and the diff.
- Byte quotas detect after the fact. Web bytes stop only MCP calls, not the web (§3, web use).
- A `--report-uids` caller can raise any session's web counters (denial of service of that
  session's capped MCP calls, never a grant); it can't decide, propose or charge MCP bytes.

**Company tier (marked, not built):** approval on a separate device (passkey/WebAuthn) instead
of a terminal on the same host; template changes by a second person; a replicated store;
signed approvals; Cedar's analyser proving "no permit reaches a never action" in CI.

## 8. Tests and how to run it

Rule twins in `tests/rules.toml`, suite `approvals` (`ccsbx selftest --backend unit --suites
approvals --where any`): `policy-bound-to-session`, `policy-approve-needs-code`,
`policy-caller-uids`, `policy-must-deny`, `policy-template-resource` (the server over a real unix
socket), `webfetch-bytes-tally` (suite doors: the egress door's reports, the report-only uid) and `grant-principal-from-hostd`, `grant-fails-closed` (hostd). The Block halves are the
"this must be denied" set (his open question 7). `make test` runs the `policy/` module's tests
and `tests/policy-install-test.sh`; `e2e/07-workday` G2 runs a real `ccsbx-policy serve` behind
direct-mode hostd. `ccsbx-policy --help` has the recipes; `make dist-policy` builds the binary
the installer takes (kept apart from `dist-linux`, so the root install's checksum gate is
unchanged). The installed C25 run (`e2e/workday-installed`) still expects `not_built`: true until
the hostd drop-in is applied.
