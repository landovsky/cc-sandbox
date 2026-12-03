---
class: transient
type: plan
title: "MCP layer: the path from today to MCP day one (cc-sandbox:#6rbg)"
status: active
description: "Build steps with sizes from today to MCP day one: one MCP endpoint on hp that holds every tool credential, serves unfenced hp agents first and fenced agents through the forwarder, and leaves room for the later gateway and policy server."
---

[Index](README.md)

# MCP layer: the path to day one

What this is: the build steps, with sizes, from today to "MCP day one", so Tomas can pick what
to build after the fenced day (C25). Why it exists: agents on hp can't run kubectl or reach a
DB, so Tomas passes their proposed actions to helper sessions on the Mac. An MCP layer on hp
replaces that, and it has to fit the later policy server
([Tomas's note](model/evidence/policy-server-input.md)). This is a plan only. No code changes
until C25 passes (feature freeze), and the parent node #2s5t is parked.

**Build status (2026-12-03):** Tomas started the build of steps 1, 2, 5, 7 and 8 with the
checker (cc-sandbox:#4x62), accepting D1–D6 as recommended and irreversibles (a)–(d). What is
built, and the decisions made while building it, are in [mcp-endpoint.md](mcp-endpoint.md).
Steps 1, 2, 5 and 7 are **built, not installed**, and the step 8 rule twins run as unit twins. Step 3, the
k8s-ops server (cc-sandbox:#6f3x), is **built, not installed**: [k8s-ops.md](k8s-ops.md), with the RBAC proposal
for the k3s side and the Owner: tomas steps. Step 4 (db-ops, cc-sandbox:#4dvg) is **built, not installed**:
[db-ops.md](db-ops.md); its read-only roles are Owner: tomas steps. Step 6 (OAuth custody) is built, not installed.
Step 9 (unfenced grants, cc-sandbox:#5d43) is **built, not applied**: `ccsbx mcp grants` renders the managed fragment
and `--plan` lists what it replaces; the move is Owner: tomas steps in [mcp-endpoint.md](mcp-endpoint.md#unfenced-grants-step-9).

The full gateway design, with the products compared, is
[model/mcp-gateway.md](model/mcp-gateway.md) (area A). This doc is the small first cut of it.

## 1. Today

Checked against main 96778da and hp's live state on 2026-12-03.

| What | State | Where |
|---|---|---|
| MCP in the fence | Only `ccf` (stdio, in the image's client layer). `allowedMcpServers` = `[ccf]`, project and `.mcp.json` servers are off, and the agent can't edit `.mcp.json` or `~/.claude/**` | `internal/settings/settings.go` (Compile, BaseDeny) |
| Profiles | No MCP field. A profile sets machines, billing, caps, deny rules, mode, grants and harness args | `internal/profile/profile.go`, `profiles/*.json` |
| Forwarder | Routes `/<door>/<path>` to the doors named by `--door NAME=URL` and adds the token plus a proof on each call. There is no `mcp` door or rule | `internal/fwd/fwd.go` (splitDoor), `routes.go` (DefaultRules) |
| Shared door front half | Token verifier and revocation state, used by the stub and the egress door | `internal/door/door.go` |
| Egress door (FD4) | CONNECT to public hosts on port 443, logged. It **injects nothing** (the TLS belongs to the fence), so it can't carry an MCP credential | `internal/egress/egress.go` |
| `/etc/ccsbx/` | Does not exist on hp | |
| Unfenced hp agents | Run as `tomas` with servers configured per project in `~/.claude.json`. `pharmacy`: `magnific` (`https://mcp.magnific.com`) and `gtm`, both HTTP with no headers, so they use OAuth and Claude Code holds the tokens itself. `hriste`: `whimsical` and `dub-local/staging/prod`. Also `.dotfiles` → whimsical and `agentic-memory-benchmarking` → graphiti. No user-scope servers | `~/.claude.json` (names and URLs only were read) |
| hp privileges | `tomas` is in `sudo`, `docker` and `lxd` until Gate M. `kubectl` and `psql` are installed | `id`, `which` |

**What I could not see.** hp's `/etc/claude-code/managed-settings.json` (the redaction proxy
protects it), whether `tomas` has a working kubeconfig or DB credentials (the check was
denied), and the Mac-helper pattern itself: nothing in `~/.dotfiles` names it, so I take its
shape from the brief. An hp agent proposes a command, and a Mac session with kubectl or DB
access runs it.

**Magnific (the example).** Its official server is **shape A, but it uses OAuth 2.0, not an
API key**: `https://mcp.magnific.com` with OAuth discovery under `/.well-known/`. Magnific's
API key works only on its REST API (`x-magnific-api-key`). Shape B exists only as a community
npx server that wraps that REST API with `MAGNIFIC_API_KEY`
([docs.magnific.com/modelcontextprotocol](https://docs.magnific.com/modelcontextprotocol),
[community server](https://github.com/MikeHillebrandMedia/magnific-mcp)). One source reports
that Magnific dropped its pay-per-use API plan for a Business API plan
([scopeful.org](https://www.scopeful.org/blog/magnific-api-pay-per-usage-discontinued-2026)),
which is unverified. So Magnific needs a third shape, **C: vendor-hosted with OAuth**, where
the endpoint holds the refresh token. See step 6 and decision D1.

## 2. The target shape (day one)

```mermaid
flowchart LR
  subgraph HP["hp-ubuntu"]
    UA["unfenced agent<br/>(tomas)"]
    subgraph FENCE["fence"]
      FA["Claude Code<br/>managed-mcp: ccf + profile's list<br/>→ http://fwd:8080/mcp/NAME"]
    end
    FWD["forwarder<br/>+ token, PoP"]
    subgraph EP["ccsbx mcp endpoint (uid ccsbx-mcp)"]
      REG["registry /etc/ccsbx/mcp/NAME.json<br/>keys NAME.key 0600 🔑"]
      LOG["log: sid, gen, server, tool,<br/>result, bytes"]
    end
    WR["wrapped stdio servers<br/>own uid each: k8s-ops 🔑, db-ops 🔑,<br/>npx vendor (key in env) 🔑"]
  end
  V[("vendor MCP<br/>(A: key header · C: OAuth)")]
  K[(k3s API)]
  DB[(databases)]
  UA -->|"127.0.0.1:PORT/mcp/NAME"| EP
  FA --> FWD -->|"/mcp/NAME + pass"| EP
  EP -->|inject key| V
  EP -->|HTTP| WR
  WR --> K
  WR --> DB
```

1. A server comes as **A** (vendor HTTPS plus an API key), **B** (a local npx or uvx package
   with the key in its env) or **C** (vendor HTTPS plus OAuth).
2. The key lives only on hp, in `/etc/ccsbx/mcp/<name>.key` (0600, owned by the endpoint's
   uid or by the wrapped server's own uid). On day one the real limit is a spend cap set at
   the vendor.
3. A server is registered once at one endpoint:
   `ccsbx mcp add <name> --url … --key-file … --header …` (A),
   `--run "npx …" --key-file … --env VAR` (B), or `ccsbx mcp login <name>` (C).
4. A profile grants servers with `"mcp": ["ccf", "<name>"]`, and the profile is compiled into
   managed settings. Fenced agents reach the endpoint at `fwd:8080/mcp/<name>`, unfenced hp
   agents at the hp endpoint. Only managed MCP loads, so an agent can't add a server.

**Check:** the agent lists the tools, one call works, and the endpoint log shows session, tool,
result and bytes.

## 3. The path

All steps start after C25. Each step is sized XS, S or M. The first three already retire the
kubectl Mac helper.

| # | Step | Size | Unlocks | Depends on | Serves |
|---|---|---|---|---|---|
| 1 | **Endpoint core** (`ccsbx mcp serve`): a streamable-HTTP reverse proxy at `/mcp/<name>`, the registry files, one log line per `tools/call` (sid, gen, server, tool, result, bytes in and out, never values), `ccsbx mcp ls`. A host service under its own uid `ccsbx-mcp`, the doors' uid pattern from 2bv6. Unfenced callers come in on `127.0.0.1` | S | one address for every MCP server | 2bv6 (the pattern, not Gate M) | unfenced |
| 2 | **Wrapped stdio servers** (`--run`): each server runs as a stdio child under its own uid, and the endpoint bridges stdio to HTTP. The key reaches it as an env var read from the key file, never through the agent | S | shape B, and our own servers | 1 | both |
| 3 | **k8s-ops server**: narrow action + entity tools such as `rollout_restart(app)`, `logs(app, since)` and `get_pods(app)`, plus `can(action, entity)` ("what may this user do on this entity"). It runs under its own uid with a kubeconfig for a namespaced service account that may do only these actions | S | **retires the kubectl Mac helper** | 2, one k3s SA (k3s side) | both |
| 4 | **db-ops server**: `db.query_readonly(name, sql)` on read-only DB roles, plus `can` | S | **retires the DB Mac helper** | 2, read-only roles per DB | both |
| 5 | **Key injection for shape A** (`--url --key-file --header`) | XS | API-key vendors | 1 | both |
| 6 | **OAuth custody for shape C** (`ccsbx mcp login <name>`): a one-time browser login over the tailnet, then the endpoint stores and refreshes the token (0600). The agent never sees a 401 challenge, because that would start an OAuth flow inside the fence | M | Magnific, gtm, whimsical | 1 | both |
| 7 | **Fenced path**: a `mcp` field in the profile (validated against the registry), settings compile adds `mcpServers.<name> = http://fwd:8080/mcp/<name>` and widens `allowedMcpServers`, a fwd rule for door `mcp`, `ccsbx-root run` passes `--door mcp=…`, and the endpoint checks the session pass (aud `ccsbx-mcp`, through `internal/door`) | S | fenced agents get tools with no credential inside | Gate M, C25 (fwd proven), 1 | fenced |
| 8 | **Rule twins** in `tests/rules.toml`: tool listed, call logged, a server outside the profile refused, revoked session cut | XS | proof for the check above | 7 | fenced |
| 9 | **Unfenced grants**: move the unfenced agents' MCP config from `~/.claude.json` into hp's managed settings, pointing at the endpoint, then delete the per-project OAuth tokens and headers | XS | one place to grant on hp, too | 1, 6 for the OAuth servers | unfenced |

Steps 1 to 4 need neither Gate M nor the fence, so they could be the first work after C25.
Steps 1, 2 and 3 together are about S+S+S.

## 4. Where the gateway and policy server go later

The agent's view never changes: the same URL (`fwd:8080/mcp/<name>` or the hp endpoint), the
same tool names `mcp__<name>__<tool>` (area A, R7), and the same session pass. What changes
is behind the endpoint:

```
agent ─► fwd ─► [endpoint]  ─►  servers                    (day one)
agent ─► fwd ─► [gateway ─ ExtMCP ─► checker ─► policy server] ─► servers   (later)
```

- The **gateway** (agentgateway or our endpoint grown up) takes over the same address. Its
  checker sees each parsed `tools/call` and asks the policy server for a decision.
- The **policy server** is its own service. It takes the agent's proposed Cedar policy, gets
  it approved outside the agent system, stores it bound to (sid, gen), and audits it. The
  gateway only asks it. The principal is the session pass's sid, gen and profile, not a SPIFFE
  identity (see (b) below).
- The `can(action, entity)` tools from steps 3 and 4 are what the agent's planning skill calls
  to build a policy that grants no more than the user may do.
- Per-tool allow lists in the profile (`"mcp": {"k8s-ops": ["logs", "get_pods"]}`) are an
  XS-to-S step between the two, if day one turns out too broad.

## 5. Irreversible (PROPOSED) vs known limitations

These are **PROPOSED, not accepted by Tomas.** Each would take a large effort to change later:

- **(a)** Agents reach tools only over MCP, at one address per session, and never hold a
  credential. Every server, profile and log is built around this.
- **(b)** Identity is the session pass: the short-lived token the signer issues under the machine key, bound to a per-generation key (proof of possession).
  No SPIRE and no per-agent secrets. Cedar principals and audit records key on it.
- **(c)** Our own MCP tools are named action + entity, and each server has a `can` tool.
  Policies and templates are written against these names.
- **(d)** The policy server is its own service (propose, approve, decide, audit). The endpoint
  or gateway only asks it, and never stores policy.

**Known limitations** (fixable later, at modest cost):

- Every tool of a granted server is available (no per-tool policy).
- Data the agent uploads goes to the vendor. This is accepted per profile.
- The vendor's spend cap is the only spending limit.
- Unfenced callers on `127.0.0.1` have no session pass, so on day one all of them are one
  principal ("hp-host"). The log records the caller's uid, read from the socket's owner, not a
  session. Until Gate M takes `sudo` and `docker` from `tomas`, an unfenced agent could read
  any key file.
- `ENABLE_TOOL_SEARCH=false` puts every tool of every granted server into each request, so
  large vendor servers cost context.
- The endpoint is a single point on hp. If it is down, MCP tools fail but the session runs on
  (area A, R9).

## 6. Decisions for Tomas

| # | Decision | Recommendation |
|---|---|---|
| D1 | Magnific uses OAuth, not a key. Build OAuth custody (step 6, M), or use the community npx server with a REST API key (B, which may need Magnific's Business API plan)? | **Build step 6.** gtm and whimsical need it too, and the official server is the supported path. |
| D2 | Accept irreversibles (a) to (d)? | **Yes to all four.** (b) breaks with the SPIFFE line in your note. Revisit it only if agents move off hosts that ccsbx-root launches. |
| D3 | First steps after C25: 1 → 2 → 3 (kill the kubectl helper) before anything for the fence? | **Yes.** It is useful with no Gate M dependency. |
| D4 | Unfenced agents on day one: one shared "hp-host" principal on `127.0.0.1`? | **Yes**, as a known limitation. Fenced sessions get the real identity in step 7. |
| D5 | k8s-ops scope: which apps and actions, under which namespaced service account? | **Start with `rollout_restart`, `logs` and `get_pods` on the apps the Mac helper serves today.** The k3s side creates the service account. |
| D6 | The endpoint is our own small Go service (reusing `internal/door`), with agentgateway only when policy arrives? | **Yes.** Day one needs a proxy, key injection and a log, and agentgateway's OAuth custody is Enterprise-only (area A). |
