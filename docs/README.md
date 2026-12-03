---
class: living
type: entry
title: "Model docs: index"
covers:
  - docs/cc-unified-model.md
  - docs/cc-unified-model-tiers.md
  - docs/cc-unified-model-cc-flow.md
  - docs/cc-unified-model-log.md
  - docs/cc-unified-model-build-plan.md
  - docs/model/
last_verified: 2026-11-19   # backfilled: git date of the last edit before adoption (adopted is not verified)
description: "Hand-written reading order for the model docs: unified model v2.4 first, then the area docs and evidence behind it."
---

[Index](README.md)

# Model docs: index

One picture of how sandboxed agent sessions are placed, fenced, granted access, connected and shown. Start with the unified model v2 (four docs). Open the area docs only for the detail behind a section.

**Open decisions:** the ❓ nodes for the build are in [the build plan §12](cc-unified-model-build-plan.md#12-open-decisions--nodes-under-cc-sandbox326q); older ones are in [the working log](cc-unified-model-log.md#decisions--nodes-updated).

## Reading order

0. **[architecture.md](architecture.md): start here.** The whole system in one short walkthrough: the picture, each component's state and open decisions, the fenced day, what to read next.
1. The unified model, **v2.4** (current). Read these first, in order:
   1. [cc-unified-model.md](cc-unified-model.md): the threats, the security contract and its invariants.
   2. [cc-unified-model-tiers.md](cc-unified-model-tiers.md): what solo, friends and company each add, machines, third party.
   3. [cc-unified-model-cc-flow.md](cc-unified-model-cc-flow.md): CC Flow as a client (the portable cockpit).
   4. [cc-unified-model-log.md](cc-unified-model-log.md): changes per version, open items, decisions, conflicts, the old build list.
   5. [cc-unified-model-build-plan.md](cc-unified-model-build-plan.md): the whole build, phased, with owners, acceptance tests, the nightly prerequisites, the Accept list, risks, the review panel's findings and the ❓ list.
   6. [k3s-amendments-2026-11-19.md](k3s-amendments-2026-11-19.md): the exact spec for the second batch of k3s scope amendments (doors namespace, K11 extension, token renewal, hostd PVC, egress-proxy NetPols, ops SA, ACL fragments).
   - [unified-model.md](unified-model.md): **v1, superseded** by the four docs above. Kept for the history the area docs link to.
   - [mcp-layer-path.md](mcp-layer-path.md): plan. The build steps, with sizes, from today to MCP day one (one MCP endpoint on hp that holds the tool credentials). The small first cut of area A below.
   - [policy-server.md](policy-server.md): design. The policy server (`ccsbx-policy`): agent-proposed Cedar policies approved with a TOTP code from Tomas's phone, bound to (sid, gen), audited; the decide API the MCP endpoint asks. Built, not installed.
   - [mcp-endpoint.md](mcp-endpoint.md): reference. What `ccsbx mcp` does today (built, not installed): the /mcp/<name> proxy, the policy check on every tools/call, the decide API agreed with the policy server, and the build decisions.
<<<<<<< HEAD
   - [db-ops.md](db-ops.md): reference. The db-ops MCP server (`ccsbx-dbops`, plan step 4): read-only SQL on Postgres roles, how read-only holds at the database, `Db::"<name>"` policies, the candidate databases and the Owner: tomas steps. Built, not installed.
=======
   - [k8s-ops.md](k8s-ops.md): reference. The k8s-ops MCP server (`ccsbx k8s-ops`, step 3, built, not installed): get_pods, logs, rollout_restart, can on the apps the kubectl Mac helper served; its token, the RBAC proposal for the k3s side, the Cedar template, the Owner: tomas steps.
>>>>>>> main
2. The five area docs (inputs to v1) (each one names its own ❓ nodes):
   - [model/mcp-gateway.md](model/mcp-gateway.md) (A): how agents reach MCP servers through one door with no MCP credential inside the fence.
   - [model/permissions.md](model/permissions.md) (B): who may do what: grant subjects, inheritance, consent, the Cedar policy decision API.
   - [model/cooperation.md](model/cooperation.md) (C): how sessions find and message each other, and where shared context and knowledge live.
   - [model/surfaces.md](model/surfaces.md) (D): how Tomas (and later client staff) sees and drives sessions: web, terminal, phone, push.
   - [model/orchestration.md](model/orchestration.md) (E): CC Flow as the orchestrator: placement, harness adapters, arming, managers, timing.
3. [unified-session-model.md](unified-session-model.md): v1. Where a session runs, how CC Flow drives it, the first sandboxed agent and its spin-up time. The unified model supersedes it where they conflict.
4. Inputs:
   - [cc-flow-on-kubernetes.md](cc-flow-on-kubernetes.md): proposal 68, CC Flow on Kubernetes (design only).
   - [coding-harness-control-surfaces.md](coding-harness-control-surfaces.md): what each coding harness lets an outside controller do.
5. Evidence (research behind the area docs, dated 2026-11-18, web-only):
   - [model/evidence/mcp-gateway-survey-1.md](model/evidence/mcp-gateway-survey-1.md), [model/evidence/mcp-gateway-survey-2.md](model/evidence/mcp-gateway-survey-2.md): MCP gateway products and specs (area A).
   - [model/evidence/permissions-survey.md](model/evidence/permissions-survey.md): authz engines and agent-grant patterns (B).
   - [model/evidence/cooperation-transport-survey.md](model/evidence/cooperation-transport-survey.md): inbox and message transports (C).
   - [model/evidence/cooperation-memory-survey.md](model/evidence/cooperation-memory-survey.md): agent context and memory tools (C).
   - [model/evidence/surfaces-web-terminals.md](model/evidence/surfaces-web-terminals.md): web attach to terminal sessions (D).
   - [model/evidence/surfaces-mux-dashboards-push.md](model/evidence/surfaces-mux-dashboards-push.md): multiplexers, dashboards, push (D).
   - [model/evidence/orchestration-survey.md](model/evidence/orchestration-survey.md): outside orchestration tools vs CC Flow (E).
