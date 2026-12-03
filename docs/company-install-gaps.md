---
class: transient
type: analysis
title: "What must change before a company install (cc-sandbox:#35b4)"
status: active
description: "One table of every known gap, limitation and COMPANY-TIER line, by area, with size and a blocker yes/no, then the ordered top 10."
---

# What must change before a company install

What this is: the short list Tomas's goal asks for. Everything cc-sandbox ships today is built and
accepted for **solo** (one owner, hp-ubuntu). A company has many owners, a partner's cluster and
a security person who reads the audit. This page lists what breaks that, once, in one place.

Why it exists: the gaps are spread over a dozen "Known gaps" sections. Nobody can plan the company
step from those.

How it was made (2026-12-03, from main `4ac46d9`): every Known gaps / Known limitations /
Irreversible / backlog / COMPANY-TIER passage in the docs listed in each row, the ❓ answers under
`cc-tree show cc-sandbox`, and the commit messages since 2026-11-19 that say "known gap" or
"COMPANY-TIER" (0fdede2, c784886, cb4ecc2).

**Read it as an estimate.** Sizes are a judgement, not a plan: XS under an hour, S a few hours,
M about a day or a design call, L several days or a new service. "Blocker" means: do not give
a company's staff sessions until this is done. Short wording on purpose: the repo is public, so no
exploit detail here.

**The one thing under most rows:** today `tomas` can `sudo` and use docker on hp, so one session
as `tomas` can read every key on the box. Gate M (the root install) takes that away. A company
install without Gate M is not a company install. Rows that only exist "until Gate M" are folded
into G1 below, not repeated.

## The table

Source column: `file:line` in `docs/`, or a cc-tree node id (`#xxxx`).

### Fence

| Item | Why it matters for a company | Size | Source | Blocker |
|---|---|---|---|---|
| Open web route: any process in the fence reaches any public host on 443 (a logged tunnel; private addresses and a short deny list are refused) | Anything in the fence can send company data to any public host. Solo accepted it (Q19, 455v); a company will not | M | cc-unified-model.md:256, :344; #6v2c; #455v | **yes** |
| Package mirrors (U15b) and a per-profile allowlist are the planned fix for the open route. The allowlist is built (#5qvc: profile `web: {mode: allowlist, allow: [...]}`, checked by the egress door on every CONNECT); no shipped profile uses it yet, and mirrors are not built | The fix for the row above | M | cc-unified-model.md:263; cc-unified-model-build-plan.md:1158 | yes (with the row above) |
| No second layer under the egress door (systemd `IPAddressDeny`, `TasksMax`, tunnel cap) | One bug in the door's address check has nothing behind it | S | backlog-security.md:29, :53 | no |
| Runaway cost: only the vendor's monthly cap; the doors keep no budgets | A looping session spends the company's money, or one person's plan window | M | cc-unified-model.md:340; #24wy | no (yes if keys are company-paid) |
| Redaction misses what rules cannot detect; tool results are not scanned | Personal data in logs or query results reaches the agent and the vendor | L | cc-unified-model.md:334; mcp-endpoint.md:462 | no |
| Fence shares the host kernel (docker + runc) | Company tier wants gVisor or Kata, with a sidecar | L | cc-unified-model-tiers.md:121, :130 | no (yes for hostile code) |
| First production pin is hp only; future-two is not in the pin (H2 waiver) and the rule table has no root-path run | A pod on future-two must not run this pin as if it passed | M | install-sitting.md:564-565; gate-m.md:393; #55b2 | yes, if pods are in scope |

### Doors (model, egress, hub spoke)

| Item | Why it matters for a company | Size | Source | Blocker |
|---|---|---|---|---|
| Doors are built, not installed; the model door has no credential | Nothing in the fence reaches a model until it is installed | M | gate-m.md:390-391 | **yes** |
| Model credential is one subscription setup-token (the owner's) | A company needs its own key or per-team billing, not Tomas's plan | S | gate-m.md:391; #3e4g | **yes** |
| `revoke_doors` is empty until the doors exist, so pod tokens expire instead of being revoked | A leaver's or compromised session cannot be cut off on the spot | S | gate-m.md:386; backlog-security.md:39 | yes |
| No door failover; the door is one process on one host | One restart stops every session's model access | L | cc-unified-model-tiers.md:124 | no |
| Token renew is not wired: a session lasts at most 12 h | Long jobs die at hour 12 | M | backlog-security.md:51 | no |
| No forwarder for docker fences until `docker_doors` is set and the sidecar digest is pinned | Doors do nothing until this is on | S | gate-m.md:387 | yes (part of install) |

### Identity and signing

| Item | Why it matters for a company | Size | Source | Blocker |
|---|---|---|---|---|
| One owner. Per-user OAuth custody and token exchange (RFC 8693) are descoped to company tier | An agent must never have more access than its owner. Today it is one shared identity | L | cc-unified-model.md:321-326; cc-unified-model-tiers.md:119 | **yes** |
| Google access is a service account, not the owner; Notion not covered | Access drifts from the person's own; Notion data is out of reach | M | cc-unified-model.md:327-329 | no |
| Identity and secrets backends (Keycloak, OpenBao) not built; keys are files under `/etc/ccsbx` | No rotation, no central revoke, no per-person keys | L | cc-unified-model-tiers.md:120 | **yes** |
| Push and PR run as the owner with his token, as a solo shortcut ("must not ship to a company") | Staff would push under one person's name; company needs a non-owner uid and its own GitHub App | M | architecture.md:212; backlog-security.md:28; #4a3g | **yes** |
| Protected branches beyond main/master (`release/*`) not covered | A session could push to a release branch; GitHub-side protection is Tomas's step | S | backlog-security.md:27 | yes |
| Hub admin secret's trust boundary is the owner uid | Any owner's process can reach the hub | S | backlog-security.md:38 | no |

### Policy and approval

| Item | Why it matters for a company | Size | Source | Blocker |
|---|---|---|---|---|
| Approval is a TOTP code from one phone, typed on the same host; no passkey/WebAuthn on a separate device | A session that controls the terminal can show one render and submit another | L | policy-server.md:168; cc-unified-model-tiers.md:105 | **yes** |
| Template changes are not made by a second person | One person can widen the rules and approve the widening | M | policy-server.md:168 | **yes** |
| Policy store is one local file store, not replicated; no Postgres | Lose the disk, lose every template and the audit | M | policy-server.md:169; cc-unified-model-tiers.md:118 | yes |
| Approvals are unsigned; no Cedar analyser in CI proving "no permit reaches a never action" | Nobody can prove the ceiling holds after a template edit | M | policy-server.md:169-170 | yes |
| Grant approvals (`grant.request`) answer `not_built` unless the hostd drop-in is applied | Staff cannot ask for more access | S | architecture.md:233; install-sitting.md A3; #2rvs | yes |
| No push notice for pending proposals; one lockout for all code-gated verbs | A second approver never sees the queue; one bad code locks everyone | S | policy-server.md:162, :159 | no |
| Nobody watches the audit; no volume detection or alerting | The log exists but no one reads it | M | cc-unified-model.md:338; cc-unified-model-tiers.md:123 | **yes** |
| Policy vocabulary (`Session::"sid/gN"`, `Action::"mcp__server__tool"`) is not accepted yet | Changing it later rewrites every template | XS (decision) | policy-server.md:138; #3re3 | **yes** (decide first, it is irreversible) |
| Data flow (read under one permission, send under another) is not solved by Cedar | Defence is narrow tools and the diff, not policy | L | policy-server.md:164 | no |

### MCP

| Item | Why it matters for a company | Size | Source | Blocker |
|---|---|---|---|---|
| One vendor login serves every caller (Magnific, gtm, whimsical) | Every staff session acts as Tomas at the vendor; only the policy decision separates them | L | mcp-endpoint.md:254-255 | **yes** |
| Unfenced callers are one principal `hp-host`; no per-project grants | Staff on the host cannot be told apart | M | mcp-layer-path.md:162, :183; mcp-endpoint.md:395, :462 | **yes** |
| Pod sessions have no MCP route (`k8s_doors` not wired) | future-two sessions have no tools | M | mcp-endpoint.md:479 | yes, if pods are in scope |
| Real vendors untested (only against a fake); no proactive refresh; no step-up auth | First real login may fail; tokens die when idle | M | mcp-endpoint.md:258, :265, :271 | no |
| Every tool of a granted server is allowed (no per-tool policy at the door) | Grants are coarse | S | mcp-layer-path.md:162 | no |
| Tool results are not redacted; a vendor that echoes a key gets it to the agent | PII and secrets pass to the model | L | mcp-endpoint.md:463, :468 | no |
| db-ops: results are unredacted; the role's reach is the agent's reach; Postgres 16 only | Company databases hold PII; the only guard is column grants | M | db-ops.md:250-257 | yes, per database |
| k8s-ops: the token can read every pod in the app namespace; long-lived token (K10) | A stolen token reads other apps' logs | M | k8s-ops.md:202-208 | yes, per cluster |
| Wrapped stdio servers are shared across callers; stateful servers see one client | Cross-user state leaks | M | mcp-endpoint.md:474 | no |

### Host and root install

| Item | Why it matters for a company | Size | Source | Blocker |
|---|---|---|---|---|
| **G1:** Gate M (the root install) is not done: `tomas` can still `sudo` and use docker, so every key file is readable | Every security claim in the other rows assumes Gate M | M | gate-m.md; install-sitting.md; mcp-layer-path.md:162 | **yes** |
| FD3 (host git commit/push/PR) installed, not proven live under hostd's sandbox; `gh` not on its path | The only way a session ships code | S | gate-m.md:388 | yes |
| Repo form of a worktree is `not_built` in helper mode and in pods | Starts only by an existing path | M | gate-m.md:163, :384 | no |
| Policy server, MCP endpoint, db-ops, k8s-ops: built, never run as root | Expected output is from the code, not from a run | M | install-sitting.md:582-703 (A1-A6) | **yes** |
| Normal start in a folder a sandboxed session wrote to (steering files) | Agent-written files are untrusted; staff open them | S | #2q42; architecture.md:208 | no |
| Image tests cannot run without docker for `tomas` after Gate M | CI evidence goes blind after the install | M | #2ssd | yes |
| Sidecar image digest changes with every code merge | Every release is a manual re-install | S | gate-m.md:406 (LATER 8) | no |

### Ops and backups

| Item | Why it matters for a company | Size | Source | Blocker |
|---|---|---|---|---|
| Backups cover the memory store and restic on hp only; none for the policy store, TOTP seed, MCP token store or `/etc/ccsbx` keys | Lose hp, lose approvals and logins | M | gate-m.md:207-248; policy-server.md:169 | **yes** |
| The audit and door logs sit in journald, readable by `adm` | A company wants its logs shipped and kept | M | backlog-security.md:30; cc-unified-model-tiers.md:123 | yes |
| The Mac helper retirement (kubectl) waits on k8s-ops install | Two paths to the cluster | S | install-sitting.md:699 | no |
| The hub is still a docker container; deploy gate and hub secret come later | Messages between machines are unreliable | M | gate-m.md:385, :404 (LATER 6); #2xq4 | no |
| No per-company ops doc set (`artifacts/gitops.md` exists for this repo only) | A client's operator has no runbook | S | artifacts/gitops.md | no |

### Multi-machine and multi-owner

| Item | Why it matters for a company | Size | Source | Blocker |
|---|---|---|---|---|
| k3s launcher check, tailnet ACL paste, SHARED merges (k3s PR #20, #21) not done; doors manifests wait for image digests | No pod session can start | M | gate-m.md:399-401 (LATER 1-3); architecture.md:246 | yes, if pods are in scope |
| Messaging: SQLite hub, one machine, not durable; a message to a machine that is down is dropped; no signed envelopes | Company needs a durable inbox on Postgres (#4tq4) and a scoped directory | L | cc-unified-model-tiers.md:122, :137; cc-unified-model.md:356; unified-model.md:127; #4tq4 | no |
| Many owners: today `ccsbx` knows one owner per host | Staff would share the owner's uid or need per-owner users | L | cc-unified-model-tiers.md:114; architecture.md:212 | **yes** |
| Cockpit failover is manual; the cockpit runs on one machine | Fine solo, not for a team | M | #2w5g; cc-unified-model-tiers.md:63 | no |
| Mac has no mint and no fence parity (docker socket belongs to the user) | Staff laptops cannot run fences safely | L | architecture.md:221; cc-unified-model-tiers.md:130 | no |

## Top 10: change these first

Ordered by what unblocks the rest. Each is a blocker above.

1. **Run Gate M (G1).** Everything else assumes `tomas` can no longer read the keys. Until then no other fix means anything.
2. **Accept or change the policy vocabulary (#3re3).** It is the only irreversible item: every template is written against it, so decide before anyone writes one.
3. **Install and run the doors and the policy server as root, once each.** Built from code and dry runs only; the first real run will find what the docs did not.
4. **Close the open web route (Q19).** Replace it with a per-profile allowlist and package mirrors; this is the widest way out of the fence.
5. **Give push and PR a non-owner identity.** The solo shortcut runs as the owner's token; a company needs its own GitHub App and uid.
6. **Per-user identity: OAuth custody and token exchange.** The rule "an agent never has more than its owner" cannot hold with one shared login.
7. **Move approval off the host.** A passkey on a separate device, and template changes by a second person, replace a TOTP code typed on the same terminal.
8. **Back up and replicate the policy store, TOTP seed, MCP tokens and `/etc/ccsbx`.** Today losing hp loses every approval and login.
9. **Per-caller MCP identity and a company model key.** One vendor login and one subscription token serve everyone now.
10. **Someone reads the audit.** Ship the logs out of journald, add volume alerts, and name the person.

Not in the top 10 but close: `revoke_doors`, the future-two H2 waiver, the CI Cedar analyser, door failover.

## Irreversible, known limitations

**Irreversible:** none new. Items 2 and 6 name the two existing one-way doors: the policy vocabulary
(policy-server.md:138) and the session pass as identity (mcp-layer-path.md:149, PROPOSED).

**Known limitations of this page:** sizes are estimates; the "blocker" column assumes a company
that runs fences on one or two hosts of its own. A company that only wants pods would add
the rows marked "if pods are in scope". Rows are copied from the docs named in the source column;
when a doc changes, this page does not follow, so re-read the source line before acting on a row.
