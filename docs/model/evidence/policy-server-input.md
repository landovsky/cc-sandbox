---
class: immutable
type: evidence
title: "Security architecture components: Tomas's policy-server input (evidence)"
event_date: 2026-12-03
genre: transcript
---

What this is: Tomas's own design note on agent-proposed, human-approved per-task permissions (Cedar, MCP gateway, policy server), copied verbatim from a temporary file on 2026-12-03. Why it is here: the source for the parked policy-server design (cc-sandbox:#2f3e); the original was in a delete-after-use folder.

# Security architecture components

Agent-proposed, human-approved, per-task permissions for MCP-based agents.

## Goal

- Before starting work, the agent looks at the task, explores, and proposes the permissions it needs: **actions plus the entities they act on**.
  - Example: onboarding a pharmacy means updating certain DB fields and sending certain emails to certain addresses.
- A human approves the plan before any work starts.
- Everything has to be open source and self-hostable. No hosted or proprietary services.
- This is being built by stitching existing pieces together. Nothing off the shelf covers the whole loop.

## Architecture

1. The MCP server exposes its actions and its entity model.
2. The agent discovers them and builds a **Cedar policy** for the task.
3. The agent submits the policy for approval.
4. Approval happens **outside the agentic system**, and the approved policy is stored in the policy server.
5. At run time, the MCP gateway checks every tool call against that policy through the checker. Each call is **allowed or rejected**, with no mutations.
6. Signing isn't needed as long as the agent can't reach the policy store.
7. The policy must be **bound to the requesting agent session**, so that no other agent can use it, on purpose or by accident.

## Components

- **Cedar** (AWS, open source under Apache 2.0)
  - The policy language and decision engine.
  - Approved policies (principal, action, resource, conditions) are evaluated against each tool call.
  - Templates cover pre-approved scopes.
- **agentgateway** (Solo.io, open source)
  - The MCP gateway.
  - Routes agent tool calls, and its **ExtMCP** hook calls the checker with already parsed tool calls.
  - ExtMCP fails closed by default.
- **SPIFFE / SPIRE**
  - The identity component on k3s.
  - Issues each agent sandbox pod a short-lived, unique identity (agent type + session).
  - That identity becomes the Cedar principal, which binds the approved policy to that agent.
- **Policy server** (custom)
  - Stores policies, renders them in human-readable form, and exposes APIs for the approval UI.
  - Reads the agent type and session from the SPIFFE identity to pick a template and bind the policy.
  - Ignores any identity the agent claims in the request body.
- **Checker** (custom)
  - Sits behind agentgateway's ExtMCP hook.
  - Loads the session's policy, supplies facts, asks Cedar for a decision, and keeps the tallies.

## Approval modes

- **Templates per agent type.** Example: the onboarding agent working on pharmacy 123.
  - A request that matches the template exactly is **auto-approved**.
  - The resource (for example "pharmacy 123") comes from the human who started the task, never from the agent.
  - The agent type is proven by its workload identity, not claimed.
- **Escalation.** When a request goes beyond its template (for example, one extra field), the policy server can be set per workload to **send it to the human** instead of rejecting it.
  - The best view for this is a diff against the template.

## Feasibility

- Checking whether the user can actually do something (for example, whether they can write a document) belongs in the **agent's policy-making skill**, not in the policy server.
  - This keeps the policy server small and stops it from needing credentials for every downstream system.
- The downstream provider (Google, the database, and so on) always has the final say at run time.
- The check is best effort and depends on the MCP server offering it. Anything that can't be checked is marked **"unverified"** in the plan.
- In your own MCP servers, make a "what can this user do on this entity" tool standard.
- **Thinking exercise:** an employee's agent drafts an RFP section through a Google Docs MCP server signed in as that employee.
  - The policy can never grant more than the user's own rights.
  - If the document is read-only for the user, the plan should say so and propose a fallback: a new document, suggestions, or an access request to the owner.

## Open questions

1. **Plan drift mid-task.** How does the agent ask for a top-up permission without constantly asking for tiny additions?
2. **Data flow, not just actions.** The agent could read sensitive data under one permission and send it out under another. Cedar alone doesn't solve this.
3. **Prompt injection.** Content could steer the agent into asking for broader scope. How do you spot a plan that looks reasonable but has been steered?
4. **Approval fatigue.** What's the escalation budget, and when should a template be widened?
5. **The policy server as crown jewels.** Who can edit templates, and how are changes audited? Failing closed during an outage stops every agent.
6. **Credentials behind MCP servers.** A broad credential combined with a server bug bypasses the gateway.
7. **Testing.** Keep a set of "this must be denied" cases in CI.

### Discovery-phase exfiltration

- The discovery phase reads everything. That's acceptable only if no data can leave without the user's permission.
- **Splitting roles** (discovery agent vs executor) only helps partly. The leak moves into the contract between them.
  - The contract must be narrow and typed: IDs, field names and enums, with no free text.
- **Complementary measures:**
  - **No egress during discovery.** The sandbox can reach read tools only.
  - **Templated egress.** Emails go only to approved recipients, through templates with typed slots.
  - **Information-flow control.** CaMeL from Google DeepMind and FIDES from Microsoft do this, but they're research-grade.
  - **Human review of outgoing content** for high-risk actions.

## Checker component: design considerations

### Sequence

Agent → MCP request → **agentgateway** → **checker** (through ExtMCP) → loads the session's approved policy → **Cedar** evaluates → allow or deny.

### Cedar's capabilities

- Cedar ships with its own evaluator: a Rust library, Go and Java bindings, and a WASM build.
- Matchers:
  - comparisons
  - `like` with wildcards
  - `in` for hierarchies
  - set operations (`contains`, `containsAny`)
  - extension types for IP ranges, decimals and date-times
- It deliberately has **no I/O, no regex and no string length**. That keeps evaluation deterministic and formally analysable.

### The checker supplies facts, not logic

- It computes derived values (URL parameter bytes, calls so far, bytes in and out) and entity data from Postgres.
- It passes them to Cedar as context and entities, and Cedar does the comparing.

### State and quotas

- Cedar is **stateless**. The checker keeps per-session tallies (call counts, bytes) in **Redis**, using atomic increments, and increments only on allow.
- Quotas (for example, at most 20 emails and 50 fetches) can live **in the approved policy**, so they're approved together with the actions.
- agentgateway's rate limiting works as a crude global safety net underneath.

### Egress

- The sandbox network is **default-deny** (Kubernetes NetworkPolicy or Cilium).
- Every outbound path goes through either the **MCP gateway** or a network **egress proxy** with a domain allowlist and logging, such as Stripe's Smokescreen.
- Not practical to send through MCP: browsers, package managers, git, the model API and DNS.
  - These go through the proxy, a caching mirror with an allowlist, or a plain allowlist.
- Byte counts come from the checker for MCP traffic and from the egress proxy for everything else, all in the same per-session tally.
- Size and frequency limits **detect** leaks rather than prevent them. The allowlist does the real work.

### Less obvious egress holes

- writes that people outside the session can read (public profiles, shared documents)
- reads that carry data out (URL query strings, DNS)
- rendered Markdown images in the approval UI or chat
- sharing changes, calendar invites, webhooks
- code execution and package install scripts
- logs and telemetry that receive tool arguments
- the model provider, which is an accepted trust boundary but should still be documented
