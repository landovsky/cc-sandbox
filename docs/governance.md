---
class: living
type: entry
tier: canonical
title: "cc-sandbox — Documentation Governance"
covers: [docs/_types.yml, .docgov/manifest.yml]
last_verified: 2026-11-28           # steward attestation — written today at adoption
description: >
  How this repo governs its docs: the class × tier × type model, the repo type enum,
  the 5-doc minimum set, what each class means in cc-sandbox, and the enforcement.
---

# cc-sandbox — Documentation Governance

This repo follows the portable **documentation-governance model `0.3.1`**
(pinned in [`.docgov/manifest.yml`](../.docgov/manifest.yml)). The normative master lives at
`~/git/doc-governance/spec/model.md` (github.com/landovsky/doc-governance) — read it for
rationale; this page is the in-repo, citable summary. Adopted 2026-11-28 (cc-sandbox:#2r5d,
[ADR-0001](decisions/0001-adopt-doc-governance.md)).

## What to trust, from the front matter alone

| `class` | what it is here | may an agent treat it as binding? |
|---|---|---|
| `living` | current fact: the design, the contracts, the runbook, the indexes | yes, while `covers[]` has not moved past `last_verified` (`bin/docgov sweep` says when it has) |
| `transient` | a dated working note: plans, HITL lists, one-sitting procedures, the working log | `status: active` = current intent, not system state; `shipped`/`superseded`/`killed` = history only |
| `immutable` | frozen: night reports, ADRs (`tier: canonical`, true as of `date`), and raw evidence: surveys, spikes (`tier: source`, never cite) | as of its date only; `source` never |

`tier` is derived from these (canonical / source / archive). The generated map in
[`MAIN.md`](../MAIN.md) lists only what is citable today; evidence and retired notes stay in
the repo but out of the map.

**`doc_status:`** — docs written before adoption had their own free-text `status:` ("draft",
"approved direction; …"). That text is kept under `doc_status:`; the model's `status:` is the
closed enum. `doc_status` is not read by any tool.

**Scope.** `docs_dir` is `.`: every `*.md` in the repo outside dot-directories is governed
(`docs/`, `artifacts/`, `spike/`, `config/`, the root).

## The model in one paragraph

Every governed `.md` declares, in YAML front matter, a maintenance **`class`**
(`immutable` — never edit, supersede · `living` — keep fresh against `covers[]` code ·
`transient` — edit until its `status` resolves), a derived citeability **`tier`**
(`canonical` cite it · `source` raw evidence, inform only · `archive` history), and a
repo-local **`type`**. Trust is computed from front matter alone — see the front-matter
schema reference (canonical model: the docs-governance master at `~/git/doc-governance` —
`spec/front-matter.md`, `spec/model.md`) and the `CITABLE` predicate. `tier`
is **derived, never hand-set**.

## Repo type enum

The types this repo recognizes — each declaring its default `class`, `raw:` flag, and
required fields — live in **[`docs/_types.yml`](_types.yml)**. Adding a type is one line;
it never changes the model. Attributes (phase, domain, language) are never types.

## Minimum set (4 of 5 present)

| Member | class / type | Why |
|---|---|---|
| `README.md` | living / entry | what the repo is, how to run/test |
| `MAIN.md` | living / entry (**generated** index) | the one navigation surface |
| `CLAUDE.md` (= `AGENTS.md`) | living / entry | agent conventions — **not present yet**: the repo has no root `CLAUDE.md`; adding one changes every agent session here, so it was left for a separate decision |
| `docs/governance.md` | living / entry | this page — the grammar, in-repo |
| `docs/decisions/` + `ADR-0001` | immutable / adr | rationale; [ADR-0001](decisions/0001-adopt-doc-governance.md) adopts this model |

## Enforcement

`docgov` runs the gate. CI fetches the version pinned in `.github/workflows/docs.yml`, so
what blocks a merge is a tagged upstream, not whatever happens to sit in `bin/`.

| Command | When | Blocking |
|---|---|---|
| `docgov check` | every PR | **yes** — front matter, tiers, `covers[]` existence, dead links, ADR numbering, `**Proof:**` citations, repo-local rules |
| `docgov index --check` | every PR | **yes** — fails when the generated map is stale |
| `docgov index --write` | after any front-matter edit; nightly | — regenerates the map |
| `docgov sweep` | nightly | no — advisory freshness drift |
| `docgov adr next` | before writing an ADR | no — the next number free on every visible branch |

The index file (e.g. `MAIN.md`) is an **artifact**, never a hand-kept registry: the region
between `<!-- docgov:index -->` markers is generated from front matter and an edit to it is
lost on the next run. Prose outside the markers is yours and survives.

### Repo-local rules

A house rule belongs in `.docgov/checks/<name>.py`, **not** in a patch to `bin/docgov` —
CI fetches the pinned upstream, so a patched CLI never runs in CI and is overwritten by the
next version bump.

```python
def check(root, doc, fields):
    """Return [(message, front_matter_key | None), …]. Findings gate like any built-in."""
    return [] if fields.get("domain") else [("house rule: domain required", "title")]
```

`fields` is the front-matter dict and also carries `.covers`, `.text`, `.types`,
`.manifest`, `.tier` and `.derived_status`. A module may export
`sources(root, doc, fields) -> [path, …]` to add drift anchors beyond `covers[]`. Modules
named `_*.py` are helpers. A rule that raises, or fails to import, is a finding.

To grandfather a doc against **one** check rather than all of them, name it in
`.docgov/.doc-todo`:

```
docs/legacy/old-thing.md  # check:house_rule — grandfathered for the house rule only
```
