---
class: living
type: reference
title: "cc-sandbox architecture: a walkthrough"
covers:
  - cmd/
  - internal/
  - units/
  - image/
  - image-side/
  - profiles/
last_verified: 2026-12-03   # §2.6 updated for FD2 (#4fgv); rest checked against the code on main 74cb1a1, hp's live state and `cc-tree show cc-sandbox`
description: "One short walkthrough of the whole cc-sandbox system: the picture, each component's role, state, contract and open decisions, the fenced day, what to read next, and the jargon."
---

[Index](README.md)

# cc-sandbox architecture: a walkthrough

What this is: the short overview of cc-sandbox, for walking through it component by component
(cc-sandbox:#4y6w). It exists because the other docs run to about 88k words and none gives the
whole picture. It describes what exists and what is planned, and proposes no design.

**State words, used strictly.** *Built* = the code exists. *Merged* = on cc-sandbox `main` (or
the named branch). *Deployed* = installed and running on hp. *Proven* = it ran on hp with the
real pieces. **As of 2026-12-03 nothing is deployed and nothing is proven:** Gate M has not run.
hp has no `ccsbx-root`, no hostd or signer unit, and `tomas` is still in the `docker` group.
Every fence run so far was in direct mode or against a stub.

## 1. The picture

The system as it will run on the first fenced day (C25), on hp. Dashed boxes have no code yet.

```mermaid
flowchart LR
  subgraph HP["hp-ubuntu (host)"]
    subgraph ROOT["root install (Gate M)"]
      RT["ccsbx-root<br/>fixed-verb root door"]
      SG["ccsbx-signer<br/>uid ccsbx-keys, machine key 🔑"]
    end
    HD["ccsbx-hostd<br/>uid ccsbx: journal, verbs,<br/>messages, start API"]
    CT["cc-tree + cc-tree-web<br/>(the cockpit)"]
    HUB["session-bus hub :4011<br/>(docker today)"]
    subgraph FENCE["fence: docker, --internal network, no secret"]
      AG["Claude Code + ccf layer<br/>git shim"]
      OB[/"outbox / inbox"/]
    end
    FWD["forwarder (per session)<br/>token + PoP key"]
    subgraph DOORS["doors (planned on hp, own uid)"]
      MD["model door ccsbx model 🔑<br/>(built, not installed)"]:::missing
      ED["egress door: web CONNECT"]:::missing
    end
    GIT["host git: commit, push, PR<br/>as the owner"]:::missing
  end
  ANT[(Anthropic)]
  WEB[(public web)]
  GH[(GitHub)]
  subgraph F2["future-two (k3s), later"]
    POD["fence pods + sidecar (M8)"]
    KD["doors as pods (M1)"]:::missing
  end
  CT -->|start| HD
  HD -->|sudo -n| RT
  RT --> FENCE
  RT -.->|mint token| SG
  AG --> FWD --> MD --> ANT
  FWD --> ED --> WEB
  AG --> OB --> HD
  HD --> GIT --> GH
  HD <--> HUB
  HD -->|events| CT
  RT -.->|pod-create, later| POD
  classDef missing stroke-dasharray: 5 5
```

**How one request flows.**
1. Model: Claude Code sends to `http://fwd:8080` with a dummy key. The forwarder adds the token
   and a proof; the model door checks both, swaps in the real credential and calls Anthropic.
2. Web: `HTTPS_PROXY` points at the forwarder, which tunnels only to the egress door. The door
   refuses private addresses and logs session, host and bytes.
3. Push: `git commit` and `git push` in the fence are a shim that writes an outbox request;
   hostd does the real commit and push on the host.
4. Today steps 1 to 3 stop at a gap: no door exists and hostd answers `git.*` with `not_built`.
   `ccsbx-root run` starts the docker fence's forwarder (FD1), tested only with a fake docker.

## 2. Components

### 2.1 The fence
- **Role.** The container the agent runs in: one worktree, no secret, no network except the doors.
- **Where.** `image/Dockerfile`, `internal/backend` (docker), `internal/settings` (managed
  settings), `internal/seccomp`. Image `ghcr.io/landovsky/ccsbx-fence@sha256:c0b52c…`.
- **State.** Built, merged, image published. Not deployed, not proven.
- **Contract.** No secret inside (inv 2); read-only gitdir; seccomp; no agent in the docker group (inv 14).
- **Unknowns.** None new. (`out/requests` is created by the backend since c2f04a1.)
- **Decisions.** **66bv** Where does C25's fence run? Rec: docker on hp.

### 2.2 The forwarder
- **Role.** A per-session helper next to the fence. It holds the token and key and signs a proof
  on every door call.
- **Where.** `internal/fwd` (`ccsbx fwd`). On pods it lives in the sidecar (`internal/side`,
  image `ghcr.io/landovsky/ccsbx`).
- **State.** Built, merged. **Docker (FD1):** `ccsbx-root run` mints the token (signer asked as
  root, `--allow-root`) and starts `ccsbx-fwd-<sid>-g<gen>` before the fence. Tested with a fake
  docker and in direct mode only. Not deployed, not proven.
- **Contract.** The token never enters the fence (Q8). It never routes approval paths.
- **Topology (docker).** fwd sits on two networks: the fence's per-generation `--internal` net
  (the fence finds it as `fwd` via `--add-host`) and the shared `ccsbx-doors` net, also `--internal`
  (`172.31.250.0/24`). Only forwarders join `ccsbx-doors`. A door is a host service on its gateway
  `.1` or a container on it. fwd listens only on its fence-net address. Routes: `http://fwd:8080/model`
  and, with an egress door, `HTTPS_PROXY=http://fwd:8081` (CONNECT through the egress door; the
  door contract is in `internal/fwd/connect.go`). Keys: `ccsbx-root run --help`.
- **Unknowns.** Never run with real docker (blocked until Gate M). A host-service door needs a ufw
  allow on the doors bridge (FD2/FD4).
- **Decisions.** None open.

### 2.3 Token, signer and machine keys
- **Role.** A session's identity before it starts: a short-lived token signed by the machine key,
  bound to a per-generation key.
- **Where.** `internal/token`, `internal/signer`, `cmd/ccsbx-signer`, `internal/machines` (the
  trusted-key list, M9), `config/machines/`.
- **State.** Built, merged. The signer unit is not installed.
- **Contract.** Host keys live under a uid no session runs as (inv 12). A copied token is useless.
- **Unknowns.** Nothing uses M9's list yet; `config/machines/` has no machine files.
- **Decisions.** None open.

### 2.4 ccsbx-root and the root install
- **Role.** The only root code: fixed verbs (`run`, `stop`, `attach`, `pod-create`, `relay-mint`…).
  The installer creates the users and units and strips hp's root paths.
- **Where.** `cmd/ccsbx-root`, `internal/rootcmd`, `units/install-linux.sh`, `units/systemd/`.
  Procedure: [`gate-m.md`](gate-m.md).
- **State.** Built, merged, tested without root. Never run as root.
- **Contract.** The caller is hostile: arguments checked, image pinned by digest, only `ccsbx` may
  call it (one NOPASSWD rule).
- **Unknowns.** P15 (what breaks on hp when docker, lxd and NOPASSWD sudo go away) has 24 open rows.
- **Decisions.** **4vwb** P15: your six answers (`docs/night-1-hitl.md` §2). Then **Gate M** itself
  (#4x65, about 55 min).

### 2.5 ccsbx-hostd, the session daemon
- **Role.** One per machine. It starts sessions, reads outboxes, stamps senders, runs tree verbs,
  delivers messages and journals events for the cockpit.
- **Where.** `cmd/ccsbx-hostd`, `internal/{hostd,journal,verbq,start,worktree,remotestart}`.
  Unit `ccsbx-hostd.service`, socket `/run/ccsbx-api/hostd.sock`, tailnet `:7480` (M2a).
- **State.** Built, merged. `ccf.*` and `msg.*` are handled. `git.commit|push|pr` are handled
  (`internal/gitship`, FD3; direct mode proven, helper mode waits on Gate M). `grant.request` answers
  `not_built`. The repo form of a worktree works only in direct mode.
- **Contract.** Identity comes from which outbox a file landed in, never from its text (inv 1).
  Cockpit down loses visibility, never progress (inv 28).
- **Unknowns.** Never run as its own uid.
- **Decisions.** **2dsc** Over the tailnet, may the owner deliver, prompt, replace or steal without a
  secret? Rec: keep them local-only (applied) until the portable cockpit (M5).

### 2.6 The model door
- **Role.** Holds the model credential (subscription setup-token or API key), injects it, and
  redacts secrets in everything sent to the provider.
- **Where.** `ccsbx model` in `internal/model` (FD2); redaction in `internal/redact` (cc-secret-proxy's
  rules engine, vendored at 916e352); unit `units/systemd/ccsbx-model.service`, installer
  `units/model-install.sh` (dry run by default). Spike: `spike/u4s.md`.
- **State.** **Built, not installed** (Gate M). Unit tests against a fake Anthropic and a cross test
  with the real forwarder; twins `model-door-allow`, `-no-token`, `-subscription-headers`,
  `-redaction` and `upstream-limit-passthrough` are real at unit level. `dev-default` allows
  `subscription` billing. No real setup-token has gone through it: the second token is installed on
  Gate M day (`units/model-install.sh --credential subscription --apply`, then `--probe`).
- **Contract.** T1 (provider leak). Token + proof (aud `ccsbx-model`) on every call; the signed
  billing claim picks the credential (`stub` and unconfigured billings get 403). It strips the inbound
  `authorization` and `x-api-key` (upstream checks `x-api-key` before the bearer, measured). The
  credential file must be 0600 and owned by `ccsbx-model`, is re-read per call, never logged; an
  upstream 401 marks it dead until the file changes. Bodies pass unchanged except redactions; one
  log line before the call (or 503) and one after, with tokens and no text.
- **Unknowns.** Redaction is rules only (no known-values index at the door): a secret with no known
  shape passes, and base64 image/PDF data is not scanned. Headers are an allowlist of five; a
  secret-shaped header/query/path value or JSON key refuses the call. Whether `claude-haiku-5-5` (the `--probe` default) is on the subscription.
- **Decisions.** None open. **2bv6** (doors on hp, own uid) and U4s are applied.

### 2.7 The egress door
- **Role.** Every other way out: web fetch (CONNECT), git smart-HTTP and the GitHub API with
  short-lived App tokens.
- **Where.** Planned as `ccsp egress` (U15, U16). The forwarder's routes exist in `internal/fwd`.
- **State.** **No code.** The rule twins `webfetch-open-logged` and `webfetch-private-refused` in
  `tests/rules.toml` are `pending`.
- **Contract.** Fails closed (inv 17). No private address, nothing injected on CONNECT.
- **Unknowns.** The open route is an exfil channel (accepted, Q19). The tiers doc and C25's Accept
  still say "allowlisted" and "mirrors".
- **Decisions.** **455v** Does "open" cover every process in the fence, not only WebFetch? Rec: yes,
  then fix the three texts in one commit.

### 2.8 Git
- **Role.** Reads in the fence; writes on the host, hooks off.
- **Where.** `image/git-shim` (fence), `internal/gitroute` (H1, host runner), `internal/worktree`
  (R-WT), `internal/side/gitops.go` (pods).
- **State.** Built, merged. One real private fetch is Gate M step 6. Push and PR: hostd as owner
  (`internal/gitship`, SOLO-ONLY), proven in direct mode against a local remote and a fake gh.
- **Contract.** No worktree hooks on the host (inv 24). No force-push and no push to main.
  Agent-written steering files are untrusted (inv 25).
- **Unknowns.** The fence opens a PR with `git pr -t TITLE` (shim); there is no `gh` in the image.
- **Decisions.** **4a3g** Push and PR done by the host as owner on the solo day? Rec: yes. It
  departs from inv 4 and must not ship to a company.

### 2.9 Messaging: hub and relay-mint
- **Role.** Session-to-session messages. The daemon stamps and signs; the hub only routes between machines.
- **Where.** `internal/{hubsend,hubspoke,stamp,msg}`, `ccsbx-root relay-mint`
  ([spec](relay-mint-spec.md)), the hub in `~/.dotfiles/session-bus`.
- **State.** Built. cc-sandbox side merged. The hub changes are on dotfiles `n1-c` (pushed, not
  deployed). The live hub is still the docker container, so relay-mint refuses by design.
- **Contract.** Authority never travels as text (inv 6). Root registers only a key's public half.
- **Unknowns.** The Mac cannot mint (hp only).
- **Decisions.** **3cy2** May sandbox relays type into host sessions? Rec: the manager only
  (applied). **2xq4** Deploy dotfiles `n1-c`, `n1-f` and `n1-g-cc` at one gate after Gate M, with you
  present? Rec: yes.

### 2.10 Approvals
- **Role.** A low-tier grant (one extra route or repo for one generation), decided with a Telegram code.
- **Where.** Planned as P7 (the door's owner listener) and C17 (grant cards in cc-tree).
- **State.** **No code.** hostd answers `not_built`. `e2e/05-approval` only skips.
- **Contract.** Only a human with a proof widens a grant (inv 5). The forwarder never routes
  `approve`.
- **Unknowns.** None.
- **Decisions.** **2rvs** Approvals as a known gap for the first day? Rec: yes.

### 2.11 cc-tree and cc-tree-web (the cockpit) and the ccf layer
- **Role.** cc-tree starts fenced sessions and shows their events. The ccf layer in the fence turns
  tree verbs into outbox requests.
- **Where.** `~/.dotfiles/bin/lib/cc_tree_{fence,follow}.py`, `~/.dotfiles/ccf/`, `image/ccf.Dockerfile`.
- **State.** The fence work (C1–C24) is on dotfiles `n1-c`/`n1-f`, pushed, **not deployed**, tested
  against a stub daemon only. Live cc-tree and cc-tree-web have no fence code.
- **Contract.** The client tools stand alone (inv 29): with the fence off, they behave as before.
- **Unknowns.** C16 (start with the cockpit down) has not run against a real daemon.
- **Decisions.** **2q42** Normal start in a folder a fence wrote to? Rec: refuse only inside the
  fenced worktree, warn elsewhere, with `--untaint` (built as the default). Also 2xq4 above.

### 2.12 future-two and k3s (not on the fenced day)
- **Role.** A second fence host (pods placed and signed by hp), later also the doors.
- **Where.** `internal/k8s`, `image-side/`; k3s `apps/cc-sandbox/` (live: namespace, RBAC, quota,
  NetworkPolicy); k3s PR #20 (M8, doors and hostd manifests).
- **State.** Pod code merged. PR #20 is open, DO NOT MERGE until door images exist; none do.
- **Contract.** Doors in their own namespace (inv 12). Central doors reachable only on the tailnet
  (inv 27).
- **Unknowns.** Gate M's LATER items 1 and 2 (launcher kubeconfig, ACL paste).
- **Decisions.** None open for you. The k3s side owns #3x2v.

## 3. The fenced day (C25), end to end

Planned, if the recs on 66bv, 2bv6, 4a3g, 2rvs and 455v hold. ✗ = no code yet.

```mermaid
sequenceDiagram
  actor T as Tomas
  participant CT as cc-tree
  participant HD as hostd
  participant RT as ccsbx-root
  participant F as fence (agent)
  participant W as forwarder
  participant D as doors (hp)
  participant GH as GitHub
  T->>CT: cc-tree start (task)
  CT->>HD: /v1/start (workdir.path)
  HD->>RT: sudo -n ccsbx-root run sid
  RT->>RT: checks pins, profile, seccomp
  RT-->>W: mint token, start forwarder
  RT->>F: docker run (worktree, ro gitdir)
  F->>W: model call (dummy key)
  W->>D: token + proof ✗
  D->>D: inject setup-token, redact
  F->>W: web fetch (CONNECT) ✗
  W->>D: egress, logged
  F->>F: edit, build, test
  F->>HD: outbox: git.commit / git.push
  HD->>GH: push own branch, open PR ✗
  F->>HD: outbox: ccf.outcome, msg.send
  HD->>CT: events, verbs land on the node
  F->>HD: grant.request
  HD-->>F: not_built (known gap)
  T->>CT: done
  HD->>RT: stop (revoke, CLOSED)
```

Before it can run: P15 answers, Gate M, the dotfiles deploy (2xq4, after 2q42), R5b, the U4s
spike, then four S-sized pieces on hp: the model door (built, FD2), the forwarder in `ccsbx-root run` (built, FD1), hostd's
git handler and PR verb, the egress CONNECT route. None touches k3s.

## 4. What to read next

You do not need the 19 tree artifacts. Read these:

1. **[`cc-unified-model.md`](cc-unified-model.md)**: the security contract, threats and 29
   invariants. It is the design.
2. **[`gate-m.md`](gate-m.md)**: what you run next, step by step.
3. **`docs/fenced-day-unknowns.md`** (branch `n2-u-fenced-day-unknowns`, not merged): the
   gaps between today and C25. It is the source of ❓ A to E.
4. **[`runbook.md`](runbook.md)**: look up one section when you need it (rollback, keys,
   setup-token rotation).
5. **[`cc-unified-model-build-plan.md`](cc-unified-model-build-plan.md)**: lookup only. Use §3 for
   a piece by its id, §9 for the Accept list and §10 for the risks.

Only for the area you touch: [`cc-unified-model-tiers.md`](cc-unified-model-tiers.md) (what friends
and company add), `relay-mint-spec.md`, `m2c-remote-start.md`, `ccf-layer.md`, `artifacts/gitops.md`.

**History, skip it:** `night-1-*` (except `night-1-hitl.md` §2 for P15), `night-2-plan.md`,
`unified-model.md`, `unified-session-model.md`, `cc-unified-model-log.md`, `spike/c0a.md`,
`spike/c0c.md`, `k3s-amendments-2026-11-19.md` (sent), `r-wt-scope.md`, and the surveys
(`coding-harness-control-surfaces.md`, `cc-flow-on-kubernetes.md`). Of the tree artifacts only
fenced-day-unknowns matters, plus `spike/u4s.md` until U4s closes.

## 5. Glossary

- **Fence.** The container an agent runs in: no secret, one worktree.
- **Door.** A process outside every fence that carries one kind of traffic out and enforces
  policy on it (model, egress, later tools). The hub counts as one.
- **Forwarder (fwd).** The per-session helper that holds the token. On a pod it is the sidecar.
- **Generation (gen).** One run of a session. A restart is a new generation with a new key.
  Grants die with it.
- **Mint.** To create and sign a credential: a session token (by the signer) or a relay
  principal (by `ccsbx-root relay-mint`).
- **Relay.** A hub principal for one fenced session generation. It may send only to its manager
  and placed peers.
- **Outbox / inbox.** The fence's only channel to hostd: files it writes, files it reads.
- **Direct mode.** Running without the root install: tests only, never evidence.
- **PoP.** Proof of possession: a copied token is useless without its key.
- **Piece codes** (build plan §3): **U** fence, daemon, doors · **C** cc-tree · **B**
  session-bus · **M** multi-machine · **F** future-two pods · **H** pins, harness · **P** prep ·
  **O** ops · **R** what you provide (R5b setup-token) · **N1–N10** design decisions (log) ·
  **N1-A…N2-F** night streams · **Q1–Q19** your answered questions.
