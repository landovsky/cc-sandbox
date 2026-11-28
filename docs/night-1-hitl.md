---
class: transient
type: hitl
title: "What needs you (cc-sandbox:#2f3e, updated 2026-11-21)"
status: active
description: "What waits on Tomas for the fenced-day goal: each item with why, why not the manager, where, risk, blast radius, scope."
---

# What needs you (cc-sandbox:#2f3e, updated 2026-11-21)

Only what the manager can't do, for the goal set 2026-11-21: one real fenced working day (C25) on
hp before any new feature work. Done items are dropped; git history has the old list. Risk is how
likely it goes wrong, blast radius what is hit if it does (High / Medium / Low); scope is the
domain it changes.

Shortest unblock: reply "P15 recs, 66bv 2bv6 4a3g 2rvs 455v yes", then Gate M, then 2xq4, then R5b.

| # | what you do (how) | why it's needed | why not the manager | where | risk | blast radius | scope |
|---|---|---|---|---|---|---|---|
| **Now: answers only** | | | | | | | |
| 1 | **P15**: decide the eight groups in [p15.md](p15.md) ([canvas](https://hp-ubuntu.skunk-escalator.ts.net:4300/doc?repo=%2Fhome%2Ftomas%2Fgit%2Fcc-sandbox&path=docs%2Fp15.md)); reply "P15 recs" or name a group (P15-1 … P15-8). Rows then close with `units/p15 mark` | the root installer refuses while any of the 24 open rows is open (Gate M step 3) | they decide how your own host tools keep working after the install | reply to the manager | Low | Medium (CI runners, messaging-hub-db, memory-store backups) | hp host services |
| 2 | **66bv** yes: the fence runs in docker on hp (what Gate M installs) | no model door exists yet, so a fenced agent has no model route ([fenced-day-unknowns.md](https://hp-ubuntu.skunk-escalator.ts.net:4300/doc?repo=%2Fhome%2Ftomas%2Fgit%2Fcc-sandbox-32sa&path=docs%2Ffenced-day-unknowns.md)); with 2–6 at the recs the path is your gates, then 4–5 small pieces on hp, no k3s | security policy | reply by id | Low | Low | cc-sandbox only |
| 3 | **2bv6** yes: the doors run on hp as host services under their own uid; the subscription token never enters the cluster | takes k3s secrets-encryption off the path | security policy (where the token lives) | reply by id | Medium | Medium | hp host: a new service uid holding the subscription token |
| 4 | **4a3g** yes: for the solo day the host pushes the session's own branch (fixed refspec, never `+`, never `main`) and opens its PR with your credentials; the egress door is COMPANY-TIER | C25 has to push and open a PR, and there is no egress door | departs from invariant 4 | reply by id | Medium | Medium | your GitHub account, the session's branch only |
| 5 | **2rvs** yes: approvals are a known gap on day 1 (`grant.request` gets a clean `not_built`); P7 and C17 right after | approvals aren't built; a typical day needs no grant | changes what C25 must prove | reply by id | Low | Low | cc-sandbox only |
| 6 | **455v** yes: "open" web covers every process in the fence, not only WebFetch; three docs get fixed | the docs disagree; the forwarder refuses CONNECT today | accepts an exfiltration path for the solo day | reply by id | Medium | Low–Medium | whatever is in the fence (repo content) |
| **Then: your hands, in order** | | | | | | | |
| 7 | **Gate M** #4x65: `cd ~/git/cc-sandbox && less docs/gate-m.md`, then [gate-m.md](gate-m.md) from step 1 (15 steps, ~55 min). Bring the P15 answers, a private repo you can fetch (step 6), your sudo password; tell the manager first so agents pause during the build step. Undo: `sudo units/install-linux.sh uninstall --yes` | the real install the goal requires; nothing counts as proven without it | needs root, your sudo password and a reboot | hp terminal; step 15 on the Mac (admin kubeconfig) | High (sudoers rewrite, docker group removed, root services; lockout guards in step 8) | High (every container, runner, service and Claude session on hp during the reboot) | the whole hp host |
| 8 | **❓ 2xq4** yes, then be present while the dev manager deploys n1-c, n1-f, n1-g-cc and N2-F's chain at one gate after Gate M. [Diff](https://github.com/landovsky/dotfiles/compare/main...n1-c) | the fenced day needs a deployed cc-tree | deploys CC Flow, which another milestone owns and every session uses | hp + Mac, with the dev manager | Medium | High (every Claude session and manager on both machines) | CC Flow (cc-tree, session bus, daemon) |
| 9 | **R5b**: `claude setup-token`, after 2bv6 and once the manager names the target file. Never paste the token into chat. Rotation: runbook §13 | the model door and its first spike (U4s) need it | an OAuth login to your account in a browser | hp | High (uncapped one-year credential) | High if leaked; revoke in claude.ai | your Anthropic subscription |
| 10 | Optional: `git -C ~/git/cc-sandbox push origin main`, or say "cmush" | keeps GitHub current; not on the path | it pushes only when you ask | hp | Low | Low | cc-sandbox repo + one CI image build |
| **Not blocking (defaults applied; answer any time)** | | | | | | | |
| 11 | **2q42**: normal start in a folder a sandbox wrote to. Default: refuse only inside it | | security policy for CC Flow | reply by id | Low | Low | session start in CC Flow |
| 12 | **3cy2**: sandbox relays typing into host sessions. Default: manager only | | security policy for CC Flow | reply by id | Low | Medium | the bus between sessions |
| 13 | **2dsc**: tailnet mutations on another machine's daemon without a secret. Default: local-only | | security policy for CC Flow | reply by id | Low | Medium | the daemon on every machine |
| **Parked by the goal** | | | | | | | |
| 14 | k3s [PR #20](https://github.com/landovsky/k3s/pull/20): cc-sandbox manifests. DO NOT MERGE until digests set, replicas 0 until M1 | off the path if 2bv6 is yes | k3s is another app | GitHub | Low | Low | its own namespace |
| 15 | k3s [PR #21](https://github.com/landovsky/k3s/pull/21): Tailscale ACL paste | only when the cluster reaches hostd (F4) | tailnet policy is yours | Tailscale admin | Medium | High | the whole tailnet policy |
| 16 | C0c host test: `cd ~/git/cc-sandbox && spike/c0c.sh host` | the Mac is out of scope for the goal | runs on the Mac | Mac | Low | Low | cc-sandbox spike |
| 17 | Arm! (verify days) | after the fenced day | only you arm | this tab | Low | Medium | the milestone |
| **Low, whenever** | | | | | | | |
| 18 | `docker rmi ccsbx-fence-leak:test` (throwaway test image, fake string only) | cleanup | workers' `docker rm*` is denied | hp | Low | Low | one image |
| 19 | `docker rm messaging-hub-hub-1 messaging-hub-sidecar-1` (exited 24 h ago, from a full `docker compose up`) | cleanup | workers' `docker rm*` is denied | hp | Low | Low | two stopped containers |
