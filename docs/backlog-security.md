---
class: transient
type: plan
title: "Security SHOULDs sweep: open review items, classified (cc-sandbox:#6v3w)"
status: active
description: "Every open review SHOULD/NIT/backlog item in cc-sandbox since 2026-11-19, classed SECURITY (touches the contract) or OTHER, with size and a fix/leave decision."
---

# Security SHOULDs sweep: open review items, classified

What this is: the list the sweep (cc-sandbox:#6v3w, 2026-12-03) collected from the task outcomes in
cc-tree, the commit messages on main since 2026-11-19, the N1-R review doc and the docs' "Known gaps".
It exists so the open review items that touch the security contract are in one place, each with a
decision, and the rest are named as not security.

**SECURITY** = it touches the contract: no secret in the fence, identity = the session pass, fail closed,
no new root/docker path for the owner, redaction, egress rules, audit/logging of decisions.
**Size**: XS < 1 h, S a few hours, M a day or a design call. Short wording on purpose: the repo is
public, so no exploit detail here.

## SECURITY

| Source | Item | Size | Decision |
|---|---|---|---|
| FD3 #2g5r | freeze/thaw: a newer freeze could land between the watchdog's nonce check and its unpause | S | **Fixed** 43e66be, 0adf041 (merge fc0bbd4): one per-sid marker lock around check + (un)pause; the watchdog outwaits a busy lock |
| FD3 #2g5r | PR title/body: `@mentions` and closing keywords act as the owner (his token) | S | **Fixed** 4b70f0c, 1501c78, 84c60bb: the shared `ParsePR` breaks mentions, issue references and entities with a zero-width space |
| FD3 #2g5r | Protected branches beyond main/master/base/default (e.g. `release/*`) | S–M | Backlog (7bab7e): `protect_branches` later; GitHub-side branch protection is Tomas's step |
| FD3 #2g5r | The owner can read the push token via `/proc` while root pushes as him | S | Leave: accepted for solo (4a3g, his own token); the company tier uses a non-owner uid |
| FD4 #53ew | No systemd `IPAddressDeny` of private blocks as a second layer for the egress door | S | After Gate M (7bab7e adds the task): needs the doors subnet in an installer drop-in and a live check on hp; it would change what the sitting installs |
| FD4 #53ew | journald readers (adm) see the hosts and sids the door logs | XS | Accepted (7bab7e): no secret in them |
| FD4 #53ew | Deny list is best effort (IP literal, CDN front) | — | Leave: by design under 455v (open web, every address judged); `--help` says so |
| fence git #6q45 | A credential in a remote URL in `.git/config` is readable in the fence | M | **Fixed** 8a94d00, review fix (7bab7e: build now): start, every generation and ccsbx-root run refuse a config with URL userinfo (ssh user alone passes), an extraheader or a `--file` credential helper. Serving a cleaned copy: backlog |
| FD3 review | A watchdog that fails to start leaves an earlier freeze's pause with nothing to thaw it | S | **Fixed** 5a685e1, 16a21e5 (merge e0e941b): thawed when no commit holds the lock, else the earlier marker is restored |
| fence git #6q45 | Direct mode resolves the commondir by path each run, not pinned | — | Leave: accepted, the caller is the owner |
| FD1 #2y2a | The docker run path builds the token `Sub` without the pod path's owner check | XS | Leave: no impact, `SubParts` refuses a `/`, and `CheckOwner` binds the owner to the caller |
| N1-R U3b-RC3/RC4 | A delivered message can land in a dialog the human opened at an idle prompt; ready-check and Enter are not atomic | M | Leave: NIT in the review; closes with native-inbox delivery (C0b) |
| N1-R P2 | Plain `http://` doors are accepted by fwd | XS | Leave: NIT, the proof binds aud, token and body; doors sit on the internal bridge |
| relay #4qwc | The hub admin secret's trust boundary is the owner uid (the hub runs as owner) | — | Leave: accepted residual in round 2 |
| Gate M | `revoke_doors` empty until the doors are installed, so tokens expire rather than being revoked | — | Leave: install config, the sitting sets it |
| install-sitting | H2 waiver (future-two not in the pin); no root-path run of the rule table | M | Leave: owned by #455y |

Checked and **closed on main** (listed because older notes still call them open): RC-1 (`ResolveGitDir`
now requires a host-owned gitdir), U5 key scope has a profile dimension (`KeyScope.Profiles`/pairs),
U3b-RC1/RC2 (idle per generation, `notification_type`), the H1 symlink tests, R6/R7 (stopped proof,
`RunForFence` revisions), B6c-RC1 on the cc-sandbox side (`msg.DeliverRelayed` applies the scope rule).

## OTHER (not the contract)

| Source | Item | Size | Decision |
|---|---|---|---|
| FD1 #2y2a | Token renew not wired: a session lasts at most 12 h | M | Leave |
| FD4 #53ew | Per-sid tunnel cap and idle cut | S | Leave (availability) |
| FD4 #53ew | `TasksMax`/`MemoryMax` on the unit | XS | Leave: goes with the IPAddressDeny change |
| FD4 #53ew | Boot-time wait for the bridge; half-close cuts both directions | S | Leave |
| FD4 #53ew | `T:hub-spoke-registers` names a test that does not exist | XS | Leave (twin hygiene; #455y is in the rule runner) |
| FD3 #2g5r | ThawLive unpauses a pause the owner made by hand; PR caps reset on restart; gh shim in the image | S | Leave |
| FD3 #2g5r | After Gate M hostd (as ccsbx) is refused an owner-owned gitdir | M | Leave: functional, tracked in the FD3 outcome |
| proxy env #2a3e | `hostOf` ignores a parse error (the URL is checked first), IPv6 brackets, `ALL_PROXY` | XS | Leave |
| msg #33cf | Non-object `"data"` not refused; dead `sendBody.Type` | XS | Leave: identity comes from the outbox path, not the body |
| fence git #6q45 | CI never builds the fence image, so the real-docker test skips | S | Leave |
| N1-R U3a | No quota on `out/`; handler runs under the global lock | S | Leave |
| tests | `tests/hub-spoke-test.sh` leaked a hub container on an interrupted run | S | Leave |
| F5 #5sbc | Orphaned-pod logging, exit-code error classes | S | Leave |
| FD5 #5s5a | Fold `ruby.pins` into `pins.env` | XS | Leave: Tomas's file |

## Other repos (listed only, not touched)

- **dotfiles, cc-tree** (#5xs3): `cc_tree_fence.py` treats a parse `SystemExit` as "none" in three guards
  (`manager_scope_check`, `node_machine`, `forget`). SECURITY-adjacent; their docstrings call them guards.
- **dotfiles, session-bus** (N1-R B6c): RC1, a relay may reach any fenced session (the cc-sandbox
  consumer applies the scope rule); RC2/RC3 NITs.
- **claude-memory-store** (#2dcd): review MUST M1, the bind-mount exposure, narrowed only; Tomas's call.
