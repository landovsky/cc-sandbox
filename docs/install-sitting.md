---
class: transient
type: procedure
title: "The morning install sitting: Gate M, the re-install, the doors, the nightlies, the dotfiles deploy, C25"
status: active
description: "One ordered checklist for one morning sitting on hp (~2.5 h): Gate M, the re-install with new digests, both doors with the second setup-token, the nightly registration, the dotfiles deploy, C25."
---

[Index](README.md)

# The morning install sitting

What this is: the one list Tomas follows on hp in one sitting, top to bottom. Gate M first, then everything that waits on it. Why it exists: Tomas asked for Gate M "in one sitting: exact commands, the current digests, and one real fetch of a private repo", and decided that Gate M and all the re-installs happen in the same morning from one checklist.

Phases 1–3 are `docs/gate-m.md`, which already has the exact commands, the output to expect and what to do when it differs. This list says what to run in which order and adds only what gate-m.md does not have. Phases 4–8 are written here in full.

Written by cc-sandbox:#45xw on 2026-12-03 from main `a3f6961` (9b checked at `e241b5c`). **Nothing here has been run as root.** Expected outputs come from the code and the scripts' own `--help`/dry runs. Where a line is a guess, it says so.

## Rehearsed 2026-12-03 (cc-sandbox:#5s26, main `cb4ecc2`, as tomas, no sudo)

How each step was checked: **ran** = run tonight without root and the output compared with the doc. **help** = every flag found in the tool's `--help`. **source** = the expected text grepped in the code. Not checked = root-only, or needs the morning's state.

| Step | How checked | Result |
|---|---|---|
| 0 push, `gh run list` | ran `gh run list`/`gh run view --json headSha` (read-only); workflow `on:`/artifact read | ok. Main is **45** commits ahead of `origin/main` (not 12), and `image/` changed (FD5), so `fence-image` will start. The last fence build (`00c8e27`) took 4 min |
| 1 step 5 `make dist-linux` | ran | ok: four sums + the `dist-linux:` note |
| 1 step 6 private fetch | ran `ls-remote` on `landovsky/kopernici-web` | ok: a hash, no prompt. The repo is private and its default branch is `main`. **Use it:** `REPO=github.com/landovsky/kopernici-web`, `BASE=main` |
| 1 step 9 plan | ran `plan` (dummy digests) | ok: exactly one `UNMET` line, the three P15 `G-*` rows; `signer scope: ... pairs=dev-default:api\|subscription\|stub,e2e-default:stub` |
| 2 step 9b | ran `units/hp-host/install` (dry run), `units/p15 check` | ok: `DRY RUN`, sections `== 1.`–`== 4.`; p15 lists the three rows, exit 1 |
| 4a digests | help (`gh`), workflows (`name: digest`, `digest.txt`) | ok |
| 4b plan/install | help + source (`all met`, `DONE. NOW: reboot`) | ok. Install not run (root) |
| 4c hostd restart | source (unit template, `enable --now`, signer `try-restart`) | **fixed**: the `--image` grep also matched the unit's comment line; now greps `ExecStart=` only (same fix in gate-m.md step 14) |
| 5a doors network | source (`DoorsNetArgs`, `docker_doors_subnet` default) | ok: same args, `172.31.250.0/24` |
| 5b keyring | source (scope line format, pairs) | ok |
| 5c/5d door installers | ran both dry runs | ok: the listed user, env file, unit and ufw line (the network is missing tonight, so placeholders, as the script says) |
| 5c `egress --check` | ran | ok: `allowed: example.com -> [...]`, `refused: refused-private: 10.0.0.1 ...` |
| 5d model probe | help + source (`probe %s: ok: 200`, `… len %d`) | ok |
| 5e–5f root config | source (`docker_doors`, `docker_fwd_image` keys, hostd `--revoke-door` list) | ok. Root-only, not run |
| 5g-1 rule table | help (`selftest`, `CCSBX_TEST_IMAGE`, `CCSBX_BIN`), JSON keys | **fixed**: the preferred path set `FENCE` to the new digest **before** Gate M step 10, so step 10 would have installed the new image. It now uses `NEWFENCE` |
| 5g-3 pin | ran `pin-check` + `pin-promote --pins <scratch copy>` with a dummy digest | ok: `candidate`; dev-default `refused ... exit=2`; `pinned ... in <file>`; then `production`, and the diff is the blank line + `[[pin]] ref/cc/promoted = "hp-ubuntu"`. Rehearsed before #455y: `pin-promote` now also needs `--selftest` (a green report, no skip), which this rehearsal did not have; covered by `cmd/ccsbx/selftest_test.go` instead |
| 5g-6 spec | ran the `sed` | ok: prints `1` |
| 6 nightly | ran both `--dry-run`s; read `tschedule` source | **fixed**: (a) the legs run `bin/ccsbx`, which on hp is a stale `00c8e27` build, so the phase now starts with `make build`; (b) `tschedule register` only links the file ("Run `tschedule reload` to apply"), so `reload` was added. Undo also removes the link |
| 7a dotfiles | ran the `git log`/`merge-base` lines | **fixed** (builder, 3 Dec night): dotfiles `main` `bf1f544` is merged into the branch (`fc53b51`, one conflict in `workspace_start`, both sides kept), the suites re-run, and the branch is now `7cbb175`. `merge-base --is-ancestor` gives `FF-OK`, and `comm` printed nothing |
| 7b–7e hub | source of `7cbb175` (`sb-deploy-hub`, `hub_router.ex`, `node_claims.ex`), read by the builder | ok: unit, root, `hub.env` path, port 4011, bind, `ref=main` and the dry-run line, `native-status` lines incl. `previous: (none)`, `/health` JSON, `/v1/nodes` admin-gated (401 without credentials), `SB_NODE_CLAIMS_FILE` (the hub makes its dir, mode 700), both hook files exist. hp has no `hub.env`, unit or release root yet, so step 3a writes the secret fresh. Only the sha changed |
| 7f–7h hostd on hub | help (`hub-probe`, `ccsbx-hostd run`), source (log lines, check lines) | ok, plus **fixed**: 7h's `--since "-2 min"` could miss the one `tracking` line if 7g took longer; it now reads since hostd's start |
| 8 C25 | ran the merge check; help (`07-workday`, `workday-installed`, `cc-tree add`) | ok: `2a3e 1`, `33cf 1`, `6q45 2` |
| Undo | help (`hp-host/install uninstall`, `install-linux.sh uninstall`) | ok |

## Not merged when this was written (check before you start)

| Piece | State on 2026-12-03 evening | What it means for you |
|---|---|---|
| Gate M step 9b (#2dcd, root timers) | **merged** (`e241b5c`), just before this list | Phase 2 follows gate-m.md step 9b as it is on main. Check: `grep -n '^#* *9b' docs/gate-m.md` prints the heading. |
| C25 run block (#2ttf) | **written** (Phase 8): installed mode, a real agent, no docker for you; never run yet | 55b2 = A (Tomas, 2026-12-04), so Phase 8 runs after 5g (F2 #6q45 is merged). A9 (manager reply) needs Phase 7f–7h (F5 #22rq, merged: hostd on the hub). |
| Dotfiles `n1-c`, `n1-f`, `n1-g-cc` (#2xq4) | merged onto dotfiles main in branch `n1-deploy-5xs3` (`7cbb175`, pushed), **not** in dotfiles main | Phase 7: you fast-forward main to it and deploy, with the dev manager reading along. |
| FD5 Ruby image (#5s5a), FD2 model door (#4fgv), FD3 | **merged** to local main | they get into the install by building from main. The new fence image exists only after you push (Phase 0). |
| New image digests | **not built**: local main is 45 commits ahead of `origin/main` (rehearsal, `cb4ecc2`) | They are the FILL-AFTER-PUSH slot in Phase 4. |
| Dotfiles `main` | moved to `bf1f544` after the branch was made (rehearsal) | 7a's `FF-OK` fails until the dev manager merges main into `n1-deploy-5xs3` and re-runs the suites. Ask before the sitting. |

## Where you are (tick as you go)

- [ ] 0. Push main (the image builds run while you do Gate M)
- [ ] 1. Gate M steps 1–9
- [ ] 2. Gate M step 9b (root timers)
- [ ] 3. Gate M steps 10–14 (the install, the reboot, the ACCEPT), then `Arm!`
- [ ] 4. Re-install with the new digests (FD2, FD3, FD5): steps 5, 9 and 10 again
- [ ] 5. The doors: egress (FD4) and model (FD2), with the second setup-token
- [ ] 5g. Pin the new fence on hp, then one real model answer (❓ 55b2 = A)
- [ ] 6. Nightly self-test registration (C21)
- [ ] 7. The dotfiles deploy (#2xq4), with the dev manager
- [ ] 8. The C25 run (#2ttf)
- [ ] 8b. One approved policy on a fenced tool call (#566a), after appendix A1–A5

Time: 0 = 2 min · 1–3 = ~70 min · 4 = 15 min · 5 = 25 min · 6 = 10 min · 7 = 30 min (the dev manager's estimate wins) · 8 = 45-60 min. The point of no return is Gate M step 10. If a step fails and its text does not say what to do, stop and send the output to the manager.

Use ONE shell for the whole sitting (steps set `FENCE`, `SIDE`, `GW` and others), in tmux, in `~/git/cc-sandbox` on `main`. After the reboot (Gate M step 12), set the variables again from this page.

## 0. Push main · 2 min

The new fence image (FD5, Ruby) and the new sidecar are built by GitHub Actions only from a pushed main. Push first so they are ready by Phase 4. The fence build can take up to 90 min.

```
cd ~/git/cc-sandbox && git status --short | grep -v '^??'; git log --oneline -1
git push origin main
gh run list --repo landovsky/cc-sandbox --branch main --limit 4
```

Expect: no `git status` lines (in particular no `UU`: a merge left half-done means stop and ask the manager), the push succeeds, and two runs `fence-image` and `side-image` are `queued` or `in_progress`. If `fence-image` does not start, main has no change under `image/` since the last push. That cannot happen on this main (FD5 changed `image/`), so ask the manager.

Gate M itself still uses the **old** digests that gate-m.md lists (`dd26a78`). That is on purpose: the gate is proven on the image it was checked against, and Phase 4 moves to the new one.

## 1. Gate M steps 1–9 · ~40 min

Follow `docs/gate-m.md` steps 1 to 9, in order. Three differences from its text:

- **Step 1:** the commit is now `a3f6961` or later (it contains FD2, FD3 and FD5). That is fine.
- **Step 5:** the four SHA256 sums in gate-m.md are from the `bee3c71` build. **Yours will differ** because the tree changed. Compare them with the same `make dist-linux` run on the Mac, at the same commit, instead. The sums match only with the same Go version. If they differ, check `git log -1` and the Go version on both machines. If both match, the difference is not a reason to stop.
- **Step 6 (the private-repo fetch):** use `REPO=github.com/landovsky/kopernici-web` and `BASE=main` (private; rehearsed). The check `GIT_TERMINAL_PROMPT=0 git ls-remote https://github.com/landovsky/kopernici-web.git HEAD` must print a hash. That is the "one real fetch of a private repo" you asked for.

Checkpoint: step 7 PASSED, the step 8 root shell is open, and the step 9 plan shows no `UNMET` line other than the three P15 `G-*` rows. Phase 2 closes those.

## 2. Gate M step 9b · ~10 min

Follow `docs/gate-m.md` step 9b, as it is on main in the morning. It installs the root timers for the docker-ps dump, the memory-store jobs and restic. It turns their tschedule entries off and closes the P15 rows `G-guardian-docker`, `G-restic-hp` and `G-memstore-tschedule`. Its backup smoke test **stops neo4j for about 10 s**.

Checkpoint: `units/p15 check; echo "exit=$?"` prints `p15: every row is done or dropped` and `exit=0`. Re-run the step 9 plan: it must show **no `UNMET` line**.

## 3. Gate M steps 10–14 · ~30 min

Before step 10, tell the manager and wait for "workers checkpointed". The reboot ends every Claude session on hp.

Follow `docs/gate-m.md` steps 10, 11, 11b, 12, 13 and 14. Step 11b is a check, not a blocker. **Write down its result** (`inet 172.31.254.1/24` or not), because Phase 5 depends on it. Step 15 (future-two's storage, on the Mac) is optional today. Do it if there is time; it does not block anything here.

After step 14, stop that session with `ccsbx stop "$SID"`. Phase 4 restarts hostd.

Checkpoint: step 12 `check` exits 0 with no `FAIL`, and steps 13 and 14 PASS. **Say `Arm!` in the manager tab now.**

## 4. Re-install with the new digests (FD2, FD3, FD5) · ~15 min

This is gate-m.md steps 5, 9 and 10 again: the same tree, the new image digests. The installer is idempotent. You are already out of the docker group, so use `sudo docker` where docker is needed.

**4a. Read the new digests** (both runs from Phase 0 must be `completed success`):

```
gh run list --repo landovsky/cc-sandbox --workflow fence-image.yml --branch main --status success --limit 1
gh run list --repo landovsky/cc-sandbox --workflow side-image.yml  --branch main --status success --limit 1
rm -rf /tmp/dg-fence /tmp/dg-side
gh run download <fence run id> --repo landovsky/cc-sandbox --name digest --dir /tmp/dg-fence
gh run download <side run id>  --repo landovsky/cc-sandbox --name digest --dir /tmp/dg-side
cat /tmp/dg-fence/digest.txt /tmp/dg-side/digest.txt
```

Check that both runs' `headSha` is the commit you pushed: `gh run view <id> --repo landovsky/cc-sandbox --json headSha`.

**FILL-AFTER-PUSH** (write them here, in pencil):

```
FENCE=ghcr.io/landovsky/ccsbx-fence@sha256:________________________________________________________________
SIDE=ghcr.io/landovsky/ccsbx@sha256:________________________________________________________________
```

Then set them in the shell (`FENCE=...`, `SIDE=...`; if you already ran 5g-1 before Gate M step 10, `FENCE="$NEWFENCE"`) and check the form:

```
[[ "$FENCE" =~ ^ghcr\.io/landovsky/ccsbx-fence@sha256:[0-9a-f]{64}$ && "$SIDE" =~ ^ghcr\.io/landovsky/ccsbx@sha256:[0-9a-f]{64}$ ]] && echo "digests ok"
sudo docker pull "$FENCE"
sudo docker pull "$SIDE"
```

Expect `digests ok`, then two pulls, each ending with a `Digest:` line equal to yours. The sidecar image is also the forwarder's (`docker_fwd_image`, 5e), so it must be on hp before 5f. If a run failed or is still running, wait. Do not use a digest from a red run: a red run writes no `digest.txt`. If the fence run is still going after 90 minutes, skip Phase 4, keep the old digests and do Phase 5 with the old `SIDE`. Tell the manager. FD5 then waits for the next sitting.

**4b. Build, plan and install** (gate-m.md steps 5, 9 and 10, with the new values):

```
make dist-linux GO=$HOME/.local/go/bin/go && cat dist/SHA256SUMS
units/install-linux.sh plan --image "$FENCE" --side-image "$SIDE" | grep -E 'UNMET|all met'
sudo units/install-linux.sh install --yes --image "$FENCE" --side-image "$SIDE"
```

Expect: four sums, then `all met`, then the install ends with `DONE. NOW: reboot...`. **You do not need to reboot this time.** You already left docker at the first install. Then do the next part:

**4c. Restart hostd.** The installer does `enable --now`, which does NOT restart a hostd that is already running (it does `try-restart` the signer itself). Without a restart, the old binary and the old `--image` stay live.

```
sudo systemctl restart ccsbx-hostd.service
systemctl cat ccsbx-hostd | grep '^ExecStart=' | grep -o -- '--image [^ ]*'
ps -o lstart= -p "$(systemctl show -p MainPID --value ccsbx-hostd)"
units/install-linux.sh check; echo "exit=$?"
```

Expect: `--image` followed by your new `$FENCE`, a start time from just now, and `check` with no `FAIL` and `exit=0`. (`ccsbx-tmux` is not restarted, so the panes stay as they are.)

**4d. Smoke on the new image:** run gate-m.md step 14 again (`ccsbx start --spec tests/specs/e2e-hello.json --json`, then `sudo ccsbx-root attach "$SID"`). The PASS is the same as before. Stop the session afterwards.

Checkpoint: hostd runs the new `--image`, `check` exits 0, and step 14 passes on the new fence.

## 5. The doors: egress (FD4) and model (FD2), with the second setup-token · ~25 min

**Read this first: three facts about the installers.**
1. Both door installers read the gateway of the docker network `ccsbx-doors`, and `--apply` stops if that network is missing. Today only the first `ccsbx-root run` with `docker_doors` creates it, and that run needs the doors' URLs first. So you create it by hand, with exactly the arguments `ccsbx-root` uses (`internal/backend/fwd.go`, `DoorsNetArgs`). `ccsbx-root` later accepts a network that is `--internal` and has that subnet.
2. `units/install-linux.sh install` **rewrites `/etc/ccsbx/ccsbx-root.toml` from scratch**. Every re-run (Phase 7 has one) drops the `docker_doors` lines you add by hand. `revoke_doors` survives, because it comes from the `--revoke-doors` flag. 5e is written so you can repeat it.
3. If step 11b showed **no** gateway IP on the bridge: stop here, and skip Phase 5 for today. The doors then have to run as containers on the network, which nobody has written up yet. Tell the manager.

**5a. The doors network and its gateway:**

```
sudo docker network create --internal --subnet 172.31.250.0/24 --label ccsbx.doors=1 ccsbx-doors
GW=172.31.250.1
ip -4 addr show dev "br-$(sudo docker network inspect ccsbx-doors -f '{{.Id}}' | cut -c1-12)"
```

Expect: a network id, then an `inet 172.31.250.1/24` line. If `network create` says it already exists, check it with `sudo docker network inspect ccsbx-doors -f '{{.Internal}} {{range .IPAM.Config}}{{.Subnet}}{{end}}'`. It must print `true 172.31.250.0/24`. Anything else: stop.

**5b. The keyring the doors trust.** It is the signer's scope line, which holds only the PUBLIC key:

```
sudo grep -v '^#' /var/lib/ccsbx-keys/signer.scope | sudo tee /etc/ccsbx/doors.keyring >/dev/null
sudo chmod 0644 /etc/ccsbx/doors.keyring
sudo cat /etc/ccsbx/doors.keyring
```

Expect one line: `<kid> <base64 key> owners=tomas machines=hp-ubuntu,future-two profiles=... billings=... pairs=...`, and `pairs=` must contain `dev-default:api|subscription|stub`. If `subscription` is missing, the install was not run from a tree with commit `bce606e`. Redo Phase 4 from main.

**5c. The egress door (FD4).** Dry run first, then apply:

```
sudo units/egress-install.sh --keyring /etc/ccsbx/doors.keyring
sudo units/egress-install.sh --keyring /etc/ccsbx/doors.keyring --apply
systemctl is-active ccsbx-egress.service
ccsbx egress --check example.com; ccsbx egress --check 10.0.0.1
```

Expect: the dry run lists the user `ccsbx-egress`, `/etc/ccsbx/egress.env` with `CCSBX_EGRESS_LISTEN=172.31.250.1:8081`, the unit, and `ufw allow in on br-... to 172.31.250.1 port 8081 proto tcp`, with no placeholder text. `--apply` runs the same steps. The unit is `active`. The first check is allowed, the second is refused. If the unit is not active: `sudo journalctl -u ccsbx-egress -n 30 --no-pager`, and send it to the manager.

**5d. The model door (FD2) and the second setup-token:**

```
sudo units/model-install.sh --keyring /etc/ccsbx/doors.keyring
sudo units/model-install.sh --keyring /etc/ccsbx/doors.keyring --apply
```

Expect, as in 5c: the user `ccsbx-model`, `/etc/ccsbx/model/` (0700), `CCSBX_MODEL_LISTEN=172.31.250.1:8082`, owner listener `127.0.0.1:8092`, the unit, and the ufw hole for port 8082.

Now the credential. **On the Mac** (it has a browser): run `claude setup-token`. It prints the token once. Copy it. Then **on hp**:

```
sudo units/model-install.sh --credential subscription --apply          # paste at the prompt; echo is off
sudo -u ccsbx-model ccsbx model --check-credential --setup-token-file /etc/ccsbx/model/setup-token
sudo -u ccsbx-model ccsbx model --probe subscription --setup-token-file /etc/ccsbx/model/setup-token
systemctl is-active ccsbx-model.service
```

Expect: `sk-ant-… len N` (never the value), then `probe subscription: ok: 200`, then `active`. If the probe gives a 404 on the model, add `--probe-model <a model on your plan>`. A 401 means the token is wrong or already revoked: make a new one and paste again. Never paste the token into a Claude session, a file or a command line. Clear it from the Mac's clipboard afterwards.

**5e. Wire the doors into root and hostd** (repeat this part after every later `install`):

```
sudo units/install-linux.sh install --yes --image "$FENCE" --side-image "$SIDE" --revoke-doors http://127.0.0.1:8091,http://127.0.0.1:8092
sudo systemctl restart ccsbx-hostd.service
sudoedit /etc/ccsbx/ccsbx-root.toml
```

In the editor, add these two lines at the end (use the `$SIDE` value, written out):

```
docker_doors = ["model=http://172.31.250.1:8082", "egress=http://172.31.250.1:8081"]
docker_fwd_image = "ghcr.io/landovsky/ccsbx@sha256:<the SIDE digest>"
```

Check:

```
sudo grep -E '^(docker_doors|docker_fwd_image|revoke_doors)' /etc/ccsbx/ccsbx-root.toml
units/install-linux.sh check; echo "exit=$?"
```

Expect three lines, with both revoke URLs in `revoke_doors`, and `check` exits 0.

**5f. One start with a forwarder:** gate-m.md step 14 once more. What changes: the line `no docker_doors configured: this session has no forwarder` must **not** appear any more. While the pane runs, `sudo docker ps --filter label=ccsbx.role=fwd` shows one `ccsbx-fwd-<sid>-g1`. Stop the session afterwards.

**Known gap, not a failure:** a real model answer inside a fence is not possible yet. `e2e-hello` runs under `e2e-default`, which allows only `billing=stub`, and the model door answers 403 to stub. `dev-default` + `subscription` would get a real answer, but `pins.toml` is empty, so the new fence digest is only a candidate, and a candidate runs only under `e2e-*` profiles. The probe in 5d proves the door-to-Anthropic leg. Step 5g closes this gap (❓ 55b2 = A).

Checkpoint: both door units are active, the probe gave 200, the three root config lines are in place, and a start shows a forwarder.

## 5g. Pin the new fence on hp, then one real model answer · ~25 min · ❓ 55b2 = A (Tomas, 2026-12-04)

Your answer to ❓ cc-sandbox:55b2 was A: pin on hp only. Both gaps this leaves are in "Known gaps" at the end.

What this does: it promotes the new fence digest from *candidate* (which runs only under `e2e-*` profiles) to *production* (which also runs under `dev-default`). This takes the image gate H2 (invariant 26) one step: H2 asks for a green full suite on hp **and** future-two. future-two has no fence leg yet, so this pin uses `--hosts hp-ubuntu`, and `pins.toml` records that (`promoted = "hp-ubuntu"`).

**Read this first: what the evidence is and what it is not.** There is no root-path run of the rule table yet. `ccsbx selftest --root helper` is a real mode since #455y, but every image twin skips in it (no owner verb can drive the fence the way the twins need; see Known gaps), so it is never `evidence=true` today. In direct mode every image twin runs `docker` itself. So the evidence for this pin is two things together, and neither proves enough on its own:
1. **The full rule table, with the image twins on the new digest, in direct mode** (`evidence=false`, written as `root=direct`; this run never claims `helper`). Only the twins in `tests/fence-test.sh`, `image-test.sh`, `build-ccf-test.sh`, `gc-test.sh` and `resume-test.sh` (28 lines of `tests/rules.toml`) run the image. The rest are Go tests of the code and never see it, and the `unit` run never touches it. One twin, the `image-claude-pin` block, builds its own image from `image/build.sh` with the network. A twin that **skips** exits 0. Since #455y it is reported as `skipped` with its reason (`skips` in the JSON), the report says `"green": false`, and `pin-promote` refuses it. `build-ccf-test.sh` skips when the image is missing or has no python3, which is why 5g-1 checks both first. `xmachine-mac-test.sh` skips on hp by design, so 5g-1 runs with `--where hp`, which leaves the Mac's rules out.
2. **The real root path on the same digest:** Gate M steps 12–14 re-run in 4d, plus 5f. They show that hostd → `ccsbx-root run` → fence + forwarder starts this image with the root checks on.

`result.json` says `green` for hp only when (1) has `fail=0`, and (2) passed. **You** are the one who attests to that, not a tool. Its `pending` count goes into the commit message: pending twins are rules with no twin yet. The docker `doors` and `approvals` suites are all pending today.

**5g-1. Run the rule table on the new digest.** Docker runs as you only before Gate M step 10, and after it only through `sudo`. Pick the case that applies:

- **Preferred: the new fence digest is ready before Gate M step 10** (the Phase 0 runs finished during steps 1–9). Run it as you, at that point, before step 10. Then no repo code runs as root. **Do not touch `FENCE` here:** Gate M steps 10, 11 and 14 still need the OLD digest in `FENCE`. The new one goes in `NEWFENCE` until Phase 4a:
  ```
  NEWFENCE=<the new fence digest, read as in 4a>
  docker pull "$NEWFENCE"
  docker run --rm "$NEWFENCE" python3 -c 'import json' && echo "image has python3"
  CCSBX_BIN=$PWD/dist/ccsbx CCSBX_TEST_IMAGE="$NEWFENCE" dist/ccsbx selftest --backend docker --where hp --root direct --json > /tmp/st-docker.json; echo "exit=$?"
  dist/ccsbx selftest --backend unit --where hp --root direct --json > /tmp/st-unit.json; echo "exit=$?"
  echo "$FENCE"    # must still be the OLD digest (gate-m.md step 2) before you go on to step 10
  ```
  In 4a, set `FENCE="$NEWFENCE"`.
- **Otherwise (after Gate M): through `sudo`.** This runs the repo's test scripts as root, the same kind of risk as Gate M step 7. Run it only on the tree you reviewed in step 1, with no agents running:
  ```
  sudo docker run --rm "$FENCE" python3 -c 'import json' && echo "image has python3"
  sudo env PATH="$HOME/.local/go/bin:$PATH" GOTOOLCHAIN=local CCSBX_BIN=$PWD/dist/ccsbx CCSBX_TEST_IMAGE="$FENCE" dist/ccsbx selftest --backend docker --where hp --root direct --json > /tmp/st-docker.json; echo "exit=$?"
  dist/ccsbx selftest --backend unit --where hp --root direct --json > /tmp/st-unit.json; echo "exit=$?"
  ```
  (The unit backend runs as you. One unit twin, `T:hub-spoke` (`tests/hub-spoke-test.sh`), does use docker for a throwaway hub: as you after Gate M it **skips**, and since #455y a skip makes the report not green, so 5g-3 refuses it. If `skips` lists it, re-run the unit line under the same `sudo env ...` prefix as the docker line.) Some twins check which uid did what. As root, such a twin can fail where it would pass as you. If a twin fails only in this mode, write it down and do not pin. Send its name to the manager.

`CCSBX_BIN` is needed because the twins default to `bin/ccsbx`, which `make dist-linux` does not build. Without it they fail with `bin/ccsbx missing`, which says nothing about the image. Expect `image has python3`, then both runs end with `exit=0`. Then look at the counts:
```
python3 -c 'import json,sys; [print(f, json.load(open(f))["counts"]) for f in sys.argv[1:]]' /tmp/st-docker.json /tmp/st-unit.json
```
Expect `skipped` to be 0 or missing in both. Expect `fail` to be 0 in the unit report, and exactly **1** in the docker report: `T:outbox-host-write-refused (block)`. That rule is red in direct mode by design (`red_in = "direct"` in `tests/rules.toml`: you can write the outbox until the privilege split). So the docker report has `"green": false` and the unit report `"green": true` (`python3 -c 'import json,sys; [print(f, json.load(open(f))["green"], json.load(open(f)).get("skips")) for f in sys.argv[1:]]' /tmp/st-docker.json /tmp/st-unit.json`). A skip exits 0 but tested nothing; `skips` names each one and why. Any other `fail`, or any skip: **stop, do not pin**, and send the red twins' names to the manager (`python3 -c 'import json; [print(r["id"], r["twin"]) for r in json.load(open("/tmp/st-docker.json"))["results"] if r["status"]!="pass" and r["status"]!="pending"]'`; the status words are those of `internal/rules`).

**5g-2. The Claude Code version inside the image:**
```
CC=$(sudo docker run --rm --entrypoint claude "$FENCE" --version | awk '{print $1}'); echo "$CC"
```
Expect a version like `2.1.329`. If the output is something else, stop and send it to the manager.

**5g-3. Build `result.json` and promote:**
```
dist/ccsbx pin-check --image "$FENCE" --profile e2e-default --root helper   # must print candidate: the ref is one of OUR repos (promote does not check that)
printf '{"suite":"full","ref":"%s","hosts":{"hp-ubuntu":"green"},"accepted_red":["T:outbox-host-write-refused"]}\n' "$FENCE" > /tmp/pin-result.json
dist/ccsbx pin-check --image "$FENCE" --profile dev-default --root helper; echo "exit=$?"
dist/ccsbx pin-promote --ref "$FENCE" --cc "$CC" --result /tmp/pin-result.json --selftest /tmp/st-docker.json,/tmp/st-unit.json --accept-red T:outbox-host-write-refused --hosts hp-ubuntu
dist/ccsbx pin-check --image "$FENCE" --profile dev-default --root helper; echo "exit=$?"
git diff pins.toml
```
Expect: the e2e `pin-check` prints `candidate` (anything else: wrong ref, stop). The first dev-default `pin-check` prints `ccsbx pin-check: refused: ... a candidate digest (not in pins.toml): only e2e-* profiles may run it` and `exit=2`. `pin-promote` prints, to stderr, `note: ... red by design and accepted (--accept-red): T:outbox-host-write-refused (block)` once and `note: ... green but not evidence (root=direct)` twice (this pin is attested, see 5g's first paragraph). Then it prints `pinned <ref> in pins.toml` and `accepted red (name it in the commit message): T:outbox-host-write-refused block twin (red in direct per tests/rules.toml: ...)`. `--accept-red` takes only the one twin (`red_twin`) of a rule that `tests/rules.toml` marks `red_in` for the report's mode, and only when `result.json` names the same ids under `accepted_red`. Any other red, or any skip, is refused (`is not green`), and so is a report from a ccsbx older than #455y (`no green field`). The second `pin-check` prints `production` and `exit=0`. The diff is a blank line and one new block `[[pin]] ref = ... cc = ... promoted = "hp-ubuntu"` plus `accepted_red = ["T:outbox-host-write-refused"]`. If `pin-promote` says `already pinned`, `not green on` or `is not green`, read the message and stop.

**5g-4. Commit `pins.toml`.** It is a reviewed file. You are the reviewer here, and the counts go in the message:
```
git add pins.toml
git commit -m "pins: promote $FENCE on hp-ubuntu only (❓ 55b2): rule table direct-mode docker+unit fail=0 except the accepted red T:outbox-host-write-refused (red in direct by design, needs gate M's split), skipped=0 (pending: <N docker>, <N unit>), root path 4d+5f passed; future-two not yet (H2 full gate open)"
```

**5g-5. Re-install, so that root reads the new pins.** `/etc/ccsbx/pins.toml` is root's copy, and it is never read from the repo. `ccsbx-root` and hostd re-read it on every start. The command is the same as in 5e, so you add the two door lines again. The hostd restart isn't needed for the pin, but it does no harm.
```
sudo units/install-linux.sh install --yes --image "$FENCE" --side-image "$SIDE" --revoke-doors http://127.0.0.1:8091,http://127.0.0.1:8092
sudo systemctl restart ccsbx-hostd.service
sudoedit /etc/ccsbx/ccsbx-root.toml        # add docker_doors and docker_fwd_image again (5e)
sudo diff pins.toml /etc/ccsbx/pins.toml && echo "root has the pin"
units/install-linux.sh check; echo "exit=$?"
```
Expect `root has the pin`, and `check` exits 0. (If Phase 7 has already re-run the install with `--hub-url`, add that flag here as well.)

**5g-6. One real model answer** (dev-default + subscription, through fence → fwd → model door):
```
sed -e 's/"profile":"e2e-default","billing":"stub"/"profile":"dev-default","billing":"subscription"/' \
    -e 's/lid-e2e-hello-1/lid-real-hi-1/g' -e 's/cc-sandbox:e2e-hello/cc-sandbox:real-hi/' \
    tests/specs/e2e-hello.json > /tmp/real-hi.json
grep -c '"billing":"subscription"' /tmp/real-hi.json
ccsbx start --spec /tmp/real-hi.json --json; echo "exit=$?"
SID=<the sid from the reply>
sudo ccsbx-root attach "$SID"
```
Expect: `1`, then a StartReply and `exit=0`. In the pane, Claude Code answers the brief "say hi" with a real reply, not `STUB-OK` and not an auth error. Then, from another window: `sudo grep '"event":"done"' /var/log/ccsbx-model/model.log | tail -n 3` shows a line with this `sid`, a model, and token counts, and no text. Leave the pane (outer tmux prefix and `d`), then `ccsbx stop "$SID"`.

If the start is refused: `image_not_pinned` or `pins:` means root does not have the pin (5g-5). Any other refusal: send it to the manager with `sudo journalctl -u ccsbx-hostd -n 50 --no-pager`. (If the signer scope lacked `dev-default:subscription` (5b), where that surfaces has not been traced. Check 5b's `pairs=` first.) If the pane shows a model error: `sudo journalctl -u ccsbx-model -n 30 --no-pager`. A 403 means the billing claim is not `subscription`. A 503 means the credential is missing or dead (5d).

**Undo:** `git revert` the pins commit, then repeat 5g-5 (re-install, restart hostd, add the door lines again). The digest is then a candidate again, and `dev-default` starts are refused.

Checkpoint: the pin is committed and in `/etc/ccsbx/pins.toml`, and one fenced session got a real answer through the model door.

## 6. Nightly self-test registration (C21) · ~10 min

The jobs are in `etc/nightly-selftest.jobs.yaml`. `tschedule register` takes a **directory that contains a `jobs.yaml`**, so copy the hp jobs into a directory of their own. Leave out the Mac job: it belongs in the Mac's own jobs file.

**First, one run by hand.** Its result decides whether you register. The legs run `bin/ccsbx`, which `make dist-linux` does not build. On hp it was still a `00c8e27` build at the rehearsal, so build it from this tree first (no docker or root needed). The registered jobs keep using `bin/ccsbx`, so after any later pull, re-run `make build`.

```
make build GO=$HOME/.local/go/bin/go && bin/ccsbx --version
bin/ccsbx-nightly-selftest --set hp --dry-run
bin/ccsbx-nightly-selftest --set hp; echo "exit=$?"
bin/ccsbx-nightly-e2e --dry-run
```

**My guess, from the code:** `ccsbx selftest` runs in `--root direct` by default, and direct mode calls `docker` as you. After Gate M you are not in the docker group, so the `fence@docker`, `doors` and `xmachine` legs will come out **broken** (red), and so will `make e2e` (the e2e scripts also run docker directly).

*Optional, after Gate M (#455y):* `bin/ccsbx-nightly-selftest --set hp --root helper` (or `CCSBX_NIGHTLY_ROOT=helper` in the job's environment). The selftest legs then run in helper mode: you get no docker, and each image twin either goes through `sudo -n ccsbx-root` or skips, naming the owner verb it would need. Today no image twin has such a verb, so all 28 image lines skip: the table says `NOT GREEN: twins skipped` with `~` lines, exits 1, and `evidence` is false. That is visible, not broken. It is not a green night for C21 either. How C21 goes green after Gate M is a ❓ for Tomas (the missing verbs are listed in Known gaps).
- If the hand run is **green** (or only `skip`): register (below).
- If legs are **broken** with docker permission errors: **do not register.** A red table every night is noise, and C21's "three green nights" cannot start that way. Send the table to the manager. The fix is to run the nightlies in helper mode or as a docker-capable service user, which is work for C21, not for this sitting.

Register (only after a green hand run):

```
python3 -c 'import yaml' && mkdir -p ~/.config/ccsbx-nightly
python3 - <<'EOF'
import yaml, pathlib
src = yaml.safe_load(open('etc/nightly-selftest.jobs.yaml'))
src['jobs'].pop('nightly-selftest-mac', None)
pathlib.Path.home().joinpath('.config/ccsbx-nightly/jobs.yaml').write_text(yaml.safe_dump(src, sort_keys=False))
EOF
tschedule register ~/.config/ccsbx-nightly
tschedule reload
tschedule status | grep cc-sandbox-nightly
```

Expect: `bin/ccsbx --version` prints `ccsbx <this commit>`. `register` prints `Registered:` and the link `~/.config/tschedule/projects.d/ccsbx-nightly.yaml`. It does not apply anything (it says "Run `tschedule reload` to apply"), which is why `reload` follows. Then three jobs under the project `cc-sandbox-nightly` (`nightly-selftest-hp` 02:30, `nightly-selftest-k8s` 02:45, `nightly-e2e-hp` 03:15), each with a next run. The k8s leg is a `skip` until future-two is wired, so it shows as skip, not as red. Undo: `rm -r ~/.config/ccsbx-nightly ~/.config/tschedule/projects.d/ccsbx-nightly.yaml && tschedule reload` (reload removes the orphaned units).

Checkpoint: registered with a green hand run, OR not registered and the table sent to the manager.

## 7. The dotfiles deploy (#2xq4), with the dev manager · ~30 min

Your decision on 2026-12-03 was: deploy `n1-c`, `n1-f` and `n1-g-cc` at one gate right after Gate M, with you present and the rollback ready. They are merged onto dotfiles main in one branch, **`n1-deploy-5xs3` at `7cbb175`** (pushed; not in dotfiles main). It holds `n1-c` (which contains `n1-g-cc` and N2-F's chain up to `faacfd0`), `n1-f` (its 15 commits are byte-for-byte copies already inside `n1-c`, so that merge changes no file), dotfiles main up to `bf1f544`, and these fixes: `SB_DOCKER`, so the hub build can run with `sudo docker` now that you are out of the docker group; a test that loaded cc-tree without its library path; and the fence gate now refuses a node whose tree file doesn't parse, instead of starting it unfenced (`837ac79`); and the fence's other guards fail closed too (`cebf535`, `e9d3fe1`, `7cbb175`, two review rounds, no MUST). A manager tab whose own node doesn't parse, a reattach that finds nothing running, and a reseed are all scope-checked like a start. `placement --forget` on a ref that doesn't parse changes nothing. A fenced tab whose node doesn't parse refuses a prompt or a host fork. Suites on the merge: see 7a.

**You type every line below.** The runbook's deny list keeps builders off live services (§9, §10), so the dev manager reads the output with you and does not run it. All of it runs on hp, as you, in `~/.dotfiles` unless a line says otherwise. Three things change: `~/.dotfiles` main moves to the branch (cc-tree, cc-pick, cc-tree-web, ccmsg/ccq are live from that checkout), cc-tree-web restarts, and the hub moves from the docker container to the native release under your user unit (B9). The bus is down for about a minute while the hub moves (the release built in 16 s on hp in a dry rehearsal). Running Claude sessions keep working, only messages sent in that minute fail.

**7a. Before: the branch, and nothing of anyone else's in the way**

```
cd ~/.dotfiles && git fetch origin
git log --oneline -1 main; git log --oneline -1 origin/n1-deploy-5xs3
git merge-base --is-ancestor main origin/n1-deploy-5xs3 && echo FF-OK
comm -12 <(git status --porcelain | cut -c4- | sort) <(git diff --name-only main origin/n1-deploy-5xs3 | sort)
git tag -f pre-n1-deploy main
```

Expect: main is `bf1f544`, the branch is `7cbb175`, then `FF-OK`, then **no** line from `comm` (other sessions' uncommitted files in `~/.dotfiles` are fine, as long as none of them is a file the deploy changes). No `FF-OK`: main moved after `bf1f544`, so stop and ask the dev manager to merge main into the branch and re-run the suites. A `comm` line: stop, that file belongs to a live session, so ask the dev manager.

Suites on the merge (3 Dec night, re-run on `7cbb175`: 144/149 cc-tree suites; `make standalone` incl. the Elixir hub tests passed on `837ac79`, and nothing under `session-bus/` changed since). Five cc-tree suites are red, and they are the same five that are red on dotfiles main today: `artifacts-who`, `closedms`, `create`, `longtext`, `words`. They are on the known-red list and are not caused by the merge. Two ccf suites, `ccf-hook` and `ccf-cctask`, are red on one check each, "host hooks/settings byte-identical to the P0 tag". Main changed those files after 19 Nov, and the merge changes no `claude/` file compared with main, so the thing the check protects still holds. A real native hub build was rehearsed on a spare port (127.0.0.1:4991): built in 16 s, `/health` ok, `/v1/nodes` 401. It was removed afterwards.

**7b. cc-tree and cc-tree-web**

```
git merge --ff-only origin/n1-deploy-5xs3 && git push origin main
git log --oneline -1
systemctl --user restart cc-tree-web; sleep 3; systemctl --user is-active cc-tree-web
cc-tree machines
cc-tree placement cc-sandbox:5xs3
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:4320/api/tree
curl -s -o /dev/null -w '%{http_code}\n' -H 'Host: evil.example' http://127.0.0.1:4320/api/tree
grep -c '^class Daemons' ~/.dotfiles/bin/cc-tree-web
```

Expect: `Fast-forward`, the push succeeds, `git log` shows `7cbb175`, `active`, then

```
hp-ubuntu hp-ubuntu  (this machine)
toms-macbook-pro toms-macbook-pro
cc-sandbox:5xs3: unfenced (no Host: line)
200
403
1
```

`cc-tree machines` is the proof the new cc-tree is live: the old one says `unknown command 'machines'`. `200`/`403` is the web: it answers its own name and refuses any other Host. `1` says the running file is C24's. future-two is not in the list because `~/cc-tree/machines.json` does not exist yet. Adding it is not part of this phase. On the Mac: `cd ~/.dotfiles && git pull` (no restart needed). It keeps both machines on the same cc-tree.

**7c. The hub: from the docker container to the native release**

```
sudo -v
curl -s -o /dev/null -w '%{http_code}\n' http://100.101.219.96:4011/v1/nodes
SB_DOCKER="sudo docker" session-bus/bin/sb-deploy-hub --host local --dry-run native-deploy | head -3
sudo docker update --restart=no session-bus && sudo docker stop session-bus
SB_DOCKER="sudo docker" session-bus/bin/sb-deploy-hub --host local native-deploy
```

Expect: `404` (today's hub has no `/v1/nodes`). The dry run's first line says `ref=main (7cbb175)` and `port=4011 bind=100.101.219.96`. The deploy ends with `==> 6. wait for http://100.101.219.96:4011/health  ok`. The order matters: `native-deploy` refuses while anything else holds :4011, and `--restart=no` keeps the container from coming back at the next reboot and taking the port. If the deploy says `FAILED`, go to the hub rollback below.

**7d. The claims file, and the check that the hub is native and yours.** Do not read or print `hub.env`: it holds the hub secret.

```
echo 'SB_NODE_CLAIMS_FILE=/home/tomas/.local/state/session-bus/node-claims/claims.json' >> ~/.config/session-bus/hub.env
systemctl --user restart session-bus-hub.service
session-bus/bin/sb-deploy-hub --host local native-status
curl -s -o /dev/null -w '%{http_code}\n' http://100.101.219.96:4011/v1/nodes
ss -ltnpH 'sport = :4011'
```

Expect: `unit session-bus-hub.service: active`, `current : releases/<time>-7cbb175/rel`, `previous: (none)`, `health  : {"ok":true,"role":"hub+spoke"}`. Then **`401`**: the new hub, whose `/v1/nodes` asks for credentials. Then exactly one line, ending in `users:(("beam.smp",pid=…))`: your process. A line without `users:` is a root process, so the container is still there. The hub creates the claims directory itself at the first claim.

**7e. The hp hooks' copy of sb-hook.** hp's Claude hooks run `~/sb-m2/bin/sb-hook.sh`, not the one in `~/.dotfiles`, and the native deploy does not touch `~/sb-m2`:

```
install -m 755 session-bus/bin/sb-hook.sh session-bus/bin/_sb-common.sh ~/sb-m2/bin/
diff -q session-bus/bin/sb-hook.sh ~/sb-m2/bin/sb-hook.sh && echo HOOK-OK
```

Expect `HOOK-OK`.

**7f. Mint hostd's hub token (you, as the hub admin).** With `--hub-url` the installer also puts hostd on the hub (C25 F5, #22rq). Without that, hostd answers a fenced worker's message to an unfenced manager with `no_live_session`, and C25 A9 cannot pass. hostd needs its OWN principal, `spoke:hp-ubuntu/ccsbx`, in `/etc/ccsbx/hostd-hub.token`, and 7g refuses with `--hub-url` until that file is there. You mint it because you hold the admin secret (`~/.config/session-bus/secret`, the same file 7g copies for ccsbx-root). The token goes straight from the hub into the root-owned file. It is never in a file of yours, never on a command line (`printf` is a shell builtin, and `curl -K -` reads the header from stdin), and never on the screen.
   ```
   sudo -v
   TREES='["cc-sandbox"]'      # every tree whose nodes a fenced session uses (C25's run node and its manager are cc-sandbox:*)
   tok="$(printf 'header = "authorization: Bearer %s"\n' "$(head -1 ~/.config/session-bus/secret)" \
     | curl -sS -K - -X POST -H 'content-type: application/json' \
         -d '{"role":"spoke","machine":"hp-ubuntu","name":"ccsbx","trees":'"$TREES"'}' \
         http://100.101.219.96:4011/v1/principals | jq -er .token)" \
     && printf '%s\n' "$tok" | sudo install -m 0600 -o root -g root /dev/stdin /etc/ccsbx/hostd-hub.token; unset tok
   sudo stat -c '%U:%G %a %s' /etc/ccsbx/hostd-hub.token; sudo head -c5 /etc/ccsbx/hostd-hub.token; echo
   ```
   Expect `root:root 600 <size>` with a size over 16, then `sbp1.` (only the first five characters). If `jq` prints nothing or an error, the hub refused and no file was written. To see why, run the `curl` again without `| jq ...`. A 401 means the admin secret does not match the hub's: **stop** and tell the dev manager. A 404 means this hub has no principals, so 7c did not deploy the native hub: **stop**. Without `trees` the hub drops every node, and nothing can be scoped. Minting again replaces only this principal's old token. It also leaves the file `root:root 600`, which hostd cannot read, so **after any re-mint, run 7g again** (it makes the file `root:ccsbx 0640`, then restarts hostd).

**7g. Re-run the install with the hub, then restart hostd.** This repeats 5e. With `--hub-url` the installer makes the token file `root:ccsbx 0640`: hostd can read it but cannot rewrite it. It also adds `--hub-url http://100.101.219.96:4011 --hub-token-file /etc/ccsbx/hostd-hub.token` to hostd's unit. The unit holds only the path, never the token.
   ```
   cd ~/git/cc-sandbox
   sudo units/install-linux.sh install --yes --image "$FENCE" --side-image "$SIDE" --revoke-doors http://127.0.0.1:8091,http://127.0.0.1:8092 --hub-url http://100.101.219.96:4011
   sudo systemctl restart ccsbx-hostd.service
   sudoedit /etc/ccsbx/ccsbx-root.toml        # add the two docker_doors / docker_fwd_image lines from 5e again
   sudo units/hub-probe --owner "$USER" --hub http://100.101.219.96:4011
   units/install-linux.sh check; echo "exit=$?"
   ```
   Expect: the install passes the B9 gate and the token gate (no `UNMET`). `hub-probe` prints `POST 201`, `DELETE 200` and `hub secret OK`. `check` exits 0, its two notes `ccsbx-root.toml has no hub_url` and `hostd's unit has no --hub-url` are gone, and it prints both of these:
   - `ok    hostd's unit has --hub-url and --hub-token-file (it joins the hub)`
   - `ok    /etc/ccsbx/hostd-hub.token is root:ccsbx 640`

   Problems:
   - A 401 or 403 from `hub-probe` means `/etc/ccsbx/hub-admin.secret` does not match the hub's secret (the native hub took `SB_SECRET` from SOPS, as the container did). **Stop** and send the output to the dev manager.
   - `UNMET: hostd's hub token ...` means 7f wrote no file. Do 7f again.
   - Do not skip the restart. `enable --now` does not restart a running hostd, so without it the old unit, which has no hub, stays live.

**7h. Check that hostd is on the hub:**
   ```
   systemctl cat ccsbx-hostd | grep '^ExecStart=' | grep -o -- '--hub-[a-z-]* [^ ]*'
   sleep 30; sudo journalctl -u ccsbx-hostd --since "$(systemctl show -p ActiveEnterTimestamp --value ccsbx-hostd)" --no-pager | grep -E 'hub[: ]|hub-url'
   ```
   Expect two lines first: `--hub-url http://100.101.219.96:4011` and `--hub-token-file /etc/ccsbx/hostd-hub.token`. Then exactly one journal line: `hub: tracking fenced sessions on http://100.101.219.96:4011 as spoke:hp-ubuntu/ccsbx`. hostd tracks every 20 s and logs each new hub error once, as a `hub: ...` line. So after 30 s, **any second `hub:` line is a failure**:
   - A 401, or a message that the token was refused: the token is wrong, or it is the owner's `spoke:hp-ubuntu` and not `spoke:hp-ubuntu/ccsbx`. Redo 7f, then 7g.
   - `--hub-url is not set`: the unit has no hub. Redo 7g.

   *From the code, not run:* with a fenced session live (gate-m.md step 14), `ccq` lists it with the key `ccsbx:<sid>`.

**7i. The live tools still work:** `ccq` lists the sessions of both machines, `CCMSG_DRY_RUN=1 ccmsg cc-sandbox:2f3e x` resolves the node, and cc-tree-web opens on your phone.

**7j. Optional, not today unless the dev manager asks:** the per-machine spoke principal for owner sessions. It is behind a flag that is off by default. The steps and the rollback are in runbook "Moving a machine's owner sessions onto its spoke principal".

**Rollback** (the dev manager says which; each one is separate):

- **Hub** (the first native release has no previous one to go back to, so the rollback is the container, which still has its old code in `~/sb-m2`):
  ```
  systemctl --user disable --now session-bus-hub.service
  sudo docker update --restart=always session-bus && sudo docker start session-bus
  curl -s -o /dev/null -w '%{http_code}\n' http://100.101.219.96:4011/v1/nodes
  ```
  Expect `404` after ~30 s (the container runs `mix deps.get` first). Then re-run 7g without `--hub-url`, or leave the install as it is. Without `--hub-url` hostd is off the hub, and `/etc/ccsbx/hostd-hub.token` stays unused until the next `--hub-url` install. To end it for good: `DELETE /v1/principals/spoke:hp-ubuntu/ccsbx` at the hub.
- **cc-tree / cc-tree-web / ccmsg** (puts back only the files the deploy changed, and leaves other sessions' work alone):
  ```
  cd ~/.dotfiles && P=$(git diff --name-only pre-n1-deploy 7cbb175)
  git restore --source=pre-n1-deploy --staged --worktree -- $P
  git commit -m "roll back n1-deploy-5xs3 to pre-n1-deploy (#2xq4)" -- $P && git push origin main
  systemctl --user restart cc-tree-web; cc-tree machines
  ```
  Expect `unknown command 'machines'`. On the Mac: `git pull`. The runbook's P0 tag `pre-ccsbx-2026-11-19` is the older, deeper rollback (§9). It also drops a month of main, so use it only if `pre-n1-deploy` is not enough.

Checkpoint: `cc-tree machines` lists two machines, the hub answers `401` on `/v1/nodes` from your `beam.smp`, `hub-probe` OK, `check` exits 0 with hostd's two hub lines `ok`, the journal shows hostd tracking as `spoke:hp-ubuntu/ccsbx` with no error after it, and the live tools work.

## 8. The C25 run (#2ttf) · ~45-60 min, mostly waiting

**How it gets docker: it doesn't need any.** Tomorrow's run is `e2e/07-workday` in **installed mode** (`e2e/workday-installed`). The fence starts through the real install: `ccsbx start`, then hostd in helper mode, then `ccsbx-root run`, and root drives docker. A **real** Claude Code in the fence, on the real model behind the model door, follows the brief `e2e/workday-brief.txt`. The script only reads evidence you can read: hostd's journal (`ccsbx events`), the door and hostd journals (`journalctl`; you are in `adm`) and GitHub (`gh`). Direct mode (docker as you, the stub as the model) was last night's run. It is not evidence, and after Gate M it does not run for you. Installed mode was written before Gate M and **has never run**: this is its first run.

**Before you start, all of these must be true.** If one is not, skip Phase 8 and tell the manager.
- Phases 4, 5 and 7 are done: the new image, both doors (5f showed a forwarder), the native hub.
- Main has the fixes for the bugs C25 found last night: F1+F3 #2a3e, F4 #33cf and F2 #6q45 (all merged on 2026-12-03). Check each one on its own: `for t in 2a3e 33cf 6q45; do printf '%s ' $t; git log --merges --oneline main | grep -c "#$t)"; done` must print a number ≥ 1 after each id.
- **5g is done (55b2 = A):** the new fence digest is in `pins.toml` (and re-installed to `/etc/ccsbx/pins.toml`). The run uses `dev-default` + `subscription`. Under `e2e-*` the model is the stub, and a stub cannot follow a brief, so **if 55b2 is no, C25 cannot run today.** Do not try the stub instead.
- **hostd is on the hub (F5, #22rq, merged):** 7f–7h are done. Without them, the installed hostd is not on the hub. A fenced worker's message to an unfenced manager then gets `no_live_session`, and step A9 (message the manager, get the reply) is `not ok`. Check the live unit, not the docs: `systemctl cat ccsbx-hostd | grep '^ExecStart=' | grep -o -- '--hub-url [^ ]*'` must print the hub (grep only `ExecStart=`: the unit's comments name the flag too), and the 7h journal check must be clean. If 7f–7h were skipped, you may still run, and A9 is the one expected `not ok`. Say so in the report, so nobody reads it as a fence failure.
- You decide what the run may change on GitHub: the run pushes a new branch `c25/workday-<stamp>` to `landovsky/kopernici-web` and opens a **draft** PR from it. The branch carries the local-only branch `test/rspec-c25` (the RSpec suite) with it. The run also adds a worktree under `~/wt` and that branch in `~/git/kopernici-web`. It never aims at `main`: to test the refusals, the agent force-pushes its OWN branch and pushes to a stray name `c25/not-mine-<stamp>`. If a refusal were broken, the worst case is that stray branch, and the run says so. It reads `main`'s sha before and after, and fails if the sha changed or can't be read.

**Run** (one shell, in `~/git/cc-sandbox` on the pushed main):

```
NODE=$(cc-tree add cc-sandbox:5bb2 --no-derive --title "C25 run $(date +%F)" "C25 e2e run" | awk '/^cc-sandbox:/{print $1;exit}'); echo "$NODE"
E2E_WORKDAY_MODE=installed E2E_WORKDAY_NODE="$NODE" CCSBX_BIN="$(command -v ccsbx)" e2e/07-workday | tee ~/c25-run-$(date +%F).tap
```

While it runs, the agent messages its manager `cc-sandbox:2f3e` ("C25 workday <stamp>: may I finish?"). **Whoever holds that node must answer**, or the run waits until its timeout (1 h per phase, `E2E_WORKDAY_TIMEOUT`). The script prints each line as it happens; the sid and the attach command come first, on stderr. Watch the agent with `sudo ccsbx-root attach <sid>`. Leave the pane with tmux's detach, as in gate-m.md step 14.

**PASS looks like:** every line is `ok`, none is `not ok` and none is a SKIP (`grep -c '^not ok' ~/c25-run-*.tap` prints 0). The lines go preflight, I1 (start through the install), the restart (A15), then A1–A15, G1 and G2. G1 and G2 are the two known gaps, asserted, not skipped: MCP is ccf only, and a grant gets `not_built`. A `not ok` prints the evidence it saw under it.

**Logs:** the TAP file `~/c25-run-<date>.tap`, and `~/c25-logs/<stamp>/` (the specs, the sid, the stop/prompt output). The last `#` line names the sid, the branch and the worktree. The rest is in the journals: `journalctl -u ccsbx-egress -u ccsbx-model -u ccsbx-hostd --since -2h | grep <sid>`, and `ccsbx events --after 0` for the agent's verbs.

**Afterwards:** close the draft PR (`gh pr close <url> --delete-branch`), then `git -C ~/git/kopernici-web worktree remove ~/wt/c25-workday-<stamp>` and `git -C ~/git/kopernici-web branch -D c25/workday-<stamp>`, and `ccsbx stop <sid>` if it still runs. Send the TAP file to the manager.

## 8b. One approved policy on a fenced tool call (#566a) · ~15 min · after 8 and appendix A1–A5

The done line of the policy server + MCP endpoint: a fenced agent's tool call is checked against a policy you approve
with your phone. Run it after Phase 8 and after the appendix below (A1–A4, A4b all five steps, and A5 for k8s-ops).
Direct mode (`e2e/08-policy-call`: stub agent, fake tool, test seed) was green on 2026-12-03 and is NOT evidence.
This is the installed twin, `e2e/policy-call-installed`. It has **never run**.

**Before you start, all of these must be true** (the script's preflight names what is missing):
- **The profile is `dev-mcp`** (built in since #566a: no extra rebuild, as long as Phase 4 installed from a main that
  has it; else a start says `profile "dev-mcp" is not approved in this build`): `dev-default`'s caps and mode, hp only, billing
  api or subscription, and `"mcp": ["ccf", "k8s-ops"]`. `dev-default` grants nothing. Every call still goes through
  the policy server. Phase 4's install put `dev-mcp:api|subscription` in the signer scope (the installer builds the pairs from
  `profiles/*.json`): its output line `signer scope:` lists it. `dev-mcp-db` adds db-ops, and a start of it is refused until
  db-ops is registered ([db-ops.md §7](db-ops.md#7-owner-tomas-steps-prod-data-none-done)).
- A4b done: the fenced listener is up, the signer signs `ccsbx-mcp`, `docker_doors` has `mcp=`, and `--revoke-doors`
  includes `http://127.0.0.1:8093`.
- A5 done: `ccsbx mcp ls` lists `k8s-ops`, and the policy server runs with `--entities k8s-ops=App:app`.

**Run** (in a terminal: the approve step asks for the phone code):

```
NODE=$(cc-tree add cc-sandbox:566a --no-derive --title "policy call $(date +%F)" "policy call e2e" | awk '/^cc-sandbox:/{print $1;exit}')
mkdir -p ~/wt/policy-call
E2E_POLICY_NODE="$NODE" E2E_POLICY_WORKDIR=~/wt/policy-call \
  e2e/policy-call-installed | tee ~/policy-call-$(date +%F).tap
```

The agent calls `mcp__k8s-ops__logs` on `pharmacy` (since `41m`). Without a policy, the call is denied. The agent then
proposes `permit … logs … resource == App::"pharmacy"` through its outbox. The script prints the proposal, and
`/usr/local/bin/ccsbx-policy approve` waits for **your phone code**.
The preflight also refuses binaries that were not built from this checkout's HEAD (`e2e/version-check.sh`). If main
moved after the install by docs only, `E2E_ALLOW_STALE=1` runs anyway. Say so in the report. Read the policy before you type the code. After the
approval, one call is allowed and a call for `hriste-prod` is denied. The script then revokes the policy (no code
needed), and the call is denied again. `ccsbx stop` must log hostd revoking the generation at the doors. Last, the
journals must carry the ids and never the argument value `"41m"`. `E2E_POLICY_APP` / `E2E_POLICY_OTHER_APP` change the
apps (`--help` lists every knob).

**PASS looks like:** `grep -c '^not ok' ~/policy-call-*.tap` prints 0. The policy it approved is revoked at the end.
**Afterwards:** `ccsbx stop <sid>` if it still runs, `rmdir ~/wt/policy-call`, and send the TAP file to the manager.

## Known gaps (accepted by Tomas, ❓ 55b2 = A, 2026-12-04)

- **H2 waiver: future-two is not in the pin.** H2 (invariant 26) asks for a green full suite on hp AND future-two before a digest is production. 5g pins with `--hosts hp-ubuntu` only, because future-two has no fence leg yet. `pins.toml` records it as `promoted = "hp-ubuntu"`. What closes it: a green fence@k8s run on future-two for the same digest. Until then a pod on future-two must not run this pin as if it had passed the full gate.
- **No root-path run of the rule table.** Since #455y, `ccsbx selftest --root helper` is a real mode: it is refused without an installed `ccsbx-root`, twins get `CCSBX_ROOT=helper` and no docker, and `evidence` is true only when every image twin (`image = true` in `tests/rules.toml`, 28 lines) reports that it ran through the helper. Skips are counted and named, and `pin-promote --selftest` refuses a run that has any. But no image twin can run through the helper yet: `ccsbx-root run` starts only claude, and no owner verb does what the twins need. So in helper mode they all skip, and 5g's evidence is still the direct-mode table plus the real root-path starts (4d, 5f), attested by Tomas. The verbs that are missing (none is built, by design: each would be a new root path, a ❓ for Tomas): (1) run a probe command in the fence (every `fence-test.sh` twin, `resume-test.sh`, `gc-test.sh`); (2) a read-only inspect of a live fence container's flags (`fence-flags`, `no-token-in-fence`); (3) a canary peer container on the fence's network (`no-internet`, `no-dns-exfil`); (4) a forwarder fed a test token beside the fence (`no-token-in-fence`); (5) SIGKILL a run so that it leaves its container behind (`orphan-reaped`); (6) a read-only scan of the pinned image, plus building bad images from it (all `image-test.sh` twins, `build-ccf-test.sh`).

## Undo, in one place

- Door units: `sudo systemctl disable --now ccsbx-model.service ccsbx-egress.service`, then delete their ufw rules (`sudo ufw status numbered`, then `sudo ufw delete N`). The network: `sudo docker network rm ccsbx-doors`.
- Root config doors: `sudoedit /etc/ccsbx/ccsbx-root.toml` and delete the two lines. The next `start` then runs without a forwarder.
- The model credential: revoke it at claude.ai → Settings → Claude Code. The door then answers 503 until a new token is installed.
- The whole install: `sudo units/install-linux.sh uninstall --yes`. It restores the first backup. The docker and lxd groups are not given back.
- Root timers (9b): `units/hp-host/install uninstall --apply`.
- Nightlies: `rm -r ~/.config/ccsbx-nightly ~/.config/tschedule/projects.d/ccsbx-nightly.yaml && tschedule reload`.

## Appendix (optional, after the sitting): the policy server and the MCP endpoint · ~20 min

Not part of steps 0–8 and not needed for C25. Do it on a later day, after C25 has passed. Written by cc-sandbox:#2g3s
from the code and the scripts' dry runs; **none of it has been run as root** (expected output is from the code). The
design is [policy-server.md](policy-server.md); the MCP endpoint is [mcp-endpoint.md](mcp-endpoint.md).
Not in this appendix either (#5qvc, built, not installed): the egress door's web allow-list and its reports to the tally.
No shipped profile is `allowlist` and nothing passes `--policy-socket` or `--report-uids`, so no step here changes them.

**A1. Build and install the policy server.** In `~/git/cc-sandbox` on main:

```
make dist-policy                      # → one line: <sha256>  ccsbx-policy
units/policy-install.sh               # dry run: read it
sudo units/policy-install.sh --apply
```

Expect, if the MCP endpoint is not installed yet: `# note: user ccsbx-mcp does not exist yet: decide-uids none (every
decide is refused until the endpoint is installed)`, then the two `# next` lines. Check:
`systemctl is-active ccsbx-policy` → `active`; `ls -l /run/ccsbx-policy/policy.sock` → `srw-rw-rw- … ccsbx-policy`;
`journalctl -u ccsbx-policy -n 3` shows `warning: no TOTP seed …` and `serving on /run/ccsbx-policy/policy.sock, store
/var/lib/ccsbx-policy`. If it differs: `journalctl -u ccsbx-policy -n 20`; a `user "…": unknown user` line means a name in
`/etc/ccsbx/policy.env` does not exist.

**A2. Enroll the phone (Owner: tomas, once).** Needs `qrencode` (`sudo apt install qrencode`) and the authenticator app:

```
sudo -u ccsbx-policy /usr/local/bin/ccsbx-policy totp enroll --store /var/lib/ccsbx-policy | qrencode -t ansiutf8
```

Expect the line `scan this into the phone's authenticator now; it is not shown again …` and a QR code. Scan it, then
`clear` (the QR is the seed). Running it again fails with `file exists`; `--force` makes a new seed and voids the old
phone entry. Prove the factor end to end with a harmless host policy, then take it back:

```
printf '%s\n' 'permit (principal, action == Action::"mcp__none__noop", resource);' > /tmp/noop.cedar
ccsbx-policy propose-host --file /tmp/noop.cedar --why "sitting check"   # → "state": "pending", an id p-…
ccsbx-policy show p-…                                                    # render, then: digest <64 hex>
/usr/local/bin/ccsbx-policy approve p-… --digest <digest>                # type the phone's code (hidden)
ccsbx-policy revoke p-… --reason "sitting check"
```

Expect `APPROVED p-… for hp-host until …` with the render, then `"state": "revoked"`. A wrong code answers `bad_code`;
five wrong codes lock code-gated verbs for 15 minutes (then 30, 60, …).

**A3. hostd proposes there.** Do this only after C25 has passed: it changes C25's G2 answer from `not_built` to a
pending proposal (`e2e/workday-installed` still expects `not_built`).

```
sudo mkdir -p /etc/systemd/system/ccsbx-hostd.service.d
printf '[Service]\nEnvironment=CCSBX_POLICY_SOCKET=/run/ccsbx-policy/policy.sock\n' | sudo tee /etc/systemd/system/ccsbx-hostd.service.d/policy.conf
sudo systemctl daemon-reload && sudo systemctl restart ccsbx-hostd
```

Check: a fenced session's `grant.request` with `data.policy` now gets `{"status":"ok","result":{"state":"pending",…}}`, and
`ccsbx-policy list` shows it under `<sid>/g<n>`. hostd reaches the socket the way it reaches the signer's (a unix socket
under `/run`, read-only for it, is still connectable); if its log says `policy_unavailable` with the server up, add
`ReadWritePaths=/run/ccsbx-policy` to the same drop-in (a guess, not seen).

**A4. The MCP endpoint (#4x62).** Owner: tomas. Steps 1, 2, 5, 7 and 8 are on main (built, not installed); the design
and every flag are in [mcp-endpoint.md](mcp-endpoint.md). Nothing below has been run as root: the expected output is
from the code and the dry runs. A4a gives the unfenced hp agents the endpoint; A4b adds the fenced path.

**A4a. The endpoint for unfenced hp agents.** `/usr/local/bin/ccsbx` must be a build of this main (Phase 4b's
`make dist-linux` + `install-linux.sh install`); check with `ccsbx mcp --help | head -1` → `ccsbx mcp — the MCP
endpoint: one address for every MCP server, a policy check on every tools/call`.

```
units/mcp-install.sh --local-uids $(id -u tomas) --policy-socket /run/ccsbx-policy/policy.sock          # dry run
sudo units/mcp-install.sh --apply --local-uids $(id -u tomas) --policy-socket /run/ccsbx-policy/policy.sock
sudo units/policy-install.sh --apply      # again: the endpoint's user now exists, so it becomes the decider
grep DECIDE /etc/ccsbx/policy.env         # → CCSBX_POLICY_DECIDE_UIDS=ccsbx-mcp
systemctl is-active ccsbx-mcp             # → active
journalctl -u ccsbx-mcp -n 5              # last lines include "local endpoint on 127.0.0.1:8094 (unfenced callers, principal hp-host)"
                                          #   and "registry /etc/ccsbx/mcp, decider policy:/run/ccsbx-policy/policy.sock"
ccsbx mcp ls                              # → nothing yet (no server registered)
```

Every tools/call is then denied (`denied by policy: no_policy`) until a policy for `hp-host` is approved as in A2.
Registering a server is `sudo ccsbx mcp add NAME --url https://… [--key-file /etc/ccsbx/mcp/NAME.key --header
Authorization --key-prefix "Bearer "]` (the key file: `sudo install -o ccsbx-mcp -g ccsbx-mcp -m 0600 /dev/stdin
/etc/ccsbx/mcp/NAME.key`, type the key, ^D), then `claude mcp add --transport http NAME http://127.0.0.1:8094/mcp/NAME`.

**A4b. The fenced path (step 7).** In this order; each step says what it expects.

1. **A forwarder that routes `/mcp/`.** The `mcp` door rule is in the forwarder's binary, so the pinned
   `docker_fwd_image` must be a side image built from this main: push main, then Phase 4a for the new `SIDE` digest.
   An older image refuses every `/mcp/` request (fails closed), so nothing breaks if you skip this. It only means no tools.
2. **The fenced listener.**
   ```
   units/mcp-install.sh --local-uids $(id -u tomas) --policy-socket /run/ccsbx-policy/policy.sock --fenced --keyring /etc/ccsbx/doors.keyring          # dry run
   sudo units/mcp-install.sh --apply --local-uids $(id -u tomas) --policy-socket /run/ccsbx-policy/policy.sock --fenced --keyring /etc/ccsbx/doors.keyring
   ```
   Expect in the dry run `CCSBX_MCP_LISTEN=172.31.250.1:8083`, `CCSBX_MCP_OWNER_LISTEN=127.0.0.1:8093`,
   `ufw allow in on br-… to 172.31.250.1 port 8083 proto tcp …` and the `# next:` line. After `--apply`:
   `journalctl -u ccsbx-mcp -n 5` includes `fenced endpoint on 172.31.250.1:8083 (session pass, aud ccsbx-mcp, profile grants)`.
3. **The signer signs `ccsbx-mcp`.** Its built-in list is `ccsbx-model,ccsbx-egress,ccsbx-stub`:
   ```
   sudo mkdir -p /etc/systemd/system/ccsbx-signer.service.d
   printf '[Service]\nEnvironment=CCSBX_SIGNER_AUDIENCES=ccsbx-model,ccsbx-egress,ccsbx-stub,ccsbx-mcp\n' | sudo tee /etc/systemd/system/ccsbx-signer.service.d/mcp-aud.conf
   sudo systemctl daemon-reload && sudo systemctl restart ccsbx-signer.service
   ```
   Expect `systemctl is-active ccsbx-signer` → `active`.
4. **hostd revokes at the endpoint too, and root wires the door.** Do 5e again with the third revoke URL and the new lines:
   ```
   sudo units/install-linux.sh install --yes --image "$FENCE" --side-image "$SIDE" --revoke-doors http://127.0.0.1:8091,http://127.0.0.1:8092,http://127.0.0.1:8093
   sudo systemctl restart ccsbx-hostd.service
   sudoedit /etc/ccsbx/ccsbx-root.toml
   ```
   Add at the end (the `$SIDE` value written out):
   ```
   docker_doors = ["model=http://172.31.250.1:8082", "egress=http://172.31.250.1:8081", "mcp=http://172.31.250.1:8083"]
   docker_fwd_image = "ghcr.io/landovsky/ccsbx@sha256:<the SIDE digest>"
   docker_audiences = ["ccsbx-model", "ccsbx-egress", "ccsbx-mcp"]
   ```
   Check `units/install-linux.sh check; echo "exit=$?"` → `exit=0`. Without the `docker_audiences` line, ccsbx-root
   refuses the file: `docker_doors has an mcp door but docker_audiences lacks ccsbx-mcp …`. That is the guard, not a bug.
   A later `install` drops these lines again (see the note under 5e).
5. **A start still works.** 5f once more: a start shows a forwarder, and nothing in the pane mentions MCP. `dev-default`
   grants no server, so its fence's managed MCP is still `ccf` only (`dev-mcp` / `dev-mcp-db` grant k8s-ops / db-ops).

The first real grants are built in: `dev-mcp` (k8s-ops) and `dev-mcp-db` (k8s-ops, db-ops), #566a. Another grant
means adding `"mcp": ["ccf", "<name>"]` to a profile, registering `<name>` (A4a), then a rebuild and a re-install
(Phase 4b, then 5e/A4b-4). A start of that profile is refused while `<name>` is not registered
(`profile … grants MCP server <name>, which the endpoint can't serve: not registered`). A fenced call then shows up as
`journalctl -u ccsbx-mcp | grep '"event":"done"'` with the session's `sid`, `gen` and `profile`.

**A5. The k8s-ops server (retires the kubectl Mac helper), after A4.** The steps, k3s side first, are
[k8s-ops.md §7](k8s-ops.md#7-install-owner-tomas-after-the-sittings-appendix-a1a4) (K1–K6). If A1 ran before that
change, re-run `sudo units/policy-install.sh --apply` so the policy server gets `--entities k8s-ops=App:app`.

**A6. Unfenced grants (step 9): one place on hp (Owner: tomas), after A4 and the step 6 logins.** Moves the unfenced agents'
MCP servers from `~/.claude.json` into hp's managed files, pointing at the endpoint. Needs an approved `hp-host` policy
(A2/A3), or every call is denied. The steps, backup first and deletes last, are
[mcp-endpoint.md, Unfenced grants](mcp-endpoint.md#unfenced-grants-step-9). Read `ccsbx mcp grants --plan` first: it
changes nothing. Stop the other unfenced sessions before the deletes.

**Undo.** MCP, in this order: first the root side, so no start depends on the endpoint: re-run 5e with only
`--revoke-doors http://127.0.0.1:8091,http://127.0.0.1:8092` (that rewrite also drops the hand-added lines; add the 5e
`docker_doors`/`docker_fwd_image` lines back without `mcp=` and without `docker_audiences`), `sudo systemctl restart
ccsbx-hostd.service`, `units/install-linux.sh check` → `exit=0`. Then `sudo rm
/etc/systemd/system/ccsbx-signer.service.d/mcp-aud.conf`, `sudo systemctl daemon-reload && sudo systemctl restart
ccsbx-signer.service`, `sudo systemctl disable --now ccsbx-mcp`, and delete the ufw rule the dry run printed (`sudo ufw
status numbered`, then `sudo ufw delete <n>`). Left in place on purpose (harmless, reused on a re-install): the
`ccsbx-mcp` user, `/etc/ccsbx/mcp.env`, `/etc/ccsbx/mcp.keyring`, `/etc/ccsbx/mcp/` and `/var/lib/ccsbx-mcp`.
Policy: `sudo systemctl disable --now ccsbx-policy`, `sudo rm /etc/systemd/system/ccsbx-hostd.service.d/policy.conf`
and `sudo systemctl daemon-reload && sudo systemctl restart ccsbx-hostd` (grant.* goes back to `not_built`). The store
`/var/lib/ccsbx-policy` holds the seed, the approvals and the audit: keep it, or remove it to forget all of them.
