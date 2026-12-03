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

## Not merged when this was written (check before you start)

| Piece | State on 2026-12-03 evening | What it means for you |
|---|---|---|
| Gate M step 9b (#2dcd, root timers) | **merged** (`e241b5c`), just before this list | Phase 2 follows gate-m.md step 9b as it is on main. Check: `grep -n '^#* *9b' docs/gate-m.md` prints the heading. |
| C25 run block (#2ttf) | not written yet; the worktree has no commit | Phase 8 is a slot. The manager pastes the block, or you skip Phase 8. |
| Dotfiles `n1-c`, `n1-f`, `n1-g-cc` (#2xq4) | pushed, not merged into dotfiles main (each is 119 commits behind it; `n1-g-cc` is already inside `n1-c`) | Phase 7: the dev manager runs the merge and deploy commands, and you watch. |
| FD5 Ruby image (#5s5a), FD2 model door (#4fgv), FD3 | **merged** to local main | they get into the install by building from main. The new fence image exists only after you push (Phase 0). |
| New image digests | **not built**: local main is 12 commits ahead of `origin/main` | They are the FILL-AFTER-PUSH slot in Phase 4. |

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

Time: 0 = 2 min · 1–3 = ~70 min · 4 = 15 min · 5 = 25 min · 6 = 10 min · 7 = 30 min (the dev manager's estimate wins) · 8 = slot. The point of no return is Gate M step 10. If a step fails and its text does not say what to do, stop and send the output to the manager.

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

Follow `docs/gate-m.md` steps 1 to 9, in order. Two differences from its text:

- **Step 1:** the commit is now `a3f6961` or later (it contains FD2, FD3 and FD5). That is fine.
- **Step 5:** the four SHA256 sums in gate-m.md are from the `bee3c71` build. **Yours will differ** because the tree changed. Compare them with the same `make dist-linux` run on the Mac, at the same commit, instead. The sums match only with the same Go version. If they differ, check `git log -1` and the Go version on both machines. If both match, the difference is not a reason to stop.
- **Step 6 (the private-repo fetch):** pick the repo now. The check `GIT_TERMINAL_PROMPT=0 git ls-remote https://github.com/<owner>/<repo>.git HEAD` must print a hash. That is the "one real fetch of a private repo" you asked for.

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

Then set them in the shell (`FENCE=...`, `SIDE=...`) and check the form:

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
systemctl cat ccsbx-hostd | grep -o -- '--image [^ ]*'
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

**Read this first: what the evidence is and what it is not.** There is no root-path run of the rule table yet. `ccsbx selftest --root` only sets a label (`evidence` is true only when you write `helper`). Every docker twin also forces `CCSBX_ROOT=direct` and runs `docker` itself (`tests/fence-test.sh:20`). So the evidence for this pin is two things together, and neither proves enough on its own:
1. **The full rule table, with the image twins on the new digest, in direct mode** (`evidence=false`, written as `root=direct`; this run never claims `helper`). Only the twins in `tests/fence-test.sh`, `image-test.sh`, `build-ccf-test.sh`, `gc-test.sh` and `resume-test.sh` (28 lines of `tests/rules.toml`) run the image. The rest are Go tests of the code and never see it, and the `unit` run never touches it. One twin, the `image-claude-pin` block, builds its own image from `image/build.sh` with the network. Also: a twin that **skips** exits 0 and counts as a pass, and its skip text is not in the JSON. `build-ccf-test.sh` skips when the image is missing or has no python3, which is why 5g-1 checks both first. `hub-spoke-test.sh` and `xmachine-mac-test.sh` skip on hp by design.
2. **The real root path on the same digest:** Gate M steps 12–14 re-run in 4d, plus 5f. They show that hostd → `ccsbx-root run` → fence + forwarder starts this image with the root checks on.

`result.json` says `green` for hp only when (1) has `fail=0`, and (2) passed. **You** are the one who attests to that, not a tool. Its `pending` count goes into the commit message: pending twins are rules with no twin yet. The docker `doors` and `approvals` suites are all pending today.

**5g-1. Run the rule table on the new digest.** Docker runs as you only before Gate M step 10, and after it only through `sudo`. Pick the case that applies:

- **Preferred: the new `FENCE` digest is ready before Gate M step 10** (the Phase 0 runs finished during steps 1–9). Run it as you, at that point, before step 10. Then no repo code runs as root:
  ```
  FENCE=<the new fence digest, 4a>
  docker pull "$FENCE"
  docker run --rm "$FENCE" python3 -c 'import json' && echo "image has python3"
  CCSBX_BIN=$PWD/dist/ccsbx CCSBX_TEST_IMAGE="$FENCE" dist/ccsbx selftest --backend docker --root direct --json > /tmp/st-docker.json; echo "exit=$?"
  dist/ccsbx selftest --backend unit --root direct --json > /tmp/st-unit.json; echo "exit=$?"
  ```
- **Otherwise (after Gate M): through `sudo`.** This runs the repo's test scripts as root, the same kind of risk as Gate M step 7. Run it only on the tree you reviewed in step 1, with no agents running:
  ```
  sudo docker run --rm "$FENCE" python3 -c 'import json' && echo "image has python3"
  sudo env PATH="$HOME/.local/go/bin:$PATH" GOTOOLCHAIN=local CCSBX_BIN=$PWD/dist/ccsbx CCSBX_TEST_IMAGE="$FENCE" dist/ccsbx selftest --backend docker --root direct --json > /tmp/st-docker.json; echo "exit=$?"
  dist/ccsbx selftest --backend unit --root direct --json > /tmp/st-unit.json; echo "exit=$?"
  ```
  (The unit backend needs no docker and runs as you.) Some twins check which uid did what. As root, such a twin can fail where it would pass as you. If a twin fails only in this mode, write it down and do not pin. Send its name to the manager.

`CCSBX_BIN` is needed because the twins default to `bin/ccsbx`, which `make dist-linux` does not build. Without it they fail with `bin/ccsbx missing`, which says nothing about the image. Expect `image has python3`, then both runs end with `exit=0`. Then look at the counts:
```
python3 -c 'import json,sys; [print(f, json.load(open(f))["counts"]) for f in sys.argv[1:]]' /tmp/st-docker.json /tmp/st-unit.json
```
Expect `fail` to be 0 or missing in both. Any `fail` > 0: **stop, do not pin**, and send the red twins' names to the manager (`python3 -c 'import json; [print(r["id"], r["twin"]) for r in json.load(open("/tmp/st-docker.json"))["results"] if r["status"]!="pass" and r["status"]!="pending"]'`; the status words are those of `internal/rules`).

**5g-2. The Claude Code version inside the image:**
```
CC=$(sudo docker run --rm --entrypoint claude "$FENCE" --version | awk '{print $1}'); echo "$CC"
```
Expect a version like `2.1.329`. If the output is something else, stop and send it to the manager.

**5g-3. Build `result.json` and promote:**
```
dist/ccsbx pin-check --image "$FENCE" --profile e2e-default --root helper   # must print candidate: the ref is one of OUR repos (promote does not check that)
printf '{"suite":"full","ref":"%s","hosts":{"hp-ubuntu":"green"}}\n' "$FENCE" > /tmp/pin-result.json
dist/ccsbx pin-check --image "$FENCE" --profile dev-default --root helper; echo "exit=$?"
dist/ccsbx pin-promote --ref "$FENCE" --cc "$CC" --result /tmp/pin-result.json --hosts hp-ubuntu
dist/ccsbx pin-check --image "$FENCE" --profile dev-default --root helper; echo "exit=$?"
git diff pins.toml
```
Expect: the e2e `pin-check` prints `candidate` (anything else: wrong ref, stop). The first dev-default `pin-check` prints `ccsbx pin-check: refused: ... a candidate digest (not in pins.toml): only e2e-* profiles may run it` and `exit=2`. `pin-promote` prints `pinned <ref> in pins.toml`. The second `pin-check` prints `production` and `exit=0`. The diff is a blank line and one new block `[[pin]] ref = ... cc = ... promoted = "hp-ubuntu"`. If `pin-promote` says `already pinned` or `not green on`, read the message and stop.

**5g-4. Commit `pins.toml`.** It is a reviewed file. You are the reviewer here, and the counts go in the message:
```
git add pins.toml
git commit -m "pins: promote $FENCE on hp-ubuntu only (❓ 55b2): rule table direct-mode docker+unit fail=0 (pending: <N docker>, <N unit>), root path 4d+5f passed; future-two not yet (H2 full gate open)"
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

**First, one run by hand.** Its result decides whether you register.

```
bin/ccsbx-nightly-selftest --set hp --dry-run
bin/ccsbx-nightly-selftest --set hp; echo "exit=$?"
bin/ccsbx-nightly-e2e --dry-run
```

**My guess, from the code:** `ccsbx selftest` runs in `--root direct` by default, and direct mode calls `docker` as you. After Gate M you are not in the docker group, so the `fence@docker`, `doors` and `xmachine` legs will come out **broken** (red), and so will `make e2e` (the e2e scripts also run docker directly).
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
tschedule status | grep cc-sandbox-nightly
```

Expect: three jobs under the project `cc-sandbox-nightly` (`nightly-selftest-hp` 02:30, `nightly-selftest-k8s` 02:45, `nightly-e2e-hp` 03:15), each with a next run. The k8s leg is a `skip` until future-two is wired, so it shows as skip, not as red. Undo: remove `~/.config/ccsbx-nightly` and run `tschedule reload`.

Checkpoint: registered with a green hand run, OR not registered and the table sent to the manager.

## 7. The dotfiles deploy (#2xq4), with the dev manager · ~30 min

Your decision on 2026-12-03 was: deploy `n1-c`, `n1-f` and `n1-g-cc` at one gate right after Gate M, with you present and the rollback ready. The dev manager runs the dotfiles side. This list cannot read the deploy tools (`ccsp`, `sb-deploy-hub`), so the merge and deploy commands are the **dev manager's slot**. You do what is yours, in this order:

1. **Before:** the dev manager says which branch goes in first and names the rollback, which is the P0 tag `pre-ccsbx-2026-11-19` (runbook §9: turn the flag off first, then roll back). Facts for that talk: `n1-g-cc` is already inside `n1-c`, and both `n1-c` (with N2-F's chain, `faacfd0`) and `n1-f` are 119 commits behind dotfiles main.
2. **DEV-MANAGER SLOT: merge and deploy** cc-tree / cc-tree-web (`n1-c` + `n1-f`), and move the hub from the docker container to the native release under your user unit (B9), on `100.101.219.96:4011`.
3. **The hub unit gets the claims file** (do not read or print the unit): `SB_NODE_CLAIMS_FILE=$HOME/.local/state/session-bus/node-claims/claims.json`. The hub creates the directory itself.
4. **Check that the hub is native and yours:** `ss -ltnpH 'sport = :4011'` must show only your processes, with no `docker-proxy`. Then `sudo docker stop session-bus`, if the container is still running, after the dev manager's OK.
5. **Re-run the install with the hub.** This is the repeat of 5e:
   ```
   sudo units/install-linux.sh install --yes --image "$FENCE" --side-image "$SIDE" --revoke-doors http://127.0.0.1:8091,http://127.0.0.1:8092 --hub-url http://100.101.219.96:4011
   sudo systemctl restart ccsbx-hostd.service
   sudoedit /etc/ccsbx/ccsbx-root.toml        # add the two docker_doors / docker_fwd_image lines from 5e again
   sudo units/hub-probe --owner "$USER" --hub http://100.101.219.96:4011
   units/install-linux.sh check; echo "exit=$?"
   ```
   Expect: the install passes the B9 gate (no `UNMET`). `hub-probe` prints `POST 201`, `DELETE 200` and `hub secret OK`. `check` exits 0, and its note "no hub_url" is gone. A 401 or 403 from `hub-probe` means the secret does not match. **Stop**, fix `~/.config/session-bus/secret`, then re-run the install.
6. **The live tools still work:** `ccq` lists the sessions, `CCMSG_DRY_RUN=1 ccmsg cc-sandbox:2f3e x` resolves the node, and cc-tree-web opens.
7. **Optional, not today unless the dev manager asks:** the per-machine spoke principal for owner sessions. It is behind a flag that is off by default. The steps and the rollback are in runbook "Moving a machine's owner sessions onto its spoke principal".

If anything in 2–6 breaks a live tool: the dev manager rolls back (runbook §9). The cc-sandbox side needs nothing, because a re-run of the install without `--hub-url` puts it back.

Checkpoint: the hub is native, `hub-probe` OK, `check` exits 0, and the live tools work.

## 8. The C25 run (#2ttf) · slot

**C25-BLOCK SLOT:** task #2ttf (session 029098) writes the run block. It is not merged yet. Paste it here, or follow the manager's message.

Two facts to check against the block before you run it:
- `e2e/07-workday` runs `docker` directly as you (direct mode). After Gate M that fails for you, just like the nightlies in Phase 6. The block must say how it gets docker: helper mode, or `sudo`.
- A real model under `dev-default` needs the fence digest in `pins.toml` (5g). Under `e2e-default` the model is the stub.

## Known gaps (accepted by Tomas, ❓ 55b2 = A, 2026-12-04)

- **H2 waiver: future-two is not in the pin.** H2 (invariant 26) asks for a green full suite on hp AND future-two before a digest is production. 5g pins with `--hosts hp-ubuntu` only, because future-two has no fence leg yet. `pins.toml` records it as `promoted = "hp-ubuntu"`. What closes it: a green fence@k8s run on future-two for the same digest. Until then a pod on future-two must not run this pin as if it had passed the full gate.
- **No root-path run of the rule table.** `ccsbx selftest --root` is only a label (`cmd/ccsbx/selftest.go:70`). The docker twins force `CCSBX_ROOT=direct` and call docker themselves (`tests/fence-test.sh:20`). Only 28 of the 196 rule lines touch the image, and a skipping twin counts as a pass (`internal/rules/run.go:53`). So 5g's evidence is the direct-mode table plus the real root-path starts (4d, 5f), and Tomas attests to it. It is not `evidence=true`. What closes it: a helper-mode twin runner that drives the twins through hostd → `ccsbx-root`. That is new work, not planned yet.

## Undo, in one place

- Door units: `sudo systemctl disable --now ccsbx-model.service ccsbx-egress.service`, then delete their ufw rules (`sudo ufw status numbered`, then `sudo ufw delete N`). The network: `sudo docker network rm ccsbx-doors`.
- Root config doors: `sudoedit /etc/ccsbx/ccsbx-root.toml` and delete the two lines. The next `start` then runs without a forwarder.
- The model credential: revoke it at claude.ai → Settings → Claude Code. The door then answers 503 until a new token is installed.
- The whole install: `sudo units/install-linux.sh uninstall --yes`. It restores the first backup. The docker and lxd groups are not given back.
- Root timers (9b): `units/hp-host/install uninstall --apply`.
- Nightlies: `rm -r ~/.config/ccsbx-nightly && tschedule reload`.
