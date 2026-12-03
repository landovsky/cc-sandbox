---
class: living
type: reference
title: "The k8s-ops MCP server (`ccsbx k8s-ops`): tools, credential, RBAC proposal, policy template (cc-sandbox:#6f3x)"
covers:
  - internal/k8sops/
  - etc/k8s-ops.apps.json
  - docs/k8s-ops/rbac-proposal.yaml
  - docs/k8s-ops/policy-template.cedar
  - policy/server/k8sops_sample_test.go
last_verified: 2026-12-03
description: "Step 3 of the MCP layer (built, not installed): a stdio MCP server, wrapped under its own uid, with get_pods, logs, rollout_restart and can on the apps the kubectl Mac helper served; its service-account token, the RBAC it needs (a proposal for the k3s side), the Cedar template, and the Owner: tomas steps."
---

[Index](README.md) · plan: [mcp-layer-path.md](mcp-layer-path.md) step 3 · endpoint: [mcp-endpoint.md](mcp-endpoint.md) ·
policy: [policy-server.md](policy-server.md)

# The k8s-ops MCP server

What this is: what `ccsbx k8s-ops` does, what it promises about its token, and how it gets installed. Why it
exists: hp agents can't run kubectl, so today Tomas carries their restarts and log reads to a helper session on
the Mac. This server lets them ask over MCP instead, through the endpoint's policy check, with no credential
on their side (D3, D5 in the plan).

**Status: built, not installed.** Nothing on hp or on the cluster changed. Installing it is the §7 Owner: tomas
steps, after the endpoint (step 1, 2) and the policy server are installed.

## 1. Tools

| Tool | Arguments | What it does | API calls |
|---|---|---|---|
| `get_pods` | `app` | the pods of the app's deployments: phase, ready, restarts, start, node, images | get deployment (its selector), list pods |
| `logs` | `app`, `since` (optional) | every container of those pods, the last `since` (`90s`, `15m`, `2h`; default 15m, at most `--max-since` 24h), with timestamps, at most `--max-log-bytes` (256 KiB) in all | as get_pods, plus get pods/log |
| `rollout_restart` | `app` | `kubectl rollout restart` of each of the app's deployments (the same `restartedAt` annotation) | patch deployment |
| `can` | `action` (`get_pods`, `logs`, `rollout_restart`), `app` (flat: `{"action":"logs","app":"pharmacy"}`) | mcpserve's standard `can`: `{"verdict":"yes"\|"no"\|"unverified","reason","as":"system:serviceaccount:ccsbx-mcp:ccsbx-k8s-ops"}`. Yes when RBAC allows every API call the action makes; no names the refused call; unverified when the API can't be asked. It says what the **server** may do; whether the **session** may is the policy server's answer. It never acts | SelfSubjectAccessReview |

Cedar names: actions `Action::"mcp__k8s-ops__<tool>"`, resource `App::"<app>"` (with the policy server's
`--entities k8s-ops=App:app`). `can` takes `app` at the top level too, so its resource is also `App::"<app>"`;
it only reads, so the template allows it for any app.

**Apps** (`etc/k8s-ops.apps.json`, D5): the apps the Mac helper served, found in the kubectl commands of the
gitops docs and `~/.dotfiles` (`kubectl rollout restart deployment/pharmacy-web deployment/pharmacy-worker -n
pharmacy`, `kubectl -n c-hriste-prod logs deploy/hriste-prod`, the link-shortener runbook) and the line "link
shortener, pharmacy, hriste apps … `kubectl` read-only" of `ai-tooling-map.md` §7.2:

| App | Namespace | Deployments |
|---|---|---|
| `pharmacy` | `pharmacy` | `pharmacy-web`, `pharmacy-worker` |
| `hriste-prod` | `c-hriste-prod` | `hriste-prod`, `hriste-prod-worker` |
| `hriste-staging` | `c-hriste` | `hriste-staging`, `hriste-staging-worker` |
| `link-shortener` | `link-shortener` | `link-shortener-web`, `link-shortener-worker` |

Databases and redis (`postgres-prod`, `redis-prod`, …) are left out on purpose: restarting them is not a routine
fix, and db-ops (step 4) is their path. Adding an app = one entry in the file, then §7 K1 again (regenerated RBAC).

## 2. How a call flows

```
agent ─► endpoint /mcp/k8s-ops ─decide─► policy server (Action mcp__k8s-ops__rollout_restart, App::"pharmacy")
                │ allow
                ▼
  ccsbx-mcp-wrap@k8s-ops (uid ccsbx-mcp-k8s-ops, socket for the endpoint's uid only)
                │ stdio, $KUBE_TOKEN from /etc/ccsbx/mcp/k8s-ops.key (0600)
                ▼
  ccsbx k8s-ops serve ─HTTPS, CA file only, Bearer─► k3s API (SA ccsbx-mcp/ccsbx-k8s-ops, Roles per namespace)
```

## 3. Decisions (K = k8s-ops)

| # | Decision | Why |
|---|---|---|
| K1 | A `ccsbx` subcommand in `internal/k8sops`, plain HTTPS, no client-go | The main module has zero third-party modules (client-go is hundreds), the server needs five calls, and `/usr/local/bin/ccsbx` is already installed, so step 3 adds no binary to the install's checksum list |
| K2 | **Arguments are read strictly**: exact key spelling, nothing unknown, no duplicate (also up to Unicode case folding), typed, `app` an enum of the configured apps; the JSON-RPC envelope the same way (done by `internal/mcpserve` with `internal/jsonstrict`, shared with db-ops) | The policy server judges `context.args.app` and maps `app` to the resource. Go's `encoding/json` matches `App` and `ſince` to the fields and keeps the last duplicate, so a loose reader here would act on an app the policy never judged (the endpoint's E2, one hop further). Twin `k8s-ops-acts-only-on-configured-apps` |
| K3 | The app name picks namespace and deployments from the apps file; the agent can't name either | The narrow tool is the defence (his open questions 2, 3): a policy on `App::"pharmacy"` means exactly those two deployments |
| K4 | The token goes only to the API server: TLS verified against the CA file alone, no redirects followed, no proxy from the environment, never in a result, an error or the log | It is the only credential here. Twin `k8s-ops-token-only-to-the-api-server` |
| K5 | The apps and CA files must be root's (or the server uid's) and not group/other-writable; a token file must be 0600 | Either file swapped sends the token elsewhere or widens what an app means |
| K6 | `since` has one spelling per span (`^[1-9][0-9]{0,5}[smh]$`) and a ceiling | A policy condition on `context.args.since` can't be passed by writing `1h` as `60m0s` or `3600s0ms` |
| K7 | A pod counts only if the deployment's selector matches it **and** its controller is a ReplicaSet named `<deployment>-<pod-template-hash>`; a selector with `matchExpressions` is refused, not trimmed | Labels alone also match a `kubectl run -l`, a debug copy or a Job that reuses them: their logs would reach the agent under a policy that judged only the app (review of #6f3x). Trimmed, a selector would match more pods than the deployment's |
| K8 | The RBAC proposal is generated (`ccsbx k8s-ops rbac`), and a test checks the doc copy equals it | One source: an app added to the apps file and not to the RBAC (or the other way) fails `make test` |
| K9 | The service account lives in its own namespace `ccsbx-mcp`, not in `cc-sandbox` | Anyone who may create pods in a namespace can mount any Secret there, and the fence launcher creates pods in `cc-sandbox` |
| K10 | A long-lived token Secret (`kubernetes.io/service-account-token`), not a TokenRequest | The wrapper reads the key once at start and has no renewer. Rotation is §7 K6. A bound, expiring token is the upgrade when a renewer exists |
| K11 | The log line per call (stderr, the wrapper's journal) has tool, result, ms and the app only when it is a configured name | Same rule as the endpoint: argument values never reach a log |
| K12 | Built on `internal/mcpserve` (the shared action + entity convention and standard `can`); stateless per call, calls run concurrently (mcpserve's fixed 32 at once), each bounded by `--call-timeout` | One shape for every server of ours (irreversible (c)). The wrapper shares one child among all callers (mcp-endpoint.md); a slow `logs` must not hold a `get_pods` |

## 4. RBAC the token gets (proposal for the k3s side)

[docs/k8s-ops/rbac-proposal.yaml](k8s-ops/rbac-proposal.yaml), generated: Namespace `ccsbx-mcp`, ServiceAccount
`ccsbx-k8s-ops` (no automount), its token Secret, and in each app namespace a Role `ccsbx-k8s-ops` + RoleBinding:

- `apps/deployments` `get`, `patch`, **only the named deployments** (`resourceNames`);
- `pods` `list` and `pods/log` `get`, **every pod in the namespace** (see limitations);
- nothing cluster-scoped, no `create`, `delete`, `exec`, `secrets`, `configmaps`. A test fails on any other verb or
  resource in the file.

## 5. Policy template

[docs/k8s-ops/policy-template.cedar](k8s-ops/policy-template.cedar): read `get_pods`/`logs` freely on **one app**,
`rollout_restart` that app at most 3 times per session generation (the 4th answers `quota`), `can` on anything.
The app is the template's `?resource`, bound by whoever starts the task, never by the agent.
`policy/server/k8sops_sample_test.go` runs this exact file through the real policy server: the bound app passes,
another app, a call with no `app`, or with `App` instead of `app` is `not_permitted`, the 4th restart is `quota`,
the next generation has `no_policy`.

```
ccsbx-policy template add k8s-app-ops --profile <PROFILE> --file docs/k8s-ops/policy-template.cedar   # TOTP code
ccsbx-policy bind --sid <sid> --gen <n> --template k8s-app-ops --resource 'App::"pharmacy"'             # TOTP code
```

The agent then proposes the template with `?resource` replaced by `App::"pharmacy"`, which approves itself. For
unfenced hp agents (one principal `hp-host`, D4) there are no sessions to bind: Tomas approves a host policy
(`ccsbx-policy propose-host --file …` with the app written in, then `approve`), as in install-sitting A2.

## 6. Tests

`make test` runs them. `internal/k8sops` drives the real stdio server against a fake API over TLS that records
every request, and once behind the real `ccsbx mcp wrap` bridge (`TestServesBehindTheRealWrapBridge`, token only in
`$KUBE_TOKEN`). Rule twins in `tests/rules.toml`: `k8s-ops-acts-only-on-configured-apps` (doors) and
`k8s-ops-token-only-to-the-api-server` (keys), `ccsbx selftest --backend unit --suites doors,keys --where any`.
Both were checked against mutated code (a loose argument reader; redirects and an environment proxy allowed), and
each fails there. `tests/policy-install-test.sh` checks the installer's `--entities` default.

## 7. Install (Owner: tomas, after the sitting's appendix A1–A4)

Order: the k3s side first (K1), then hp (K2–K5). Nothing here is needed for C25.

**K1. k3s side: the service account and Roles** (Tomas or the k3s repo's manager, from the Mac, GitOps):

```
cd ~/git/k3s
mkdir -p apps/cc-sandbox/mcp
cp ~/git/cc-sandbox/docs/k8s-ops/rbac-proposal.yaml apps/cc-sandbox/mcp/k8s-ops-rbac.yaml
printf 'apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources:\n  - k8s-ops-rbac.yaml\n' > apps/cc-sandbox/mcp/kustomization.yaml
# add "  - mcp    # namespace ccsbx-mcp: k8s-ops MCP server's SA + Roles in the app namespaces (cc-sandbox docs/k8s-ops.md)"
# under resources: in apps/cc-sandbox/kustomization.yaml, then:
git add apps/cc-sandbox && git commit -m "cc-sandbox: k8s-ops MCP service account and Roles" && git push
flux reconcile kustomization cc-sandbox --with-source
kubectl -n ccsbx-mcp get secret ccsbx-k8s-ops-token -o jsonpath='{.data.token}' | wc -c    # > 0: the token is filled in
kubectl auth can-i patch deployments/pharmacy-web -n pharmacy --as system:serviceaccount:ccsbx-mcp:ccsbx-k8s-ops   # yes
kubectl auth can-i delete pods -n pharmacy --as system:serviceaccount:ccsbx-mcp:ccsbx-k8s-ops                       # no
```

These are cross-namespace RoleBindings in the app namespaces, so the k3s reviewer should see the shared pieces
note in `apps/cc-sandbox/kustomization.yaml`. Undo: remove the `mcp` line and the directory, push, reconcile
(`prune: true` deletes the objects and with them the token).

**K2. The API address hp uses.** On hp, as tomas: `kubectl config view --minify -o
jsonpath='{.clusters[0].cluster.server}'` → `https://<host>:<port>`, called `<API>` below. The certificate must
name that host (k3s's does for its node IPs and names; if not, add `--tls-server-name <name>` in K4).

**K3. Token and CA to hp** (from the Mac, where the admin kubeconfig is; the token never touches a disk on the Mac):

```
ssh hp-ubuntu 'sudo install -d -o root -g root -m 0755 /etc/ccsbx/k8s-ops'
kubectl -n ccsbx-mcp get secret ccsbx-k8s-ops-token -o jsonpath='{.data.ca\.crt}' | base64 -d | \
  ssh hp-ubuntu 'sudo install -o root -g root -m 0644 /dev/stdin /etc/ccsbx/k8s-ops/ca.crt'
ssh hp-ubuntu 'sudo install -o root -g root -m 0644 /dev/stdin /etc/ccsbx/k8s-ops/apps.json' < ~/git/cc-sandbox/etc/k8s-ops.apps.json
```

**K4. Register and wrap** (on hp, `~/git/cc-sandbox` on main, after `make dist-linux` and the root install put the
new `ccsbx` at `/usr/local/bin/ccsbx`):

```
sudo /usr/local/bin/ccsbx mcp add k8s-ops --key-file /etc/ccsbx/mcp/k8s-ops.key --key-env KUBE_TOKEN -- \
  /usr/local/bin/ccsbx k8s-ops serve --api-server <API>
units/mcp-install.sh --wrap k8s-ops --local-uids $(id -u tomas) --policy-socket /run/ccsbx-policy/policy.sock   # dry run: read it
sudo units/mcp-install.sh --apply --wrap k8s-ops --local-uids $(id -u tomas) --policy-socket /run/ccsbx-policy/policy.sock
```

The wrapper unit starts and fails until K5 puts the key there (`Restart=on-failure`): expected.

**K5. The token, readable by the server's uid only** (from the Mac):

```
kubectl -n ccsbx-mcp get secret ccsbx-k8s-ops-token -o jsonpath='{.data.token}' | base64 -d | \
  ssh hp-ubuntu 'sudo install -o ccsbx-mcp-k8s-ops -g ccsbx-mcp-k8s-ops -m 0600 /dev/stdin /etc/ccsbx/mcp/k8s-ops.key'
ssh hp-ubuntu 'sudo systemctl restart ccsbx-mcp-wrap@k8s-ops'
```

Check, on hp:

```
sudo -u ccsbx-mcp-k8s-ops /usr/local/bin/ccsbx k8s-ops check --api-server <API> --token-file /etc/ccsbx/mcp/k8s-ops.key
#  → one row per app and action, ALLOWED true, exit 0. A false row names the refused call: K1 is not applied yet.
systemctl is-active ccsbx-mcp-wrap@k8s-ops                          # active
grep ENTITIES /etc/ccsbx/policy.env                                 # CCSBX_POLICY_ENTITIES=k8s-ops=App:app
```

If the policy server was installed before this change, re-run `sudo units/policy-install.sh --apply` so its env gets
the `--entities` line. Then a tools/call from an hp agent is `denied by policy: no_policy` until a policy is approved
(§5); after that, `journalctl -u ccsbx-mcp-wrap@k8s-ops | grep '"event":"call"'` shows the call.

**K6. Rotate or revoke the token.** Revoke: `kubectl -n ccsbx-mcp delete secret ccsbx-k8s-ops-token` (the token dies at
once; Flux recreates the Secret with a new token within 10 min, or `flux reconcile kustomization cc-sandbox`). Then
K5 again. Do it if the key file may have been read (until Gate M, `tomas` can read any file on hp via sudo).

## 8. Irreversible, known limitations

**Irreversible:** none new. The tool names and `App::"<app>"` follow accepted (c) and the policy server's vocabulary
(costly once Tomas writes templates against them, flagged there). The apps file, flags, RBAC and template are all
reversible.

**Known limitations:**

- `pods` `list` and `pods/log` `get` cover **every pod in the app's namespace** (RBAC can't name pods that change on
  every rollout). The server only reads its deployments' own pods (K7), but the token itself could read, say, the
  `postgres-prod` log in `c-hriste-prod`, or `product-search` and `fair-catalog` in `c-hriste`. A stolen token is
  that much, plus restarts of the eight deployments.
- Log content goes to the agent as the app wrote it: secrets or personal data an app logs are not redacted
  (the endpoint's limitation too).
- `logs` reads `containers`, not init containers (`db-migrate`, `db-prepare`); a migration's output is not readable
  here.
- The token is long-lived (K10); the wrapper reads it once, so a rotation needs a restart (K6).
- `can` reports the server's and RBAC's view, not the policy server's: an agent that calls `can` learns what to
  ask for, not what it got.
- Until Gate M, `tomas` (and so an unfenced agent with sudo) can read `/etc/ccsbx/mcp/k8s-ops.key`.
- The endpoint's recipe (`ccsbx mcp --help`) still shows `/usr/local/bin/k8s-ops` as an example path; the real
  command is `/usr/local/bin/ccsbx k8s-ops serve …` (told to the endpoint session, 45d462, which owns that text).
