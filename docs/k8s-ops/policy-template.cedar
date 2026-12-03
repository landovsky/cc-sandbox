// k8s-ops policy template (docs/k8s-ops.md §5). Why: an ops task on ONE app, where the app is named by whoever
// starts the task (ccsbx-policy bind ... --resource 'App::"pharmacy"', with a TOTP code), never by the agent.
// Add it once per profile:  ccsbx-policy template add k8s-app-ops --profile <PROFILE> --file docs/k8s-ops/policy-template.cedar
// Needs the policy server started with --entities k8s-ops=App:app (units/policy-install.sh writes it).
// policy/server/k8sops_sample_test.go checks that this text decides the way docs/k8s-ops.md says.

// read the bound app freely
permit (
  principal,
  action in [Action::"mcp__k8s-ops__get_pods", Action::"mcp__k8s-ops__logs"],
  resource == ?resource
);

// restart the bound app, at most 3 times per session generation
permit (
  principal,
  action == Action::"mcp__k8s-ops__rollout_restart",
  resource == ?resource
)
when { context.tally.calls["mcp__k8s-ops__rollout_restart"] < 3 };

// can() only reads what the server and its RBAC allow: any entity
permit (
  principal,
  action == Action::"mcp__k8s-ops__can",
  resource
);
