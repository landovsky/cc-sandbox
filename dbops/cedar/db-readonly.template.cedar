// db-ops template "db-readonly" (docs/db-ops.md §6): read-only SQL on the ONE database the task's
// starter binds (ccsbx-policy bind … --resource 'Db::"pharmacy"'), can() on it, and at most 200
// queries per session generation. ?resource is filled by the policy server, never by the agent.
permit (principal, action == Action::"mcp__db-ops__can", resource == ?resource);
permit (principal, action == Action::"mcp__db-ops__query_readonly", resource == ?resource)
when { !(context.tally.calls has "mcp__db-ops__query_readonly") || context.tally.calls["mcp__db-ops__query_readonly"] < 200 };
