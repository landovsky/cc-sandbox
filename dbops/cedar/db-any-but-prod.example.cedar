// db-ops example (docs/db-ops.md §6): read-only SQL on every database db-ops serves except the one
// named "prod". The forbid names the entity, so it holds whatever the permit says; a call whose
// entity the policy can't see (no "name" argument) is refused by db-ops itself.
permit (principal, action in [Action::"mcp__db-ops__query_readonly", Action::"mcp__db-ops__can"], resource);
forbid (principal, action, resource == Db::"prod");
