// db-ops example (docs/db-ops.md §8): read-only SQL on every database db-ops serves except the one
// named "prod". `resource is Db` means a call the policy can't see an entity in (no "name" argument,
// a case variant, or a policy server started without --entities db-ops=Db:name) matches no permit,
// and the forbid names the entity, so it holds whatever the permit says.
permit (principal, action in [Action::"mcp__db-ops__query_readonly", Action::"mcp__db-ops__can"], resource is Db);
forbid (principal, action, resource == Db::"prod");
