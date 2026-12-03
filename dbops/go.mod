// go.mod for ccsbx-dbops, the db-ops MCP server (docs/db-ops.md). It is its own module so the main
// ccsbx module keeps zero third-party modules: pgx (the Postgres driver) and its dependencies, pinned
// in go.sum here, are linked only into ccsbx-dbops, which runs under its own uid (ccsbx-mcp-db-ops).

module github.com/landovsky/cc-sandbox/dbops

go 1.27

require (
	github.com/jackc/pgx/v5 v5.13.0
	// The main module, for internal/mcpserve (the shared action+entity convention and can tool). It has
	// zero third-party modules, so this adds no code from outside this repo.
	github.com/landovsky/cc-sandbox v0.0.0
)

require (
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	golang.org/x/text v0.41.0 // indirect
)

replace github.com/landovsky/cc-sandbox => ../
