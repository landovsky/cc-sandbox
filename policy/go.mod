// go.mod for ccsbx-policy, the policy server (docs/policy-server.md, P1). It is its own module so
// the main ccsbx module keeps zero third-party modules: cedar-go and its two dependencies, pinned in
// go.sum here, are linked only into ccsbx-policy, which runs under its own uid.

module github.com/landovsky/cc-sandbox/policy

go 1.27

require github.com/cedar-policy/cedar-go v1.9.4

require (
	github.com/go-json-experiment/json v1.27.2 // indirect
	golang.org/x/exp v0.0.0-20220921023135-46d9e7742f1e // indirect
)
