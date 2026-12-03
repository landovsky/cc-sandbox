#!/usr/bin/env bash
# no-conflict-markers-test.sh: fails if any tracked file has a git conflict marker line (<<<<<<< , a lone =======, >>>>>>> ).
# Why it exists: two merges committed markers into docs (docs/README.md, docs/mcp-layer-path.md) and nothing noticed.
# Fixtures that must contain markers go under a testdata/ or fixtures/ directory (excluded). Tunable: CCSBX_MARKERS_EXCLUDE (extra pathspec).
set -u
cd "$(dirname "$0")/.."
hits=$(git grep -nE '^(<<<<<<< |=======$|>>>>>>> )' -- . ':(exclude)*/testdata/*' ':(exclude)*/fixtures/*' ${CCSBX_MARKERS_EXCLUDE:+":(exclude)$CCSBX_MARKERS_EXCLUDE"})
if [ -n "$hits" ]; then
  echo "conflict markers committed:"; echo "$hits"; exit 1
fi
echo "ok - no conflict markers in tracked files"
