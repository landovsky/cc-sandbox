#!/usr/bin/env bash
# no-tracked-binaries-test.sh: fails if any tracked file is an ELF or Mach-O binary (checked in the index, not the working copy).
# Why it exists: an 8 MB bin/ccsbx-policy was committed (b222051) although /bin/ccsbx-policy is in .gitignore; build output belongs in `make dist-*`, not in git.
# Fixtures that must be binaries go under a testdata/ or fixtures/ directory (excluded). Tunable: CCSBX_BINARIES_EXCLUDE (extra grep -E path pattern).
set -u
cd "$(dirname "$0")/.."
hits=""
while read -r mode sha _ path; do
  [ "$mode" = 160000 ] && continue    # submodule
  case "$path" in */testdata/*|*/fixtures/*) continue;; esac
  [ -n "${CCSBX_BINARIES_EXCLUDE:-}" ] && printf '%s\n' "$path" | grep -qE "$CCSBX_BINARIES_EXCLUDE" && continue
  magic=$(git cat-file blob "$sha" | head -c4 | od -An -tx1 | tr -d ' \n')
  case "$magic" in
    7f454c46|cffaedfe|cefaedfe|feedface|feedfacf) hits="$hits$path ($magic)"$'\n';;   # ELF, Mach-O (32/64-bit, both byte orders); fat Mach-O (cafebabe) is skipped: Java classes share it
  esac
done < <(git ls-files -s | sed 's/\t/ /')
if [ -n "$hits" ]; then
  echo "binaries committed (git rm --cached them; build output is ignored):"; printf '%s' "$hits"; exit 1
fi
echo "ok - no ELF/Mach-O binaries in tracked files"
