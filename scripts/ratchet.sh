#!/usr/bin/env bash
# Compares the working tree with a base commit and fails if the change gives up
# something, or could, that needs the owner's decision.
#
#   scripts/ratchet.sh <base-ref>
#
# Exit 0: safe to merge once the other checks pass. Exit 1: needs the owner.
# It reads the change and never runs any of it.
set -euo pipefail
base=${1:?usage: scripts/ratchet.sh <base-ref>}
git rev-parse -q --verify "$base^{commit}" >/dev/null || { echo "unknown base: $base" >&2; exit 2; }
fail=0
need_owner() { echo "NEEDS OWNER: $1"; fail=1; }
at_base() { git show "$base:$1" 2>/dev/null || true; }
now() { cat "$1" 2>/dev/null || true; }
# missing <old> <new>: the lines that are in old and not in new
missing() { comm -23 <(sort -u <<<"$1") <(sort -u <<<"$2"); }
short() { tr '\n' ' ' <<<"$1" | cut -c1-300; }

# 1. Only these may change without the owner: Go code, documentation and test
#    data. Workflows, scripts, packaging, dependencies, vendored code, and the
#    rules for the maintenance agent are all outside.
other=$({ git diff --name-only --no-renames "$base"; git ls-files --others --exclude-standard; } | sort -u |
  grep -vE '^[A-Za-z0-9_/.-]+\.go$|^(docs/.+|README|CHANGELOG|SECURITY|CONTRIBUTING|THIRD_PARTY_NOTICES)\.?[a-zA-Z0-9_-]*\.?md$|^internal/engine/testdata/[^.]+(\.txt)?$' || true)
owned=$(git diff --name-only --no-renames "$base" -- vendor .claude CLAUDE.md docs/maintenance.md internal/mutants/main.go internal/engine/corpus_test.go || true)
other=$(printf '%s\n%s\n' "$other" "$owned" | sed '/^$/d' | sort -u)
[ -z "$other" ] || need_owner "touches protected files: $(short "$other")"
odd=$(git ls-files -s | grep -vE '^100(644|755) ' || true)
[ -z "$odd" ] || need_owner "links or submodules: $(short "$odd")"

# 2. The promises only grow: examples, and the tests that hold them.
for f in internal/engine/testdata/must_redact.txt internal/engine/testdata/ordinary_output.txt; do
  lost=$(missing "$(at_base "$f")" "$(now "$f")" | grep -v '^# ' || true)
  [ -z "$lost" ] || need_owner "$f lost $(wc -l <<<"$lost") line(s), first: $(head -1 <<<"$lost")"
done
while read -r f; do
  [ -n "$f" ] || continue
  lost=$(git diff --no-renames -U0 "$base" -- "$f" | grep -E '^-[^-]' | grep -E '[a-zA-Z]' || true)
  [ -z "$lost" ] || need_owner "removes or edits lines of $f, first: $(head -1 <<<"$lost" | cut -c1-200)"
done < <(git diff --name-only --no-renames "$base" -- '*_test.go')
skips() { { git grep -hE 't\.Skip|testing\.Short|func TestMain|os\.Exit\(0\)' "$@" -- '*_test.go' || true; } | wc -l; }
[ "$(skips)" -le "$(skips "$base")" ] || need_owner "tests are skipped"

# 3. No pattern disappears.
ids() { grep -oE '(ID: *"|prefixed\(")[a-z0-9_]+' | grep -oE '[a-z0-9_]+$' || true; }
lost=$(missing "$(at_base patterns/builtins.go | ids)" "$(now patterns/builtins.go | ids)")
[ -z "$lost" ] || need_owner "patterns removed: $(short "$lost")"

# 4. New packages, and new ways to reach the network, run programs or leave
#    what the compiler checks. Tests count too: CI runs them.
imports() { { git grep -hoE '^(import|[[:space:]]+)[[:space:]]*([A-Za-z0-9_.]+[[:space:]]+)?["`][^"` ]+["`][[:space:]]*(//.*)?$' "$@" -- '*.go' || true; } | grep -oE '["`][^"`]+["`]' | tr -d '"`'; }
new=$(missing "$(imports)" "$(imports "$base")")
[ -z "$new" ] || need_owner "new imports: $(short "$new")"
reach() { { git grep -hE '\b(exec|syscall|unsafe|net|http|plugin)\.[A-Z]|os\.StartProcess|//go:(linkname|embed|generate|build|cgo)|// \+build|import "C"' "$@" -- '*.go' || true; } | sed 's/^[[:space:]]*//' ; }
new=$(missing "$(reach)" "$(reach "$base")")
[ -z "$new" ] || need_owner "new use of programs, network or unsafe code: $(head -1 <<<"$new" | cut -c1-200)"

[ "$fail" -eq 0 ] && echo "ratchet: nothing given up"
exit "$fail"
