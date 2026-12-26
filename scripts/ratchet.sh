#!/usr/bin/env bash
# Compares the working tree with a base commit and fails if the change gives up
# something that needs the owner's decision. CI runs it on every pull request.
#
#   scripts/ratchet.sh <base-ref>
#
# Exit 0: safe to merge once the other checks pass. Exit 1: needs the owner.
set -euo pipefail
base=${1:?usage: scripts/ratchet.sh <base-ref>}
fail=0
need_owner() { echo "NEEDS OWNER: $1"; fail=1; }
at_base() { git show "$base:$1" 2>/dev/null || true; }

# 1. The promises only grow.
for f in internal/engine/testdata/must_redact.txt internal/engine/testdata/ordinary_output.txt; do
  lost=$(comm -23 <(at_base "$f" | sort -u) <(sort -u "$f") | grep -v '^# ' || true)
  [ -z "$lost" ] || need_owner "$f lost $(wc -l <<<"$lost") line(s), first: $(head -1 <<<"$lost")"
done

# 2. No pattern disappears.
ids() { grep -oE '(ID: "|prefixed\(")[a-z0-9_]+' | grep -oE '[a-z0-9_]+$' | sort -u; }
lost=$(comm -23 <(at_base patterns/builtins.go | ids) <(ids <patterns/builtins.go))
[ -z "$lost" ] || need_owner "patterns removed: $(tr '\n' ' ' <<<"$lost")"

# 3. Limits that keep the tests honest, and mutants, are not relaxed.
limit() { grep -oE 'maxPerMillion = [0-9]+' | grep -oE '[0-9]+' || echo 0; }
old=$(at_base internal/engine/corpus_test.go | limit)
new=$(limit <internal/engine/corpus_test.go)
[ "$old" -eq 0 ] || [ "$new" -le "$old" ] || need_owner "false-positive limit raised from $old to $new"
count() { grep -cE '^[[:space:]]*\{"[a-z]+: ' || true; }
old=$(at_base internal/mutants/main.go | count)
new=$(count <internal/mutants/main.go)
[ "$new" -ge "$old" ] || need_owner "mutants reduced from $old to $new"

# 4. What can publish, what runs in CI, dependencies and the rules for the
#    maintenance agent itself.
changed=$(git diff --name-only "$base" -- .github scripts packaging go.mod go.sum .claude CLAUDE.md docs/maintenance.md internal/mutants)
[ -z "$changed" ] || need_owner "touches protected files: $(tr '\n' ' ' <<<"$changed")"

# 5. New ways to reach the network or run programs.
imports() { grep -rhoE '^[[:space:]]*(_ |[a-z]+ )?"(net|net/http|net/rpc|os/exec|plugin|syscall|unsafe|C)"$' --include='*.go' "$@" | grep -oE '"[^"]+"' | sort | uniq -c; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git archive "$base" | tar -x -C "$tmp"
if ! diff <(cd "$tmp" && imports .) <(imports .) >/dev/null; then
  need_owner "use of network, exec, syscall or unsafe packages changed"
fi

[ "$fail" -eq 0 ] && echo "ratchet: nothing given up"
exit "$fail"
