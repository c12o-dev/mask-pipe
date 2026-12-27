---
description: Add a built-in pattern for a kind of key
argument-hint: <pattern_id>
allowed-tools: Bash(date *), Bash(go test *), Bash(go run *), Read, Edit, Grep
---

# /pattern-new

Add one entry to `patterns/builtins.go`. `$ARGUMENTS` is the ID, in snake_case.

1. **Check that it is new.** Grep `patterns/builtins.go` for the ID and the prefix.
2. **Find the source.** Vendor documentation, or a maintained rule set whose
   license allows it (credit it in `THIRD_PARTY_NOTICES.md`). Without a public
   source, stop. Never use a real key as an example.
3. **Add the entry.** For a distinctive prefix use `prefixed(...)`, which supplies
   examples and non-examples. Otherwise write a `Rule` with at least 5 of each,
   the non-examples aimed at likely false positives. No `^`, `$` or `\b`.
4. **Copy its examples to `internal/engine/testdata/must_redact.txt`** under a
   `# <id>` line.
5. **Run** `go test ./internal/engine`. If ordinary text is changed, tighten the
   pattern. Do not touch the limits.
6. **Add a line** to "Unreleased" in `CHANGELOG.md`.
