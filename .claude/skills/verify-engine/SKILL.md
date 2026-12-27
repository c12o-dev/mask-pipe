---
name: verify-engine
description: Checks that a change to internal/engine or patterns/context.go keeps the guarantees of spec 005. Use before committing any change to those files, or when a fuzz or exhaustive test fails.
---

# Verify the engine

`docs/specs/005-engine.md` lists the guarantees G1 to G6 and the test for each.
A bug here shows someone's secret, and example-based tests miss most of them.

## Which checks a change needs

| Changed | Run |
|---|---|
| `privatekey.go` | all states, exhaustive check, cut check, fuzz, mutants |
| `stream.go`, `detect.go`, `ansi.go`, `keywords.go` | fuzz, mutants |
| `patterns/context.go`, `patterns/builtins.go` | rule tests, false positives, mutants |

## Run

    go test ./internal/engine -run 'AllStates|AllSequences|CutAnywhere' -v    # 5 s
    go test ./internal/engine                                      # all, 15 s
    go run ./internal/mutants                                      # 1 to 2 min
    for t in FuzzOutputDoesNotDependOnChunks FuzzEverythingElseIsPreserved FuzzTokenIsNeverShown FuzzKeywordSetMatchesNaiveSearch; do
      go test ./internal/engine -run '^$' -fuzz "^$t\$" -fuzztime 60s -fuzzminimizetime 5x
    done

## Read a failure

- **AllStates** prints the shortest path of line kinds, such as `begin with body
  -> 8 x log line -> body`, and what was shown. `keySpec` in the test is spec 005
  in code: change it only when the spec says something else. "Stream has 13
  fields" means that a new field may have to be part of the state.
- **AllSequences** prints the shortest path of line kinds and the output. Decide
  first whether the output breaks a guarantee as the spec words it. If so, the
  engine is wrong. If the spec allows it, `accepts` in the test is wrong.
- **Fuzz** saves its input under `internal/engine/testdata/fuzz/`. Fix the cause,
  rename the file after what it shows, and commit it.
- **SURVIVED** from mutants: no test guards that behaviour. Write the test, not a
  different mutant. **STALE**: the code moved; update the mutant so that it
  breaks the same behaviour.

Never weaken a guarantee, a bound or `accepts` to make a run pass. If a guarantee
itself is wrong, that is a spec change for the owner.

## What this does not cover

Line kinds not in the lists, pauses between them, and inputs that the fuzzer did
not reach. When you find a leak outside these, add the line kind or
layout, so that the next one of its kind is inside.

## Covered code

`internal/engine/*.go`, `patterns/context.go`. Last confirmed to match spec 005
on 2026-12-27, after version 0.2.0. Move this forward only after reading the spec against the code.
