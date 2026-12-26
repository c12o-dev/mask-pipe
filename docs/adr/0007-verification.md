# 0007 — How the guarantees are verified

- **Status:** accepted
- **Date:** 2026-12-26

## Context

mask-pipe is maintained mostly by an agent that changes it daily. Its tests
decide what ships, so they have to catch what a reviewer would. We looked at the
skills of [pstack](https://github.com/cursor/plugins) and at formal methods for
what helps a program of this size.

## Decision

Used, because each found a real defect or gap while 0.2 was built:

| Method | What it does here |
|---|---|
| Bounded exhaustive check of the real code | Every sequence of up to 5 line kinds through the key state machine. Found keys shown after a change of log prefix. |
| Fuzzing of stated properties (Go's own) | Found a crash on invalid UTF-8 and a token shown after a cut escape code. |
| Every cut position | Each example paused or cut at each byte. |
| Mutants | 27 deliberate breakages. Found three guarantees that no test guarded. |
| Independent adversarial review | A fresh agent that must prove each finding with a run. Found 15 defects, among them keys inside JSON logs. |
| Ratchet | Promises, limits and mutants can only grow without the owner. |

Not used:

- **A TLA+ model or a proof.** The engine runs one stream in one goroutine, so
  there is no interleaving to model, and the errors were in details that a model
  leaves out, such as byte offsets. No mature verifier runs on Go code. Checking
  the code itself up to a bound gives more for less.
- **Review panels and competing implementations on every change.** They cost
  several times the tokens. A single independent review is run for changes to
  the engine and before a minor version.

## Consequences

- A guarantee is not complete without a test that fails when it is broken; add a
  mutant with it.
- The exhaustive check takes about 5 seconds, all tests about 15, and mutants
  about 40.
- Passing means "within these bounds and samples". The spec says so.

## References

- [005 — Redaction Engine](../specs/005-engine.md)
- `.claude/skills/verify-engine/SKILL.md`
