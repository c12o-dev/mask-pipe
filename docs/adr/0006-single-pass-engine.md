# 0006 — One matching pass, private keys as a state machine

- **Status:** accepted
- **Date:** 2026-12-26
- **Supersedes:** [0004](0004-multiline-buffering.md)

## Context

0.1 applied its patterns one after another, each to the output of the previous
one, and buffered private keys until their END marker. When the buffer limit was
reached or the input ended, it released the buffer unredacted. ADR 0004 chose
this on purpose ("fail-open"), to avoid losing output. In practice it printed
every key that was cut by `head`, longer than 100 lines, or written on one line,
and it delayed 99 lines after any mention of a marker. Speed was about 5 MB/s
with 8 patterns and fell with each one added.

## Decision

1. **All matches are found on the original line**, joined, and replaced once.
2. **One pass over the line decides which patterns can match**, using an
   automaton over their keywords. Only those run their regex.
3. **Private keys are a state machine that buffers nothing.** After the BEGIN
   marker, material is hidden line by line, and ordinary lines pass.
4. **When in doubt, hide.** Every limit and unclear case redacts.
5. **Labels instead of partial values.** Showing the first and last four
   characters of a nine-character password reveals most of it.

## Consequences

- A cut key stays hidden, and a stray marker neither delays nor swallows a log.
- 81 patterns run at about 145 MB/s on log lines without secrets, and more
  patterns cost little.
- Lines that follow a real but unterminated key can lose a long hash to a label
  for up to 200 lines. This is the price of point 4.
- Rules may not use `^`, `$` or `\b`; the engine checks word boundaries.

## Alternatives considered

- **Keep the buffer, but drop it at the limit.** Hides the key but loses
  ordinary output after a mention, and still delays.
- **Entropy detection.** Finds unknown formats, but flags hashes and IDs, which
  fill terminal output. `--secret-env` covers unknown values exactly.
- **A regex set library.** Faster still, but adds a dependency with cgo or a
  large amount of code to a security tool.

## References

- [005 — Redaction Engine](../specs/005-engine.md)
