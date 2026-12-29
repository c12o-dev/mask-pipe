# 005 — Redaction Engine

- **Status:** draft
- **Last updated:** 2026-12-29

## Summary

States what the engine in `internal/engine` guarantees for any input, and how
each guarantee is checked. [002](002-pattern-library.md) defines what counts as
a secret; this spec defines how the stream around it behaves.

## Motivation

Version 0.1 printed private keys when they were cut short, because running out
of buffer space released the buffer. The failures were not in the patterns but
in the stream handling, where example-based tests did not look. The guarantees
below are therefore written so that a machine can try to break them.

## Specification

### Guarantees

| # | For any input | Checked by |
|---|---|---|
| G1 | The output MUST NOT depend on how the input is divided into reads. | `FuzzOutputDoesNotDependOnChunks` |
| G2 | Bytes outside a redacted value MUST appear once, unchanged and in order. Only lines that are certainly key material may vanish. | `FuzzEverythingElseIsPreserved`, `TestPrivateKeyAllSequences` |
| G3 | After a private key marker, key material MUST NOT be shown, wherever the input is cut. | `TestPrivateKeyAllStates`, `TestPrivateKeyCutAnywhere`, `TestPrivateKeyAllSequences` |
| G4 | An unfinished line MAY be shown after a pause, but never a part of it that can still become a secret. | `TestPausesNeverRevealASecret`, `FuzzTokenIsNeverShown` |
| G5 | Memory MUST be bounded, and time MUST grow linearly with the input. | `TestOverlongLines`, `TestCraftedLinesAreNotSlow` |
| G6 | If a limit is reached, the engine MUST redact more, not less. | `TestOverlongLines` |

`TestPrivateKeyAllSequences` is exhaustive within its bound: it runs the real
engine on every sequence of up to five lines drawn from fifteen kinds of line
(813,615 sequences). `TestPrivateKeyAllStates` has no bound on the number of
lines: it follows eighteen kinds of line through every state that they can lead
to (19,643 states), so its result holds for input of any length made of them.
Both say nothing about other kinds of line. The fuzz tests sample; a pass is
evidence, not proof.
`go run ./internal/mutants` shows that these tests can fail: it breaks the code
in 44 ways and requires a test to notice each one.

### Lines

- A line ends at `\n` or `\r`. Terminal escapes are ignored for matching and
  kept in the output. Colour changes inside a redacted value follow the label.
- When input pauses for 100 ms, the safe part of an unfinished line is shown.
  A custom pattern that can match a space disables this, since any later text
  could complete a match.
- A line of 1 MiB without a break is processed in pieces that overlap by 64 KiB.

### Private keys

- A marker opens a key. An END marker, a marker of another kind of block, 8
  ordinary lines without any key material, or 200 after some, close it. Blank
  lines are not counted. At least 16 characters on the marker's own line count as
  material if they have capitals, small letters and digits; others may be a path.
- While a key is open, a line that holds nothing but the next piece of the key
  vanishes if it looks like nothing else: it has capitals, small letters and
  digits in at least 16 characters, or fewer with base64 padding. A single word
  such as `Success` after a key that was cut could be its last line, so it is
  replaced with a label. So is anything else that may be key material:
  runs of 40 or more base64 characters, and runs in the place where the
  previous line had its material. A run in another place is replaced to be safe;
  its line still counts as an ordinary one.
- A setting such as `status=ok` is an ordinary line, because base64 has nothing
  behind a `=`. It counts as key material if it has 40 or more characters, or a
  part of 8 or more with capitals, small letters and digits.
- A line shorter than the others ends the body of the key. After it, a run of
  fewer than 40 characters may be shown, and a longer one is taken for the key
  again wherever it stands.
- Header lines such as `Proc-Type:` between the marker and the key vanish.
- Ordinary lines in between are shown.
- Limit: a name of 16 or more characters with capitals, small letters and digits
  can vanish if it is alone on the first line after a key that was cut.

### Overlaps

Overlapping matches are joined and hidden together. The label names the first
of: `--secret-env` value, private key, custom pattern, built-in pattern in the
order of `patterns/builtins.go`.

## Non-goals

- Recognising a key whose beginning is missing.
- A proof for all inputs. See [ADR 0007](../adr/0007-verification.md) and
  [ADR 0009](../adr/0009-all-states-and-pstack.md).

## Open questions

- Should very long private keys in unusual wrapping (lines under 16 characters)
  be covered?
