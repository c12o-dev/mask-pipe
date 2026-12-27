# 0009 — All states of the key handling are checked, and pstack is in the repository

- **Status:** accepted
- **Date:** 2026-12-27

Adds to [0007](0007-verification.md), which stays in force.

## Context

The owner asked for formal verification and for
[pstack](https://github.com/cursor/plugins) in this repository.

0007 checks the private key handling on every sequence of up to five lines. Its
rules, however, count to 8 and to 200: that is how many ordinary lines close a
key. No sequence of five lines gets there. Lowering the 200 to 100 went unnoticed
by every test.

## Decision

**`TestPrivateKeyAllStates` checks every state the key handling can reach**, for
17 kinds of line. It starts from the empty state, continues every state with
every kind of line, and stops when no new state appears: 19,649 states in about
2 seconds. Next to the engine runs a second, much simpler description of the
spec, and each output is compared with what that one allows. The result holds for
input of any length made of these kinds of line.

It checks the engine itself. A TLA+ model is still not used, for the reasons in
0007: there is no interleaving to model, and a model would leave out the prefixes
and widths in which the errors are.

**pstack is copied into `.claude/`**, at a fixed commit that `.claude/standard.json`
names. It is a port to Claude Code
([michael-denyer/pstack-claude](https://github.com/michael-denyer/pstack-claude)):
the original leaves almost all its skills to be started by hand. The rules of
this repository come first; `.claude/rules/pstack.md` says so, and says when to
use which skill. Only six of its skills are listed to Claude, because every listed
skill costs something in every session; the others are read as files. Panels of
reviewers stay out, as 0007 decided.

## Consequences

- The check found a defect: if the first line of a key stands on
  the line of its BEGIN marker and 8 other lines follow, the rest of the key was
  shown.
- A new field in `Stream` makes the test fail until someone decides whether it
  belongs to the state.
- Not covered: kinds of line that are not in the list, `\r\n`, pauses, and lines
  cut by a limit. Fuzzing and the cut check cover samples of these.
- 230 files that are not part of the program are in the repository. They are not
  in the released binaries. A new version of pstack is the owner's to accept,
  like everything under `.claude`.

## Alternatives considered

**pstack as a plugin of the owner's account.** Then its rules would apply to all
work in that account, also where they contradict the rules of a repository. And
a session of someone else would not have it.

**The port's start-up hook.** It sends every task through pstack's longest
procedure, which costs more than small changes are worth.

## References

- [005 — Redaction Engine](../specs/005-engine.md)
- `.claude/skills/verify-engine/SKILL.md`
