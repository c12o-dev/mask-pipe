# Architecture Decision Records

This directory contains Architecture Decision Records (ADRs) — short documents capturing a significant technical decision, the context that drove it, and its consequences.

ADRs are append-only. Don't edit accepted ADRs; if a decision changes, write a new ADR that supersedes the old one.

## Index

| # | Title | Status |
|---|---|---|
| [0001](0001-language-go.md) | Implementation language: Go | accepted |
| [0002](0002-explicit-pipe-default.md) | Explicit pipe as default integration pattern | accepted |
| [0003](0003-project-layout.md) | Project layout: `cmd/` + top-level `patterns/` + `internal/` | accepted |
| [0004](0004-multiline-buffering.md) | Multi-line pattern matching via begin/end marker buffering | superseded by 0006 |
| [0005](0005-toml-parser.md) | TOML parser: BurntSushi/toml | accepted |
| [0006](0006-single-pass-engine.md) | One matching pass, private keys as a state machine | accepted |
| [0007](0007-verification.md) | How the guarantees are verified | accepted |
| [0008](0008-releases.md) | Weekly releases built with the Go toolchain | accepted |
| [0009](0009-all-states-and-pstack.md) | All states of the key handling are checked, and pstack is in the repository (adds to 0007) | accepted |

## When to write an ADR

Write an ADR when the decision:

- Is hard to reverse (language choice, major dependencies, public API shape)
- Affects multiple parts of the system (architectural patterns)
- Is likely to be questioned later ("why did we pick X over Y?")

Skip an ADR for:

- Obvious implementation details
- Temporary workarounds
- Personal code style preferences

## Format

Use [`0000-template.md`](0000-template.md) as the starting point. Keep ADRs short — 1–2 pages. If you need more, you probably need a spec in `docs/specs/` instead.

## Numbering

ADRs are numbered sequentially: `0001`, `0002`, `0003`. Don't skip numbers. If two PRs race and both claim the same number, resolve at merge time.
