# 001 — CLI Interface

- **Status:** draft
- **Last updated:** 2026-12-29

## Summary

Defines the command-line interface contract: commands, flags, input/output handling, exit codes, and error messages.

## Specification

### Invocation

```
mask-pipe [flags] [subcommand [flags]]
```

Flags work in front of a subcommand and behind it. An unknown flag, or an argument that a subcommand does not take, is an error (exit `2`): `mask-pipe doctor --confg x` must not report that all is well.

When invoked with no subcommand, mask-pipe operates in **filter mode**: it reads from stdin, applies the configured patterns, and writes the masked output to stdout.

### Filter mode (default)

```
$ <some-command> | mask-pipe [flags]
```

**Input:** `stdin`, the raw byte stream to filter.

**Output:**
- `stdout` — the redacted byte stream. [005-engine.md](005-engine.md) states what is guaranteed about it.
- `stderr` — diagnostic output only (warnings and errors)
- Each complete line MUST be written as soon as it is read. After a pause of 100 ms, the safe part of an unfinished line, such as a prompt, MUST be written too.

**Interrupts:** Ctrl-C reaches the whole pipeline. If stdin is not a terminal, mask-pipe ignores it and ends when its input does, so that what the command prints while stopping is still redacted.

**Exit codes:**
- `0` — normal termination (stdin closed)
- `1` — unrecoverable runtime error (e.g., invalid config)
- `2` — invalid command-line flags or arguments
- `64`–`78` — reserved for future use (following BSD sysexits.h conventions)

### Flags (filter mode)

| Flag | Default | Description |
|---|---|---|
| `--config <path>` | see [003](003-config-format.md) | Path to TOML config file. If it does not exist, mask-pipe exits with `1`: continuing would silently drop the user's own patterns. |
| `--secret-env <name>` | — | Also redact the value of this environment variable, wherever it appears, including its base64, URL-encoded and JSON-escaped forms. Repeatable. An unset variable or a value under 4 characters is an error (exit `1`). |
| `--dry-run` | `false` | Do not replace matches; mark them (with ANSI color if stdout is a TTY). This prints the secrets. |
| `--no-color` | `false` (auto) | Disable ANSI color output. Auto-enabled when stdout is not a TTY, or when `NO_COLOR` env var is set. |
| `--mask-char <char>` | — | Draw each secret as eight of this character instead of a label. |
| `--show-tail <N>` | `0` | Show up to the last N characters of each secret, never more than a quarter of it, and never for private keys or `--secret-env` values. |
| `--help` / `-h` | — | Print help and exit `0`. |
| `--version` / `-V` | — | Print version and exit `0`. |
| `--strict` | `false` | (v2) Enable the high-recall pattern set for aggressive matching. Reserved. |

### Subcommands

```
mask-pipe run -- <cmd>   — Run a command and redact its stdout and stderr
mask-pipe doctor         — Diagnose configuration and patterns
mask-pipe list-patterns  — Print all active built-in and custom patterns
mask-pipe version        — Print version and build info
```

#### `mask-pipe run`

`mask-pipe [flags] run [flags] [--] <command> [args...]`

- The command inherits stdin and the environment. Its stdout and stderr are redacted and written to the matching stream. If both lead to the same place, their order is kept; otherwise it is not.
- Exit code: that of the command; `128 + n` if it was ended by signal n; `127` if it was not found, `126` if it could not be started; `1` if output could not be written and the command succeeded.
- `SIGTERM` and `SIGHUP` are passed on to the command, and `SIGINT` if no terminal is involved. Signals that were ignored at the start stay ignored, so `nohup` works.
- The command sees pipes, not a terminal. The limits in [004-shell-integration.md](004-shell-integration.md) apply.

#### `mask-pipe doctor`

Runs self-diagnostic checks and prints a report to stdout. Exit `0` if all checks pass, `1` otherwise.

Checks:
- Config file exists and is parseable (or gracefully absent), and all its settings have an effect
- All custom regex patterns compile
- Built-in patterns are enabled as expected
- Self-test: every built-in pattern redacts freshly generated examples of its format

#### `mask-pipe list-patterns`

Prints a table of patterns: ID, source (builtin / custom), status, what it detects, regex. For debugging custom configs.

#### `mask-pipe version`

Prints version, build date, and Git SHA. Machine-readable with `--json` flag.

### Error messages

Error messages MUST:

- Be written to stderr, not stdout
- Include the config file path when the error relates to configuration
- Suggest a next action ("run `mask-pipe doctor` to diagnose", "see docs/specs/003-config-format.md")
- Never include the user's input data (avoid leaking the secrets we're trying to mask)

### TTY behavior

mask-pipe itself does NOT allocate a PTY or wrap child processes in the default filter mode. It is a pure stream filter. This is a deliberate design choice — see [004-shell-integration.md](004-shell-integration.md).

## Non-goals

- Interactive TUI (no `mask-pipe` with a UI)
- Shell integration (no `eval "$(mask-pipe init zsh)"` — users write their own wrappers)
- Automatic stdout wrapping of arbitrary commands (rejected; see [004-shell-integration.md](004-shell-integration.md))
- Config-file hot reload (restart mask-pipe to pick up changes)

## Open questions

- Should `mask-pipe` support JSON input with pattern-matching only on specific fields (as PIMO does)? Tracked as a v2 consideration.
- Should there be a `--allowlist` flag to exempt specific strings from masking? See [002-pattern-library.md §future](002-pattern-library.md).
- Should the binary be renamed to a shorter command like `mp`? Trade-off: shorter typing vs. collision risk with other tools (there's an `mp` Python CLI). Defer until user feedback.
