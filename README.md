# mask-pipe

**Real-time secret masking for your terminal. Pipe it, mask it, done.**

<p align="center">
  <img src="docs/assets/demo.gif" alt="mask-pipe demo" width="700">
</p>

TruffleHog guards your code. secretlint guards your commits. **mask-pipe guards your screen.**

```
$ docker logs app 2>&1 | mask-pipe
connecting to postgres://app:[REDACTED:db_url_password]@db:5432/main
using OpenAI key [REDACTED:openai_key]
```

---

## Install

```bash
# Homebrew (macOS / Linux)
brew install c12o-dev/tap/mask-pipe

# Go
go install github.com/c12o-dev/mask-pipe/cmd/mask-pipe@latest

# Binary (macOS Apple Silicon)
curl -sL https://github.com/c12o-dev/mask-pipe/releases/latest/download/mask-pipe_darwin_arm64.tar.gz \
  | tar xz && sudo mv mask-pipe /usr/local/bin/

# Binary (Linux amd64)
curl -sL https://github.com/c12o-dev/mask-pipe/releases/latest/download/mask-pipe_linux_amd64.tar.gz \
  | tar xz && sudo mv mask-pipe /usr/local/bin/
```

Single binary. No network access, no telemetry. macOS, Linux and Windows.

---

## Usage

```bash
# Pipe anything through it. 2>&1 includes error output.
docker logs -f my-app 2>&1 | mask-pipe
env | mask-pipe

# Or let mask-pipe run the command: stderr included, exit code kept.
mask-pipe run -- ./deploy.sh

# Hide a value that no pattern can know.
mask-pipe --secret-env INTERNAL_KEY run -- make test

# See what would be redacted. This prints the secrets.
terraform plan | mask-pipe --dry-run

# Check your setup, and list every pattern.
mask-pipe doctor
mask-pipe list-patterns
```

---

## What It Redacts

81 built-in patterns in three layers:

| Layer | Examples |
|---|---|
| **Known key formats** | AWS, Google Cloud, Azure, GitHub, GitLab, npm, PyPI, Docker Hub, Stripe, Shopify, Anthropic, OpenAI, Hugging Face, Slack, Discord, SendGrid, Vault, Terraform, Sentry, Notion, Figma, and more |
| **Values recognised by context** | `DB_PASSWORD=…`, `"client_secret": "…"`, `Authorization: …`, `postgres://user:…@host`, cookies, `curl -u user:…`, Kubernetes env lists |
| **Values you name** | `--secret-env NAME`, also in base64, URL and JSON spelling |

**Private keys** are hidden from the BEGIN marker on, even if the output is cut short, wrapped in JSON, or prefixed by container names.

Ordinary output is left alone: hashes, UUIDs, certificates, public keys and source code pass. Of a million lines of the Go source tree, about 30 change, many of them test credentials.

### What it does not do

mask-pipe is a safety net against accidents. It does not stop a program that hides secrets on purpose, and it cannot recognise every format. If a real secret was on screen, revoke it. See [SECURITY.md](SECURITY.md).

---

## Configuration

Optional, in `~/.config/mask-pipe/config.toml` or `~/.mask-pipe.toml`:

```toml
[builtin]
jwt = false   # switch a pattern off

[[custom]]
name        = "internal-api-key"
pattern     = 'mycompany-key-[a-zA-Z0-9]{32}'
replacement = "<internal key>"   # optional

[[allowlist]]
name    = "aws-doc-example"      # never redacted
pattern = 'AKIAIOSFODNN7EXAMPLE'

[display]
show_tail = 4   # show the end of a secret, at most a quarter of it
```

Settings with no effect, such as a misspelt pattern name, are reported. Full schema: [docs/specs/003-config-format.md](docs/specs/003-config-format.md).

---

## Shell Integration

The recommended usage is the **explicit pipe**: `command | mask-pipe`. This preserves TTY behavior of everything you don't pipe.

For non-interactive commands, you can add shell function wrappers:

```zsh
mlogs()  { mask-pipe run -- docker logs "$@"; }
mklogs() { mask-pipe run -- kubectl logs "$@"; }
```

**Do not wrap interactive or TUI commands** (`docker run -it`, `vim`, `npm install`, etc.) — piping breaks them. See [docs/specs/004-shell-integration.md](docs/specs/004-shell-integration.md) for details.

---

## How It Compares

| | mask-pipe | TruffleHog | secretlint | GitHub `add-mask` |
|---|---|---|---|---|
| **What it protects** | Terminal output | Git repos & logs | Files & commits | CI logs |
| **When it runs** | Real-time (pipe) | Post-hoc scan | Pre-commit hook | CI runtime |
| **Works locally** | Yes | Yes | Yes | No (CI only) |
| **Built-in patterns** | 81 | 800+ | 30+ | Manual only |
| **Designed for** | Screen sharing, logs, AI tools | Secret discovery | Commit prevention | CI log redaction |

These tools are **complementary, not competing.** A solid setup uses all of them.

---

## Contributing

This project uses a **hybrid spec-driven + issue-driven workflow**. Code changes are backed by a specification (in `docs/specs/`) and tracked via GitHub Issues. See [CONTRIBUTING.md](CONTRIBUTING.md) for the full workflow.

---

## License

MIT — see [LICENSE](LICENSE).
