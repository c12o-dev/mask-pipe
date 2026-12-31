# 002 — Built-in Pattern Library

- **Status:** draft
- **Last updated:** 2026-12-31

## Summary

Defines the built-in regex patterns shipped with mask-pipe, the precision requirements each pattern must meet, and the process for adding new patterns.

## Specification

### Design principle: precision over recall

mask-pipe's reputation depends on not destroying normal output. A false positive (masking a non-secret string) is worse than a false negative (missing a real secret). Built-in patterns MUST target **precision ≥99% on realistic input**.

Passwords are the one exception to the preference, see below.

Patterns that cannot meet this bar belong behind an opt-in flag or in a separate "strict" pattern pack, not in the default set.

### The pattern set

`patterns/builtins.go` is the list. `mask-pipe list-patterns` prints it. It has three layers:

1. **Formats** with a fixed, distinctive prefix, such as `ghp_`. Virtually free of false positives.
2. **Context**: a value is a secret because of what stands next to it, as in `DB_PASSWORD=…`, `Authorization: …`, `ALTER USER app PASSWORD '…'`, `mysql -p…`, `requirepass …`, `初期パスワード：…`, a name and a value with a tab between them, `<add key="Password" value="…"/>`, `define('DB_PASSWORD', '…')` in PHP, `{:password "…"}` in Clojure (with double quotes only) or `scheme://user:…@`. The name of a key may be written with a blank, as in `API Key: …` or `Unseal Key 1: …`; the word in front must be one of `api`, `access`, `secret`, `private`, `account`, `auth`, `unseal` and `recovery`, and only the last two take a number. "Signing key" and "Encryption key" are left out, because fingerprints and ARNs follow them; after the others, fingerprints, ARNs, algorithms and shortcuts such as `Ctrl+F1` stay visible. Where Terraform shows a change as `"old" -> "new"`, the new value counts even if the old one, in quotes or `null`, does not look like a secret; then the new one must stand in quotes and look like one by itself. If an unquoted value does not look like a secret as a whole, the part in front of a written-out `\n` or `\r` is looked at. The value must also look like one: placeholders, paths, identifiers and code are left alone. After a name such as `token`, a kubeadm token, 6 and 16 small letters and digits with a dot between them, counts although it looks like an identifier, if it contains a digit. A string in an SQL statement about a user is taken for a password even if it is a word; only placeholders, parameters and paths are left alone there. "password" is taken more seriously than "token" or "secret", which are ordinary words in programs. Being short does not save a value after "password" that passes these checks: 6 characters with a digit or a symbol such as `$` are enough, 4 are if they are all digits or stand in `NAME=value` (name in capitals, no spaces). Small letters alone could be a word and count from 16.

   **Exception for passwords.** After a name that ends in `password`, `passwd` or `pwd`, and after no other name, a plain word of 4 or more letters is redacted too, as in `password: changeme`, `Pwd=swordfish;`, `password: correct-horse-battery-staple` or `<add key="Password" value="changeme"/>`. People do use such passwords, so here hiding a harmless word is accepted over showing a password. What programs themselves put there stays visible: states and types such as `invalid`, `required` or `string`, identifiers, the names of the field, and words that begin a sentence, as in `password: must be longer`. The list is in `patterns/word_password.go`; it cannot be complete. PHP programs also define the texts on screen as constants, as in `define('TEXT_PASSWORD', 'Passwort')`, so there a plain word, or a text with letters outside ASCII and no digit, counts only if the name begins with `DB_`, `SMTP_` or the like. The keys and salts of WordPress count from 32 characters, unless they are a variable or only letters and blanks. The Japanese label `パスワード` counts as `password`. In columns separated by tabs, a word counts only if name and value are alone on the line, since it may be a heading otherwise.
   The name may also stand on a line above: a Kubernetes `name:` field, `machine` or `login` in `.netrc`, and `"sensitive": true` in the output of `terraform output -json`. The same holds for `Type: SecureString` from AWS Parameter Store, also with the fields of `aws ssm get-parameter-history` in between (a description only in JSON), and for the address of a secret in Azure Key Vault. So does `"SecretString": "…"` from AWS Secrets Manager. A name and a value alone on a line with two or more blanks or a `|` between them, as in `password    …`, count too, but only if the value looks random, since types, versions and host names stand in such columns as well. What Terraform marks as sensitive is hidden whatever its name; lists and objects are not covered.
3. **Known values** from `--secret-env`. Exact, for whatever the other two cannot know.

Pattern IDs are stable: config files refer to them.

### Pattern metadata (required fields)

Each entry declares an ID, name, keywords, a regex or matching function, examples, non-examples, the source of the format, and the date it was last checked. See `patterns/rule.go`.

Examples are templates such as `KEY=<<ghp_{an:36}>>`. Tests fill them with random characters, and `<<` and `>>` mark exactly what must be redacted. The repository therefore contains nothing that looks like a real key.

### Testing requirements

- At least 5 examples and 5 non-examples, the latter aimed at likely false positives
- Each example is redacted exactly, and stays hidden when the input pauses at any byte
- `testdata/ordinary_output.txt` passes unchanged
- At most 40 of a million lines of the Go source tree are changed
- `testdata/must_redact.txt` collects every example ever shipped and only grows

### Mask replacement format

A value is replaced with `[REDACTED:<id>]`. Up to 0.1, its first and last four characters were shown, which gives away most of a short password. A number that is a value in JSON gets the label in quotes, so that the JSON can still be parsed: `{"password":"[REDACTED:named_secret]"}`. A `replacement` from the config is used as it is. `--show-tail` and `--mask-char` change the display; see [001](001-cli-interface.md).

### Adding a new pattern

Use `/pattern-new` or edit the table by hand. A format needs a public source: vendor documentation, or a maintained rule set under a license that allows it, credited in `THIRD_PARTY_NOTICES.md`.

### Patterns deliberately excluded

| Pattern | Reason |
|---|---|
| Credit card numbers | High false-positive risk on arbitrary 16-digit strings; PCI compliance is out of scope |
| Email addresses | Not a secret; belongs in a separate PII-focused tool |
| IP addresses | Not a secret; noise |
| API keys without a documented prefix | No way to distinguish from random strings without entropy analysis |

Entropy-based detection (as Gitleaks does) is explicitly rejected due to false-positive issues documented in competitor analysis.

## Non-goals

- Exhaustive coverage of every secret format (that's TruffleHog's job — 800+ detectors)
- Service-specific verification (calling the API to check if a token is active)
- Historical pattern changes tracking (Git history is sufficient)

## Open questions

- Should we adopt Gitleaks' pattern definitions wholesale as an optional import? Would inherit both their coverage AND their false-positive issues.
- Should custom patterns be verified against the same 5-match-5-no-match requirement at config load time? Would improve user-defined pattern quality.
