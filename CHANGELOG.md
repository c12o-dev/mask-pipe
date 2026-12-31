# Changelog

Versions follow [Semantic Versioning](https://semver.org/). Before 1.0, a minor
version may change behaviour; such changes are listed under "Changed".

Turning "Unreleased" into a version heading on `main` requests a release; see
[docs/maintenance.md](docs/maintenance.md).

## [Unreleased]

### Fixed

- Tokens such as `ghp_…` were shown if a control character written out in
  letters or digits stood directly in front of them, such as `^I` from `cat -A`
  or `\0` and `\10` from strace.
- Stripe organization keys (`sk_org_live_…`, `sk_org_test_…`) and Bitbucket
  access tokens (`ATCTT…`) were shown where no label announced them, and of a
  Tailscale auth key signed with `tailscale lock sign` the signature and private
  key at its end were shown.
- Unbroken DNA sequences in capitals that begin with `ATAT` were taken for
  Atlassian tokens.
- About half of all kubeadm bootstrap tokens were shown behind their label, as in
  `kubeadm join … --token …` and `Using token: …`, because they looked like a
  name with a dot. With such a token a machine can join a Kubernetes cluster
  until it expires, after 24 hours by default.
- Passwords and keys in PHP constants were shown, as in the `wp-config.php` of
  WordPress: `define('DB_PASSWORD', '…')`, also its keys and salts such as
  `NONCE_SALT`. So were values behind a keyword of Clojure, as in
  `{:password "…"}`.
- Short-term API keys for Amazon Bedrock (`bedrock-api-key-…`) were shown, also
  in `AWS_BEARER_TOKEN_BEDROCK=…`, the variable that AWS names for them. So were
  reference tokens of JFrog Artifactory (`cmVmdGtu…`) where no label announced
  them.

## [0.2.1] - 2026-12-30

**Urgent:** mask-pipe 0.2.0 prints new secrets in `terraform plan` when the old value was empty or a placeholder.

### Added

- Output of secret stores: `aws secretsmanager get-secret-value`,
  `aws ssm get-parameter --with-decryption`,
  `aws ssm get-parameter-history --with-decryption` and
  `az keyvault secret show` in JSON, and random values in two columns, as
  `vault kv get` and psql's expanded display print them.
- Labels written with a blank are recognised, as in `API Key: …`,
  `Private Key: …` and Vault's `Unseal Key 1: …`. Before, only `API_KEY`,
  `api-key` and the like were.
- Passwords in SQL statements that create or change a user are hidden, as in
  `ALTER USER app PASSWORD '…'`, `IDENTIFIED BY '…'` and `SET PASSWORD FOR`.
  Database logs, migrations and `set -x` print such statements. The new pattern
  is `sql_password`.
- The signature in Azure shared access signature (SAS) links and tokens is
  hidden, as in `https://….blob.core.windows.net/…&sig=…`. Whoever has such a
  link can use it until it expires. The new pattern is `azure_sas`.
- Values that an XML or HTML tag names in another attribute are hidden, as in
  `<add key="Password" value="…"/>`, `<property name="password">…</property>`
  and `<input type="password" value="…">`. Many configuration files of .NET and
  Java look like this. The new pattern is `xml_secret`.
- Seven more patterns: Discord bot tokens (`discord_token`), passwords with a
  Japanese label such as `初期パスワード：…` (`japanese_password`), `mysql -p…`,
  `sshpass -p` and `ssh-keygen -N` (`command_password`), `requirepass …`, a name
  and a value with a tab between them and `the password is …`
  (`spaced_secret`), Laravel's `APP_KEY` (`laravel_key`), `.pgpass`
  (`pgpass_password`) and private JSON Web Keys (`jwk_private_key`).
- Passwords in a `.netrc` with one entry per line, sensitive values in
  `terraform output -json`, and `tls.key` in a Kubernetes Secret.
- More kinds of tokens from GitLab (`glrtr-`, `gljsrt-`, `glwt-`, `glhcat-`),
  Shopify (`shpua_`, `shprt_`, `shptka_`, `shpsb_`) and Sentry (`sntrym_`,
  `sntryc_`, `sntryh_`, and `sntrya_` and `sntryi_`, which Sentry has reserved).

### Changed

- After `password`, `passwd` or `pwd`, a value that is a plain word is hidden as
  well, as in `password: changeme` or `Pwd=swordfish;`. Before, such words were
  shown unless they stood in `NAME=value` in capitals. States and types such as
  `invalid` or `string` stay visible. If a harmless word disappears, add it
  as an `[[allowlist]]` entry in the config.

### Fixed

- In the output of `terraform plan` and `tofu plan`, the new value of a password,
  key or token was shown if the old one was empty or a placeholder, as in
  `~ API_KEY = "changeme" -> "…"`.
- A token or key of small letters and digits was shown if a line break written as
  `\n` or `\r\n` followed it directly, as in JSON logs and in the HTTP traces of
  Python.
- When the first line of a private key stood on the same line as its BEGIN
  marker, the key was cut there, and 8 other lines followed, the rest of the key
  was printed.
- After a private key that was cut short, a line with a single word, such as
  `Success` or `README`, or a ruler such as `=====`, disappeared. It now leaves
  a label, because it cannot be told apart from the last line of the key. For
  the same reason a complete key whose last line is very short can now leave two
  labels.
- After such a key, lines such as `x-request-id: 1` or `Version: 2` disappeared,
  and so did settings such as `status=ok`. They are now shown.
- A Telegram bot token was shown in the URLs of the Bot API,
  `https://api.telegram.org/bot…/`.
- `{"password":12345678}` became invalid JSON, because the label had no quotes.
- Tokens such as `glpat-…` and JSON Web Tokens were shown in a URL inside another
  URL, where `%253D` instead of `%3D` stands in front of them. Access logs of
  sign-in redirects look like this.
- The end of a Sentry token was shown when a URL or JSON wrote its `+`, `/` or
  `=` as `%2B`, `\/` or `\u003d`, and the end of a Shopify token when it was
  longer than 32 characters.
- A long line that repeated a word such as `password` could take seconds when the
  input paused.
- `mask-pipe doctor --config <path>` ignored the flag and reported on the default
  configuration. Flags now also work behind `doctor`, `list-patterns` and
  `version`, and unknown flags and arguments there are reported.

## [0.2.0] - 2026-12-27

**Urgent:** mask-pipe 0.1 prints private keys in common situations.

The detection engine is rebuilt. If you use mask-pipe 0.1, please update: it
prints private keys in several situations listed under "Fixed".

### Fixed

- Private keys were printed when the END marker was missing, when the key was
  written on one line, and when it was longer than 100 lines. They are now
  hidden from the BEGIN marker on, however the key is cut or wrapped, also
  inside JSON and container logs.
- A line that only mentioned a private key marker made the next 99 lines
  appear late and unredacted.
- Values in quotes, URL passwords containing `/` or `@`, Redis URLs without a
  user name, and tokens with colour codes inside or in front were missed.
- `show_tail` on custom patterns had no effect.
- Prompts and progress without a line break appeared only after the next line.

### Added

- 75 more kinds of secret, among them keys for Anthropic, OpenAI, Google, Slack,
  npm, GitLab, PyPI, Hugging Face, SendGrid, Vault and Terraform; AWS session
  tokens; and values labelled as a password, secret, token or key.
- `mask-pipe run -- <command>` redacts stdout and stderr and keeps the exit code.
- `--secret-env NAME` redacts the value of an environment variable, also in
  base64, URL and JSON spelling.
- Warnings for config settings that have no effect, and a self-test in `doctor`.

### Changed

- A secret is replaced with a label such as `[REDACTED:github_token]`. Before,
  its first and last four characters were shown. `--show-tail` still shows the
  end, up to a quarter of the value, and `--mask-char` brings the stars back.
- A config file given with `--config` that does not exist is an error, as is an
  unset variable given to `--secret-env`.
- An allowlist entry has to match the whole value, not a part of it.

## [0.1.1] - 2026-04-17

First public releases. See the
[release page](https://github.com/c12o-dev/mask-pipe/releases/tag/v0.1.1).
