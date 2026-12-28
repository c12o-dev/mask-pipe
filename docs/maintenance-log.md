# Maintenance log

One row per change, newest first. "Ruled out" saves the next session a detour.

| Date | Task | Result | Ruled out |
|---|---|---|---|
| 2026-12-29 | Defects found in the same comparison | Fixed: Telegram token in Bot API URLs, label without quotes for a JSON number, `status=ok` hidden after a key that was cut, `doctor` ignoring its flags | Quotes for numbers in a list, or where colour codes surround the value |
| 2026-12-29 | Comparison with redact 0.4.1, redacted 1.3.1 and CleanSH 0.1.11: words as passwords, as the owner decided | `password: changeme` was shown; words after `password`, `passwd` and `pwd` are now hidden. In 24 million lines of source, documentation and configuration on a Linux machine, 40 to 50 more lines are changed, most of them real passwords of examples | The same for `token`, `secret` and `passphrase`: ordinary words, and the owner limited it to passwords. Quoted phrases of small letters with spaces: mostly sentences for people |
| 2026-12-28 | Formats: Azure shared access signatures | `sig=` in SAS links and tokens was shown; new pattern `azure_sas` | Asking for `sv=` or an Azure host on the line: Service Bus tokens lack them, and 43 characters after `sig=` are rare elsewhere. Also seen and left: `X-Goog-Signature=`, CloudFront `Signature=`, Event Grid `s=`, `"sig": "…"` in a parsed query, a signature broken across lines |
| 2026-12-28 | Break it: SQL statements, in server logs, migrations and `set -x` | Passwords after `PASSWORD '…'` and `IDENTIFIED BY '…'` were shown; new pattern `sql_password` | Any `password '…'`: also prose, so a statement about a user, or SQL capitals, must mark it. Also seen and left: MariaDB `VIA … USING`, `password '…'` in small letters without the statement on its line, `sshpass -p`, `mysql -p`, YAML `password: \|` blocks, `psk=`, Azure `sig=` |
| 2026-12-27 | Add formal verification and pstack, as the owner asked | `TestPrivateKeyAllStates` checks the key handling for any number of lines; found and fixed a key shown after 8 other lines | TLA+ model, pstack for the whole account (ADR 0009) |
| 2026-12-27 | Drop the limit of one change per session, as the owner asked | As much as needed, one pull request after the other | Several changes in one pull request: harder to undo |
| 2026-12-27 | Rebuild the engine for 0.2.0 | 83 patterns; `run`, `--secret-env`; checks and releases automated | PTY wrapper, entropy detection, TLA+ model (ADR 0006, 0007) |
