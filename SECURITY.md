# Security

## Reporting

A secret that mask-pipe should hide but shows is a security bug. Please report
it through [GitHub's private form](https://github.com/c12o-dev/mask-pipe/security/advisories/new),
with a made-up secret of the same shape. **Never send a real one.** If you have
already posted a real secret anywhere, revoke it first.

Only the newest version gets fixes.

## What mask-pipe protects against

Showing a secret by accident: on a shared screen, in a pasted log, or in the
output that an AI tool reads.

## What it does not protect against

- **Programs that hide secrets on purpose.** Compressed, encrypted or custom
  encoded output is not recognised. Do not use mask-pipe to contain code you do
  not trust.
- **Formats it does not know.** Pass such values with `--secret-env`, or add a
  `[[custom]]` pattern. `mask-pipe list-patterns` shows what is covered.
- **Unquoted passwords that look like code.** After `password:` or
  `password=`, about 1 in 20 generated passwords with brackets, quotes and
  semicolons stays visible, wholly or in part; with only `!@#$%^&*`, about 1 in
  300. `--secret-env` has no such gap.
- **The end of a private key whose beginning is not in the input**, as with
  `tail`. Without a BEGIN marker, key lines look like any other base64.
- **Values split over several lines**, other than private keys.
- **Anything outside the pipe**: files, the clipboard, shell history, or stderr
  when it is not redirected. Use `2>&1` or `mask-pipe run`.

Treat mask-pipe as a safety net. A secret that was on screen should be revoked,
even if a label covers it now.

## Verifying a download

Releases are built by GitHub Actions and carry a signed statement of origin:

    gh attestation verify mask-pipe_linux_amd64.tar.gz --repo c12o-dev/mask-pipe \
      --signer-workflow c12o-dev/mask-pipe/.github/workflows/release.yml --source-ref refs/heads/main

mask-pipe makes no network connections and sends no telemetry.
