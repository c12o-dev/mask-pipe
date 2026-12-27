# 0008 — Weekly releases built with the Go toolchain

- **Status:** accepted
- **Date:** 2026-12-26

## Context

Releases were started by pushing a tag and built by GoReleaser, which would also
have pushed to the Homebrew tap with a personal access token (issue #31). With
weekly releases and an agent doing the maintenance, the release path is the most
valuable target in the project: whoever controls it reaches every user.

## Decision

1. **A release is requested by merging a version heading in CHANGELOG.md.** A
   weekly workflow releases it if every check passes on that exact commit and
   the commit is a day old. Nobody needs to push tags. A section marked as urgent
   is released as soon as it is merged, after the same checks.
2. **Archives are built by a short script** around `go build`, twice, and
   compared. GoReleaser is dropped: it is a large program with write access,
   for something a short script does. Archive names stay the same.
3. **Only the `publish` job can write**, it runs in the environment `release`,
   and it holds no long-lived secret. Files carry a build attestation.
4. **The Homebrew tap pulls** new versions with its own token, after verifying
   the attestation. No credential crosses repositories.
5. **Approval is a setting.** With required reviewers on the environment, a
   person approves each release; without, it ships when the checks pass.

## Consequences

- An open issue with the label `release-hold` stops releases without a code change.
- Homebrew users get a version up to 6 hours later.
- Changelogs are written by hand, for users, instead of from commit messages.

## Alternatives considered

- **Keep GoReleaser** and pin it. Fine for local use, but its value lay in the
  tap update that point 4 replaces.
- **Release on every merge.** More noise for users, and no resting time.
