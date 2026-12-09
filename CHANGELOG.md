# Changelog

## 0.1.1

Fixes from a third-party security audit of 0.1.0. Nothing changes for a
probe file that targets `localhost` with paths, or for a scan in CI that
passed before.

- `probe`: `base_url` must be on this machine unless the command line names
  the host with `--allow-host HOST`; every request must stay on `base_url`;
  a `payload` file must be inside the probe file's directory. A probe file
  from someone else can no longer send your tokens, or a file from your
  disk, to a host you did not choose.
- `probe`: response bodies quoted as evidence are redacted and stripped of
  control characters. A credential-like JSON key (`token`, `secret`,
  `password`, `session`, `credentials`, …) hides its whole value, list or
  object included; bearer tokens, JWTs and `key=value` secrets in plain
  text are redacted too.
- `probe`: a webhook retry the app refuses (anything but 2xx or 409) is now
  `INCONCLUSIVE` instead of a pass — the dedupe was never reached. Two
  simultaneous copies that are both refused are `INCONCLUSIVE` too.
- `scan --format github`: file names and titles are escaped as workflow
  command properties, and the human-readable report is printed between
  `stop-commands` markers, so names in a pull request cannot inject
  workflow commands. Suppressed findings appear as `notice` annotations;
  skipped files and an empty route index as warnings.
- `scan`: suppressed findings are listed in the text report, not only
  counted. `--no-suppressions` counts them as findings.
- `scan`: JSON `summary.complete` / `summary.incomplete` say when "no
  findings" does not mean the code was checked; `--require-complete` exits
  `3` in that case.

## 0.1.0

First release.

- `scan`: FPG001 (unscoped lookup of a user-owned row), FPG002 (webhook
  without event-id deduplication), FPG003 (balance read and written without
  serialisation). Text, JSON, SARIF and GitHub annotation output;
  suppressions that require a reason; configuration in `pyproject.toml`.
- `probe`: ownership, webhook replay (sequential and concurrent) and
  concurrent-spend probes against a running app, with Stripe, Paddle, Svix,
  Standard Webhooks, GitHub and HMAC-SHA256 signing.
- Agent skill (`skills/fastapi-production-guard`), Claude Code plugin and
  marketplace manifests, GitHub Action.
