# Changelog

## 0.1.1 - 2026-12-14

- Fix: `--version` and the version in JSON/SARIF output now report the
  release version for binaries installed with `go install ...@vX.Y.Z`.
  Before, they printed `0.1.0-dev`. A version set with ldflags still wins.

## 0.1.0 - 2026-12-14

- Finds SECURITY.md in the root, .github/ or docs/ (first match wins).
- Checks for a private reporting channel, public-issue-only advice,
  supported versions, and acknowledgment or response-time wording.
- Output as text, JSON or SARIF 2.1.0. Exit 0 clean, 1 findings, 2 tool error.
- `--strict` turns warnings into failures.
- Optional `--check-pvr owner/repo` asks GitHub whether private vulnerability
  reporting is on.
