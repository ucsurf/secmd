# Changelog

## 0.1.0 - 2026-12-14

- Finds SECURITY.md in the root, .github/ or docs/ (first match wins).
- Checks for a private reporting channel, public-issue-only advice,
  supported versions, and acknowledgment or response-time wording.
- Output as text, JSON or SARIF 2.1.0. Exit 0 clean, 1 findings, 2 tool error.
- `--strict` turns warnings into failures.
- Optional `--check-pvr owner/repo` asks GitHub whether private vulnerability
  reporting is on.
