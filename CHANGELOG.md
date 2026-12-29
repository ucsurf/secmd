# Changelog

## 0.2.0 - unreleased

- New: `secmd --fix` writes a SECURITY.md template when no policy exists, and
  prints a suggested diff of missing sections when a policy exists but is
  incomplete. Existing files are never overwritten without `--force`.
  `--dry-run` and `--stdout` print instead of writing. `--repo owner/repo` and
  `--contact-email` fill in the template; otherwise the repository comes from
  `git remote get-url origin`.
- New: composite GitHub Action (`action.yml`) that builds secmd from source,
  checks a policy, optionally uploads SARIF, and optionally opens a pull
  request with a SECURITY.md template (`fix-pr`).
- Change: placeholder email addresses in reserved example domains
  (`example.com`, `example.org`, `example.net`, `example.edu`, `.example`,
  `.invalid`, `.test`, `.localhost`) no longer count as a private reporting
  channel, and neither do advisory links with a placeholder owner or
  repository such as `<owner>/<repo>`. A policy whose only contact is such a
  placeholder now gets SM002.
- Fix: suggested diffs from `--fix` keep CRLF line endings when the existing
  policy uses them.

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
