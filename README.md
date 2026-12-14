# secmd

secmd reads a repository's SECURITY.md and tells you whether a stranger who
found a vulnerability would know what to do. It runs offline, prints a short
report, and exits non-zero when the policy is missing or unusable, so you can put
it in CI.

It checks the file, not the project. It does not scan code and it does not
judge how good your response process is.

## Install

```sh
go install github.com/ucsurf/secmd/cmd/secmd@latest
```

Or from a checkout:

```sh
make build   # writes bin/secmd
```

## Usage

```text
secmd [flags] [path]
```

`path` is the repository root and defaults to the current directory.

| Flag | Meaning |
| --- | --- |
| `--format text\|json\|sarif` | Output format. Default is text. |
| `--json` | Same as `--format json`. |
| `--strict` | Warnings count as failures. |
| `--check-pvr owner/repo` | Also ask GitHub whether private vulnerability reporting is on. Needs network. |
| `--version` | Print the version. |

Exit codes: `0` nothing that fails, `1` at least one failing finding, `2` the
tool could not run (bad path, unreadable file, bad flag).

## What it checks

secmd looks for the policy in `SECURITY.md`, `.github/SECURITY.md` and
`docs/SECURITY.md`, in that order, and uses the first one it finds. The report
says which one.

| Id | Level | Finding |
| --- | --- | --- |
| SM001 | error | No policy file at all. |
| SM002 | error | No private reporting channel: no email address, no `security/advisories/new` link, no HackerOne, Bugcrowd, Intigriti or YesWeHack link, and no mention of GitHub private vulnerability reporting together with a GitHub security URL or the Security tab. |
| SM003 | error | The only advice is to open a public issue. |
| SM004 | warning | No supported versions section. |
| SM005 | warning | No acknowledgment or response time wording. |
| SM006 | warning | `--check-pvr` only: GitHub says private vulnerability reporting is off. |
| SM007 | info | `--check-pvr` only: GitHub did not give a clear answer. Never fails, even with `--strict`. |

Text inside HTML comments is ignored, since readers do not see it. A line that
says "do not open a public issue" is not taken as advice to open one.

## Demo

A good policy:

```text
$ secmd testdata/good
secmd 0.1.1
repo:   testdata/good
policy: SECURITY.md
channel: advisory-link, email, github-pvr

result: PASS (0 error, 0 warning, 0 info)
$ echo $?
0
```

A policy that tells people to open an issue:

```text
$ secmd testdata/public-issue-only
secmd 0.1.1
repo:   testdata/public-issue-only
policy: SECURITY.md

FAIL  SM003 public-issue-only (line 9)
      The only reporting advice is to open a public issue. Name a private channel instead.

result: FAIL (1 error, 0 warning, 0 info)
$ echo $?
1
```

A policy with a contact but nothing else. Warnings pass by default and fail
with `--strict`:

```text
$ secmd --strict testdata/channel-only
secmd 0.1.1
repo:   testdata/channel-only
policy: SECURITY.md
channel: email

FAIL  SM004 no-supported-versions
      No supported versions section found.
FAIL  SM005 no-response-time
      No acknowledgment or response time language found.

result: FAIL (0 error, 2 warning, 0 info, strict)
$ echo $?
1
```

The fixtures under `testdata/` are made up.

The output above comes from a v0.1.1 install. A build made from a git
checkout without ldflags prints a Go pseudo-version instead, such as
`0.1.1-0.<date>-<commit>`.

## JSON and SARIF

`--format json` prints one object with the policy file, the channels found, the
findings and a summary. `--format sarif` prints a SARIF 2.1.0 log you can upload
to GitHub code scanning. Findings that are not tied to a line point at line 1 of
`SECURITY.md`.

## Checking private vulnerability reporting

```sh
secmd --check-pvr owner/repo .
```

This makes a single HTTPS request to `api.github.com`. Without a token it is
unauthenticated, and GitHub may answer 401, 403 or 404 for repositories it does
not want to show you; secmd then reports SM007 and does not fail. If
`GITHUB_TOKEN` is set in the environment secmd sends it, over HTTPS only and
never to another host. It does not read `.env` files and never prints the token.

## Limits

- The checks are text matching. A policy that mentions an email address but
  tells people to ignore it will pass.
- Placeholder addresses such as `security@example.com` count as an address.
- English only.
- It reads one file, up to 1 MiB, and refuses a symlink that leaves the
  repository root.

## Development

```sh
make test
make race
make vet
make demo
make secrets   # gitleaks, if installed
```

The module has no dependencies outside the Go standard library.

## License

MIT. See [LICENSE](LICENSE).

If this tool helps you, you can support the work on [Buy Me a Coffee](https://buymeacoffee.com/ucsurf).
