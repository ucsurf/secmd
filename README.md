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
| `--fix` | Write a SECURITY.md template when none exists, or suggest additions when the policy is incomplete. |
| `--dry-run`, `--stdout` | With `--fix`: print what would be written, or the suggested diff, and change nothing. |
| `--force` | With `--fix`: replace an existing policy file with the template. |
| `--repo owner/repo` | With `--fix`: repository for the private reporting link. Default: from `git remote get-url origin`. |
| `--contact-email ADDR` | With `--fix`: security contact to put in the template. Default: a `security@example.com` placeholder marked TODO. |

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
secmd 0.2.0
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
secmd 0.2.0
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
secmd 0.2.0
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

The output above comes from a build with the version set to 0.2.0. A build
made from a git checkout without ldflags prints a Go pseudo-version instead,
such as `0.1.1-0.<date>-<commit>` until v0.2.0 is tagged.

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

## Writing a policy with --fix

`secmd --fix [path]` helps when a policy is missing or incomplete.

When there is no SECURITY.md, `.github/SECURITY.md` or `docs/SECURITY.md`,
`--fix` writes a `SECURITY.md` template in the repository root. The template
has a supported versions table, a private reporting section, a line asking
reporters not to open a public issue, and response time wording. The private
reporting link is `https://github.com/<owner>/<repo>/security/advisories/new`
when the repository can be read from `git remote get-url origin`, or when you
pass `--repo owner/repo`. Otherwise the template has a TODO line instead of a
link. The contact email is a placeholder, `security@example.com`, marked TODO,
unless you pass `--contact-email`.

`--fix --dry-run` (or `--fix --stdout`) prints the template and writes
nothing, so you can pipe it to a file yourself.

When a policy file exists but has findings, `--fix` does not change it. It
prints a unified diff that appends the missing sections, which you can apply
with `git apply` or `patch -p1`. `--fix --force` replaces the existing file
with a fresh template instead. Without `--force`, an existing file is never
overwritten. `--fix` also refuses to replace a file that is a symlink.

secmd then checks the result the way `--strict` does. Exit codes for `--fix`:
`0` when the written template passes, or when there was nothing to fix; `1`
when suggestions were printed for an existing file, or when the template still
has no real private channel because the repository is unknown and no real
`--contact-email` was given; `2` on a tool error. Status messages go to
standard error, and the template or diff goes to standard output.

```text
$ secmd --fix --dry-run testdata/missing
# Security Policy

## Supported versions

Only the latest release receives security fixes.

| Version | Supported |
| ------- | --------- |
| latest  | yes       |
| older   | no        |

## Reporting a vulnerability

Please report vulnerabilities privately:

- GitHub private vulnerability reporting: https://github.com/ucsurf/secmd/security/advisories/new
- or email security@example.com (TODO: replace with your security contact, or delete this line)

Please do not open a public issue for an unfixed vulnerability.

We acknowledge reports within 3 business days and aim to send a first
assessment within 10 days.
```

The link names `ucsurf/secmd` because `testdata/missing` is inside this
repository. Messages about the result are printed on standard error.

For an existing but incomplete policy:

```text
$ secmd --fix --dry-run testdata/channel-only
--- a/SECURITY.md
+++ b/SECURITY.md
@@ -2,2 +2,14 @@
 
 Report vulnerabilities to security@acme-widgets.io.
+
+## Supported versions
+
+Only the latest release receives security fixes.
+
+| Version | Supported |
+| ------- | --------- |
+| latest  | yes       |
+| older   | no        |
+
+We acknowledge reports within 3 business days and aim to send a first
+assessment within 10 days.
```

## GitHub Action

secmd can run as a composite GitHub Action from this repository. It builds
secmd from the action's own source with Go, so it downloads no release
binaries.

```yaml
permissions:
  contents: read

steps:
  - uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09 # v5.1.0
  - uses: ucsurf/secmd@v0.2.0
    with:
      strict: true
```

Pin the action to a full commit SHA if you want to be strict about supply
chain risk. More examples, including SARIF upload and pull requests, are in
[examples/workflow.yml](examples/workflow.yml).

| Input | Default | Meaning |
| --- | --- | --- |
| `path` | `.` | Repository root to check. |
| `strict` | `false` | Treat warnings as failures. |
| `format` | `text`, or `sarif` when `upload-sarif` is true | Log format: `text`, `json` or `sarif`. |
| `upload-sarif` | `false` | Upload SARIF to GitHub code scanning. Needs `security-events: write`. |
| `check-pvr` | `false` | Ask GitHub whether private vulnerability reporting is on for the workflow repository. Uses the token only if one is set. |
| `fix-pr` | `false` | Run `secmd --fix`, and if it created a SECURITY.md, push a branch and open a pull request. |
| `github-token` | the workflow token | Token for `check-pvr` and `fix-pr`. |

The action sets an `exit-code` output with the secmd exit code, and a `pr-url`
output when `fix-pr` opened a pull request. The job fails when secmd fails.

`fix-pr: true` needs `contents: write` and `pull-requests: write`. It only
opens a pull request when `--fix` created a new file. If a policy already
exists but is incomplete, `--fix` only prints suggestions, so nothing is
committed. If the branch `secmd/add-security-md` already exists, it does not
open another pull request. The action refuses to run `fix-pr` on
`pull_request_target`, and on `pull_request` runs from a fork. Use it only on
`push` to the default branch, on a schedule, or with `workflow_dispatch`.
Pull requests opened with the workflow token do not start other workflows, so
their checks may need to be started by hand.

## Limits

- The checks are text matching. A policy that mentions an email address but
  tells people to ignore it will pass.
- Placeholder addresses no longer count as a channel. An address in a domain
  reserved for examples and documentation (`example.com`, `example.net`,
  `example.org`, `example.edu`, and names under `.example`, `.invalid`,
  `.test` or `.localhost`) is ignored, so a policy whose only contact is
  `security@example.com` gets SM002. Before 0.2.0 such an address counted.
- An advisory link whose owner or repository is a placeholder, such as
  `github.com/<owner>/<repo>/security/advisories/new` or
  `github.com/OWNER/REPO/security/advisories/new`, does not count either.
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
