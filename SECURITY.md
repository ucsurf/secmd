# Security

secmd reads one policy file inside the directory you point it at and prints a
report. By default it makes no network connections. With `--check-pvr owner/repo`
it makes one HTTPS GET to api.github.com; it uses `GITHUB_TOKEN` from the
environment only if you set it, and never prints it. It does not read `.env`
files. With `--fix` it may write a new `SECURITY.md` in that directory, and
with `--fix --force` it may replace the policy file it found; it refuses to
replace a symlink. Apart from reading `git remote get-url origin` for `--fix`,
it runs no other programs.

## Supported versions

Only the latest release of secmd receives security fixes. Before 1.0, that is
the newest 0.x release.

## Reporting a vulnerability

Please report vulnerabilities privately:

- GitHub private vulnerability reporting on this repository (Security tab,
  "Report a vulnerability"), or
- email to info@uc.surf

Include the version, the command you ran, and a minimal repository layout or
policy file that shows the problem. Do not open a public issue for an unfixed
vulnerability.

We acknowledge reports within 3 business days and aim to share an assessment
within 10 days.

Things that count: reading a file outside the repository root you named,
sending the token anywhere except api.github.com, printing the token, following
a redirect with the token attached, or unbounded memory or time on a hostile
policy file.

Things that do not count: a policy that passes the checks but is still a bad
policy. The checks are text heuristics and the README says so.
