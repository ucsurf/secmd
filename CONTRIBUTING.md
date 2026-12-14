# Contributing

Small, focused changes are easiest to review.

```sh
make test
make vet
make fmt
```

Every check needs a fixture directory under `testdata/` and a test case. Fixtures
must contain made-up values only: example.org addresses, no real tokens, no
real people. Run `make secrets` (needs gitleaks) before you send a change.

Scope for 0.1.x is the checks listed in the README. Please open an issue before
starting anything bigger.

Report vulnerabilities privately, see [SECURITY.md](SECURITY.md).
