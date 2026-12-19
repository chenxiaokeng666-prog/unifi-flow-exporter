# Contributing

## Setup

Tools are pinned in `devbox.json` (Go, golangci-lint, govulncheck, GoReleaser, cosign, syft,
kubeconform). Install [devbox](https://www.jetify.com/devbox), then run commands through it:

```sh
devbox run check
```

`check` is the quality gate that CI runs. It runs gofmt, `go vet`, golangci-lint,
`go test -race ./...`, govulncheck, the fixture privacy scan, the README option table check,
`goreleaser check` and kubeconform on the Kubernetes manifests. A change is ready when it exits 0.

## Tests

Tests use an in-process fake gateway (`internal/fakegw`) and never contact a real one. Do not
point a test at real hardware.

## No real network data

This is a public repository. Fixtures, tests, documentation and examples must use invented
values only:

- IP addresses from `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` or `10.0.0.0/8`;
- MAC addresses starting `02:00:00`;
- host names such as `example-laptop`, domains under `example.com` or `example.net`;
- no real passwords, tokens or keys, not even as examples: use obvious placeholders.

`scripts/check-fixtures.sh` enforces the address rules and runs as part of `devbox run check`.
Never paste output from your own gateway into an issue, pull request or fixture.

## The option table

The option table in `README.md` is generated from `internal/config`. After changing an option,
run `scripts/gen-readme-table.sh`; `scripts/gen-readme-table.sh --check` (part of the gate) fails
when the README is stale.

## Commits and pull requests

Releases are managed by Release Please, which reads commit messages on `main`. Commit messages
must be [conventional commits](https://www.conventionalcommits.org/) (`feat: ...`, `fix: ...`,
`docs: ...`, `chore: ...`; `!` or a `BREAKING CHANGE:` footer for a breaking change).

Pull requests are squash-merged, so the pull request title becomes the commit message on `main`:
give it a conventional title. CI checks the title. `CHANGELOG.md` is written by Release Please;
do not edit it by hand.

## Releases

Release Please keeps a release pull request open on `main`; merging it creates the tag and the
release, and the same workflow then builds and signs the artifacts. The `publish` job runs the full
check again on the tag before it builds anything.

GitHub does not always start workflows for a pull request that another workflow opened with its
own token. If the release pull request shows no checks, that is why: the commits it contains were
already checked on `main`. For the same reason, do not make the `ci` jobs required status checks
on `main` unless you have seen them run on a release pull request; otherwise it could wait for
them forever (or need an administrator to merge it).

## Dependencies

The program uses the Go standard library and `prometheus/client_golang`. A new dependency needs
a reason in the pull request.
