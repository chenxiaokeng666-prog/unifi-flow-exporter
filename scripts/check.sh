#!/usr/bin/env bash
# Quality gate. Run through `devbox run check`.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

echo "== gofmt"
unformatted="$(find . \( -path ./.git -o -path ./.devbox -o -path ./.superpowers -o -path ./dist \) -prune -o -name '*.go' -type f -print0 | xargs -0 gofmt -l)"
if [[ -n "$unformatted" ]]; then
  echo "gofmt needed:" >&2
  echo "$unformatted" >&2
  exit 1
fi
echo "== go vet"
go vet ./...
echo "== golangci-lint"
golangci-lint run
echo "== go test"
go test -race ./...
echo "== govulncheck"
govulncheck ./...
echo "== fixture privacy scan"
scripts/check-fixtures.sh
scripts/check-fixtures_test.sh
echo "== README option table"
scripts/gen-readme-table.sh --check
echo "== goreleaser check"
goreleaser check
echo "== kubernetes manifests"
kubeconform -strict -summary deploy/kubernetes
echo "all checks passed"
