#!/usr/bin/env bash
# Writes the option table (config.MarkdownTable) between the
# <!-- options:start --> and <!-- options:end --> markers in README.md.
#   scripts/gen-readme-table.sh           rewrite README.md
#   scripts/gen-readme-table.sh --check   exit 1 if README.md is stale
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

readme=README.md
mode="${1:-write}"
case "$mode" in
  write | --check) ;;
  *) echo "usage: $0 [--check]" >&2; exit 2 ;;
esac

if [[ "$(grep -c '^<!-- options:start -->$' "$readme")" != 1 || "$(grep -c '^<!-- options:end -->$' "$readme")" != 1 ]]; then
  echo "$readme needs exactly one <!-- options:start --> line and one <!-- options:end --> line" >&2
  exit 1
fi

tmp="$(mktemp)"
table="$(mktemp)"
trap 'rm -f "$tmp" "$table"' EXIT
go run ./scripts/readme-table >"$table"
awk -v tablefile="$table" '
  /^<!-- options:start -->$/ { print; while ((getline line < tablefile) > 0) print line; skip = 1; next }
  /^<!-- options:end -->$/ { skip = 0 }
  !skip { print }
' "$readme" >"$tmp"

if [[ "$mode" == "--check" ]]; then
  if ! cmp -s "$readme" "$tmp"; then
    echo "$readme option table is stale: run scripts/gen-readme-table.sh" >&2
    exit 1
  fi
  exit 0
fi
cat "$tmp" >"$readme"
