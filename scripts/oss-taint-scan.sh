#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# A scan that could not run is not a clean one.
not_scanned() {
  echo "oss-taint-scan: not scanned: $1" >&2
  exit 2
}

for forbidden in \
  docs/research \
  src/auditex/research.py \
  tests/test_research.py; do
  if [ -e "$forbidden" ]; then
    echo "forbidden path present: $forbidden" >&2
    exit 1
  fi
done

for derived in \
  .venv \
  .secrets \
  outputs \
  .pytest_cache \
  src/auditex.egg-info; do
  tracked="$(git ls-files -- "$derived")" || not_scanned "git ls-files failed"
  if [ -n "$tracked" ]; then
    echo "derived path is tracked: $derived" >&2
    exit 1
  fi
done

PATTERN='(^|[^[:alnum:]_])steal([^[:alnum:]_]|$)|Competitor harvest|auditex research competitors|docs/research|src/auditex/research|ThomasKur/M365Documentation|System-Admins/m365assessment|ThomasKur__M365Documentation|System-Admins__m365assessment'
FILES="$(mktemp)"
TMP="$(mktemp)"
trap 'rm -f "$FILES" "$TMP"' EXIT

git ls-files -z -- \
  ':!:docs/provenance/**' \
  ':!:tenant-bootstrap/vendor/microsoft-skills/**' \
  ':!:scripts/oss-taint-scan.sh' \
  ':!:**/third-party-notices.md' \
  ':!:*.pyc' > "$FILES" || not_scanned "git ls-files failed"
[ -s "$FILES" ] || not_scanned "git lists no files"
# grep exits 1 for "no match", which is the wanted answer here, and 2 for a file it could not read.
xargs -0 sh -c 'grep -nIE -e "$0" -- "$@" || [ $? -eq 1 ]' "$PATTERN" < "$FILES" > "$TMP" || not_scanned "the search failed"

if [ -s "$TMP" ]; then
  echo "taint markers found outside private provenance/taint records:" >&2
  cat "$TMP" >&2
  exit 1
fi

echo "oss-taint-scan: clean"
