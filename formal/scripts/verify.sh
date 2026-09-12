#!/usr/bin/env sh
set -eu

artifact_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$artifact_root"

if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -c SOURCE_SHA256SUMS
elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 -c SOURCE_SHA256SUMS
else
    echo "Neither sha256sum nor shasum is available" >&2
    exit 1
fi
echo "integrity=pass"

lake build
lake env lean Audit.lean

theorem_count=$(grep -R -h -E '^theorem[[:space:]]+' SylphTRFormal/*.lean | wc -l | tr -d ' ')
audit_count=$(grep -E -c '^#print axioms[[:space:]]+' Audit.lean | tr -d ' ')

if grep -R -n -E '(^|[[:space:]])(sorry|admit)([[:space:]]|$)|^[[:space:]]*axiom[[:space:]]+' SylphTRFormal/*.lean; then
    placeholder_count=1
else
    placeholder_count=0
fi

echo "theorems=$theorem_count"
echo "audited=$audit_count"
echo "placeholders=$placeholder_count"

test "$theorem_count" -eq 151
test "$audit_count" -eq "$theorem_count"
test "$placeholder_count" -eq 0

echo "RESULT=PASS"
