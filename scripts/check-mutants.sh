#!/usr/bin/env bash
#
# Run mutation testing over the deterministic core and fail if any mutant survives that
# is not a documented equivalent one.
#
# The point of the known-survivor list is that "some mutants survive" stops being a
# judgement call. Either every survivor is on the list with a reason, or this fails and
# someone has to write a test or add a reason — deliberately, in a diff.
#
#   just mutants-check
#
set -euo pipefail

cd "$(dirname "$0")/.."

KNOWN=mutants-known-survivors.txt
REPORT=mutants.out/missed.txt

command -v cargo-mutants >/dev/null || {
    echo "need cargo-mutants: cargo install cargo-mutants --version 25.0.1 --locked" >&2
    exit 1
}

jobs="$(( $(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4) / 2 ))"
[ "$jobs" -lt 1 ] && jobs=1

# cargo-mutants exits non-zero when mutants survive, which is the normal case here — the
# list below decides whether that is acceptable, so the exit status is not the gate.
cargo mutants -p slim2m-core --jobs "$jobs" || true

[ -f "$REPORT" ] || { echo "no report at $REPORT; did cargo-mutants run?" >&2; exit 1; }

# Strip comments and blanks from the known list; sort both sides so the comparison does
# not depend on the order cargo-mutants happened to finish in.
strip() { grep -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' "$1" | sort -u; }

known=$(mktemp)
actual=$(mktemp)
trap 'rm -f "$known" "$actual"' EXIT
strip "$KNOWN" > "$known"
sort -u "$REPORT" > "$actual"

unknown=$(comm -13 "$known" "$actual")
stale=$(comm -23 "$known" "$actual")

status=0

if [ -n "$unknown" ]; then
    status=1
    cat >&2 <<EOF

Mutants survived that are not documented as equivalent:

$unknown

Each one is a change to the code that no test noticed. Either write the test, or — if the
mutant is genuinely equivalent, meaning no possible test could tell the difference — add
it to $KNOWN with the reason why.
EOF
fi

if [ -n "$stale" ]; then
    status=1
    cat >&2 <<EOF

Entries in $KNOWN no longer survive:

$stale

Something now catches them. Remove the entries — a stale exemption is worse than none,
because it will silently excuse a real hole if the line numbers drift onto other code.
EOF
fi

if [ "$status" -eq 0 ]; then
    caught=$(grep -c . mutants.out/caught.txt 2>/dev/null || echo 0)
    known_count=$(grep -c . "$known" || echo 0)
    echo "✓ $caught mutants caught; $known_count survive and are documented as equivalent"
fi

exit "$status"
