#!/bin/bash
# Proves and verifies the minikey relation with Stwo-Cairo.
#
# Needs Scarb 2.14.0 on PATH, plus cairo-prove and the garaga Python package, both built by
# scripts/setup-stwo.sh. Override their locations with CAIRO_PROVE and PYTHON.
set -euo pipefail
cd "$(dirname "$0")"
ROOT="$(cd .. && pwd)"
PROVE="${CAIRO_PROVE:-$ROOT/third_party/stwo-cairo/cairo-prove/target/release/cairo-prove}"
PYTHON="${PYTHON:-$ROOT/third_party/venv/bin/python}"

read -r MINIKEY H160 _ < <(cd "$ROOT" && cargo run -q --release -p minikey-relation --example statement)
MSG="$(printf '42%.0s' {1..32})"
"$PYTHON" gen_args.py "$MINIKEY" "$MSG" args.json

scarb build

# The program's first output is h160 as one field element; it must match the reference.
OUTPUT="$(scarb execute --arguments-file args.json --print-program-output)"
GOT="$(echo "$OUTPUT" | grep -A1 "Program output" | tail -1)"
WANT="$(python3 -c "print(int('$H160', 16))")"
if [ "$GOT" != "$WANT" ]; then
  echo "FAILED: program output $GOT, expected h160 $WANT" >&2
  exit 1
fi
echo "program output matches h160 $H160"

echo "== prove"
/usr/bin/time -l "$PROVE" prove target/dev/minikey.executable.json proof.json --arguments-file args.json 2>&1 \
  | grep -E "completed| real|maximum resident"
echo "proof size (JSON): $(wc -c < proof.json) bytes"
echo "== verify"
VERIFY="$(/usr/bin/time -l "$PROVE" verify proof.json 2>&1)" || { echo "$VERIFY" | tail -5; echo "FAILED: verification" >&2; exit 1; }
echo "$VERIFY" | grep -E "successful| real|maximum resident"
echo "$VERIFY" | grep -q "Verification successful" || { echo "FAILED: verification" >&2; exit 1; }
rm -f proof.json args.json
