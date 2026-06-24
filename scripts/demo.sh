#!/usr/bin/env bash
# veritrace tamper demo — seal, verify, tamper, watch it fail.
# Run from the repo root: bash scripts/demo.sh
set -euo pipefail

BIN="${VERITRACE_BIN:-cargo run --quiet --}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

cp examples/records.json "$WORK/records.json"

echo "# 1. generate a signing key"
$BIN keygen --priv-out "$WORK/signer.key" --pub-out "$WORK/signer.pub"

echo; echo "# 2. seal the attribution records (signed)"
$BIN seal --records "$WORK/records.json" --sign "$WORK/signer.key" --out "$WORK/records.seal.json"

echo; echo "# 3. verify against the pinned public key — passes"
$BIN verify --records "$WORK/records.json" --seal "$WORK/records.seal.json" --pubkey "$WORK/signer.pub"

echo; echo "# 4. forge attribution: rewrite a model field"
sed -i 's/claude-opus-4-8/gpt-4o/' "$WORK/records.json"

echo; echo "# 5. verify again — provenance fails (exit 1)"
if $BIN verify --records "$WORK/records.json" --seal "$WORK/records.seal.json" --pubkey "$WORK/signer.pub"; then
  echo "UNEXPECTED: verification passed on tampered records" >&2
  exit 1
else
  echo; echo "tamper detected — exactly the gate veritrace enforces in CI."
fi
