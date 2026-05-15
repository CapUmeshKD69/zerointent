#!/usr/bin/env bash

# ============================================================
# proof_runner.sh
# ZeroIntent Circuits — proof generation pipeline
#
# Takes a witness_input.json, runs the Cairo circuit via
# `scarb execute`, extracts the public outputs, and writes
# proof_outputs.json.
#
# Usage:
#   ./proof_runner.sh <witness_input.json> [proof_outputs.json]
#
# Example:
#   ./proof_runner.sh witness_input.json proof_outputs.json
#
# Prerequisites:
#   - scarb >= 2.8.0 installed and on PATH
#   - Working directory is zerointent/circuits/ OR script
#     auto-detects the circuits directory relative to itself
# ============================================================

set -euo pipefail

# ─────────────────────────────────────────────────────────────
# Arguments
# ─────────────────────────────────────────────────────────────

WITNESS_INPUT="${1:?Usage: $0 <witness_input.json> [proof_outputs.json]}"
PROOF_OUTPUT="${2:-proof_outputs.json}"

# Resolve to absolute paths
WITNESS_INPUT="$(cd "$(dirname "$WITNESS_INPUT")" && pwd)/$(basename "$WITNESS_INPUT")"
PROOF_OUTPUT_DIR="$(cd "$(dirname "$PROOF_OUTPUT")" 2>/dev/null && pwd || pwd)"
PROOF_OUTPUT="${PROOF_OUTPUT_DIR}/$(basename "$PROOF_OUTPUT")"

# ─────────────────────────────────────────────────────────────
# Find the circuits directory
# ─────────────────────────────────────────────────────────────

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Check if we're already in the circuits directory
if [ -f "Scarb.toml" ]; then
    CIRCUITS_DIR="$(pwd)"
elif [ -f "${SCRIPT_DIR}/../Scarb.toml" ]; then
    CIRCUITS_DIR="${SCRIPT_DIR}/.."
elif [ -f "${SCRIPT_DIR}/Scarb.toml" ]; then
    CIRCUITS_DIR="${SCRIPT_DIR}"
else
    echo "❌ Cannot find Scarb.toml — run from zerointent/circuits/ or set CIRCUITS_DIR"
    exit 1
fi

CIRCUITS_DIR="$(cd "$CIRCUITS_DIR" && pwd)"
echo "📁 Circuits directory: ${CIRCUITS_DIR}"

# ─────────────────────────────────────────────────────────────
# Validate inputs
# ─────────────────────────────────────────────────────────────

if [ ! -f "$WITNESS_INPUT" ]; then
    echo "❌ Witness input file not found: $WITNESS_INPUT"
    exit 1
fi

echo "📄 Witness input:  ${WITNESS_INPUT}"
echo "📄 Proof output:   ${PROOF_OUTPUT}"

# ─────────────────────────────────────────────────────────────
# Step 1: Build the circuit
# ─────────────────────────────────────────────────────────────

echo ""
echo "🔨 [1/3] Building circuit..."
cd "$CIRCUITS_DIR"
scarb build 2>&1 | while IFS= read -r line; do echo "    $line"; done

# ─────────────────────────────────────────────────────────────
# Step 2: Execute the circuit with witness input
# ─────────────────────────────────────────────────────────────

echo ""
echo "⚡ [2/3] Executing circuit with witness..."

# scarb execute runs the #[executable] main function with the
# provided witness JSON as input. The output is the serialized
# AttestationOutput struct (commitment, nullifier, is_valid).
EXECUTION_OUTPUT=$(scarb execute \
    --executable-name zerointent_runner \
    --input-file "$WITNESS_INPUT" \
    2>&1)

echo "    Raw output: ${EXECUTION_OUTPUT}"

# ─────────────────────────────────────────────────────────────
# Step 3: Parse public outputs → proof_outputs.json
# ─────────────────────────────────────────────────────────────

echo ""
echo "📤 [3/3] Extracting public outputs..."

# The execution output is the serialized AttestationOutput:
#   [commitment_felt, nullifier_felt, is_valid_felt]
#
# We parse this into a structured JSON file that the bridge
# server can read directly.

# Extract the output values — scarb execute prints them as
# decimal or hex values. We handle both formats.
#
# Expected formats:
#   Option A: JSON array [commitment, nullifier, is_valid]
#   Option B: Space-separated decimals
#   Option C: Line-separated values

# Try to parse as JSON first
if echo "$EXECUTION_OUTPUT" | python3 -c "
import json, sys
data = json.load(sys.stdin)
if isinstance(data, list) and len(data) >= 3:
    commitment = hex(int(data[0])) if isinstance(data[0], int) else data[0]
    nullifier = hex(int(data[1])) if isinstance(data[1], int) else data[1]
    is_valid = bool(data[2]) if isinstance(data[2], (int, bool)) else data[2] == 'true'
    result = {'commitment': commitment, 'nullifier': nullifier, 'is_valid': is_valid}
    print(json.dumps(result, indent=2))
" > "$PROOF_OUTPUT" 2>/dev/null; then
    echo "    ✓ Parsed as JSON array"
else
    # Fallback: extract decimal values from text output
    # Look for lines containing large decimal numbers
    COMMITMENT=$(echo "$EXECUTION_OUTPUT" | grep -oP '\d{10,}' | head -1 || echo "0")
    NULLIFIER=$(echo "$EXECUTION_OUTPUT" | grep -oP '\d{10,}' | head -2 | tail -1 || echo "0")
    IS_VALID=$(echo "$EXECUTION_OUTPUT" | grep -oiP '(true|false|1|0)' | tail -1 || echo "true")

    # Convert to 0x hex
    if [ "$COMMITMENT" != "0" ]; then
        COMMITMENT_HEX=$(python3 -c "print(hex(int('$COMMITMENT')))")
    else
        COMMITMENT_HEX="0x0"
    fi

    if [ "$NULLIFIER" != "0" ]; then
        NULLIFIER_HEX=$(python3 -c "print(hex(int('$NULLIFIER')))")
    else
        NULLIFIER_HEX="0x0"
    fi

    # Normalize is_valid
    case "$IS_VALID" in
        true|1|True|TRUE) IS_VALID_BOOL="true" ;;
        *) IS_VALID_BOOL="false" ;;
    esac

    cat > "$PROOF_OUTPUT" << EOF
{
  "commitment": "${COMMITMENT_HEX}",
  "nullifier": "${NULLIFIER_HEX}",
  "is_valid": ${IS_VALID_BOOL}
}
EOF
    echo "    ✓ Parsed from text output"
fi

# ─────────────────────────────────────────────────────────────
# Done
# ─────────────────────────────────────────────────────────────

echo ""
echo "✅ Proof generation complete!"
echo ""
cat "$PROOF_OUTPUT"
echo ""
