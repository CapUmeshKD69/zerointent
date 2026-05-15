#!/usr/bin/env bash
# ============================================================
# deploy.sh — ZeroIntent Attestation Registry deployment script
#
# Automates: scarb build → sncast declare → sncast deploy
#
# Usage:
#   chmod +x scripts/deploy.sh
#   ./scripts/deploy.sh
#
# Prerequisites:
#   • scarb, snforge, sncast installed
#   • Starknet account created and funded with Sepolia ETH
#   • STARKNET_ACCOUNT and STARKNET_KEYSTORE env vars set
# ============================================================

set -euo pipefail

# ── Configuration ─────────────────────────────────────────────
# Change these to match your setup:

ACCOUNT_NAME="zerointent_deployer"
RPC_URL="https://starknet-sepolia.public.blastapi.io/rpc/v0_7"
NETWORK="sepolia"

# Owner address for the constructor (your deployer account)
# Replace with your actual account address:
OWNER_ADDRESS="0x_YOUR_ACCOUNT_ADDRESS"

# ── Colors ────────────────────────────────────────────────────
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m' # No Color

echo -e "${GREEN}═══════════════════════════════════════════════${NC}"
echo -e "${GREEN}  ZeroIntent Registry — Starknet Sepolia Deploy${NC}"
echo -e "${GREEN}═══════════════════════════════════════════════${NC}"

# ── Step 1: Build ─────────────────────────────────────────────
echo -e "\n${YELLOW}[1/3] Building contract...${NC}"
cd "$(dirname "$0")/.."
scarb build

echo -e "${GREEN}  ✓ Build successful${NC}"
echo "  Sierra: target/dev/zerointent_registry_AttestationRegistry.contract_class.json"

# ── Step 2: Declare ───────────────────────────────────────────
echo -e "\n${YELLOW}[2/3] Declaring contract class on ${NETWORK}...${NC}"

DECLARE_OUTPUT=$(sncast \
    --account "$ACCOUNT_NAME" \
    --url "$RPC_URL" \
    declare \
    --contract-name AttestationRegistry \
    2>&1)

echo "$DECLARE_OUTPUT"

# Extract class hash from output
CLASS_HASH=$(echo "$DECLARE_OUTPUT" | grep -oP 'class_hash: \K0x[0-9a-fA-F]+')

if [ -z "$CLASS_HASH" ]; then
    echo -e "${RED}  ✗ Failed to extract class_hash from declare output${NC}"
    echo "  If already declared, find your class_hash from the error message and set it below:"
    echo '  CLASS_HASH="0x..."'
    exit 1
fi

echo -e "${GREEN}  ✓ Declared: ${CLASS_HASH}${NC}"

# ── Step 3: Deploy ────────────────────────────────────────────
echo -e "\n${YELLOW}[3/3] Deploying contract on ${NETWORK}...${NC}"
echo "  Owner: ${OWNER_ADDRESS}"

DEPLOY_OUTPUT=$(sncast \
    --account "$ACCOUNT_NAME" \
    --url "$RPC_URL" \
    deploy \
    --class-hash "$CLASS_HASH" \
    --constructor-calldata "$OWNER_ADDRESS" \
    2>&1)

echo "$DEPLOY_OUTPUT"

# Extract contract address
CONTRACT_ADDRESS=$(echo "$DEPLOY_OUTPUT" | grep -oP 'contract_address: \K0x[0-9a-fA-F]+')

if [ -z "$CONTRACT_ADDRESS" ]; then
    echo -e "${RED}  ✗ Failed to extract contract_address from deploy output${NC}"
    exit 1
fi

echo -e "${GREEN}  ✓ Deployed: ${CONTRACT_ADDRESS}${NC}"

# ── Step 4: Verify ────────────────────────────────────────────
echo -e "\n${YELLOW}[Verify] Calling get_total_attestations...${NC}"

CALL_OUTPUT=$(sncast \
    --url "$RPC_URL" \
    call \
    --contract-address "$CONTRACT_ADDRESS" \
    --function get_total_attestations \
    2>&1)

echo "$CALL_OUTPUT"
echo -e "${GREEN}  ✓ Contract is live and responding${NC}"

# ── Step 5: Save deployment record ───────────────────────────
echo -e "\n${YELLOW}[Save] Writing deployments.json...${NC}"

cat > deployments.json << EOF
{
  "sepolia": {
    "class_hash": "${CLASS_HASH}",
    "contract_address": "${CONTRACT_ADDRESS}",
    "deployer_address": "${OWNER_ADDRESS}",
    "deployed_at_block": 0,
    "deployed_at": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
    "network": "sepolia",
    "rpc_url": "${RPC_URL}"
  }
}
EOF

echo -e "${GREEN}  ✓ Saved to deployments.json${NC}"

# ── Done ──────────────────────────────────────────────────────
echo -e "\n${GREEN}═══════════════════════════════════════════════${NC}"
echo -e "${GREEN}  Deployment complete!${NC}"
echo -e "${GREEN}═══════════════════════════════════════════════${NC}"
echo ""
echo "  Class Hash:       ${CLASS_HASH}"
echo "  Contract Address: ${CONTRACT_ADDRESS}"
echo "  Network:          ${NETWORK}"
echo "  RPC:              ${RPC_URL}"
echo ""
echo "  Explorer: https://sepolia.starkscan.co/contract/${CONTRACT_ADDRESS}"
echo ""
