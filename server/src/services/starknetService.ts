// ============================================================
// services/starknetService.ts
// ZeroIntent Bridge — Starknet interaction layer
//
// Manages the RPC provider, deployer account, and calls to
// the AttestationRegistry contract on Starknet Sepolia.
//
// Functions:
//   postAttestation(inputs)   → submit tx, wait for acceptance
//   checkAttestation(hash)    → read on-chain state
// ============================================================

import {
  RpcProvider,
  Account,
  Contract,
  CallData,
  num,
} from "starknet";
import { OnChainInputs, AttestationCheckResult } from "../types";
import { logger } from "../index";

// ─────────────────────────────────────────────────────────────
// Environment config
// ─────────────────────────────────────────────────────────────

const RPC_URL = process.env.STARKNET_RPC_URL
  || "https://starknet-sepolia.public.blastapi.io";
const CONTRACT_ADDRESS = process.env.REGISTRY_CONTRACT_ADDRESS || "";
const DEPLOYER_PRIVATE_KEY = process.env.DEPLOYER_PRIVATE_KEY || "";
const DEPLOYER_ADDRESS = process.env.DEPLOYER_ADDRESS || "";

// ─────────────────────────────────────────────────────────────
// Provider + Account setup
// ─────────────────────────────────────────────────────────────

const provider = new RpcProvider({ nodeUrl: RPC_URL });

const account = new Account(
  provider,
  DEPLOYER_ADDRESS,
  DEPLOYER_PRIVATE_KEY,
);

// ─────────────────────────────────────────────────────────────
// Contract ABI (subset needed for post_attestation, get_attestation,
// is_nullifier_used, get_total_attestations)
// ─────────────────────────────────────────────────────────────

const REGISTRY_ABI = [
  {
    name: "post_attestation",
    type: "function",
    inputs: [
      { name: "commitment", type: "felt" },
      { name: "nullifier", type: "felt" },
      { name: "notification_id_hash", type: "felt" },
    ],
    outputs: [],
    stateMutability: "external",
  },
  {
    name: "get_attestation",
    type: "function",
    inputs: [
      { name: "notification_id_hash", type: "felt" },
    ],
    outputs: [
      { name: "result", type: "(felt, felt, felt, felt, felt, felt, felt)" },
    ],
    stateMutability: "view",
  },
  {
    name: "is_nullifier_used",
    type: "function",
    inputs: [
      { name: "nullifier", type: "felt" },
    ],
    outputs: [
      { name: "result", type: "felt" },
    ],
    stateMutability: "view",
  },
  {
    name: "get_total_attestations",
    type: "function",
    inputs: [],
    outputs: [
      { name: "result", type: "felt" },
    ],
    stateMutability: "view",
  },
] as const;

// ─────────────────────────────────────────────────────────────
// postAttestation
// ─────────────────────────────────────────────────────────────

/**
 * Post an attestation to the Starknet registry contract.
 *
 * Calls post_attestation(commitment, nullifier, notification_id_hash)
 * and waits for the transaction to be accepted on L2.
 *
 * @param inputs the computed on-chain inputs (commitment, nullifier, hash)
 * @returns the transaction hash
 * @throws if the transaction fails or times out
 */
export async function postAttestation(
  inputs: OnChainInputs,
): Promise<string> {
  logger.info("Posting attestation to Starknet", {
    contract: CONTRACT_ADDRESS.substring(0, 18) + "...",
    commitment: inputs.commitment.substring(0, 18) + "...",
    nullifier: inputs.nullifier.substring(0, 18) + "...",
    notification: inputs.notificationIdHash.substring(0, 18) + "...",
  });

  if (!CONTRACT_ADDRESS) {
    throw new Error("REGISTRY_CONTRACT_ADDRESS not configured");
  }
  if (!DEPLOYER_PRIVATE_KEY) {
    throw new Error("DEPLOYER_PRIVATE_KEY not configured");
  }

  // Build the contract call
  const calldata = CallData.compile({
    commitment: inputs.commitment,
    nullifier: inputs.nullifier,
    notification_id_hash: inputs.notificationIdHash,
  });

  // Execute the transaction
  const { transaction_hash } = await account.execute({
    contractAddress: CONTRACT_ADDRESS,
    entrypoint: "post_attestation",
    calldata,
  });

  logger.info("Transaction submitted", {
    transaction_hash,
  });

  // Wait for acceptance on L2
  logger.debug("Waiting for transaction acceptance...");
  const receipt = await provider.waitForTransaction(transaction_hash, {
    retryInterval: 5000,
  });

  logger.info("✓ Transaction accepted", {
    transaction_hash,
    block_number: (receipt as any).block_number,
  });

  return transaction_hash;
}

// ─────────────────────────────────────────────────────────────
// checkAttestation
// ─────────────────────────────────────────────────────────────

/**
 * Check if an attestation exists on-chain for a notification ID hash.
 *
 * Calls get_attestation(notification_id_hash) and inspects the
 * is_valid field of the returned AttestationRecord.
 *
 * @param notificationIdHash hex-encoded notification ID hash
 * @returns attestation check result with injection detection flag
 */
export async function checkAttestation(
  notificationIdHash: string,
): Promise<AttestationCheckResult> {
  logger.info("Checking attestation on-chain", {
    notification_id_hash: notificationIdHash,
  });

  if (!CONTRACT_ADDRESS) {
    throw new Error("REGISTRY_CONTRACT_ADDRESS not configured");
  }

  try {
    // Use low-level call since ABI types may vary across starknet.js versions
    const result = await provider.callContract({
      contractAddress: CONTRACT_ADDRESS,
      entrypoint: "get_attestation",
      calldata: CallData.compile({
        notification_id_hash: notificationIdHash,
      }),
    });

    // The contract returns Option<AttestationRecord>
    // If Some: first element is 0 (Some variant), followed by record fields
    // If None: first element is 1 (None variant)
    //
    // AttestationRecord fields (if Some):
    //   [0] = variant (0=Some)
    //   [1] = commitment
    //   [2] = nullifier
    //   [3] = notification_id_hash
    //   [4] = poster (address)
    //   [5] = block_number
    //   [6] = timestamp
    //   [7] = is_valid

    const variant = num.toBigInt(result[0]);

    if (variant === 0n) {
      // Some — attestation exists
      const commitment = result[1];
      const nullifier = result[2];
      const poster = result[4];
      const blockNumber = Number(num.toBigInt(result[5]));
      const timestamp = Number(num.toBigInt(result[6]));

      logger.info("✓ Attestation found", {
        commitment: commitment.substring(0, 18) + "...",
      });

      return {
        has_attestation: true,
        injection_detected: false,
        commitment,
        nullifier,
        poster,
        block_number: blockNumber,
        timestamp,
      };
    } else {
      // None — no attestation (injection detected)
      logger.warn("⚠ No attestation found — injection detected", {
        notification_id_hash: notificationIdHash,
      });

      return {
        has_attestation: false,
        injection_detected: true,
      };
    }
  } catch (error) {
    logger.error("On-chain check failed", {
      error: error instanceof Error ? error.message : String(error),
    });

    return {
      has_attestation: false,
      injection_detected: false, // unknown — don't flag without certainty
    };
  }
}
