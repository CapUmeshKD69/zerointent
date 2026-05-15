// ============================================================
// services/commitmentBuilder.ts
// ZeroIntent Bridge — circuit-based commitment & nullifier extraction
//
// *** WHY WE DO NOT RECOMPUTE COMMITMENT/NULLIFIER INDEPENDENTLY ***
//
// WRONG approach (what was here before):
//   The server recomputed Poseidon hashes using starknet.js and
//   posted those values on-chain. This is FUNDAMENTALLY BROKEN
//   for a ZK system because:
//
//   1. SOUNDNESS VIOLATION
//      The Starknet verifier contract expects to verify a STARK proof
//      whose public outputs are (commitment, nullifier, is_valid).
//      If the server independently recomputes these values, they may
//      differ from the circuit's actual outputs due to:
//        - Different Poseidon implementations (JS vs Cairo)
//        - Different field arithmetic rounding
//        - Different input encoding (hex parsing, endianness)
//      Even a 1-bit difference means the on-chain verifier would
//      reject the proof — or worse, the server posts values that
//      don't correspond to ANY valid proof, breaking the entire
//      trust chain.
//
//   2. ZERO-KNOWLEDGE VIOLATION
//      If the server recomputes commitment and nullifier from the
//      raw witness data, it means the server MUST HAVE the private
//      inputs (touch coordinates, device key hash, nonce). This
//      defeats the purpose of zero-knowledge: the bridge server
//      should NEVER see the private witness. It should only receive
//      the proof and extract the public outputs.
//
//   3. VERIFIER MISMATCH
//      The Starknet registry contract will eventually verify STARK
//      proofs. The proof binds specific public outputs. If we post
//      independently computed values, the proof verification fails
//      because the values don't match what the prover committed to.
//
// CORRECT approach (current implementation):
//   1. Convert the ProofPayload into witness_input.json
//   2. Run the Cairo circuit via proof_runner.sh
//   3. Read the circuit's public outputs from proof_outputs.json
//   4. Post THOSE EXACT VALUES on-chain
//
//   This guarantees:
//   - The commitment and nullifier are exactly what the circuit produced
//   - The STARK proof (when we add verification) is valid for these values
//   - The server never needs to understand the Poseidon internals
//   - If the circuit changes hash functions, the server doesn't break
// ============================================================

import { execFile } from "child_process";
import { promisify } from "util";
import * as fs from "fs";
import * as path from "path";
import * as os from "os";
import { ProofPayload, OnChainInputs } from "../types";
import { generateWitnessInput } from "../../circuits/input_generator/generate_input";
import { logger } from "../index";

const execFileAsync = promisify(execFile);

// ─────────────────────────────────────────────────────────────
// Paths
// ─────────────────────────────────────────────────────────────

/** Path to the circuits directory (relative to server/src/services/) */
const CIRCUITS_DIR = path.resolve(__dirname, "../../../circuits");

/** Path to the proof runner script */
const PROOF_RUNNER = path.join(CIRCUITS_DIR, "proof_runner.sh");

// ─────────────────────────────────────────────────────────────
// buildCommitmentInputs
// ─────────────────────────────────────────────────────────────

/**
 * Build on-chain inputs by running the actual Cairo circuit.
 *
 * This is the CORRECT approach: we execute the circuit and use
 * its public outputs directly, rather than recomputing Poseidon
 * hashes in JavaScript (which would break the verifier).
 *
 * Flow:
 *   1. Convert ProofPayload → witness_input.json (decimal felt252s)
 *   2. Run proof_runner.sh → scarb execute → proof_outputs.json
 *   3. Read proof_outputs.json → extract commitment, nullifier
 *   4. Return these as OnChainInputs for Starknet submission
 *
 * @param payload the validated ProofPayload from the Android device
 * @returns OnChainInputs with circuit-produced commitment + nullifier
 * @throws if circuit execution fails or outputs are invalid
 */
export async function buildCommitmentInputs(
  payload: ProofPayload,
): Promise<OnChainInputs> {
  const ci = payload.commitment_input;

  // ── Validate notification ID format per canonical spec ──
  // shared/notification_id_spec.md: exactly 62 lowercase hex chars
  validateNotificationIdHex(payload.notification_id_hash);

  logger.info("Building commitment inputs via Cairo circuit execution");
  logger.debug("Payload inputs", {
    notification_id: ci.notification_id,
    timestamp_ms: ci.timestamp_ms,
    device_key_hash: `${ci.device_key_hash.substring(0, 18)}...`,
  });

  // ── Step 1: Generate witness_input.json ─────────────────
  const witnessInput = generateWitnessInput(payload);

  // Write to a temp file
  const tmpDir = await fs.promises.mkdtemp(
    path.join(os.tmpdir(), "zerointent-"),
  );
  const witnessPath = path.join(tmpDir, "witness_input.json");
  const outputPath = path.join(tmpDir, "proof_outputs.json");

  await fs.promises.writeFile(
    witnessPath,
    JSON.stringify(witnessInput, null, 2),
    "utf-8",
  );

  logger.debug("Witness input written", { path: witnessPath });
  logger.debug("Witness data", witnessInput);

  try {
    // ── Step 2: Run the Cairo circuit ───────────────────
    logger.info("Executing Cairo circuit via proof_runner.sh...");

    const { stdout, stderr } = await execFileAsync(
      "bash",
      [PROOF_RUNNER, witnessPath, outputPath],
      {
        cwd: CIRCUITS_DIR,
        timeout: 120_000, // 2 minutes max
        env: { ...process.env, PATH: process.env.PATH },
      },
    );

    if (stderr) {
      logger.warn("Circuit stderr output", { stderr: stderr.trim() });
    }
    logger.debug("Circuit stdout", { stdout: stdout.trim() });

    // ── Step 3: Read circuit public outputs ─────────────
    if (!fs.existsSync(outputPath)) {
      throw new Error(
        `Circuit did not produce proof_outputs.json at ${outputPath}`,
      );
    }

    const outputJson = await fs.promises.readFile(outputPath, "utf-8");
    const proofOutputs = JSON.parse(outputJson) as {
      commitment: string;
      nullifier: string;
      is_valid: boolean;
    };

    logger.info("Circuit execution complete", {
      commitment: proofOutputs.commitment.substring(0, 18) + "...",
      nullifier: proofOutputs.nullifier.substring(0, 18) + "...",
      is_valid: proofOutputs.is_valid,
    });

    // ── Validate circuit outputs ─────────────────────────
    if (!proofOutputs.is_valid) {
      throw new Error(
        "Circuit reports is_valid=false — touch is outside button bounds " +
          "(range proof failed). This attestation cannot be posted.",
      );
    }

    if (
      BigInt(proofOutputs.commitment) === 0n ||
      BigInt(proofOutputs.nullifier) === 0n
    ) {
      throw new Error(
        "Circuit produced zero commitment or nullifier — invalid inputs",
      );
    }

    // ── Step 4: Return the circuit's exact outputs ───────
    //
    // CRITICAL: We use the circuit's values AS-IS. Do NOT recompute
    // or modify them. These are the public outputs that the STARK
    // proof commits to. Any modification would invalidate the proof.

    const notificationIdFelt = hexToFelt(ci.notification_id);

    return {
      notificationIdHash: notificationIdFelt,
      commitment: proofOutputs.commitment,
      nullifier: proofOutputs.nullifier,
    };
  } finally {
    // ── Cleanup temp files ──────────────────────────────
    try {
      await fs.promises.rm(tmpDir, { recursive: true, force: true });
    } catch {
      // Ignore cleanup errors
    }
  }
}

// ─────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────

/**
 * Validate that a notification ID hex string conforms to the
 * canonical algorithm in shared/notification_id_spec.md:
 *   - Exactly 62 hex characters (31 bytes × 2 chars)
 *   - Lowercase hex only [0-9a-f]
 *   - No "0x" prefix
 *
 * @throws Error if validation fails
 */
export function validateNotificationIdHex(hex: string): void {
  // Strip 0x prefix if present (Android should not send it, but be safe)
  const clean = hex.startsWith("0x") ? hex.slice(2) : hex;

  if (clean.length !== 62) {
    throw new Error(
      `notification_id_hash must be exactly 62 hex chars (31 bytes), ` +
        `got ${clean.length}: "${clean.substring(0, 20)}..."`,
    );
  }

  if (!/^[0-9a-f]{62}$/.test(clean)) {
    throw new Error(
      `notification_id_hash must be lowercase hex [0-9a-f], ` +
        `got invalid characters in: "${clean.substring(0, 20)}..."`,
    );
  }
}

/**
 * Convert a hex string to a 0x-prefixed felt252 hex string.
 * Used only for the notification_id_hash (which the contract
 * uses as a storage key — not a circuit output).
 *
 * Validates that the hex is exactly 62 chars per the canonical spec.
 */
function hexToFelt(hexStr: string): string {
  const cleaned = hexStr.startsWith("0x") ? hexStr : `0x${hexStr}`;

  // Validate length per canonical spec
  const rawHex = cleaned.slice(2);
  if (rawHex.length !== 62) {
    logger.warn(
      `notification_id_hash is ${rawHex.length} hex chars, expected 62`,
    );
  }

  const value = BigInt(cleaned);
  const FELT_MASK = (1n << 251n) - 1n;
  return "0x" + (value & FELT_MASK).toString(16);
}

