#!/usr/bin/env node

// ============================================================
// generate_input.ts
// ZeroIntent Circuits — witness input generator
//
// Converts a ProofPayload JSON (from the Android app via the bridge
// server) into the witness_input.json format that Scarb/Stwo expects
// for circuit execution.
//
// The circuit's #[executable] main() expects an AttestationWitness
// deserialized from this JSON:
//
//   {
//     "touch": {
//       "x": <u32>,
//       "y": <u32>,
//       "timestamp": <u64>,
//       "notification_id": "<felt252_decimal>"
//     },
//     "bounds": {
//       "left": <u32>,
//       "right": <u32>,
//       "top": <u32>,
//       "bottom": <u32>
//     },
//     "device_key_hash": "<felt252_decimal>",
//     "nonce": "<felt252_decimal>"
//   }
//
// Usage:
//   npx ts-node generate_input.ts <proof_payload.json> [output_path]
//   npx ts-node generate_input.ts payload.json witness_input.json
//
// Or from the bridge server via require():
//   const { generateWitnessInput } = require('./generate_input');
//   const witnessJson = generateWitnessInput(proofPayload);
// ============================================================

import * as fs from "fs";
import * as path from "path";
import * as crypto from "crypto";

// ─────────────────────────────────────────────────────────────
// Type definitions (mirrors Android/server ProofPayload)
// ─────────────────────────────────────────────────────────────

interface CommitmentInput {
  notification_id: string;
  timestamp_ms: string;
  bounds_hash: string;
  device_key_hash: string;
}

interface ProofPayload {
  notification_id_hash: string;
  commitment_input: CommitmentInput;
  signature: string;
  public_key: string;
  // Extra fields from Android (optional — used when full payload is available)
  touch_x?: number;
  touch_y?: number;
  bounds_left?: number;
  bounds_top?: number;
  bounds_right?: number;
  bounds_bottom?: number;
  nonce?: string;
}

/** Cairo AttestationWitness shape for witness_input.json */
interface WitnessInput {
  touch: {
    x: number;        // u32
    y: number;        // u32
    timestamp: string; // u64 as decimal string
    notification_id: string; // felt252 as decimal string
  };
  bounds: {
    left: number;     // u32
    right: number;    // u32
    top: number;      // u32
    bottom: number;   // u32
  };
  device_key_hash: string; // felt252 as decimal string
  nonce: string;           // felt252 as decimal string
}

// ─────────────────────────────────────────────────────────────
// Converters
// ─────────────────────────────────────────────────────────────

/**
 * Convert a hex string (with or without 0x prefix) to a decimal
 * string representing a felt252 value.
 *
 * felt252 is a 251-bit field element. We mask to 251 bits to
 * prevent overflow in the StarkField.
 *
 * @param hex  hex string, e.g. "0x1a2b3c" or "1a2b3c"
 * @returns    decimal string, e.g. "1715004"
 */
export function hexToFelt252(hex: string): string {
  const cleaned = hex.startsWith("0x") || hex.startsWith("0X")
    ? hex.slice(2)
    : hex;
  if (cleaned.length === 0) return "0";

  let value = BigInt("0x" + cleaned);

  // Mask to 251 bits (StarkField prime p ≈ 2^251 + 17·2^192 + 1)
  const FELT_MASK = (1n << 251n) - 1n;
  value = value & FELT_MASK;

  return value.toString(10);
}

/**
 * Convert an arbitrary string to a felt252 decimal by SHA-256 hashing
 * it and taking the first 31 bytes (248 bits < 251-bit field).
 *
 * Used for notification IDs that are not already hex-encoded.
 *
 * @param str  arbitrary UTF-8 string
 * @returns    decimal felt252 string
 */
export function stringToFelt252(str: string): string {
  const hash = crypto.createHash("sha256").update(str, "utf-8").digest();
  // Take first 31 bytes → 248 bits < 251 bits
  const truncated = hash.subarray(0, 31);
  const value = BigInt("0x" + truncated.toString("hex"));
  return value.toString(10);
}

/**
 * Convert a u32 number to its decimal string.
 * Validates the value is in [0, 2^32 - 1].
 *
 * @param n  unsigned 32-bit integer
 * @returns  decimal string, e.g. "12345"
 */
export function uint32ToDecimal(n: number): number {
  if (!Number.isInteger(n) || n < 0 || n > 0xFFFF_FFFF) {
    throw new Error(`Invalid u32 value: ${n}`);
  }
  return n;
}

/**
 * Derive a deterministic nonce from the witness data.
 *
 * nonce = SHA-256(timestamp_ms || bounds_hash || device_key_hash)
 * truncated to 31 bytes → felt252
 *
 * This matches the bridge server's nonce derivation logic.
 * In production, the Android app generates a random nonce and
 * sends it in the payload. This function is the fallback.
 */
function deriveNonce(payload: ProofPayload): string {
  const ci = payload.commitment_input;
  const input = `${ci.timestamp_ms}|${ci.bounds_hash}|${ci.device_key_hash}`;
  return stringToFelt252(input);
}

// ─────────────────────────────────────────────────────────────
// Main generator
// ─────────────────────────────────────────────────────────────

/**
 * Convert a ProofPayload into the witness_input.json that Scarb/Stwo
 * expects for circuit execution.
 *
 * The ProofPayload contains hex strings; the circuit expects decimal
 * felt252 values. This function handles the conversion.
 *
 * For touch coordinates and bounds, the payload may contain the raw
 * values (touch_x, touch_y, bounds_*). If not present, we use
 * default test values (the bridge server should supply these).
 */
export function generateWitnessInput(payload: ProofPayload): WitnessInput {
  const ci = payload.commitment_input;

  // Touch coordinates — from payload or defaults for testing
  const touchX = uint32ToDecimal(payload.touch_x ?? 412);
  const touchY = uint32ToDecimal(payload.touch_y ?? 1087);

  // Timestamp — hex string → u64 decimal
  const timestamp = hexToFelt252(ci.timestamp_ms);

  // Notification ID — already hex, convert to felt252 decimal
  const notificationId = hexToFelt252(ci.notification_id);

  // Bounds — from payload or parse from bounds_hash context
  const boundsLeft = uint32ToDecimal(payload.bounds_left ?? 380);
  const boundsTop = uint32ToDecimal(payload.bounds_top ?? 1060);
  const boundsRight = uint32ToDecimal(payload.bounds_right ?? 520);
  const boundsBottom = uint32ToDecimal(payload.bounds_bottom ?? 1120);

  // Device key hash — hex → felt252 decimal
  const deviceKeyHash = hexToFelt252(ci.device_key_hash);

  // Nonce — from payload or derive deterministically
  const nonce = payload.nonce
    ? hexToFelt252(payload.nonce)
    : deriveNonce(payload);

  return {
    touch: {
      x: touchX,
      y: touchY,
      timestamp: timestamp,
      notification_id: notificationId,
    },
    bounds: {
      left: boundsLeft,
      right: boundsRight,
      top: boundsTop,
      bottom: boundsBottom,
    },
    device_key_hash: deviceKeyHash,
    nonce: nonce,
  };
}

// ─────────────────────────────────────────────────────────────
// CLI entry point
// ─────────────────────────────────────────────────────────────

if (require.main === module) {
  const args = process.argv.slice(2);
  if (args.length < 1) {
    console.error("Usage: npx ts-node generate_input.ts <payload.json> [output.json]");
    process.exit(1);
  }

  const inputPath = path.resolve(args[0]);
  const outputPath = path.resolve(args[1] || "witness_input.json");

  const payloadJson = fs.readFileSync(inputPath, "utf-8");
  const payload: ProofPayload = JSON.parse(payloadJson);

  const witness = generateWitnessInput(payload);
  const output = JSON.stringify(witness, null, 2);

  fs.writeFileSync(outputPath, output, "utf-8");
  console.log(`✓ Witness input written to: ${outputPath}`);
  console.log(output);
}
