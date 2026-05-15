// ============================================================
// services/signatureVerifier.ts
// ZeroIntent Bridge — hardware signature verification
//
// Reconstructs the exact signData JSON blob that Android's
// AttestationProofBuilder signs, then verifies the ECDSA
// signature against the provided SPKI public key.
//
// CRITICAL: The signData field order MUST match Android's Gson
// serialization order (alphabetical by default in Gson, but our
// Android code uses a data class with explicit field order).
//
// ─── KNOWN LIMITATION (documented in README) ───
// This verifier checks that the signature is valid for the
// provided public key, but does NOT verify that the key is
// truly from a hardware TEE. In production, the bridge would:
//
//   1. Receive the Android Key Attestation certificate chain
//      (a chain of X.509 certs from the key up to Google's root CA)
//   2. Verify the chain against Google's published root certificates
//   3. Parse the attestation extension (OID 1.3.6.1.4.1.11129.2.1.17)
//      to confirm SecurityLevel = TEE or StrongBox
//   4. Check that the key was generated with PURPOSE_SIGN only
//
// For this hackathon prototype, we trust the ECDSA signature itself,
// which still proves:
//   - The payload was signed by whoever holds the private key
//   - The payload wasn't tampered with in transit
//   - The signature is cryptographically bound to the commitment data
//
// What it does NOT prove without chain verification:
//   - That the key is hardware-backed (could be a software key)
//   - That the key was generated on a real Android device
// ============================================================

import crypto from "crypto";
import { ProofPayload, SignData } from "../types";
import { logger } from "../index";

/**
 * Verify the hardware-backed ECDSA signature in a ProofPayload.
 *
 * Steps:
 *   1. Decode the Base64 public key → DER/SPKI buffer
 *   2. Create a Node.js KeyObject from the SPKI bytes
 *   3. Reconstruct the exact signData JSON the Android app signed
 *   4. Verify the ECDSA-SHA256 signature
 *
 * @param payload the ProofPayload from the Android device
 * @returns true if the signature is valid, false otherwise
 */
export function verifyHardwareSignature(payload: ProofPayload): boolean {
  try {
    // ── Step 1: Decode Base64 public key to DER buffer ────
    const publicKeyDer = Buffer.from(payload.public_key, "base64");

    // ── Step 2: Import as SPKI (SubjectPublicKeyInfo) key ─
    // Android Keystore exports X.509/SPKI-encoded EC public keys.
    const publicKey = crypto.createPublicKey({
      key: publicKeyDer,
      format: "der",
      type: "spki",
    });

    // ── Step 3: Reconstruct signData JSON ─────────────────
    // This MUST match the exact JSON produced by Android's Gson:
    //   { notificationIdHash, timestampMs, boundsHash,
    //     deviceKeyHash, touchInBounds }
    //
    // Gson serializes data class fields in declaration order,
    // which is the order shown in Android's SignData class.
    const signData: SignData = {
      notificationIdHash: payload.commitment_input.notification_id,
      timestampMs: payload.commitment_input.timestamp_ms,
      boundsHash: payload.commitment_input.bounds_hash,
      deviceKeyHash: payload.commitment_input.device_key_hash,
      touchInBounds: true, // Android only signs if touch is in bounds
    };

    const signDataJson = JSON.stringify(signData);
    const signDataBytes = Buffer.from(signDataJson, "utf-8");

    logger.debug("Reconstructed signData for verification", {
      signDataJson,
      signDataLength: signDataBytes.length,
    });

    // ── Step 4: Verify ECDSA-SHA256 signature ─────────────
    const signatureBuffer = Buffer.from(payload.signature, "base64");

    const isValid = crypto.verify(
      "SHA256",             // digest algorithm
      signDataBytes,        // data that was signed
      publicKey,            // public key to verify against
      signatureBuffer,      // the DER-encoded ECDSA signature
    );

    if (isValid) {
      logger.info("✓ Hardware signature verified successfully");
    } else {
      logger.warn("✗ Hardware signature verification FAILED");
    }

    return isValid;
  } catch (error) {
    logger.error("Signature verification error", {
      error: error instanceof Error ? error.message : String(error),
    });
    return false;
  }
}
