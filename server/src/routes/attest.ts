// ============================================================
// routes/attest.ts
// ZeroIntent Bridge — POST /attest route
//
// Flow:
//   1. Validate payload (Zod middleware)
//   2. Verify hardware signature
//   3. Build Poseidon commitment + nullifier
//   4. Post to Starknet registry
//   5. Return result
// ============================================================

import { Router, Request, Response } from "express";
import { ProofPayload, AttestationResult } from "../types";
import { validateAttestPayload } from "../middleware/validator";
import { verifyHardwareSignature } from "../services/signatureVerifier";
import { buildCommitmentInputs } from "../services/commitmentBuilder";
import { postAttestation } from "../services/starknetService";
import { logger } from "../index";

const router = Router();

router.post(
  "/",
  validateAttestPayload,
  async (req: Request, res: Response): Promise<void> => {
    const payload: ProofPayload = (req as any).validatedPayload;
    const startTime = Date.now();

    logger.info("POST /attest received", {
      notification_id_hash: payload.notification_id_hash,
    });

    try {
      // ── Step 1: Verify hardware signature ─────────────────
      logger.debug("[1/3] Verifying hardware signature...");
      const sigValid = verifyHardwareSignature(payload);

      if (!sigValid) {
        logger.warn("Signature verification failed — rejecting attestation");
        const result: AttestationResult = {
          success: false,
          commitment: null,
          nullifier: null,
          transaction_hash: null,
          error: "Hardware signature verification failed",
        };
        res.status(401).json(result);
        return;
      }

      // ── Step 2: Build commitment + nullifier ──────────────
      logger.debug("[2/3] Running Cairo circuit for commitment + nullifier...");
      const inputs = await buildCommitmentInputs(payload);

      // ── Step 3: Post to Starknet registry ─────────────────
      logger.debug("[3/3] Posting to Starknet...");
      const txHash = await postAttestation(inputs);

      // ── Success ───────────────────────────────────────────
      const elapsed = Date.now() - startTime;
      logger.info(`✓ Attestation posted in ${elapsed}ms`, {
        transaction_hash: txHash,
        commitment: inputs.commitment.substring(0, 18) + "...",
      });

      const result: AttestationResult = {
        success: true,
        commitment: inputs.commitment,
        nullifier: inputs.nullifier,
        transaction_hash: txHash,
        error: null,
        timestamp: Date.now(),
      };
      res.status(200).json(result);
    } catch (error) {
      const message =
        error instanceof Error ? error.message : String(error);
      logger.error("Attestation pipeline failed", { error: message });

      const result: AttestationResult = {
        success: false,
        commitment: null,
        nullifier: null,
        transaction_hash: null,
        error: `Server error: ${message}`,
      };
      res.status(500).json(result);
    }
  },
);

export default router;
