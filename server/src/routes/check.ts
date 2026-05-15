// ============================================================
// routes/check.ts
// ZeroIntent Bridge — GET /check/:hash route
//
// Queries the Starknet registry to check whether an attestation
// exists for the given notification ID hash.
//
// Returns:
//   success=true  → attestation found (human-origin confirmed)
//   success=false → no attestation (potential injection)
// ============================================================

import { Router, Request, Response } from "express";
import { AttestationResult } from "../types";
import { validateCheckParams } from "../middleware/validator";
import { checkAttestation } from "../services/starknetService";
import { logger } from "../index";

const router = Router();

router.get(
  "/:hash",
  validateCheckParams,
  async (req: Request, res: Response): Promise<void> => {
    const { hash } = req.params;

    logger.info("GET /check/:hash", { hash });

    try {
      const check = await checkAttestation(hash);

      if (check.has_attestation) {
        const result: AttestationResult = {
          success: true,
          commitment: check.commitment || null,
          nullifier: check.nullifier || null,
          transaction_hash: null, // not available from storage read
          error: null,
          timestamp: check.timestamp,
        };
        res.status(200).json(result);
      } else {
        const result: AttestationResult = {
          success: false,
          commitment: null,
          nullifier: null,
          transaction_hash: null,
          error: check.injection_detected
            ? "INJECTION DETECTED — no attestation found for this notification"
            : "No attestation found",
        };
        res.status(200).json(result);
      }
    } catch (error) {
      const message =
        error instanceof Error ? error.message : String(error);
      logger.error("Check failed", { error: message });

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
