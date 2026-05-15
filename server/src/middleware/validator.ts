// ============================================================
// middleware/validator.ts
// ZeroIntent Bridge — request validation with Zod
// ============================================================

import { Request, Response, NextFunction } from "express";
import { z } from "zod";
import { logger } from "../index";

/**
 * Zod schema for CommitmentInput — matches Android's CommitmentInput
 * with @SerializedName annotations.
 */
const CommitmentInputSchema = z.object({
  notification_id: z.string().min(1, "notification_id is required"),
  timestamp_ms: z.string().min(1, "timestamp_ms is required"),
  bounds_hash: z.string().min(1, "bounds_hash is required"),
  device_key_hash: z.string().min(1, "device_key_hash is required"),
});

/**
 * Zod schema for ProofPayload — the POST /attest request body.
 * Validates all fields are present, non-empty, and correctly typed.
 */
const ProofPayloadSchema = z.object({
  notification_id_hash: z
    .string()
    .min(1, "notification_id_hash is required"),
  commitment_input: CommitmentInputSchema,
  signature: z
    .string()
    .min(1, "signature (base64) is required"),
  public_key: z
    .string()
    .min(1, "public_key (base64) is required"),
});

/**
 * Zod schema for the GET /check/:hash route parameter.
 */
const CheckParamsSchema = z.object({
  hash: z
    .string()
    .min(1, "hash parameter is required"),
});

/**
 * Express middleware: validate POST /attest body against ProofPayloadSchema.
 */
export function validateAttestPayload(
  req: Request,
  res: Response,
  next: NextFunction,
): void {
  const result = ProofPayloadSchema.safeParse(req.body);
  if (!result.success) {
    const errors = result.error.issues.map(
      (i) => `${i.path.join(".")}: ${i.message}`,
    );
    logger.warn("Payload validation failed", { errors });
    res.status(400).json({
      success: false,
      commitment: null,
      nullifier: null,
      transaction_hash: null,
      error: `Validation failed: ${errors.join("; ")}`,
    });
    return;
  }
  // Attach parsed payload for type safety downstream
  (req as any).validatedPayload = result.data;
  next();
}

/**
 * Express middleware: validate GET /check/:hash params.
 */
export function validateCheckParams(
  req: Request,
  res: Response,
  next: NextFunction,
): void {
  const result = CheckParamsSchema.safeParse(req.params);
  if (!result.success) {
    res.status(400).json({
      success: false,
      commitment: null,
      nullifier: null,
      transaction_hash: null,
      error: "Missing or invalid hash parameter",
    });
    return;
  }
  next();
}

export { ProofPayloadSchema, CheckParamsSchema };
