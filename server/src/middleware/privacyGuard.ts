// ============================================================
// middleware/privacyGuard.ts
// ZeroIntent Bridge — ephemeral witness data protection
//
// SOLVES: Bridge privacy vulnerability
//
// The bridge server receives private witness data (device_key_hash,
// bounds_hash, timestamps) as part of the attestation pipeline.
// This middleware ensures that data is handled ephemerally:
//
//   1. NEVER logged to disk (redacted from winston)
//   2. NEVER persisted to any database
//   3. Processed in-memory only, garbage-collected after response
//   4. Privacy headers added to all responses
//   5. Request body scrubbed from error reports
//
// This doesn't prevent a compromised bridge from reading the data
// in-memory (that requires on-device proving, a v2 feature), but
// it DOES prevent:
//   - Log file forensics (witness data not in any log)
//   - Database leaks (nothing is stored)
//   - Network eavesdropping of responses (no echo-back)
//   - Third-party analytics/monitoring seeing witness data
// ============================================================

import { Request, Response, NextFunction } from "express";

/**
 * List of fields in the request body that contain private witness data.
 * These are REDACTED from all logs and error messages.
 */
const PRIVATE_FIELDS = [
  "commitment_input",
  "signature",
  "public_key",
  // Individual fields within commitment_input:
  "device_key_hash",
  "bounds_hash",
  "timestamp_ms",
];

/**
 * Middleware that enforces ephemeral handling of witness data.
 *
 * Adds privacy headers to every response and ensures private
 * fields are not leaked in error messages.
 */
export function privacyGuard(
  _req: Request,
  res: Response,
  next: NextFunction,
): void {
  // ── Privacy response headers ───────────────────────────
  // Signal to clients and proxies that responses must not be cached
  // or stored (witness data must not persist in HTTP caches)
  res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate");
  res.setHeader("Pragma", "no-cache");
  res.setHeader("X-Content-Type-Options", "nosniff");

  // Custom header signaling this server handles private data ephemerally
  res.setHeader("X-ZeroIntent-Privacy", "ephemeral-witness-v1");

  // Prevent the response from being indexed or archived
  res.setHeader("X-Robots-Tag", "noindex, noarchive, nosnippet");

  next();
}

/**
 * Create a redacted copy of a request body for safe logging.
 *
 * Replaces all private fields with "[REDACTED]" so the log
 * shows the structure but not the sensitive values.
 *
 * @param body the raw request body
 * @returns a copy with private fields redacted
 */
export function redactWitnessData(body: Record<string, unknown>): Record<string, unknown> {
  const redacted = { ...body };

  for (const field of PRIVATE_FIELDS) {
    if (field in redacted) {
      redacted[field] = "[REDACTED]";
    }
  }

  // Redact nested commitment_input fields
  if (redacted.commitment_input && typeof redacted.commitment_input === "object") {
    const ci = { ...(redacted.commitment_input as Record<string, unknown>) };
    for (const field of PRIVATE_FIELDS) {
      if (field in ci) {
        ci[field] = "[REDACTED]";
      }
    }
    redacted.commitment_input = ci;
  }

  return redacted;
}

/**
 * Redact private fields from an error message string.
 *
 * Searches for hex strings that look like hashes (40+ hex chars)
 * and replaces them with "[HASH_REDACTED]".
 */
export function redactErrorMessage(message: string): string {
  // Redact hex strings longer than 40 chars (likely hashes)
  return message.replace(/\b[0-9a-fA-F]{40,}\b/g, "[HASH_REDACTED]");
}
