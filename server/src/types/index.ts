// ============================================================
// types/index.ts
// ZeroIntent Bridge — shared TypeScript type definitions
//
// These types mirror the Android Kotlin data classes exactly.
// Field names match the @SerializedName annotations in the
// Kotlin code so Gson ↔ JSON ↔ TypeScript is seamless.
// ============================================================

/** Mirrors Android's CommitmentInput data class */
export interface CommitmentInput {
  notification_id: string;   // hex-encoded SHA-256 of notification ID
  timestamp_ms: string;      // timestamp as hex or decimal string
  bounds_hash: string;       // SHA-256 of "left:top:right:bottom"
  device_key_hash: string;   // SHA-256 of the hardware public key
}

/** Mirrors Android's ProofPayload data class — the POST /attest body */
export interface ProofPayload {
  notification_id_hash: string;  // hex-encoded SHA-256
  commitment_input: CommitmentInput;
  signature: string;             // Base64-encoded ECDSA signature
  public_key: string;            // Base64-encoded X.509/SPKI public key
}

/** The signData JSON blob that Android signs (field order matters!) */
export interface SignData {
  notificationIdHash: string;
  timestampMs: string;
  boundsHash: string;
  deviceKeyHash: string;
  touchInBounds: boolean;
}

/** On-chain attestation check result */
export interface AttestationCheckResult {
  has_attestation: boolean;
  injection_detected: boolean;
  commitment?: string;
  nullifier?: string;
  poster?: string;
  block_number?: number;
  timestamp?: number;
}

/** Response body returned by POST /attest and GET /check/:hash */
export interface AttestationResult {
  success: boolean;
  commitment: string | null;
  nullifier: string | null;
  transaction_hash: string | null;
  error: string | null;
  timestamp?: number;
}

/** Inputs for the on-chain post_attestation call */
export interface OnChainInputs {
  notificationIdHash: string;
  commitment: string;
  nullifier: string;
}
