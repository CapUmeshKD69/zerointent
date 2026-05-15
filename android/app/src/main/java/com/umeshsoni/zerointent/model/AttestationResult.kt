package com.umeshsoni.zerointent.model

import com.google.gson.annotations.SerializedName

// ============================================================
// AttestationResult.kt
// ZeroIntent Android — proof output and state models
//
// These classes represent the outputs of the attestation pipeline:
//   RawAttestation → sign with Keystore → SignedAttestation
//   SignedAttestation → hash + format → ProofPayload
//   ProofPayload → submit to bridge → on-chain
//
// The sealed class AttestationState drives the UI state machine.
// ============================================================

/**
 * A raw attestation signed by the hardware-backed Keystore key.
 *
 * After capturing a RawAttestation, the HardwareAttestationManager
 * signs it with the device's EC P-256 key. This proves the attestation
 * was generated on a genuine device with a key that lives in
 * secure hardware (TEE/StrongBox).
 *
 * @property rawAttestation      The original attestation data that was signed
 * @property hardwareSignature   ECDSA signature over the serialized rawAttestation
 *                               (DER-encoded, produced by Android Keystore)
 * @property publicKeyEncoded    X.509-encoded public key bytes (for verification)
 * @property signatureAlgorithm  Algorithm used, e.g. "SHA256withECDSA"
 * @property timestamp           When the signature was created (milliseconds since epoch)
 */
data class SignedAttestation(
    val rawAttestation: RawAttestation,
    val hardwareSignature: ByteArray,
    val publicKeyEncoded: ByteArray,
    val signatureAlgorithm: String,
    val timestamp: Long,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is SignedAttestation) return false
        return rawAttestation == other.rawAttestation
            && hardwareSignature.contentEquals(other.hardwareSignature)
            && publicKeyEncoded.contentEquals(other.publicKeyEncoded)
            && signatureAlgorithm == other.signatureAlgorithm
            && timestamp == other.timestamp
    }

    override fun hashCode(): Int {
        var result = rawAttestation.hashCode()
        result = 31 * result + hardwareSignature.contentHashCode()
        result = 31 * result + publicKeyEncoded.contentHashCode()
        result = 31 * result + signatureAlgorithm.hashCode()
        result = 31 * result + timestamp.hashCode()
        return result
    }
}

/**
 * The inputs needed to compute the Poseidon commitment in the Cairo circuit.
 *
 * Maps to the circuit's commitment_hash function:
 *   commitment = Poseidon(notification_id_hash, timestamp_ms, bounds_hash, device_key_hash)
 *
 * All values are hex-encoded felt252 strings (e.g. "0x04a1...").
 *
 * @property notificationId  Hex-encoded hash of the notification identifier
 * @property timestampMs     Timestamp in milliseconds, encoded as hex felt252
 * @property boundsHash      Poseidon hash of (left, right, top, bottom)
 * @property deviceKeyHash   SHA-256 hash of the hardware attestation public key
 */
data class CommitmentInput(
    @SerializedName("notification_id")
    val notificationId: String,

    @SerializedName("timestamp_ms")
    val timestampMs: String,

    @SerializedName("bounds_hash")
    val boundsHash: String,

    @SerializedName("device_key_hash")
    val deviceKeyHash: String,
)

/**
 * The complete payload sent to the bridge server for proof generation
 * and on-chain submission.
 *
 * Contains everything the bridge needs to:
 *   1. Verify the hardware signature (authenticity)
 *   2. Compute the ZK proof (commitment + nullifier)
 *   3. Submit to the Starknet registry contract
 *
 * @property notificationIdHash  Hex-encoded hash of the notification ID
 *                               (the public input to the circuit)
 * @property commitmentInput     The four fields needed for commitment_hash
 * @property signature           Base64-encoded ECDSA signature from Keystore
 * @property publicKey           Base64-encoded X.509 public key for verification
 */
data class ProofPayload(
    @SerializedName("notification_id_hash")
    val notificationIdHash: String,

    @SerializedName("commitment_input")
    val commitmentInput: CommitmentInput,

    @SerializedName("signature")
    val signature: String,

    @SerializedName("public_key")
    val publicKey: String,
)

/**
 * State machine for the attestation pipeline.
 *
 * Drives the UI to show the current status of attestation capture,
 * signing, and submission. Each state is a distinct, exhaustive case.
 *
 * Flow:
 * ```
 * Idle → Capturing → Signing → Submitting → Success
 *           ↓           ↓          ↓
 *         Error       Error      Error
 * ```
 */
sealed class AttestationState {

    /** No attestation in progress. Waiting for a notification reply tap. */
    data object Idle : AttestationState()

    /** Touch event detected. Waiting for button bounds and notification info. */
    data object Capturing : AttestationState()

    /** RawAttestation built. Signing with hardware Keystore key. */
    data object Signing : AttestationState()

    /** SignedAttestation ready. Submitting ProofPayload to bridge server. */
    data object Submitting : AttestationState()

    /**
     * Attestation successfully posted on-chain.
     *
     * @property commitment      The Poseidon commitment (hex)
     * @property nullifier       The nullifier posted on-chain (hex)
     * @property transactionHash The Starknet transaction hash (hex)
     */
    data class Success(
        val commitment: String,
        val nullifier: String,
        val transactionHash: String,
    ) : AttestationState()

    /**
     * An error occurred at any stage of the pipeline.
     *
     * @property message  Human-readable error description
     * @property stage    Which stage failed (capturing/signing/submitting)
     */
    data class Error(
        val message: String,
        val stage: String,
    ) : AttestationState()
}
