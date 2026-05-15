package com.umeshsoni.zerointent.proof

import android.util.Base64
import android.util.Log
import com.google.gson.Gson
import com.umeshsoni.zerointent.keystore.HardwareAttestationManager
import com.umeshsoni.zerointent.model.ButtonBounds
import com.umeshsoni.zerointent.model.CommitmentInput
import com.umeshsoni.zerointent.model.ProofPayload
import com.umeshsoni.zerointent.model.RawAttestation
import com.umeshsoni.zerointent.model.TouchEvent
import java.security.MessageDigest

/**
 * Builds a ProofPayload from a RawAttestation + HardwareAttestationManager.
 *
 * Steps:
 *   1. Hash notification ID → notificationIdHash
 *   2. Hash button bounds   → boundsHash
 *   3. Get device key hash  → deviceKeyHash
 *   4. Serialize signData JSON → sign with hardware key
 *   5. Base64-encode signature + public key
 *   6. Return ProofPayload with CommitmentInput
 */
object AttestationProofBuilder {

    private const val TAG = "ProofBuilder"
    private val gson = Gson()

    // ─────────────────────────────────────────────────────────
    // buildPayload
    // ─────────────────────────────────────────────────────────

    /**
     * Build a complete ProofPayload for bridge submission.
     *
     * @param raw        the RawAttestation with all private witness data
     * @param keyManager the HardwareAttestationManager to sign with
     * @return ProofPayload ready to POST to the bridge server
     */
    fun buildPayload(
        raw: RawAttestation,
        keyManager: HardwareAttestationManager,
    ): ProofPayload {
        Log.d(TAG, "Building payload for: ${raw.notification.notificationId}")

        // ── Step 1: notificationIdHash ────────────────────────────────
        // The notification ID from the service IS already the canonical
        // SHA-256(canonical_input)[0:31].toHexString() — 62 hex chars.
        // See shared/notification_id_spec.md for the algorithm.
        // Do NOT hash it again; use it directly as the notification_id_hash.
        val notificationIdHash = raw.notification.notificationId
        require(notificationIdHash.length == 62) {
            "notification_id must be exactly 62 hex chars (31 bytes), " +
                "got ${notificationIdHash.length}: $notificationIdHash"
        }

        // ── Step 2: boundsHash ────────────────────────────────────────
        // Canonical format: "left:top:right:bottom"
        val boundsStr = "${raw.bounds.left}:${raw.bounds.top}:" +
                        "${raw.bounds.right}:${raw.bounds.bottom}"
        val boundsHash = sha256(boundsStr.toByteArray(Charsets.UTF_8)).toHexString()

        // ── Step 3: deviceKeyHash ─────────────────────────────────────
        val deviceKeyHash = keyManager.getPublicKeyHash()

        // ── Step 4: Build signData JSON ───────────────────────────────
        // touchInBounds proves the touch is inside the button client-side
        // before signing — the bridge re-verifies this.
        val touchInBounds = isTouchInBounds(raw.touch, raw.bounds)
        val timestampMs = raw.touch.timestamp.toString()

        val signData = SignData(
            notificationIdHash = notificationIdHash,
            timestampMs = timestampMs,
            boundsHash = boundsHash,
            deviceKeyHash = deviceKeyHash,
            touchInBounds = touchInBounds,
        )

        val signDataJson = gson.toJson(signData)
        Log.d(TAG, "signData: $signDataJson")

        // ── Step 5: Sign with hardware key ───────────────────────────
        val signatureBytes = keyManager.signAttestation(
            signDataJson.toByteArray(Charsets.UTF_8)
        )
        val signature = Base64.encodeToString(signatureBytes, Base64.NO_WRAP)

        // ── Step 6: Export public key ─────────────────────────────────
        val publicKey = Base64.encodeToString(
            keyManager.getPublicKeyEncoded(),
            Base64.NO_WRAP
        )

        Log.d(TAG, "notificationIdHash : $notificationIdHash")
        Log.d(TAG, "boundsHash         : $boundsHash")
        Log.d(TAG, "deviceKeyHash      : ${deviceKeyHash.take(16)}...")
        Log.d(TAG, "touchInBounds      : $touchInBounds")
        Log.d(TAG, "signature bytes    : ${signatureBytes.size}")

        // ── Step 7: Return ProofPayload ───────────────────────────────
        return ProofPayload(
            notificationIdHash = notificationIdHash,
            commitmentInput = CommitmentInput(
                notificationId = notificationIdHash,
                timestampMs = timestampMs,
                boundsHash = boundsHash,
                deviceKeyHash = deviceKeyHash,
            ),
            signature = signature,
            publicKey = publicKey,
        )
    }

    // ─────────────────────────────────────────────────────────
    // isTouchInBounds
    // ─────────────────────────────────────────────────────────

    /**
     * Client-side range proof: checks the touch is inside button bounds.
     *
     * Mirrors the Cairo circuit's `prove_touch_in_button`:
     *   left ≤ x ≤ right  AND  top ≤ y ≤ bottom  (inclusive)
     *
     * @param touch  the captured touch event
     * @param bounds the reply button's bounding rectangle
     * @return true if the touch point lies within the bounds
     */
    fun isTouchInBounds(touch: TouchEvent, bounds: ButtonBounds): Boolean {
        return bounds.contains(touch.x, touch.y)
    }

    // ─────────────────────────────────────────────────────────
    // sha256 / toHexString
    // ─────────────────────────────────────────────────────────

    /**
     * Compute the SHA-256 digest of the given byte array.
     *
     * @param data raw bytes to hash
     * @return 32-byte SHA-256 digest
     */
    fun sha256(data: ByteArray): ByteArray {
        return MessageDigest.getInstance("SHA-256").digest(data)
    }

    /**
     * Encode a byte array as a lowercase hexadecimal string.
     *
     * e.g. byteArrayOf(0xDE.toByte(), 0xAD.toByte()) → "dead"
     */
    fun ByteArray.toHexString(): String {
        return joinToString("") { "%02x".format(it) }
    }

    // ─────────────────────────────────────────────────────────
    // Internal data class for JSON serialization
    // ─────────────────────────────────────────────────────────

    /** Internal DTO for the JSON blob that gets signed by the hardware key. */
    private data class SignData(
        val notificationIdHash: String,
        val timestampMs: String,
        val boundsHash: String,
        val deviceKeyHash: String,
        val touchInBounds: Boolean,
    )
}
