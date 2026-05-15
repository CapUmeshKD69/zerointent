package com.umeshsoni.zerointent.keystore

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.Log
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.ECGenParameterSpec

// ============================================================
// HardwareAttestationManager.kt
// ZeroIntent Android — hardware-backed cryptographic key management
//
// WHY HARDWARE-BACKED KEYS MATTER
// ────────────────────────────────
// The entire security model of ZeroIntent depends on one guarantee:
//
//   "The attestation key CANNOT be extracted from the device."
//
// If the key lived in software (SharedPreferences, a file, etc.),
// malware with root access could steal it, copy it to a server,
// and forge attestations remotely — proving a "human tapped the
// screen" when no human was anywhere near the device.
//
// Android Keystore with hardware backing (TEE or StrongBox) ensures:
//
//   1. KEY NON-EXPORTABILITY
//      The private key is generated inside the secure hardware and
//      NEVER leaves it. Not even the OS kernel can read the raw key
//      bytes. All signing operations happen inside the TEE/SE.
//
//   2. DEVICE BINDING
//      The key is bound to this specific physical device. Even if
//      someone clones the entire filesystem, they cannot use the
//      key on another device — the hardware will reject operations
//      because the key is tied to the chip's unique identity.
//
//   3. ATTESTATION CHAIN
//      Google's Key Attestation API can produce a certificate chain
//      rooted at a Google CA, proving the key was generated inside
//      genuine secure hardware. A verifier can check this chain to
//      reject keys from emulators, rooted devices with broken TEEs,
//      or software-only keystores.
//
//   4. TAMPER RESISTANCE
//      StrongBox keys live in a dedicated secure element (SE) that
//      is physically resistant to side-channel attacks, glitching,
//      and probing. TEE keys are in the ARM TrustZone, which is
//      resistant to software attacks but not physical ones.
//
// In the ZeroIntent circuit, the device_key_hash (SHA-256 of the
// public key) is fed into the Poseidon nullifier derivation:
//
//   nullifier = Poseidon(device_key_hash, notification_id, nonce)
//
// Because the private key cannot be extracted, an attacker cannot
// produce valid signatures for forged attestations, even if they
// know the public key hash. The signature proves the attestation
// was created ON this device, BY the secure hardware.
// ============================================================

/**
 * Manages the hardware-backed EC attestation key in Android Keystore.
 *
 * Provides key generation (StrongBox → TEE fallback), ECDSA signing,
 * public key export, and hardware-backing verification.
 */
class HardwareAttestationManager {

    companion object {
        private const val TAG = "HwAttestation"

        /** Android Keystore provider name */
        private const val KEYSTORE_PROVIDER = "AndroidKeyStore"

        /** Alias under which the attestation key is stored */
        const val KEY_ALIAS = "zerointent_attestation_key"

        /** Signature algorithm: ECDSA with SHA-256 digest */
        private const val SIGNATURE_ALGORITHM = "SHA256withECDSA"
    }

    private val keyStore: KeyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply {
        load(null)
    }

    // Track whether the key was generated in StrongBox or TEE
    private var isStrongBox: Boolean = false

    // ─────────────────────────────────────────────────────────
    // ensureKeyExists
    // ─────────────────────────────────────────────────────────

    /**
     * Generate the attestation key if it does not already exist.
     *
     * Key parameters:
     *   • Algorithm: EC (Elliptic Curve)
     *   • Curve: secp256r1 (NIST P-256, 256-bit security)
     *   • Purpose: SIGN only (not ENCRYPT — we never encrypt with this key)
     *   • Digest: SHA-256 (matched to the signature algorithm)
     *   • Hardware backing: StrongBox preferred, TEE fallback
     *   • Unlock required: device must be unlocked (prevents background
     *     signing by malware when the user isn't actively using the phone)
     *   • Attestation challenge: enables Google Key Attestation so the
     *     bridge server can verify the key lives in genuine hardware
     *
     * StrongBox vs TEE:
     *   StrongBox = dedicated secure element (SE) chip, highest security.
     *   TEE = ARM TrustZone, available on all modern Android devices.
     *   We try StrongBox first; if the device doesn't have one,
     *   we catch StrongBoxUnavailableException and fall back to TEE.
     */
    fun ensureKeyExists() {
        if (keyStore.containsAlias(KEY_ALIAS)) {
            Log.d(TAG, "Attestation key already exists: $KEY_ALIAS")
            return
        }

        Log.i(TAG, "Generating new attestation key: $KEY_ALIAS")

        // Try StrongBox first (dedicated secure element)
        try {
            generateKey(strongBox = true)
            isStrongBox = true
            Log.i(TAG, "✓ Key generated in StrongBox (hardware SE)")
        } catch (e: StrongBoxUnavailableException) {
            // StrongBox not available on this device — fall back to TEE
            Log.w(TAG, "StrongBox unavailable, falling back to TEE: ${e.message}")
            generateKey(strongBox = false)
            isStrongBox = false
            Log.i(TAG, "✓ Key generated in TEE (TrustZone)")
        }
    }

    /**
     * Internal key generation with configurable StrongBox flag.
     *
     * @param strongBox true to require StrongBox SE, false for TEE
     * @throws StrongBoxUnavailableException if strongBox=true but device has no SE
     */
    private fun generateKey(strongBox: Boolean) {
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            // PURPOSE_SIGN only — this key is never used for encryption.
            // Restricting the purpose limits what an attacker can do even
            // if they somehow gain access to the Keystore API.
            KeyProperties.PURPOSE_SIGN
        )
            // secp256r1 (P-256): industry-standard curve, 128-bit security,
            // widely supported by verifiers and compatible with Starknet's
            // ECDSA verification precompiles.
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))

            // SHA-256 digest: matches our signature algorithm (SHA256withECDSA).
            // The Keystore enforces that only this digest can be used for signing.
            .setDigests(KeyProperties.DIGEST_SHA256)

            // Device must be unlocked for the key to be usable.
            // This prevents a background service from signing while the
            // phone is locked in someone's pocket — the user must be
            // actively using the device, adding a layer of human presence.
            .setUnlockedDeviceRequired(true)

            // No user authentication timeout — the key is usable as long
            // as the device is unlocked. We don't require biometric/PIN
            // per-use because the accessibility service runs in the background
            // and interrupting the user for auth on every notification reply
            // would destroy usability.
            .setUserAuthenticationRequired(false)

            // StrongBox backing if requested — hardware secure element.
            .setIsStrongBoxBacked(strongBox)

            // Attestation challenge: providing this enables Google's
            // Key Attestation feature. The challenge is embedded in the
            // attestation certificate so a verifier can confirm the key
            // was generated inside genuine hardware at a specific time.
            .setAttestationChallenge("zerointent_v1".toByteArray())

            .build()

        val keyPairGenerator = KeyPairGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_EC,
            KEYSTORE_PROVIDER,
        )
        keyPairGenerator.initialize(spec)
        keyPairGenerator.generateKeyPair()
    }

    // ─────────────────────────────────────────────────────────
    // signAttestation
    // ─────────────────────────────────────────────────────────

    /**
     * Sign arbitrary data with the hardware-backed attestation key.
     *
     * Uses ECDSA with SHA-256 (SHA256withECDSA). The signature is
     * produced INSIDE the TEE/StrongBox — the private key never
     * enters the application's memory space.
     *
     * @param data the raw bytes to sign (typically serialized RawAttestation)
     * @return DER-encoded ECDSA signature bytes
     * @throws IllegalStateException if the key does not exist
     */
    fun signAttestation(data: ByteArray): ByteArray {
        val entry = keyStore.getEntry(KEY_ALIAS, null)
            ?: throw IllegalStateException(
                "Attestation key not found — call ensureKeyExists() first"
            )

        val privateKey = (entry as KeyStore.PrivateKeyEntry).privateKey

        val signature = Signature.getInstance(SIGNATURE_ALGORITHM)
        signature.initSign(privateKey)
        signature.update(data)
        return signature.sign()
    }

    // ─────────────────────────────────────────────────────────
    // getPublicKeyEncoded
    // ─────────────────────────────────────────────────────────

    /**
     * Get the X.509-encoded public key bytes.
     *
     * This encoding can be transmitted to the bridge server for
     * signature verification. The format is standard SubjectPublicKeyInfo
     * (SPKI), which includes the algorithm identifier and the raw key.
     *
     * @return X.509-encoded public key bytes
     * @throws IllegalStateException if the key does not exist
     */
    fun getPublicKeyEncoded(): ByteArray {
        val cert = keyStore.getCertificate(KEY_ALIAS)
            ?: throw IllegalStateException(
                "Attestation key not found — call ensureKeyExists() first"
            )
        return cert.publicKey.encoded
    }

    // ─────────────────────────────────────────────────────────
    // getPublicKeyHash
    // ─────────────────────────────────────────────────────────

    /**
     * Get the SHA-256 hash of the public key, hex-encoded.
     *
     * THIS IS THE VALUE THAT GOES TO THE CAIRO CIRCUIT as
     * `device_key_hash` in the AttestationWitness. It is used in:
     *
     *   • Nullifier derivation: Poseidon(device_key_hash, notification_id, nonce)
     *   • Device isolation: different devices produce different nullifiers
     *
     * The hash hides the raw public key while providing a stable,
     * deterministic device identifier for the circuit.
     *
     * @return lowercase hex string, 64 characters (256 bits)
     *         e.g. "a3f4b7c8d9e0...1234"
     * @throws IllegalStateException if the key does not exist
     */
    fun getPublicKeyHash(): String {
        val publicKeyBytes = getPublicKeyEncoded()
        val digest = MessageDigest.getInstance("SHA-256")
        val hash = digest.digest(publicKeyBytes)
        return hash.joinToString("") { "%02x".format(it) }
    }

    // ─────────────────────────────────────────────────────────
    // isHardwareBacked
    // ─────────────────────────────────────────────────────────

    /**
     * Check whether the attestation key is stored inside secure hardware.
     *
     * Uses KeyInfo.isInsideSecureHardware() which returns true if the
     * key material resides in a TEE or StrongBox — meaning it cannot
     * be extracted even by the OS kernel.
     *
     * This check is important for the bridge server: if the key is
     * NOT hardware-backed (e.g. on an emulator or a device with a
     * broken Keystore), the attestation has weaker security guarantees
     * and the bridge may choose to reject it.
     *
     * @return true if the key is in TEE or StrongBox, false if software-only
     * @throws IllegalStateException if the key does not exist
     */
    fun isHardwareBacked(): Boolean {
        val entry = keyStore.getEntry(KEY_ALIAS, null)
            ?: throw IllegalStateException(
                "Attestation key not found — call ensureKeyExists() first"
            )

        val privateKey = (entry as KeyStore.PrivateKeyEntry).privateKey
        val keyFactory = KeyFactory.getInstance(
            privateKey.algorithm,
            KEYSTORE_PROVIDER,
        )
        val keyInfo = keyFactory.getKeySpec(privateKey, KeyInfo::class.java)

        @Suppress("DEPRECATION")
        return keyInfo.isInsideSecureHardware
    }

    // ─────────────────────────────────────────────────────────
    // Convenience
    // ─────────────────────────────────────────────────────────

    /** Check if the attestation key already exists in the Keystore. */
    fun hasKey(): Boolean = keyStore.containsAlias(KEY_ALIAS)

    /** The signature algorithm used by signAttestation(). */
    fun getSignatureAlgorithm(): String = SIGNATURE_ALGORITHM
}
