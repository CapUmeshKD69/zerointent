package com.umeshsoni.zerointent.network

import com.umeshsoni.zerointent.model.AttestationResult
import com.umeshsoni.zerointent.model.ProofPayload
import retrofit2.http.Body
import retrofit2.http.GET
import retrofit2.http.POST
import retrofit2.http.Path

/**
 * Retrofit interface for the ZeroIntent Bridge API.
 *
 * The bridge sits between the Android device and Starknet:
 *   1. Receives ProofPayload (signed witness data)
 *   2. Verifies the hardware signature
 *   3. Runs the Cairo circuit (Stwo prover) → commitment + nullifier
 *   4. Calls post_attestation() on the Starknet registry
 *   5. Returns AttestationResult with tx hash
 */
interface BridgeApiService {

    /** Submit a signed ProofPayload for on-chain attestation. */
    @POST("attest")
    suspend fun postAttestation(
        @Body payload: ProofPayload,
    ): AttestationResult

    /**
     * Check whether an attestation exists on-chain for the given
     * notification ID hash.
     *
     * @param hash the hex-encoded notification ID hash
     */
    @GET("check/{hash}")
    suspend fun checkAttestation(
        @Path("hash") hash: String,
    ): AttestationResult
}
