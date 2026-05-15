package com.umeshsoni.zerointent.network

import android.util.Log
import com.umeshsoni.zerointent.BuildConfig
import com.umeshsoni.zerointent.model.AttestationResult
import com.umeshsoni.zerointent.model.ProofPayload
import okhttp3.OkHttpClient
import okhttp3.logging.HttpLoggingInterceptor
import retrofit2.Retrofit
import retrofit2.converter.gson.GsonConverterFactory
import java.util.concurrent.TimeUnit

/**
 * HTTP client for the ZeroIntent Bridge server.
 *
 * Base URL:
 *   Emulator  → http://10.0.2.2:3000/ (loopback to host machine)
 *   Real device → replace REAL_DEVICE_URL with your LAN IP:3000
 *
 * Debug builds attach an OkHttp logging interceptor so all
 * request/response bodies appear in Logcat.
 */
class BridgeClient private constructor(
    private val api: BridgeApiService,
) {
    companion object {
        private const val TAG = "BridgeClient"

        /** Android emulator loopback to host machine */
        private const val EMULATOR_URL = "http://10.0.2.2:3000/"

        /** Replace with your LAN IP when testing on a real device */
        private const val REAL_DEVICE_URL = "http://192.168.1.100:3000/"

        fun create(baseUrl: String = EMULATOR_URL): BridgeClient {
            val clientBuilder = OkHttpClient.Builder()
                .connectTimeout(30, TimeUnit.SECONDS)
                .readTimeout(60, TimeUnit.SECONDS) // proof generation can be slow
                .writeTimeout(30, TimeUnit.SECONDS)

            // Attach logging interceptor only on debug builds
            if (BuildConfig.DEBUG) {
                val logging = HttpLoggingInterceptor { message ->
                    Log.d(TAG, message)
                }.apply {
                    level = HttpLoggingInterceptor.Level.BODY
                }
                clientBuilder.addInterceptor(logging)
            }

            val retrofit = Retrofit.Builder()
                .baseUrl(baseUrl)
                .client(clientBuilder.build())
                .addConverterFactory(GsonConverterFactory.create())
                .build()

            return BridgeClient(retrofit.create(BridgeApiService::class.java))
        }
    }

    /**
     * Submit a ProofPayload to the bridge for on-chain attestation.
     *
     * @param payload the signed proof payload from AttestationProofBuilder
     * @return AttestationResult with commitment, nullifier, tx hash
     */
    suspend fun postAttestation(payload: ProofPayload): AttestationResult {
        return try {
            Log.d(TAG, "POST /attest — notificationIdHash=${payload.notificationIdHash}")
            val result = api.postAttestation(payload)
            Log.d(TAG, "Response: success=${result.success} tx=${result.transactionHash}")
            result
        } catch (e: Exception) {
            Log.e(TAG, "postAttestation failed", e)
            AttestationResult(
                success = false,
                commitment = null,
                nullifier = null,
                transactionHash = null,
                error = "Bridge error: ${e.message}",
            )
        }
    }

    /**
     * Check on-chain status for a notification ID hash.
     *
     * @param hash the hex notification ID hash to query
     * @return AttestationResult; success=false if not found
     */
    suspend fun checkAttestation(hash: String): AttestationResult {
        return try {
            Log.d(TAG, "GET /check/$hash")
            api.checkAttestation(hash)
        } catch (e: Exception) {
            Log.e(TAG, "checkAttestation failed", e)
            AttestationResult(
                success = false,
                commitment = null,
                nullifier = null,
                transactionHash = null,
                error = "Check failed: ${e.message}",
            )
        }
    }

    /** Health-check shim — reuses checkAttestation with a known hash. */
    suspend fun isHealthy(): Boolean {
        return try {
            // Any response (even 404) means the server is up
            api.checkAttestation("ping")
            true
        } catch (e: Exception) {
            false
        }
    }
}
