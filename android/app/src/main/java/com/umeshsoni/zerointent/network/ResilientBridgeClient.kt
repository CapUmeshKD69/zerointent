package com.umeshsoni.zerointent.network

import android.util.Log
import com.umeshsoni.zerointent.BuildConfig
import com.umeshsoni.zerointent.model.AttestationResult
import com.umeshsoni.zerointent.model.ProofPayload
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.logging.HttpLoggingInterceptor
import retrofit2.Retrofit
import retrofit2.converter.gson.GsonConverterFactory
import java.util.concurrent.TimeUnit

// ============================================================
// ResilientBridgeClient.kt
// ZeroIntent Android — multi-endpoint bridge with failover
//
// SOLVES: Bridge single-point-of-failure vulnerability
//
// Instead of a single bridge URL, this client tries multiple
// endpoints in order. If the primary fails, it falls through
// to secondary and tertiary servers.
//
// Configuration:
//   - BRIDGE_URLS: ordered list of bridge server URLs
//   - Each URL is tried once per request
//   - First success wins; all failures → return last error
//   - Health checks run in background to preselect healthy bridge
//
// In production, deploy 2-3 bridge instances behind different
// providers (e.g., one on Railway, one on Fly.io, one on your VPS).
// ============================================================

class ResilientBridgeClient private constructor(
    private val clients: List<BridgeClientEntry>,
) {
    companion object {
        private const val TAG = "ResilientBridge"

        /**
         * Ordered list of bridge server URLs.
         * The client tries each in order until one succeeds.
         *
         * For emulator testing, all point to the same host.
         * In production, these would be different servers.
         */
        private val BRIDGE_URLS = listOf(
            "http://10.0.2.2:3000/",      // Primary: emulator loopback
            "http://10.0.2.2:3001/",      // Secondary: backup port
            "http://192.168.1.100:3000/", // Tertiary: LAN fallback
        )

        fun create(
            urls: List<String> = BRIDGE_URLS,
        ): ResilientBridgeClient {
            val httpClient = buildHttpClient()

            val clients = urls.map { url ->
                val retrofit = Retrofit.Builder()
                    .baseUrl(url)
                    .client(httpClient)
                    .addConverterFactory(GsonConverterFactory.create())
                    .build()

                BridgeClientEntry(
                    url = url,
                    api = retrofit.create(BridgeApiService::class.java),
                    healthy = true,
                )
            }

            return ResilientBridgeClient(clients)
        }

        private fun buildHttpClient(): OkHttpClient {
            val builder = OkHttpClient.Builder()
                .connectTimeout(10, TimeUnit.SECONDS) // shorter for failover
                .readTimeout(60, TimeUnit.SECONDS)
                .writeTimeout(15, TimeUnit.SECONDS)

            if (BuildConfig.DEBUG) {
                val logging = HttpLoggingInterceptor { Log.d(TAG, it) }
                logging.level = HttpLoggingInterceptor.Level.BASIC
                builder.addInterceptor(logging)
            }

            return builder.build()
        }
    }

    private data class BridgeClientEntry(
        val url: String,
        val api: BridgeApiService,
        var healthy: Boolean,
        var lastFailure: Long = 0L,
    )

    /**
     * Post an attestation, trying each bridge endpoint in order.
     *
     * Tries healthy endpoints first, then unhealthy ones (in case
     * they've recovered). First success wins.
     *
     * @param payload the signed ProofPayload
     * @return AttestationResult from the first successful bridge
     */
    suspend fun postAttestation(payload: ProofPayload): AttestationResult =
        withContext(Dispatchers.IO) {
            var lastError: String? = null

            // Try healthy endpoints first, then unhealthy
            val sorted = clients.sortedByDescending { it.healthy }

            for (entry in sorted) {
                try {
                    Log.d(TAG, "Trying ${entry.url}...")
                    val result = entry.api.postAttestation(payload)

                    // Success — mark this endpoint as healthy
                    entry.healthy = true
                    Log.i(TAG, "✓ Posted via ${entry.url}")
                    return@withContext result

                } catch (e: Exception) {
                    // Mark as unhealthy with timestamp
                    entry.healthy = false
                    entry.lastFailure = System.currentTimeMillis()
                    lastError = "${entry.url}: ${e.message}"
                    Log.w(TAG, "✗ Failed on ${entry.url}: ${e.message}")
                }
            }

            // All endpoints failed
            Log.e(TAG, "All bridge endpoints unreachable")
            AttestationResult(
                success = false,
                commitment = null,
                nullifier = null,
                transactionHash = null,
                error = "All bridges unreachable: $lastError",
            )
        }

    /**
     * Check attestation status, trying each endpoint.
     */
    suspend fun checkAttestation(hash: String): AttestationResult =
        withContext(Dispatchers.IO) {
            for (entry in clients.sortedByDescending { it.healthy }) {
                try {
                    val result = entry.api.checkAttestation(hash)
                    entry.healthy = true
                    return@withContext result
                } catch (e: Exception) {
                    entry.healthy = false
                    entry.lastFailure = System.currentTimeMillis()
                }
            }

            AttestationResult(
                success = false,
                commitment = null,
                nullifier = null,
                transactionHash = null,
                error = "All bridges unreachable",
            )
        }

    /**
     * Check which bridges are healthy.
     *
     * @return list of (url, isHealthy) pairs
     */
    suspend fun healthCheck(): List<Pair<String, Boolean>> =
        withContext(Dispatchers.IO) {
            clients.map { entry ->
                val healthy = try {
                    entry.api.checkAttestation("ping")
                    entry.healthy = true
                    true
                } catch (e: Exception) {
                    entry.healthy = false
                    false
                }
                entry.url to healthy
            }
        }
}
