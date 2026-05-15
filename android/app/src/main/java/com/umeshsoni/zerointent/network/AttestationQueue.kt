package com.umeshsoni.zerointent.network

import android.content.Context
import android.content.SharedPreferences
import android.util.Log
import com.google.gson.Gson
import com.google.gson.reflect.TypeToken
import com.umeshsoni.zerointent.model.AttestationResult
import com.umeshsoni.zerointent.model.ProofPayload
import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

// ============================================================
// AttestationQueue.kt
// ZeroIntent Android — local attestation queue for bridge resilience
//
// SOLVES: Bridge availability vulnerability
//
// Without this, if the bridge server is unreachable when a human
// taps "Reply", the attestation is lost forever. Later, when
// someone checks prove_non_membership(), the notification has no
// attestation → FALSE POSITIVE injection detection.
//
// With this queue:
//   1. When bridge is unreachable → attestation is queued locally
//   2. Background retry drains the queue when bridge comes back
//   3. Queue is persisted to SharedPreferences (survives app restart)
//   4. Max queue size prevents unbounded memory growth
//   5. Attestations expire after 24h (stale proofs are useless)
//
// This converts the bridge from a SPOF to a best-effort relay:
//   - Bridge up → immediate posting (0 delay)
//   - Bridge down → queued, retried every 30s, posted when it's back
//   - Bridge down for >24h → attestations expire (acceptable loss)
// ============================================================

/**
 * Local queue for attestations that couldn't be posted to the bridge.
 *
 * Thread-safe via Mutex. Persistent via SharedPreferences.
 *
 * @param context application context for SharedPreferences
 * @param bridgeClient the bridge client for posting
 * @param maxQueueSize maximum number of attestations to hold (default 50)
 * @param maxAgeMs maximum age before an attestation expires (default 24h)
 */
class AttestationQueue(
    context: Context,
    private val bridgeClient: BridgeClient,
    private val maxQueueSize: Int = 50,
    private val maxAgeMs: Long = 24 * 60 * 60 * 1000L, // 24 hours
) {
    companion object {
        private const val TAG = "AttestationQueue"
        private const val PREFS_NAME = "zerointent_queue"
        private const val KEY_QUEUE = "pending_attestations"
        private const val RETRY_INTERVAL_MS = 30_000L // 30 seconds
        private const val MAX_RETRIES_PER_ITEM = 10
    }

    private val gson = Gson()
    private val prefs: SharedPreferences =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    private val mutex = Mutex()

    // In-memory mirror of the persisted queue
    private val queue: MutableList<QueuedAttestation> = loadQueue().toMutableList()

    /** A queued attestation with metadata for retry logic. */
    data class QueuedAttestation(
        val payload: ProofPayload,
        val enqueuedAt: Long = System.currentTimeMillis(),
        val retryCount: Int = 0,
        val lastRetryAt: Long = 0L,
    )

    /** Current queue depth. */
    val size: Int get() = queue.size

    /**
     * Attempt to post an attestation to the bridge.
     * If the bridge is unreachable, queue it for later retry.
     *
     * @param payload the ProofPayload to post
     * @return AttestationResult (success if posted, queued status if not)
     */
    suspend fun postOrQueue(payload: ProofPayload): AttestationResult {
        // Try the bridge first
        val result = bridgeClient.postAttestation(payload)

        if (result.success) {
            Log.i(TAG, "✓ Posted directly to bridge")
            return result
        }

        // Bridge failed → queue for retry
        Log.w(TAG, "Bridge unreachable, queueing attestation (queue size: ${queue.size})")
        enqueue(payload)

        return AttestationResult(
            success = false,
            commitment = null,
            nullifier = null,
            transactionHash = null,
            error = "Bridge unreachable — attestation queued for retry " +
                    "(position ${queue.size}/${maxQueueSize})",
        )
    }

    /**
     * Add an attestation to the local queue.
     * Evicts the oldest entry if the queue is full.
     */
    private suspend fun enqueue(payload: ProofPayload) = mutex.withLock {
        // Evict oldest if at capacity
        if (queue.size >= maxQueueSize) {
            val evicted = queue.removeAt(0)
            Log.w(TAG, "Queue full — evicted oldest attestation " +
                    "(age: ${System.currentTimeMillis() - evicted.enqueuedAt}ms)")
        }

        queue.add(QueuedAttestation(payload = payload))
        persistQueue()
        Log.d(TAG, "Enqueued attestation — queue size: ${queue.size}")
    }

    /**
     * Process the retry queue. Called periodically from a background worker.
     *
     * For each queued attestation:
     *   1. Skip if expired (> maxAgeMs old)
     *   2. Skip if max retries exceeded
     *   3. Skip if retried too recently (< RETRY_INTERVAL_MS)
     *   4. Attempt to post to bridge
     *   5. On success → remove from queue
     *   6. On failure → increment retry count, keep in queue
     *
     * @return number of successfully posted attestations
     */
    suspend fun processRetryQueue(): Int = mutex.withLock {
        if (queue.isEmpty()) return@withLock 0

        Log.d(TAG, "Processing retry queue — ${queue.size} pending")

        val now = System.currentTimeMillis()
        val toRemove = mutableListOf<Int>()
        var posted = 0

        for (i in queue.indices) {
            val item = queue[i]

            // Expire old attestations
            if (now - item.enqueuedAt > maxAgeMs) {
                Log.w(TAG, "[$i] Expired (age: ${(now - item.enqueuedAt) / 1000}s)")
                toRemove.add(i)
                continue
            }

            // Max retries exceeded
            if (item.retryCount >= MAX_RETRIES_PER_ITEM) {
                Log.w(TAG, "[$i] Max retries exceeded (${item.retryCount})")
                toRemove.add(i)
                continue
            }

            // Too soon since last retry
            if (now - item.lastRetryAt < RETRY_INTERVAL_MS) continue

            // Attempt to post
            Log.d(TAG, "[$i] Retry #${item.retryCount + 1}...")
            val result = bridgeClient.postAttestation(item.payload)

            if (result.success) {
                Log.i(TAG, "[$i] ✓ Retry succeeded — tx: ${result.transactionHash}")
                toRemove.add(i)
                posted++
            } else {
                // Update retry metadata
                queue[i] = item.copy(
                    retryCount = item.retryCount + 1,
                    lastRetryAt = now,
                )
                Log.d(TAG, "[$i] Retry failed — will try again later")
            }

            // Small delay between retries to avoid hammering the bridge
            delay(500)
        }

        // Remove posted/expired items (reverse order to preserve indices)
        toRemove.sortedDescending().forEach { queue.removeAt(it) }
        persistQueue()

        Log.d(TAG, "Retry cycle complete — posted: $posted, remaining: ${queue.size}")
        posted
    }

    /** Clear all queued attestations. */
    suspend fun clear() = mutex.withLock {
        queue.clear()
        persistQueue()
    }

    // ─────────────────────────────────────────────────────────
    // Persistence (SharedPreferences as JSON array)
    // ─────────────────────────────────────────────────────────

    private fun persistQueue() {
        val json = gson.toJson(queue)
        prefs.edit().putString(KEY_QUEUE, json).apply()
    }

    private fun loadQueue(): List<QueuedAttestation> {
        val json = prefs.getString(KEY_QUEUE, null) ?: return emptyList()
        return try {
            val type = object : TypeToken<List<QueuedAttestation>>() {}.type
            gson.fromJson(json, type)
        } catch (e: Exception) {
            Log.e(TAG, "Failed to load queue — resetting", e)
            emptyList()
        }
    }
}
