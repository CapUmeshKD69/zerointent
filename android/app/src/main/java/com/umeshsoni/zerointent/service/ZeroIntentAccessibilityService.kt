package com.umeshsoni.zerointent.service

import android.accessibilityservice.AccessibilityService
import android.graphics.Rect
import android.util.Log
import android.view.MotionEvent
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import com.umeshsoni.zerointent.keystore.HardwareAttestationManager
import com.umeshsoni.zerointent.model.AttestationState
import com.umeshsoni.zerointent.model.ButtonBounds
import com.umeshsoni.zerointent.model.NotificationInfo
import com.umeshsoni.zerointent.model.RawAttestation
import com.umeshsoni.zerointent.model.TouchEvent
import com.umeshsoni.zerointent.network.AttestationQueue
import com.umeshsoni.zerointent.network.BridgeClient
import com.umeshsoni.zerointent.network.ResilientBridgeClient
import com.umeshsoni.zerointent.proof.AttestationProofBuilder
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.security.MessageDigest

/**
 * ZeroIntent Accessibility Service
 *
 * Captures raw system-wide touch coordinates via onMotionEvent() (API 32+)
 * and detects notification reply button taps via onAccessibilityEvent().
 *
 * When a reply tap is confirmed (touch inside button bounds, within 200ms
 * of the accessibility click event), the service builds a RawAttestation,
 * signs it with the hardware-backed Keystore key, and posts the resulting
 * ProofPayload to the bridge server for ZK proof generation and on-chain
 * submission to the Starknet registry.
 *
 * REQUIRES (AndroidManifest.xml + accessibility_service_config.xml):
 *   • BIND_ACCESSIBILITY_SERVICE permission
 *   • canRequestMotionEventData="true" — CRITICAL for onMotionEvent()
 *   • minSdk 32 — onMotionEvent() added in Android 12L (API 32)
 */
class ZeroIntentAccessibilityService : AccessibilityService() {

    companion object {
        private const val TAG = "ZeroIntentA11y"

        /**
         * Max allowed delay between the MotionEvent (ACTION_DOWN) and the
         * AccessibilityEvent (TYPE_VIEW_CLICKED) to consider them the same
         * physical tap. 200ms is generous but rules out stale touch data
         * from a completely different interaction.
         */
        private const val TOUCH_CORRELATION_WINDOW_MS = 200L

        /**
         * Package names monitored for notification reply buttons.
         * System UI hosts the notification shade; the messaging apps
         * host their own inline-reply surfaces.
         */
        private val MONITORED_PACKAGES = setOf(
            "com.android.systemui",          // notification shade (inline replies)
            "com.whatsapp",                  // WhatsApp
            "com.whatsapp.w4b",              // WhatsApp Business
            "org.telegram.messenger",        // Telegram
            "org.telegram.messenger.web",    // Telegram web
            "com.facebook.orca",             // Messenger
            "com.facebook.mlite",            // Messenger Lite
            "com.google.android.apps.messaging", // Google Messages
            "com.samsung.android.messaging", // Samsung Messages
        )

        /**
         * Text/description fragments that identify reply buttons.
         * Case-insensitive substring match.
         */
        private val REPLY_KEYWORDS = listOf("reply", "send", "respond", "انشر", "répondre")

        /**
         * View class names considered as button-type views.
         */
        private val BUTTON_CLASS_NAMES = listOf(
            "android.widget.Button",
            "android.widget.ImageButton",
            "androidx.appcompat.widget.AppCompatButton",
            "android.widget.TextView", // some apps use TextView as a button
        )
    }

    // ─────────────────────────────────────────────────────────
    // Dependencies (initialized in onServiceConnected)
    // ─────────────────────────────────────────────────────────

    private lateinit var attestationManager: HardwareAttestationManager
    private lateinit var resilientClient: ResilientBridgeClient
    private lateinit var attestationQueue: AttestationQueue

    // CoroutineScope tied to the service lifecycle
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    // ─────────────────────────────────────────────────────────
    // Last captured MotionEvent data (written in onMotionEvent,
    // read in onAccessibilityEvent — both on the main thread)
    // ─────────────────────────────────────────────────────────

    /** Raw X coordinate of the last ACTION_DOWN event (screen pixels) */
    private var lastMotionX: Float = -1f

    /** Raw Y coordinate of the last ACTION_DOWN event (screen pixels) */
    private var lastMotionY: Float = -1f

    /** System.currentTimeMillis() when the last ACTION_DOWN was captured */
    private var lastMotionTimestamp: Long = 0L

    /** MotionEvent.eventTime of the last ACTION_DOWN (monotonic clock ms) */
    private var lastMotionEventTime: Long = 0L

    // ─────────────────────────────────────────────────────────
    // Lifecycle
    // ─────────────────────────────────────────────────────────

    override fun onServiceConnected() {
        super.onServiceConnected()
        Log.i(TAG, "ZeroIntent Accessibility Service connected")

        attestationManager = HardwareAttestationManager()
        attestationManager.ensureKeyExists()

        // Multi-endpoint bridge client (tries primary, secondary, tertiary)
        resilientClient = ResilientBridgeClient.create()

        // Local queue for attestations when all bridges are down
        // Uses the first bridge URL for actual posting via a simple BridgeClient
        val simpleBridge = BridgeClient.create()
        attestationQueue = AttestationQueue(
            context = applicationContext,
            bridgeClient = simpleBridge,
        )

        // Start background retry loop for queued attestations
        startRetryLoop()

        Log.i(TAG, "Hardware backed: ${attestationManager.isHardwareBacked()}")
        Log.i(TAG, "Device key hash: ${attestationManager.getPublicKeyHash()}")
        Log.i(TAG, "Queued attestations: ${attestationQueue.size}")
    }

    override fun onDestroy() {
        serviceScope.cancel()
        super.onDestroy()
        Log.i(TAG, "ZeroIntent Accessibility Service destroyed")
    }

    override fun onInterrupt() {
        Log.w(TAG, "Accessibility service interrupted")
    }

    // ─────────────────────────────────────────────────────────
    // onMotionEvent — raw touch coordinate capture (API 32+)
    // ─────────────────────────────────────────────────────────

    /**
     * Called for every system-wide MotionEvent, including events inside
     * the notification shade. Only available on API 32+ when
     * canRequestMotionEventData="true" is set in the service config XML.
     *
     * We capture ACTION_DOWN only (first contact point). ACTION_MOVE
     * and ACTION_UP are ignored — the commit point is the initial
     * finger-down, which is what the accessibility click event aligns to.
     */
    override fun onMotionEvent(event: MotionEvent) {
        if (event.actionMasked == MotionEvent.ACTION_DOWN) {
            lastMotionX = event.rawX
            lastMotionY = event.rawY
            lastMotionTimestamp = System.currentTimeMillis()
            lastMotionEventTime = event.eventTime

            Log.d(TAG, "ACTION_DOWN captured: (${lastMotionX}, ${lastMotionY})" +
                    " eventTime=${lastMotionEventTime}")
        }
    }

    // ─────────────────────────────────────────────────────────
    // onAccessibilityEvent — detect notification reply clicks
    // ─────────────────────────────────────────────────────────

    /**
     * Called for each AccessibilityEvent matching the types declared
     * in accessibility_service_config.xml (typeViewClicked | typeWindowStateChanged).
     *
     * We only process TYPE_VIEW_CLICKED events from monitored packages
     * that look like reply/send buttons.
     */
    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        if (event == null) return
        if (event.eventType != AccessibilityEvent.TYPE_VIEW_CLICKED) return

        // Filter to monitored packages only
        val packageName = event.packageName?.toString() ?: return
        if (packageName !in MONITORED_PACKAGES) return

        val source = event.source ?: return

        // Check if the clicked view is a reply/send button
        if (!isReplyButton(source)) {
            source.recycle()
            return
        }

        // Extract button bounding box from the accessibility node
        val boundsRect = Rect()
        source.getBoundsInScreen(boundsRect)
        source.recycle()

        val bounds = ButtonBounds.fromRect(boundsRect)
        if (!bounds.isValid()) {
            Log.w(TAG, "Reply button has invalid bounds: $boundsRect — skipping")
            return
        }

        val eventTime = event.eventTime

        // Verify a recent touch is inside the button bounds
        val timeSinceTouch = System.currentTimeMillis() - lastMotionTimestamp
        if (timeSinceTouch > TOUCH_CORRELATION_WINDOW_MS || lastMotionTimestamp == 0L) {
            Log.w(TAG, "Click event with no correlated touch within " +
                    "${TOUCH_CORRELATION_WINDOW_MS}ms window (delta=${timeSinceTouch}ms). " +
                    "Possible injection — no attestation generated.")
            return
        }

        if (!bounds.contains(lastMotionX, lastMotionY)) {
            Log.w(TAG, "Touch (${lastMotionX}, ${lastMotionY}) is NOT inside " +
                    "button bounds $bounds — possible injection.")
            return
        }

        Log.i(TAG, "✓ Reply tap confirmed: touch inside button, within ${timeSinceTouch}ms")
        Log.i(TAG, "  Package: $packageName")
        Log.i(TAG, "  Bounds: $bounds")
        Log.i(TAG, "  Touch: (${lastMotionX}, ${lastMotionY})")

        processReplyButtonTap(
            packageName = packageName,
            eventTime = eventTime,
            bounds = bounds,
        )
    }

    // ─────────────────────────────────────────────────────────
    // processReplyButtonTap
    // ─────────────────────────────────────────────────────────

    /**
     * Called when a confirmed human reply-button tap is detected.
     *
     * Builds a stable, unique notificationId by SHA-256 hashing the
     * combination of package name + event time + button bounds string.
     * This avoids leaking the raw notification content while still
     * producing a distinct ID for each notification interaction.
     *
     * Then assembles a RawAttestation with all the private witness data
     * and launches a coroutine to sign and post it.
     *
     * @param packageName the app package where the tap occurred
     * @param eventTime   MotionEvent.eventTime of the click event
     * @param bounds      bounding rectangle of the reply button
     */
    private fun processReplyButtonTap(
        packageName: String,
        eventTime: Long,
        bounds: ButtonBounds,
    ) {
        // Build a stable notification ID using the CANONICAL algorithm
        // defined in shared/notification_id_spec.md:
        //   input = "{packageName}:{eventTimeMs}:{left},{top},{right},{bottom}"
        //   raw_hash = SHA-256(input.toUTF8Bytes())
        //   truncated = raw_hash[0:31]   → fits in felt252 (248 bits < 251)
        //   notification_id = truncated.toHexString()  → 62 hex chars
        val canonicalInput = "$packageName:$eventTime:${bounds.left},${bounds.top},${bounds.right},${bounds.bottom}"
        val digest = MessageDigest.getInstance("SHA-256")
        val rawHash = digest.digest(canonicalInput.toByteArray(Charsets.UTF_8))
        val truncated = rawHash.take(31).toByteArray()
        val notificationId = truncated.joinToString("") { "%02x".format(it) }
        // Result: 62 lowercase hex chars, no "0x" prefix

        Log.d(TAG, "Canonical input: $canonicalInput")
        Log.d(TAG, "Notification ID (62 hex): $notificationId")

        // Build the RawAttestation — all private witness data bundled together
        val touch = TouchEvent(
            x = lastMotionX,
            y = lastMotionY,
            timestamp = lastMotionTimestamp,
            eventTime = lastMotionEventTime,
        )

        val notification = NotificationInfo(
            notificationId = notificationId,
            packageName = packageName,
            postTime = lastMotionTimestamp,
        )

        val raw = RawAttestation(
            touch = touch,
            bounds = bounds,
            notification = notification,
            deviceKeyAlias = HardwareAttestationManager.KEY_ALIAS,
        )

        // Client-side sanity check before launching the async pipeline
        if (!raw.isValid()) {
            Log.e(TAG, "RawAttestation failed isValid() check — aborting")
            return
        }

        // Launch async pipeline — does not block the accessibility thread
        serviceScope.launch {
            buildAndPostAttestation(raw)
        }
    }

    // ─────────────────────────────────────────────────────────
    // buildAndPostAttestation
    // ─────────────────────────────────────────────────────────

    /**
     * Full attestation pipeline (runs on a background coroutine):
     *   1. Build ProofPayload via AttestationProofBuilder
     *      (signs with hardware key, computes commitment inputs)
     *   2. Post to bridge via BridgeClient
     *      (bridge runs Cairo prover, submits to Starknet registry)
     *   3. Log the result
     *
     * Errors at any stage are caught and logged — they must not
     * propagate back to the accessibility thread.
     *
     * @param raw the assembled RawAttestation with all private witness data
     */
    private suspend fun buildAndPostAttestation(raw: RawAttestation) {
        try {
            Log.d(TAG, "[1/3] Building proof payload...")
            val payload = AttestationProofBuilder.buildPayload(raw, attestationManager)

            Log.d(TAG, "[2/3] Posting via resilient bridge (multi-endpoint)...")
            Log.d(TAG, "      Notification ID hash: ${payload.notificationIdHash}")

            val result = resilientClient.postAttestation(payload)

            if (result.success) {
                Log.i(TAG, "✓ Attestation posted on-chain")
                Log.i(TAG, "  Commitment:   ${result.commitment}")
                Log.i(TAG, "  Nullifier:    ${result.nullifier}")
                Log.i(TAG, "  Transaction:  ${result.transactionHash}")
            } else {
                // All bridges failed → queue for retry
                Log.w(TAG, "[3/3] All bridges failed — queueing for retry...")
                attestationQueue.postOrQueue(payload)
                Log.w(TAG, "  Queued (depth: ${attestationQueue.size})")
            }

        } catch (e: IllegalArgumentException) {
            Log.e(TAG, "✗ Proof validation failed: ${e.message}")

        } catch (e: IllegalStateException) {
            Log.e(TAG, "✗ Keystore error: ${e.message}")

        } catch (e: Exception) {
            Log.e(TAG, "✗ Attestation pipeline error", e)
        }
    }

    // ─────────────────────────────────────────────────────────
    // Background retry loop
    // ─────────────────────────────────────────────────────────

    /**
     * Start a coroutine that periodically drains the attestation queue.
     *
     * Runs every 30 seconds. If the queue is empty, it's a no-op.
     * If bridge comes back, queued attestations are posted.
     * If attestations are older than 24h, they expire.
     */
    private fun startRetryLoop() {
        serviceScope.launch {
            Log.i(TAG, "Retry loop started")
            while (true) {
                delay(30_000L) // 30 seconds

                if (attestationQueue.size > 0) {
                    Log.d(TAG, "Retry loop: processing ${attestationQueue.size} queued attestations")
                    val posted = attestationQueue.processRetryQueue()
                    if (posted > 0) {
                        Log.i(TAG, "Retry loop: posted $posted queued attestations")
                    }
                }
            }
        }
    }

    // ─────────────────────────────────────────────────────────
    // Reply button detection
    // ─────────────────────────────────────────────────────────

    /**
     * Determine whether an AccessibilityNodeInfo represents a reply or
     * send button in a notification or messaging surface.
     *
     * Checks:
     *   1. The node must be clickable and enabled
     *   2. Its text OR content description must contain a reply keyword
     *   3. Its class name should match a known button type (or any clickable)
     *
     * We deliberately keep this broad rather than app-specific to support
     * any messaging app without per-app configuration.
     */
    private fun isReplyButton(node: AccessibilityNodeInfo): Boolean {
        if (!node.isClickable || !node.isEnabled) return false

        val text = node.text?.toString()?.lowercase(java.util.Locale.ROOT) ?: ""
        val desc = node.contentDescription?.toString()?.lowercase(java.util.Locale.ROOT) ?: ""
        val className = node.className?.toString() ?: ""

        val hasReplyText = REPLY_KEYWORDS.any { keyword ->
            text.contains(keyword) || desc.contains(keyword)
        }

        if (!hasReplyText) return false

        // Accept any view that has reply text, even if not a classic Button class
        // (many apps use ImageButton with contentDescription="Reply")
        val isKnownButtonClass = BUTTON_CLASS_NAMES.any { className.contains(it) }
        val isClickableView = node.isClickable

        return isKnownButtonClass || isClickableView
    }
}
