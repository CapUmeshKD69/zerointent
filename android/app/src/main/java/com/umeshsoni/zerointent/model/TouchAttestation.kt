package com.umeshsoni.zerointent.model

import android.graphics.Rect
import android.os.Parcelable
import kotlinx.parcelize.Parcelize

// ============================================================
// TouchAttestation.kt
// ZeroIntent Android — core data models for touch attestation
//
// These classes map directly to the Cairo circuit's input types:
//   TouchEvent      → types.cairo::TouchEvent
//   ButtonBounds    → types.cairo::ButtonBounds
//   RawAttestation  → types.cairo::AttestationWitness
// ============================================================

/**
 * A raw touch event captured by AccessibilityService.onMotionEvent().
 *
 * Contains the exact screen coordinates and timing information
 * needed to prove a human physically touched the display.
 *
 * Maps to Cairo circuit: `TouchEvent { x: u32, y: u32, timestamp: u64 }`
 *
 * @property x           Raw X coordinate in screen pixels (from MotionEvent.rawX)
 * @property y           Raw Y coordinate in screen pixels (from MotionEvent.rawY)
 * @property timestamp   Wall-clock time in milliseconds (System.currentTimeMillis())
 * @property eventTime   Monotonic event time in milliseconds (MotionEvent.eventTime),
 *                       used for ordering events within a single boot cycle
 */
data class TouchEvent(
    val x: Float,
    val y: Float,
    val timestamp: Long,
    val eventTime: Long,
)

/**
 * Bounding rectangle of the notification reply button.
 *
 * Extracted from AccessibilityNodeInfo.getBoundsInScreen().
 * The ZK range proof proves (x, y) lies within these bounds
 * without revealing the exact coordinates.
 *
 * Maps to Cairo circuit: `ButtonBounds { left: u32, right: u32, top: u32, bottom: u32 }`
 *
 * @property left   Left edge of the button (pixels from screen left)
 * @property top    Top edge of the button (pixels from screen top)
 * @property right  Right edge of the button (pixels from screen left)
 * @property bottom Bottom edge of the button (pixels from screen top)
 */
data class ButtonBounds(
    val left: Int,
    val top: Int,
    val right: Int,
    val bottom: Int,
) {
    /** Width of the button in pixels */
    val width: Int get() = right - left

    /** Height of the button in pixels */
    val height: Int get() = bottom - top

    /** Check if a touch point falls within these bounds (inclusive) */
    fun contains(x: Float, y: Float): Boolean {
        return x >= left && x <= right && y >= top && y <= bottom
    }

    /** Check if bounds represent a valid (non-degenerate) rectangle */
    fun isValid(): Boolean {
        return left < right && top < bottom
    }

    companion object {
        /** Create from an Android Rect (e.g. from AccessibilityNodeInfo) */
        fun fromRect(rect: Rect): ButtonBounds {
            return ButtonBounds(
                left = rect.left,
                top = rect.top,
                right = rect.right,
                bottom = rect.bottom,
            )
        }
    }
}

/**
 * Metadata about the notification being replied to.
 *
 * Extracted from the AccessibilityEvent and the notification shade.
 * The notificationId is hashed before being sent to the circuit
 * to avoid leaking the raw identifier.
 *
 * @property notificationId  Unique identifier for this notification
 *                           (derived from event text + package hash)
 * @property packageName     Package that posted the notification
 *                           (e.g. "com.whatsapp", "com.google.android.apps.messaging")
 * @property postTime        When the notification was originally posted
 *                           (milliseconds since epoch)
 */
data class NotificationInfo(
    val notificationId: String,
    val packageName: String,
    val postTime: Long,
)

/**
 * Complete raw attestation — all inputs needed for ZK proof generation.
 *
 * This is the Android-side equivalent of Cairo's `AttestationWitness`.
 * It bundles the touch event, button bounds, notification metadata,
 * and device key reference into a single object that is passed to
 * the proof builder.
 *
 * Privacy: This object contains private witness data. It is NEVER
 * sent off-device in raw form. Only the resulting ZK proof
 * (commitment + nullifier) leaves the device.
 *
 * @property touch          The captured touch event
 * @property bounds         The reply button's bounding rectangle
 * @property notification   Metadata about the notification
 * @property deviceKeyAlias Android Keystore alias for the hardware
 *                          attestation key (used to look up the key
 *                          and derive device_key_hash)
 */
data class RawAttestation(
    val touch: TouchEvent,
    val bounds: ButtonBounds,
    val notification: NotificationInfo,
    val deviceKeyAlias: String,
) {
    /**
     * Client-side validity check.
     * Mirrors Cairo's verify_range_proof: touch must be inside bounds,
     * and bounds must be a valid (non-degenerate) rectangle.
     */
    fun isValid(): Boolean {
        return bounds.isValid() && bounds.contains(touch.x, touch.y)
    }
}
