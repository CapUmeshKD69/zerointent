package com.umeshsoni.zerointent.ui

import android.content.ComponentName
import android.content.Context
import android.provider.Settings
import android.text.TextUtils
import androidx.lifecycle.LiveData
import androidx.lifecycle.MutableLiveData
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.umeshsoni.zerointent.keystore.HardwareAttestationManager
import com.umeshsoni.zerointent.model.AttestationResult
import com.umeshsoni.zerointent.network.BridgeClient
import com.umeshsoni.zerointent.service.ZeroIntentAccessibilityService
import kotlinx.coroutines.launch

/** Lightweight data class for the "last 5 attestations" list */
data class AttestationSummary(
    val notificationIdHash: String,
    val commitment: String?,
    val transactionHash: String?,
    val postedAt: Long = System.currentTimeMillis(),
)

/**
 * ViewModel for MainActivity.
 *
 * Exposes:
 *   serviceEnabled      — is the accessibility service active?
 *   isStrongBoxBacked   — is the hardware key in a secure element?
 *   recentAttestations  — last 5 attestations posted
 *   injectionCheckResult — result of the latest injection detection query
 *   isCheckingInjection — loading state for the injection check button
 *   toastMessage        — one-shot toast events
 */
class MainViewModel : ViewModel() {

    private val bridgeClient = BridgeClient.create()
    private val keystoreManager = HardwareAttestationManager()

    // ── Service status ────────────────────────────────────────
    private val _serviceEnabled = MutableLiveData(false)
    val serviceEnabled: LiveData<Boolean> = _serviceEnabled

    // ── Hardware key status ───────────────────────────────────
    private val _isStrongBoxBacked = MutableLiveData<Boolean?>(null)
    val isStrongBoxBacked: LiveData<Boolean?> = _isStrongBoxBacked

    // ── Recent attestations (max 5) ───────────────────────────
    private val _recentAttestations = MutableLiveData<List<AttestationSummary>>(emptyList())
    val recentAttestations: LiveData<List<AttestationSummary>> = _recentAttestations

    // ── Injection detection ───────────────────────────────────
    private val _injectionCheckResult = MutableLiveData<AttestationResult?>(null)
    val injectionCheckResult: LiveData<AttestationResult?> = _injectionCheckResult

    private val _isCheckingInjection = MutableLiveData(false)
    val isCheckingInjection: LiveData<Boolean> = _isCheckingInjection

    // ── One-shot toast ────────────────────────────────────────
    private val _toastMessage = MutableLiveData<String?>(null)
    val toastMessage: LiveData<String?> = _toastMessage

    // ─────────────────────────────────────────────────────────
    // Public API
    // ─────────────────────────────────────────────────────────

    /** Refresh whether the accessibility service is enabled. */
    fun refreshServiceStatus(context: Context) {
        _serviceEnabled.value = isAccessibilityServiceEnabled(
            context,
            ZeroIntentAccessibilityService::class.java,
        )
    }

    /** Check if the hardware key exists and whether it's StrongBox-backed. */
    fun refreshKeyStatus() {
        if (!keystoreManager.hasKey()) {
            _isStrongBoxBacked.value = null
            return
        }
        _isStrongBoxBacked.value = try {
            keystoreManager.isHardwareBacked()
        } catch (e: Exception) {
            null
        }
    }

    /**
     * Query the bridge for an attestation by notification ID hash.
     * Updates injectionCheckResult:
     *   success=true  → attestation found (legitimate human tap)
     *   success=false → not found (potential injection)
     */
    fun checkInjection(notificationIdHash: String) {
        if (notificationIdHash.isBlank()) {
            _toastMessage.value = "Enter a notification ID hash to check"
            return
        }
        _isCheckingInjection.value = true
        _injectionCheckResult.value = null

        viewModelScope.launch {
            val result = bridgeClient.checkAttestation(notificationIdHash.trim())
            _injectionCheckResult.postValue(result)
            _isCheckingInjection.postValue(false)
        }
    }

    /** Called by the service (or tests) when a new attestation is posted. */
    fun addAttestation(result: AttestationResult, notificationIdHash: String) {
        if (!result.success) return
        val summary = AttestationSummary(
            notificationIdHash = notificationIdHash,
            commitment = result.commitment,
            transactionHash = result.transactionHash,
        )
        val current = _recentAttestations.value.orEmpty().toMutableList()
        current.add(0, summary)              // newest first
        if (current.size > 5) current.removeAt(current.size - 1) // keep last 5
        _recentAttestations.postValue(current)
    }

    fun clearToast() {
        _toastMessage.value = null
    }

    // ─────────────────────────────────────────────────────────
    // Helpers
    // ─────────────────────────────────────────────────────────

    private fun isAccessibilityServiceEnabled(
        context: Context,
        serviceClass: Class<*>,
    ): Boolean {
        val expected = ComponentName(context, serviceClass).flattenToString()
        val enabled = Settings.Secure.getString(
            context.contentResolver,
            Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES,
        ) ?: return false

        val splitter = TextUtils.SimpleStringSplitter(':')
        splitter.setString(enabled)
        while (splitter.hasNext()) {
            if (splitter.next().equals(expected, ignoreCase = true)) return true
        }
        return false
    }
}
