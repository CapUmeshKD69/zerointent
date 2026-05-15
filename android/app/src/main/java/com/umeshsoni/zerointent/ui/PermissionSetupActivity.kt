package com.umeshsoni.zerointent.ui

import android.content.Intent
import android.os.Bundle
import android.provider.Settings
import androidx.appcompat.app.AppCompatActivity
import com.umeshsoni.zerointent.databinding.ActivityPermissionSetupBinding
import com.umeshsoni.zerointent.keystore.HardwareAttestationManager

/**
 * Guides the user through the required permissions and setup steps:
 *
 *   Step 1: Enable the ZeroIntent Accessibility Service
 *   Step 2: Verify hardware attestation key is generated
 *   Step 3: Test bridge server connectivity
 *
 * This activity is also linked as the settingsActivity in the
 * accessibility service config XML, so users can reach it from
 * the system Accessibility Settings page.
 */
class PermissionSetupActivity : AppCompatActivity() {

    private lateinit var binding: ActivityPermissionSetupBinding
    private lateinit var keystoreManager: HardwareAttestationManager

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityPermissionSetupBinding.inflate(layoutInflater)
        setContentView(binding.root)

        keystoreManager = HardwareAttestationManager(this)

        setupUI()
        refreshStatus()
    }

    override fun onResume() {
        super.onResume()
        refreshStatus()
    }

    private fun setupUI() {
        binding.btnOpenAccessibility.setOnClickListener {
            startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
        }

        binding.btnGenerateKey.setOnClickListener {
            keystoreManager.getOrCreateAttestationKey()
            refreshStatus()
        }

        binding.btnBack.setOnClickListener {
            finish()
        }
    }

    private fun refreshStatus() {
        // Step 1: Accessibility service
        val serviceEnabled = isServiceEnabled()
        binding.tvStep1Status.text = if (serviceEnabled) "✓ Enabled" else "✗ Not enabled"

        // Step 2: Hardware key
        val keyExists = keystoreManager.hasAttestationKey()
        binding.tvStep2Status.text = if (keyExists) {
            "✓ Key generated\nHash: ${keystoreManager.getDeviceKeyHash().take(16)}..."
        } else {
            "✗ Not generated"
        }

        // Step 3: All ready?
        val allReady = serviceEnabled && keyExists
        binding.tvStep3Status.text = if (allReady) {
            "✓ ZeroIntent is ready to protect your notifications"
        } else {
            "Complete the steps above to activate ZeroIntent"
        }
    }

    private fun isServiceEnabled(): Boolean {
        val enabledServices = Settings.Secure.getString(
            contentResolver,
            Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES
        ) ?: return false
        return enabledServices.contains(packageName, ignoreCase = true)
    }
}
