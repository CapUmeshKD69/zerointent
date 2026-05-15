package com.umeshsoni.zerointent.ui

import android.content.Intent
import android.os.Bundle
import android.provider.Settings
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.Toast
import androidx.activity.viewModels
import androidx.appcompat.app.AppCompatActivity
import androidx.recyclerview.widget.DiffUtil
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.ListAdapter
import androidx.recyclerview.widget.RecyclerView
import com.umeshsoni.zerointent.R
import com.umeshsoni.zerointent.databinding.ActivityMainBinding
import com.umeshsoni.zerointent.databinding.ItemAttestationBinding
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Main activity — Material Design 3 dashboard for ZeroIntent.
 *
 * Shows:
 *   • Service status card (enabled / disabled)
 *   • "Enable Accessibility Service" button → opens Settings
 *   • Hardware key status card (StrongBox / TEE / not generated)
 *   • RecyclerView of last 5 attestations posted
 *   • Injection detection: text field + "Check" button
 */
class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding
    private val viewModel: MainViewModel by viewModels()
    private val attestationAdapter = AttestationAdapter()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        setupRecyclerView()
        setupClickListeners()
        observeViewModel()
    }

    override fun onResume() {
        super.onResume()
        viewModel.refreshServiceStatus(this)
        viewModel.refreshKeyStatus()
    }

    // ─────────────────────────────────────────────────────────
    // Setup
    // ─────────────────────────────────────────────────────────

    private fun setupRecyclerView() {
        binding.rvAttestations.apply {
            layoutManager = LinearLayoutManager(this@MainActivity)
            adapter = attestationAdapter
        }
    }

    private fun setupClickListeners() {
        // Open system Accessibility Settings
        binding.btnEnableService.setOnClickListener {
            startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
        }

        // Injection detection check
        binding.btnCheckInjection.setOnClickListener {
            val hash = binding.etNotificationHash.text?.toString() ?: ""
            viewModel.checkInjection(hash)
        }
    }

    // ─────────────────────────────────────────────────────────
    // Observers
    // ─────────────────────────────────────────────────────────

    private fun observeViewModel() {
        // ── Service status card ───────────────────────────────
        viewModel.serviceEnabled.observe(this) { enabled ->
            if (enabled) {
                binding.tvServiceStatus.text = "✓  Accessibility Service: ENABLED"
                binding.tvServiceStatus.setBackgroundColor(
                    getColor(com.google.android.material.R.color.design_default_color_primary)
                )
                binding.btnEnableService.text = "Service Settings"
            } else {
                binding.tvServiceStatus.text = "✗  Accessibility Service: DISABLED"
                binding.tvServiceStatus.setBackgroundColor(
                    getColor(android.R.color.holo_red_dark)
                )
                binding.btnEnableService.text = "Enable Accessibility Service"
            }
        }

        // ── Hardware key status card ──────────────────────────
        viewModel.isStrongBoxBacked.observe(this) { strongBox ->
            binding.tvKeyStatus.text = when (strongBox) {
                true  -> "✓  Hardware Key: StrongBox (Secure Element)"
                false -> "✓  Hardware Key: TEE (TrustZone)"
                null  -> "✗  Hardware Key: Not generated"
            }
        }

        // ── Recent attestations list ──────────────────────────
        viewModel.recentAttestations.observe(this) { list ->
            attestationAdapter.submitList(list)
            binding.tvNoAttestations.visibility =
                if (list.isEmpty()) View.VISIBLE else View.GONE
        }

        // ── Injection check result ────────────────────────────
        viewModel.isCheckingInjection.observe(this) { checking ->
            binding.btnCheckInjection.isEnabled = !checking
            binding.btnCheckInjection.text = if (checking) "Checking..." else "Check"
            binding.tvInjectionResult.visibility = if (checking) View.GONE else View.VISIBLE
        }

        viewModel.injectionCheckResult.observe(this) { result ->
            if (result == null) {
                binding.tvInjectionResult.visibility = View.GONE
                return@observe
            }
            binding.tvInjectionResult.visibility = View.VISIBLE
            if (result.success) {
                binding.tvInjectionResult.text =
                    "✓ LEGITIMATE — Attestation found on-chain\n" +
                    "TX: ${result.transactionHash?.take(18)}..."
                binding.tvInjectionResult.setTextColor(getColor(android.R.color.holo_green_dark))
            } else {
                binding.tvInjectionResult.text =
                    "⚠ INJECTION DETECTED — No attestation found\n${result.error ?: ""}"
                binding.tvInjectionResult.setTextColor(getColor(android.R.color.holo_red_dark))
            }
        }

        // ── Toast ─────────────────────────────────────────────
        viewModel.toastMessage.observe(this) { msg ->
            msg?.let {
                Toast.makeText(this, it, Toast.LENGTH_SHORT).show()
                viewModel.clearToast()
            }
        }
    }
}

// ─────────────────────────────────────────────────────────────
// RecyclerView Adapter — last 5 attestations
// ─────────────────────────────────────────────────────────────

private class AttestationAdapter :
    ListAdapter<AttestationSummary, AttestationAdapter.ViewHolder>(DIFF_CALLBACK) {

    private val dateFormat = SimpleDateFormat("HH:mm:ss", Locale.getDefault())

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): ViewHolder {
        val binding = ItemAttestationBinding.inflate(
            LayoutInflater.from(parent.context), parent, false
        )
        return ViewHolder(binding)
    }

    override fun onBindViewHolder(holder: ViewHolder, position: Int) {
        holder.bind(getItem(position))
    }

    inner class ViewHolder(
        private val binding: ItemAttestationBinding,
    ) : RecyclerView.ViewHolder(binding.root) {

        fun bind(summary: AttestationSummary) {
            binding.tvHash.text = "ID: …${summary.notificationIdHash.takeLast(12)}"
            binding.tvTx.text = summary.transactionHash
                ?.let { "TX: …${it.takeLast(12)}" }
                ?: "TX: pending"
            binding.tvTime.text = dateFormat.format(Date(summary.postedAt))
        }
    }

    companion object {
        private val DIFF_CALLBACK = object : DiffUtil.ItemCallback<AttestationSummary>() {
            override fun areItemsTheSame(a: AttestationSummary, b: AttestationSummary) =
                a.notificationIdHash == b.notificationIdHash && a.postedAt == b.postedAt

            override fun areContentsTheSame(a: AttestationSummary, b: AttestationSummary) =
                a == b
        }
    }
}
