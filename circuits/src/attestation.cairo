// ============================================================
// attestation.cairo
// ZeroIntent Circuits — full witness attestation circuit
//
// Given an AttestationWitness (private inputs), this module:
//   1. Validates the bounding box.
//   2. Range-proves the touch lies within the button.
//   3. Computes the interaction commitment.
//   4. Derives the nullifier.
//   5. Returns the public AttestationOutput.
//
// This is the top-level circuit entry point — everything else
// (hash_utils, range_proof, nullifier) is called from here.
// ============================================================

use zerointent_circuits::types::{AttestationWitness, AttestationOutput};
use zerointent_circuits::hash_utils::{bounds_hash, commitment_hash};
use zerointent_circuits::range_proof::verify_range_proof;
use zerointent_circuits::nullifier::compute_nullifier;

// ─────────────────────────────────────────────────────────────
// Main circuit gate
// ─────────────────────────────────────────────────────────────

/// Verify a full notification-interaction attestation.
///
/// This is the primary public function of the circuits crate.
/// It takes the complete private witness and returns the
/// attestation's public outputs (commitment, nullifier, validity flag).
///
/// ## Circuit logic
///
/// ```text
/// bounds_h      = Poseidon(left, right, top, bottom)
/// commitment    = Poseidon(notification_id, timestamp, bounds_h)
/// nullifier     = Poseidon(commitment, device_key_hash, nonce)
/// is_valid      = bounds_valid(bounds) ∧ touch_in_bounds(touch, bounds)
/// ```
///
/// ## Private inputs (witness)
/// - `witness.touch`           — raw TouchEvent (x, y, timestamp, notification_id)
/// - `witness.bounds`          — ButtonBounds (left, right, top, bottom)
/// - `witness.device_key_hash` — Pedersen hash of device attestation key
/// - `witness.nonce`           — per-interaction random blinding factor
///
/// ## Public outputs
/// - `commitment`  — binds notification + timestamp + bounds
/// - `nullifier`   — consumed on-chain to prevent replay
/// - `is_valid`    — combined validity flag
///
/// # Returns
/// `AttestationOutput` — always returns a struct; check `is_valid`
/// before accepting the commitment / nullifier on-chain.
pub fn verify_attestation(witness: AttestationWitness) -> AttestationOutput {
    // Step 1 — Hash the button bounds into a single commitment component.
    let b = witness.bounds;
    let b_hash = bounds_hash(b.left, b.right, b.top, b.bottom);

    // Step 2 — Build the interaction commitment.
    //   Poseidon(notification_id, timestamp_as_felt, bounds_hash)
    let t = witness.touch;
    let timestamp_felt: felt252 = t.timestamp.into();
    let commit = commitment_hash(t.notification_id, timestamp_felt, b_hash);

    // Step 3 — Derive the nullifier from the commitment and device secret.
    let null = compute_nullifier(commit, witness.device_key_hash, witness.nonce);

    // Step 4 — Range proof: is the touch inside the button?
    let valid = verify_range_proof(witness.touch, witness.bounds);

    AttestationOutput {
        commitment: commit,
        nullifier: null,
        is_valid: valid,
    }
}

// ─────────────────────────────────────────────────────────────
// Partial helpers (useful for off-circuit testing / debugging)
// ─────────────────────────────────────────────────────────────

/// Compute only the commitment component of an attestation without
/// running the full range proof.  Useful for building Merkle trees
/// of committed interactions off-circuit.
pub fn compute_commitment_only(witness: AttestationWitness) -> felt252 {
    let b = witness.bounds;
    let b_hash = bounds_hash(b.left, b.right, b.top, b.bottom);
    let t = witness.touch;
    commitment_hash(t.notification_id, t.timestamp.into(), b_hash)
}
