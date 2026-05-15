// ============================================================
// runner.cairo
// ZeroIntent Circuits — executable entry point for proof generation
//
// This file defines the #[executable] main function that the
// Stwo prover calls when generating a STARK proof.
//
// Flow:
//   1. Stwo reads witness_input.json → deserializes into AttestationWitness
//   2. Calls main(witness) → runs verify_attestation
//   3. Returns AttestationOutput (commitment, nullifier, is_valid)
//   4. commitment and nullifier become the proof's PUBLIC OUTPUTS
//      (they are embedded in the STARK proof and can be extracted
//       by any verifier without re-executing the circuit)
//
// PUBLIC OUTPUTS
// ──────────────
// The return values of main() are the proof's public outputs:
//   - commitment : Poseidon(notification_id, timestamp, bounds_hash)
//   - nullifier  : Poseidon(commitment, device_key_hash, nonce)
//   - is_valid   : true iff touch ∈ bounds
//
// These are the ONLY values visible to the verifier (and the bridge
// server). All witness data (touch coordinates, bounds, device_key_hash,
// nonce) remains private.
// ============================================================

use zerointent_circuits::types::{AttestationWitness, AttestationOutput};
use zerointent_circuits::attestation::verify_attestation;

/// Executable entry point for proof generation.
///
/// The Stwo prover framework calls this function with the deserialized
/// witness data from witness_input.json. The return value becomes the
/// proof's public output — extractable by anyone who verifies the proof.
///
/// # Arguments
/// * `witness` — the full attestation witness (private input):
///     - touch: TouchEvent { x, y, timestamp, notification_id }
///     - bounds: ButtonBounds { left, right, top, bottom }
///     - device_key_hash: felt252
///     - nonce: felt252
///
/// # Returns
/// `AttestationOutput` — the public outputs:
///     - commitment: felt252  (PUBLIC — posted on-chain)
///     - nullifier:  felt252  (PUBLIC — consumed on-chain for replay prevention)
///     - is_valid:   bool     (PUBLIC — false means range proof failed)
#[executable]
fn main(witness: AttestationWitness) -> AttestationOutput {
    // Run the full attestation circuit:
    //   1. bounds_hash = Poseidon(left, right, top, bottom)
    //   2. commitment  = Poseidon(notification_id, timestamp, bounds_hash)
    //   3. nullifier   = Poseidon(commitment, device_key_hash, nonce)
    //   4. is_valid    = (left < right) ∧ (top < bottom) ∧ (x ∈ [left,right]) ∧ (y ∈ [top,bottom])
    let output = verify_attestation(witness);

    // All three fields of AttestationOutput are public outputs.
    // The prover embeds them in the proof; the verifier reads them
    // without needing any private witness data.
    output
}
