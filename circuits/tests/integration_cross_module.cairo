// ============================================================
// tests/integration_cross_module.cairo
// ZeroIntent Circuits — cross-module consistency tests
//
// These tests call the individual modules (hash_utils, range_proof,
// nullifier) DIRECTLY and cross-check that their outputs match
// what the attestation orchestrator produces for the same inputs.
//
// The goal: ensure no module is operating on silently transformed
// data inside the orchestrator (no hidden pre-processing).
// ============================================================

use zerointent_circuits::types::{
    TouchEvent, ButtonBounds, AttestationWitness,
};
use zerointent_circuits::attestation::verify_attestation;
use zerointent_circuits::hash_utils::{
    pedersen_hash, poseidon_hash_many, bounds_hash, commitment_hash,
};
use zerointent_circuits::range_proof::{
    touch_in_bounds, bounds_are_valid, verify_range_proof,
};
use zerointent_circuits::nullifier::compute_nullifier;

// ─────────────────────────────────────────────────────────────
// Fixtures
// ─────────────────────────────────────────────────────────────

fn make_witness(x: u32, y: u32) -> AttestationWitness {
    AttestationWitness {
        touch: TouchEvent {
            x, y,
            timestamp: 1_716_700_000_000_u64,
            notification_id: 0xABCD1234,
        },
        bounds: ButtonBounds { left: 100, right: 400, top: 50, bottom: 200 },
        device_key_hash: 0x11223344AABBCCDD,
        nonce: 0xFEDCBA9876543210,
    }
}

// ─────────────────────────────────────────────────────────────
// hash_utils ↔ attestation consistency
// ─────────────────────────────────────────────────────────────

/// bounds_hash called directly must equal the bounds component used
/// inside the commitment produced by verify_attestation.
/// We verify by reconstructing the commitment ourselves and comparing.
#[test]
fn test_bounds_hash_direct_vs_orchestrator_path() {
    let w = make_witness(250, 120);
    let b = w.bounds;

    // Direct call
    let direct_bounds_h = bounds_hash(b.left, b.right, b.top, b.bottom);

    // Reconstruct commitment using the same hash
    let t = w.touch;
    let direct_commit = commitment_hash(t.notification_id, t.timestamp.into(), direct_bounds_h);

    // Orchestrator output
    let output = verify_attestation(w);

    assert!(output.commitment == direct_commit,
        "Direct bounds_hash + commitment_hash must equal orchestrator commitment");
}

/// poseidon_hash_many of an empty span must not panic (baseline).
#[test]
fn test_poseidon_hash_empty_span_does_not_panic() {
    let empty: Array<felt252> = ArrayTrait::new();
    let _ = poseidon_hash_many(empty.span());
    // If we reach here, no panic occurred.
    assert!(true, "poseidon_hash_many(empty) must not panic");
}

/// pedersen_hash must be non-commutative: H(a, b) ≠ H(b, a) for a ≠ b.
#[test]
fn test_pedersen_hash_is_order_sensitive() {
    let a: felt252 = 0x1;
    let b: felt252 = 0x2;
    assert!(pedersen_hash(a, b) != pedersen_hash(b, a),
        "Pedersen hash must be order-sensitive (non-commutative)");
}

/// Two different spans fed to poseidon_hash_many must differ.
#[test]
fn test_poseidon_hash_many_differs_for_different_inputs() {
    let v1: Array<felt252> = array![0x1, 0x2, 0x3];
    let v2: Array<felt252> = array![0x1, 0x2, 0x4];
    assert!(poseidon_hash_many(v1.span()) != poseidon_hash_many(v2.span()),
        "poseidon_hash_many must differ for different inputs");
}

/// poseidon_hash_many must be order-sensitive.
#[test]
fn test_poseidon_hash_many_is_order_sensitive() {
    let fwd: Array<felt252> = array![0xA, 0xB, 0xC];
    let rev: Array<felt252> = array![0xC, 0xB, 0xA];
    assert!(poseidon_hash_many(fwd.span()) != poseidon_hash_many(rev.span()),
        "poseidon_hash_many must be order-sensitive");
}

// ─────────────────────────────────────────────────────────────
// range_proof ↔ attestation consistency
// ─────────────────────────────────────────────────────────────

/// verify_range_proof and the is_valid flag from verify_attestation
/// must always agree for the same witness.
#[test]
fn test_range_proof_matches_attestation_validity_inside() {
    let w = make_witness(250, 120); // inside bounds

    let range_ok   = verify_range_proof(w.touch, w.bounds);
    let attest_out = verify_attestation(w);

    assert!(range_ok == attest_out.is_valid,
        "range_proof result must match attestation is_valid (inside case)");
}

#[test]
fn test_range_proof_matches_attestation_validity_outside() {
    let w = make_witness(999, 999); // outside bounds

    let range_ok   = verify_range_proof(w.touch, w.bounds);
    let attest_out = verify_attestation(w);

    assert!(range_ok == attest_out.is_valid,
        "range_proof result must match attestation is_valid (outside case)");
}

/// bounds_are_valid and touch_in_bounds must compose correctly:
/// their AND must match verify_range_proof.
#[test]
fn test_range_proof_composition_identity() {
    let w = make_witness(250, 120);
    let composed    = bounds_are_valid(w.bounds) && touch_in_bounds(w.touch, w.bounds);
    let direct_gate = verify_range_proof(w.touch, w.bounds);
    assert!(composed == direct_gate,
        "bounds_are_valid(b) && touch_in_bounds(t,b) must equal verify_range_proof(t,b)");
}

// ─────────────────────────────────────────────────────────────
// nullifier ↔ attestation consistency
// ─────────────────────────────────────────────────────────────

/// Nullifier computed directly must match the one inside AttestationOutput.
#[test]
fn test_nullifier_direct_vs_orchestrator() {
    let w = make_witness(250, 120);

    // Reconstruct commitment the same way the orchestrator does
    let b      = w.bounds;
    let b_hash = bounds_hash(b.left, b.right, b.top, b.bottom);
    let t      = w.touch;
    let commit = commitment_hash(t.notification_id, t.timestamp.into(), b_hash);

    // Direct nullifier
    let direct_null = compute_nullifier(commit, w.device_key_hash, w.nonce);

    // Orchestrator nullifier
    let output = verify_attestation(w);

    assert!(output.nullifier == direct_null,
        "Direct compute_nullifier must match orchestrator nullifier");
}

/// Nullifier must change when device_key_hash changes, even if
/// the commitment stays the same (same notification / touch / bounds).
#[test]
fn test_nullifier_device_isolation_cross_module() {
    let w1 = make_witness(250, 120);
    let mut w2 = make_witness(250, 120);
    w2.device_key_hash = 0xDEADDEADDEADDEAD;

    let out1 = verify_attestation(w1);
    let out2 = verify_attestation(w2);

    // Same notification + touch + bounds → same commitment
    assert!(out1.commitment == out2.commitment,
        "Same notification/touch/bounds must produce same commitment regardless of device key");
    // Different device key → different nullifier
    assert!(out1.nullifier != out2.nullifier,
        "Different device keys must produce different nullifiers");
}

// ─────────────────────────────────────────────────────────────
// Hash function avalanche — cross-module sanity
// ─────────────────────────────────────────────────────────────

/// A 1-bit change in notification_id must produce a completely
/// different commitment (hash avalanche / preimage resistance check).
#[test]
fn test_commitment_avalanche_on_notification_id_flip() {
    let w1 = make_witness(250, 120);
    let mut w2 = make_witness(250, 120);
    // Flip the lowest bit of notification_id
    w2.touch.notification_id = w1.touch.notification_id ^ 0x1;

    let out1 = verify_attestation(w1);
    let out2 = verify_attestation(w2);

    assert!(out1.commitment != out2.commitment,
        "1-bit flip in notification_id must change commitment (avalanche)");
}

/// A 1-bit change in a bounds coordinate must produce a completely
/// different commitment.
#[test]
fn test_commitment_avalanche_on_bounds_flip() {
    let w1 = make_witness(250, 120);
    let mut w2 = make_witness(250, 120);
    w2.bounds.left = w1.bounds.left ^ 0x1;

    let out1 = verify_attestation(w1);
    let out2 = verify_attestation(w2);

    assert!(out1.commitment != out2.commitment,
        "1-bit flip in bounds.left must change commitment (avalanche)");
}
