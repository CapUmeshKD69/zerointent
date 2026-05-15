// ============================================================
// tests/test_attestation.cairo
// ZeroIntent Circuits — unit tests for attestation module
// ============================================================

use zerointent_circuits::types::{
    TouchEvent, ButtonBounds, AttestationWitness, AttestationOutput,
};
use zerointent_circuits::attestation::{verify_attestation, compute_commitment_only};
use zerointent_circuits::hash_utils::{bounds_hash, commitment_hash};

// ─────────────────────────────────────────────────────────────
// Shared fixture
// ─────────────────────────────────────────────────────────────

fn valid_witness() -> AttestationWitness {
    AttestationWitness {
        touch: TouchEvent {
            x: 250,
            y: 125,
            timestamp: 1_700_000_000_000_u64,
            notification_id: 0xDEAD,
        },
        bounds: ButtonBounds { left: 200, right: 300, top: 100, bottom: 150 },
        device_key_hash: 0xCAFEBABE,
        nonce: 0xABCDEF,
    }
}

fn witness_with_touch_outside() -> AttestationWitness {
    AttestationWitness {
        touch: TouchEvent {
            x: 500, // outside [200, 300]
            y: 125,
            timestamp: 1_700_000_000_000_u64,
            notification_id: 0xDEAD,
        },
        bounds: ButtonBounds { left: 200, right: 300, top: 100, bottom: 150 },
        device_key_hash: 0xCAFEBABE,
        nonce: 0xABCDEF,
    }
}

fn witness_with_bad_bounds() -> AttestationWitness {
    AttestationWitness {
        touch: TouchEvent {
            x: 250,
            y: 125,
            timestamp: 1_700_000_000_000_u64,
            notification_id: 0xDEAD,
        },
        bounds: ButtonBounds { left: 300, right: 200, top: 150, bottom: 100 }, // inverted
        device_key_hash: 0xCAFEBABE,
        nonce: 0xABCDEF,
    }
}

// ─────────────────────────────────────────────────────────────
// verify_attestation — happy path
// ─────────────────────────────────────────────────────────────

#[test]
fn test_valid_attestation_is_valid() {
    let output = verify_attestation(valid_witness());
    assert!(output.is_valid, "Valid witness should produce is_valid = true");
}

#[test]
fn test_valid_attestation_commitment_nonzero() {
    let output = verify_attestation(valid_witness());
    assert!(output.commitment != 0, "Commitment should never be zero for real inputs");
}

#[test]
fn test_valid_attestation_nullifier_nonzero() {
    let output = verify_attestation(valid_witness());
    assert!(output.nullifier != 0, "Nullifier should never be zero for real inputs");
}

#[test]
fn test_commitment_differs_from_nullifier() {
    let output = verify_attestation(valid_witness());
    assert!(output.commitment != output.nullifier, "Commitment and nullifier must be distinct");
}

// ─────────────────────────────────────────────────────────────
// verify_attestation — failure cases
// ─────────────────────────────────────────────────────────────

#[test]
fn test_touch_outside_yields_invalid() {
    let output = verify_attestation(witness_with_touch_outside());
    assert!(!output.is_valid, "Touch outside bounds must produce is_valid = false");
}

#[test]
fn test_bad_bounds_yields_invalid() {
    let output = verify_attestation(witness_with_bad_bounds());
    assert!(!output.is_valid, "Inverted bounds must produce is_valid = false");
}

/// Even an invalid proof still produces deterministic commitment / nullifier
/// values (they just shouldn't be accepted on-chain if is_valid is false).
#[test]
fn test_invalid_proof_still_has_commitment() {
    let out_invalid = verify_attestation(witness_with_touch_outside());
    assert!(out_invalid.commitment != 0, "Commitment exists even for invalid proof");
}

// ─────────────────────────────────────────────────────────────
// Determinism — same inputs must always produce same outputs
// ─────────────────────────────────────────────────────────────

#[test]
fn test_attestation_is_deterministic() {
    let out1 = verify_attestation(valid_witness());
    let out2 = verify_attestation(valid_witness());
    assert!(out1.commitment == out2.commitment, "Commitment must be deterministic");
    assert!(out1.nullifier == out2.nullifier, "Nullifier must be deterministic");
    assert!(out1.is_valid == out2.is_valid, "Validity must be deterministic");
}

// ─────────────────────────────────────────────────────────────
// Nonce sensitivity — different nonce → different nullifier
// ─────────────────────────────────────────────────────────────

#[test]
fn test_different_nonce_changes_nullifier() {
    let w1 = valid_witness();
    let mut w2 = valid_witness();
    w2.nonce = 0x999999;

    let out1 = verify_attestation(w1);
    let out2 = verify_attestation(w2);

    // Commitment does NOT include nonce — it should be the same.
    assert!(out1.commitment == out2.commitment, "Commitment must be nonce-independent");
    // Nullifier DOES include nonce — it must differ.
    assert!(out1.nullifier != out2.nullifier, "Different nonces must produce different nullifiers");
}

// ─────────────────────────────────────────────────────────────
// compute_commitment_only helper
// ─────────────────────────────────────────────────────────────

#[test]
fn test_compute_commitment_only_matches_full_path() {
    let w = valid_witness();
    let full_output = verify_attestation(w);
    let partial = compute_commitment_only(w);
    assert!(
        full_output.commitment == partial,
        "compute_commitment_only must match commitment from verify_attestation",
    );
}
