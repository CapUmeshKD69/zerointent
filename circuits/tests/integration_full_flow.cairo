// ============================================================
// tests/integration_full_flow.cairo
// ZeroIntent Circuits — end-to-end integration tests
//
// These tests exercise the COMPLETE attestation pipeline,
// crossing every module boundary:
//
//   AttestationWitness
//       │
//       ▼
//   range_proof::verify_range_proof     ← coordinate gate
//       │
//       ▼
//   hash_utils::bounds_hash             ← encode bounding box
//       │
//   hash_utils::commitment_hash         ← bind notification + time + bounds
//       │
//       ▼
//   nullifier::compute_nullifier        ← replay-protection tag
//       │
//       ▼
//   attestation::verify_attestation     ← orchestrator
//       │
//       ▼
//   AttestationOutput { commitment, nullifier, is_valid }
//
// Run with:   snforge test  (or  scarb test)
// ============================================================

use zerointent_circuits::types::{
    TouchEvent, ButtonBounds, AttestationWitness, AttestationOutput,
};
use zerointent_circuits::attestation::{verify_attestation, compute_commitment_only};
use zerointent_circuits::hash_utils::{
    pedersen_hash, poseidon_hash_many, bounds_hash, commitment_hash,
};
use zerointent_circuits::range_proof::verify_range_proof;
use zerointent_circuits::nullifier::{compute_nullifier, compute_session_nullifier};

// ─────────────────────────────────────────────────────────────
// Shared test fixtures
// ─────────────────────────────────────────────────────────────

/// A realistic notification-reply scenario:
/// 100×50 px "Reply" button at (200,100)→(300,150).
/// Touch at (240, 130) — well inside the button.
fn realistic_witness() -> AttestationWitness {
    AttestationWitness {
        touch: TouchEvent {
            x: 240,
            y: 130,
            timestamp: 1_716_700_000_000_u64,   // ~ May 2026 Unix ms
            notification_id: 0x7A65726F696E74,  // "zeroint" in hex
        },
        bounds: ButtonBounds { left: 200, right: 300, top: 100, bottom: 150 },
        device_key_hash: 0xDEADBEEFCAFE0001,
        nonce: 0x0102030405060708,
    }
}

// ─────────────────────────────────────────────────────────────
// 1 — Happy-path: valid human interaction
// ─────────────────────────────────────────────────────────────

/// The primary integration test: a genuine touch inside the button
/// must produce a valid, non-zero attestation output.
#[test]
fn test_happy_path_full_pipeline() {
    let witness = realistic_witness();
    let output = verify_attestation(witness);

    assert!(output.is_valid,      "Valid human touch must pass attestation");
    assert!(output.commitment != 0, "Commitment must be non-zero");
    assert!(output.nullifier  != 0, "Nullifier must be non-zero");
}

/// Manually rebuild every intermediate value and confirm they all
/// match the orchestrator's output — verifies no module is bypassed.
#[test]
fn test_all_intermediate_values_match_orchestrator() {
    let w = realistic_witness();

    // Recompute bounds hash manually
    let b = w.bounds;
    let b_hash_manual = bounds_hash(b.left, b.right, b.top, b.bottom);

    // Recompute commitment manually
    let t = w.touch;
    let commit_manual = commitment_hash(
        t.notification_id,
        t.timestamp.into(),
        b_hash_manual,
    );

    // Recompute nullifier manually
    let null_manual = compute_nullifier(commit_manual, w.device_key_hash, w.nonce);

    // Run via orchestrator
    let output = verify_attestation(w);

    assert!(output.commitment == commit_manual,
        "Orchestrator commitment must match manual recomputation");
    assert!(output.nullifier == null_manual,
        "Orchestrator nullifier must match manual recomputation");
}

/// compute_commitment_only must agree with the full path commitment.
#[test]
fn test_commitment_only_helper_matches_full_output() {
    let w = realistic_witness();
    let full   = verify_attestation(w);
    let partial = compute_commitment_only(w);
    assert!(full.commitment == partial,
        "compute_commitment_only must equal verify_attestation commitment");
}

// ─────────────────────────────────────────────────────────────
// 2 — Injection simulation: no human touch → is_valid = false
// ─────────────────────────────────────────────────────────────

/// Simulates a server-side silent injection: the touch coordinates are
/// fabricated and fall outside the button bounds.
/// The commitment and nullifier are still computed (the server can always
/// hash) but is_valid must be false — the on-chain contract must reject it.
#[test]
fn test_silent_injection_detected_via_out_of_bounds_touch() {
    let injected = AttestationWitness {
        touch: TouchEvent {
            x: 999,   // outside [200, 300] — fabricated coordinate
            y: 999,   // outside [100, 150] — fabricated coordinate
            timestamp: 1_716_700_000_000_u64,
            notification_id: 0x7A65726F696E74,
        },
        bounds: ButtonBounds { left: 200, right: 300, top: 100, bottom: 150 },
        device_key_hash: 0xDEADBEEFCAFE0001,
        nonce: 0x0102030405060708,
    };

    let output = verify_attestation(injected);
    assert!(!output.is_valid, "Fabricated out-of-bounds touch must fail attestation");
}

/// Simulates corrupted / inverted bounds (attacker tampering).
#[test]
fn test_tampered_bounds_detected() {
    let tampered = AttestationWitness {
        touch: TouchEvent {
            x: 240, y: 130,
            timestamp: 1_716_700_000_000_u64,
            notification_id: 0x1,
        },
        // Bounds are inverted — geometrically incoherent
        bounds: ButtonBounds { left: 300, right: 200, top: 150, bottom: 100 },
        device_key_hash: 0xDEAD,
        nonce: 0xBEEF,
    };

    let output = verify_attestation(tampered);
    assert!(!output.is_valid, "Inverted / tampered bounds must fail attestation");
}

// ─────────────────────────────────────────────────────────────
// 3 — Determinism across the full pipeline
// ─────────────────────────────────────────────────────────────

/// Running the circuit twice on identical input must yield identical output.
/// This validates that Cairo's hash builtins are stateless / pure.
#[test]
fn test_full_pipeline_is_deterministic() {
    let w = realistic_witness();
    let out_a = verify_attestation(w);
    let out_b = verify_attestation(w);
    assert!(out_a.commitment == out_b.commitment, "Commitment must be deterministic");
    assert!(out_a.nullifier  == out_b.nullifier,  "Nullifier must be deterministic");
    assert!(out_a.is_valid   == out_b.is_valid,   "Validity must be deterministic");
}

// ─────────────────────────────────────────────────────────────
// 4 — Commitment / nullifier independence
// ─────────────────────────────────────────────────────────────

/// Different notification IDs must produce different commitments.
#[test]
fn test_different_notification_id_changes_commitment() {
    let mut w1 = realistic_witness();
    let mut w2 = realistic_witness();
    w2.touch.notification_id = 0xFFFFFFFF;

    let out1 = verify_attestation(w1);
    let out2 = verify_attestation(w2);
    assert!(out1.commitment != out2.commitment,
        "Different notification_id must change commitment");
}

/// Changing the timestamp must change the commitment.
#[test]
fn test_different_timestamp_changes_commitment() {
    let mut w1 = realistic_witness();
    let mut w2 = realistic_witness();
    w2.touch.timestamp = w1.touch.timestamp + 1;

    let out1 = verify_attestation(w1);
    let out2 = verify_attestation(w2);
    assert!(out1.commitment != out2.commitment,
        "Different timestamp must change commitment");
}

/// Different bounds must produce different commitments.
#[test]
fn test_different_bounds_changes_commitment() {
    let mut w2 = realistic_witness();
    w2.bounds = ButtonBounds { left: 100, right: 200, top: 50, bottom: 80 };

    let out1 = verify_attestation(realistic_witness());
    let out2 = verify_attestation(w2);
    assert!(out1.commitment != out2.commitment,
        "Different button bounds must change commitment");
}

/// Commitment must NOT change when only the nonce changes.
/// (nonce only affects the nullifier, not the commitment)
#[test]
fn test_nonce_does_not_affect_commitment() {
    let mut w1 = realistic_witness();
    let mut w2 = realistic_witness();
    w2.nonce = 0xDEADDEADDEAD;

    let out1 = verify_attestation(w1);
    let out2 = verify_attestation(w2);
    assert!(out1.commitment == out2.commitment,
        "Nonce must not influence commitment (commitment is nonce-independent)");
    assert!(out1.nullifier != out2.nullifier,
        "Different nonce must change nullifier");
}

// ─────────────────────────────────────────────────────────────
// 5 — Boundary touches (edge of button)
// ─────────────────────────────────────────────────────────────

/// Touch exactly on the left edge must be valid.
#[test]
fn test_boundary_touch_left_edge_valid() {
    let mut w = realistic_witness();
    w.touch.x = w.bounds.left;  // x = 200
    let output = verify_attestation(w);
    assert!(output.is_valid, "Touch on left edge must be valid");
}

/// Touch exactly on the right edge must be valid.
#[test]
fn test_boundary_touch_right_edge_valid() {
    let mut w = realistic_witness();
    w.touch.x = w.bounds.right; // x = 300
    let output = verify_attestation(w);
    assert!(output.is_valid, "Touch on right edge must be valid");
}

/// Touch exactly on the top edge must be valid.
#[test]
fn test_boundary_touch_top_edge_valid() {
    let mut w = realistic_witness();
    w.touch.y = w.bounds.top;   // y = 100
    let output = verify_attestation(w);
    assert!(output.is_valid, "Touch on top edge must be valid");
}

/// Touch exactly on the bottom edge must be valid.
#[test]
fn test_boundary_touch_bottom_edge_valid() {
    let mut w = realistic_witness();
    w.touch.y = w.bounds.bottom; // y = 150
    let output = verify_attestation(w);
    assert!(output.is_valid, "Touch on bottom edge must be valid");
}

/// One pixel beyond the right edge must be invalid.
#[test]
fn test_one_pixel_beyond_right_is_invalid() {
    let mut w = realistic_witness();
    w.touch.x = w.bounds.right + 1; // x = 301
    let output = verify_attestation(w);
    assert!(!output.is_valid, "Touch one pixel past right must be invalid");
}
