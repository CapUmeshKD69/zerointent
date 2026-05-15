// ============================================================
// tests/integration_security_properties.cairo
// ZeroIntent Circuits — security property integration tests
//
// These tests verify the cryptographic security guarantees
// described in the ZeroIntent research proposal:
//
//   SP-1  Nullifier uniqueness (replay prevention)
//   SP-2  Commitment binding (cannot swap notification_id post-commit)
//   SP-3  Device isolation (device A's nullifier ≠ device B's for same event)
//   SP-4  Session nullifier domain separation
//   SP-5  Nonce blinding (commitment unchanged, nullifier differs)
//   SP-6  Zero-input rejection (trivial inputs must not pass)
//   SP-7  Cross-notification non-collision
//   SP-8  Timestamp binding (different timestamp → different commitment)
//
// Run with:  snforge test  (or  scarb test)
// ============================================================

use zerointent_circuits::types::{
    TouchEvent, ButtonBounds, AttestationWitness,
};
use zerointent_circuits::attestation::verify_attestation;
use zerointent_circuits::hash_utils::{
    pedersen_hash, poseidon_hash_many, bounds_hash, commitment_hash,
};
use zerointent_circuits::nullifier::{compute_nullifier, compute_session_nullifier};
use zerointent_circuits::range_proof::verify_range_proof;

// ─────────────────────────────────────────────────────────────
// Fixture
// ─────────────────────────────────────────────────────────────

fn base_witness() -> AttestationWitness {
    AttestationWitness {
        touch: TouchEvent {
            x: 250, y: 125,
            timestamp: 1_716_000_000_000_u64,
            notification_id: 0xDEAD_BEEF,
        },
        bounds: ButtonBounds { left: 200, right: 300, top: 100, bottom: 150 },
        device_key_hash: 0x1111_2222_3333_4444,
        nonce: 0xAAAA_BBBB_CCCC_DDDD,
    }
}

// ─────────────────────────────────────────────────────────────
// SP-1 — Nullifier uniqueness (replay prevention)
// ─────────────────────────────────────────────────────────────

/// Two identical interactions with DIFFERENT nonces must produce
/// different nullifiers — the nonce is the blinding factor that
/// prevents the on-chain registry from equating two submissions.
#[test]
fn sp1_different_nonces_prevent_replay() {
    let mut w1 = base_witness();
    let mut w2 = base_witness();
    w2.nonce = w1.nonce + 1;

    let out1 = verify_attestation(w1);
    let out2 = verify_attestation(w2);

    assert!(out1.nullifier != out2.nullifier,
        "SP-1: Different nonces must produce different nullifiers (replay prevention)");
}

/// Exact same witness twice must produce the same nullifier.
/// (On-chain, the second submission would be rejected by the nullifier set.)
#[test]
fn sp1_same_witness_produces_same_nullifier_enabling_on_chain_rejection() {
    let out1 = verify_attestation(base_witness());
    let out2 = verify_attestation(base_witness());
    assert!(out1.nullifier == out2.nullifier,
        "SP-1: Identical witness must produce identical nullifier so on-chain set can reject it");
}

// ─────────────────────────────────────────────────────────────
// SP-2 — Commitment binding
// ─────────────────────────────────────────────────────────────

/// Swapping notification_id post-commitment must change the commitment.
/// Proves the commitment binds the notification identity.
#[test]
fn sp2_commitment_binds_notification_id() {
    let w1 = base_witness();
    let mut w2 = base_witness();
    w2.touch.notification_id = 0xFFFF_0000;

    let out1 = verify_attestation(w1);
    let out2 = verify_attestation(w2);

    assert!(out1.commitment != out2.commitment,
        "SP-2: Commitment must bind notification_id");
}

/// Changing the button bounds must change the commitment.
/// Proves a server cannot substitute a different notification's button region.
#[test]
fn sp2_commitment_binds_button_bounds() {
    let w1 = base_witness();
    let mut w2 = base_witness();
    w2.bounds = ButtonBounds { left: 0, right: 1000, top: 0, bottom: 1000 };

    let out1 = verify_attestation(w1);
    let out2 = verify_attestation(w2);

    assert!(out1.commitment != out2.commitment,
        "SP-2: Commitment must bind button bounds (cannot substitute a larger region)");
}

// ─────────────────────────────────────────────────────────────
// SP-3 — Device isolation
// ─────────────────────────────────────────────────────────────

/// Device A and Device B interacting with the same notification at the
/// same time must produce different nullifiers.
/// Ensures nullifiers are device-scoped and cannot be cross-used.
#[test]
fn sp3_different_devices_produce_different_nullifiers() {
    let w_device_a = base_witness(); // device_key_hash = 0x1111_2222_3333_4444

    let mut w_device_b = base_witness();
    w_device_b.device_key_hash = 0x9999_AAAA_BBBB_CCCC;

    let out_a = verify_attestation(w_device_a);
    let out_b = verify_attestation(w_device_b);

    // Same notification → same commitment (commitment is device-agnostic by design)
    assert!(out_a.commitment == out_b.commitment,
        "SP-3: Commitment must be the same for same notification/touch/bounds regardless of device");

    // Different device → different nullifier (nullifier is device-scoped)
    assert!(out_a.nullifier != out_b.nullifier,
        "SP-3: Different devices must produce different nullifiers (device isolation)");
}

// ─────────────────────────────────────────────────────────────
// SP-4 — Session nullifier domain separation
// ─────────────────────────────────────────────────────────────

/// A session nullifier for device D, session S must not collide with
/// any interaction nullifier that uses commitment C, device D, nonce N —
/// even when C == S (degenerate case).
/// Validates that the domain separator in compute_session_nullifier works.
#[test]
fn sp4_session_nullifier_does_not_collide_with_interaction_nullifier() {
    // 0xDE71CE = device mnemonic (D,E,7,1,C,E — all valid hex)
    let device: felt252    = 0xDE71CE;
    // 0xABCDE  = shared-value mnemonic (A,B,C,D,E — all valid hex)
    let shared_val: felt252 = 0xABCDE;

    // Interaction nullifier: Poseidon(commitment=shared_val, device, nonce=0)
    let interaction_null = compute_nullifier(shared_val, device, 0);

    // Session nullifier: Poseidon(device, session_id=shared_val, domain_sep)
    let session_null = compute_session_nullifier(device, shared_val);

    assert!(interaction_null != session_null,
        "SP-4: Session nullifiers must be in a separate domain from interaction nullifiers");
}

/// Two sessions of the same device must produce different session nullifiers.
#[test]
fn sp4_different_sessions_have_different_nullifiers() {
    let device: felt252 = 0xDE71CE;
    let sn1 = compute_session_nullifier(device, 0x01);
    let sn2 = compute_session_nullifier(device, 0x02);
    assert!(sn1 != sn2,
        "SP-4: Different sessions of same device must produce different session nullifiers");
}

// ─────────────────────────────────────────────────────────────
// SP-5 — Nonce blinding
// ─────────────────────────────────────────────────────────────

/// The nonce must blind the nullifier without affecting the commitment.
/// This is the core privacy guarantee: a verifier who knows only the
/// public commitment cannot determine the nonce, and therefore cannot
/// correlate proofs from the same device across different interactions.
#[test]
fn sp5_nonce_blinds_nullifier_without_changing_commitment() {
    let base = base_witness();
    let mut blinded = base_witness();
    blinded.nonce = 0xFEFEFEFEFEFEFEFE;

    let out_base    = verify_attestation(base);
    let out_blinded = verify_attestation(blinded);

    assert!(out_base.commitment == out_blinded.commitment,
        "SP-5: Nonce must NOT change the commitment (commitment is nonce-independent)");
    assert!(out_base.nullifier != out_blinded.nullifier,
        "SP-5: Nonce MUST change the nullifier (nonce provides blinding)");
}

// ─────────────────────────────────────────────────────────────
// SP-6 — Zero-input rejection
// ─────────────────────────────────────────────────────────────

/// A witness where the touch is at (0,0) and bounds are valid but start
/// at (1,1) must be rejected — ensures the circuit does not silently
/// accept default/zeroed inputs.
#[test]
fn sp6_zero_touch_outside_nonzero_bounds_is_rejected() {
    let w = AttestationWitness {
        touch: TouchEvent { x: 0, y: 0, timestamp: 0_u64, notification_id: 0 },
        bounds: ButtonBounds { left: 1, right: 100, top: 1, bottom: 100 },
        device_key_hash: 0,
        nonce: 0,
    };
    let output = verify_attestation(w);
    assert!(!output.is_valid,
        "SP-6: Zeroed touch outside bounds must produce is_valid = false");
}

/// Zero bounds (degenerate rectangle) must always be rejected.
#[test]
fn sp6_zero_bounds_are_always_rejected() {
    let w = AttestationWitness {
        touch: TouchEvent { x: 0, y: 0, timestamp: 0_u64, notification_id: 0 },
        bounds: ButtonBounds { left: 0, right: 0, top: 0, bottom: 0 },
        device_key_hash: 0,
        nonce: 0,
    };
    let output = verify_attestation(w);
    assert!(!output.is_valid,
        "SP-6: Zero/degenerate bounds must always produce is_valid = false");
}

// ─────────────────────────────────────────────────────────────
// SP-7 — Cross-notification non-collision
// ─────────────────────────────────────────────────────────────

/// 10 different notifications on the same device must all have unique
/// commitments and unique nullifiers.
#[test]
fn sp7_unique_commitments_for_10_notifications() {
    let base = base_witness();
    let ids: Array<felt252> = array![
        0x01, 0x02, 0x03, 0x04, 0x05,
        0x06, 0x07, 0x08, 0x09, 0x0A,
    ];

    let mut commitments: Array<felt252> = ArrayTrait::new();
    let mut nullifiers:  Array<felt252> = ArrayTrait::new();

    let mut i = 0_u32;
    loop {
        if i >= 10 {
            break;
        }
        let mut w = base;
        w.touch.notification_id = *ids.at(i.into());
        w.nonce = i.into(); // also vary nonce to ensure nullifier uniqueness
        let out = verify_attestation(w);
        commitments.append(out.commitment);
        nullifiers.append(out.nullifier);
        i += 1;
    };

    // All commitments must be unique
    let mut ci = 0_u32;
    loop {
        if ci >= 10 { break; }
        let mut cj = ci + 1;
        loop {
            if cj >= 10 { break; }
            assert!(
                *commitments.at(ci.into()) != *commitments.at(cj.into()),
                "SP-7: All 10 notification commitments must be unique",
            );
            cj += 1;
        };
        ci += 1;
    };

    // All nullifiers must be unique
    let mut ni = 0_u32;
    loop {
        if ni >= 10 { break; }
        let mut nj = ni + 1;
        loop {
            if nj >= 10 { break; }
            assert!(
                *nullifiers.at(ni.into()) != *nullifiers.at(nj.into()),
                "SP-7: All 10 nullifiers must be unique",
            );
            nj += 1;
        };
        ni += 1;
    };
}

// ─────────────────────────────────────────────────────────────
// SP-8 — Timestamp binding
// ─────────────────────────────────────────────────────────────

/// A proof from one timestamp cannot be repurposed for a different timestamp
/// because the commitment includes the timestamp directly.
#[test]
fn sp8_commitment_binds_timestamp() {
    let w1 = base_witness();
    let mut w2 = base_witness();
    w2.touch.timestamp = w1.touch.timestamp + 5000; // 5 seconds later

    let out1 = verify_attestation(w1);
    let out2 = verify_attestation(w2);

    assert!(out1.commitment != out2.commitment,
        "SP-8: Commitment must bind timestamp — different timestamps must differ");
}

/// Maximum u64 timestamp must not panic or produce zero commitment.
#[test]
fn sp8_max_timestamp_handled_safely() {
    let mut w = base_witness();
    w.touch.timestamp = 0xFFFF_FFFF_FFFF_FFFF_u64; // u64::MAX
    let output = verify_attestation(w);
    assert!(output.commitment != 0,
        "SP-8: Max u64 timestamp must produce non-zero commitment (no overflow panic)");
}
