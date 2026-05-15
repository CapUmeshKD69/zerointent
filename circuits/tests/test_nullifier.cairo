// ============================================================
// tests/test_nullifier.cairo
// ZeroIntent Circuits — unit tests for nullifier module
// ============================================================

use zerointent_circuits::nullifier::{
    // primary API
    derive_nullifier, verify_nullifier_format,
    // backward-compat helpers
    compute_nullifier, compute_session_nullifier,
};

// ─────────────────────────────────────────────────────────────
// compute_nullifier — basic properties
// ─────────────────────────────────────────────────────────────

#[test]
fn test_nullifier_is_nonzero() {
    let n = compute_nullifier(0xABCD, 0x1234, 0xFFFF);
    assert!(n != 0, "Nullifier must not be zero for non-zero inputs");
}

#[test]
fn test_nullifier_determinism() {
    let n1 = compute_nullifier(0xABCD, 0x1234, 0xFFFF);
    let n2 = compute_nullifier(0xABCD, 0x1234, 0xFFFF);
    assert!(n1 == n2, "compute_nullifier must be deterministic");
}

/// Changing only the commitment must change the nullifier.
#[test]
fn test_nullifier_sensitive_to_commitment() {
    let n1 = compute_nullifier(0x0001, 0x1234, 0xFFFF);
    let n2 = compute_nullifier(0x0002, 0x1234, 0xFFFF);
    assert!(n1 != n2, "Nullifier must differ when commitment differs");
}

/// Changing only the device_key_hash must change the nullifier.
#[test]
fn test_nullifier_sensitive_to_device_key() {
    let n1 = compute_nullifier(0xABCD, 0x0001, 0xFFFF);
    let n2 = compute_nullifier(0xABCD, 0x0002, 0xFFFF);
    assert!(n1 != n2, "Nullifier must differ when device_key_hash differs");
}

/// Changing only the nonce must change the nullifier.
#[test]
fn test_nullifier_sensitive_to_nonce() {
    let n1 = compute_nullifier(0xABCD, 0x1234, 0x0001);
    let n2 = compute_nullifier(0xABCD, 0x1234, 0x0002);
    assert!(n1 != n2, "Nullifier must differ when nonce differs");
}

/// Two interactions with the same device but different commitments must
/// produce different nullifiers (no cross-interaction nullifier reuse).
#[test]
fn test_no_cross_interaction_nullifier_collision() {
    let device = 0xDEADBEEF;
    let nonce  = 0x42;
    let n1 = compute_nullifier(0xAAAA, device, nonce);
    let n2 = compute_nullifier(0xBBBB, device, nonce);
    assert!(n1 != n2, "Same device + nonce but different commitments must produce different nullifiers");
}

// ─────────────────────────────────────────────────────────────
// compute_session_nullifier — basic properties
// ─────────────────────────────────────────────────────────────

#[test]
fn test_session_nullifier_is_nonzero() {
    let sn = compute_session_nullifier(0x1234, 0x5678);
    assert!(sn != 0, "Session nullifier must not be zero");
}

#[test]
fn test_session_nullifier_determinism() {
    let sn1 = compute_session_nullifier(0x1234, 0x5678);
    let sn2 = compute_session_nullifier(0x1234, 0x5678);
    assert!(sn1 == sn2, "Session nullifier must be deterministic");
}

#[test]
fn test_session_nullifier_sensitive_to_device_key() {
    let sn1 = compute_session_nullifier(0x0001, 0x5678);
    let sn2 = compute_session_nullifier(0x0002, 0x5678);
    assert!(sn1 != sn2, "Session nullifier must differ for different device keys");
}

#[test]
fn test_session_nullifier_sensitive_to_session_id() {
    let sn1 = compute_session_nullifier(0x1234, 0x0001);
    let sn2 = compute_session_nullifier(0x1234, 0x0002);
    assert!(sn1 != sn2, "Session nullifier must differ for different session IDs");
}

// ─────────────────────────────────────────────────────────────
// Domain separation — interaction vs session nullifiers must differ
// ─────────────────────────────────────────────────────────────

/// Even when feeding the same raw inputs, compute_nullifier and
/// compute_session_nullifier must produce different values because
/// they have different internal domain separators / input layouts.
#[test]
fn test_interaction_and_session_nullifier_are_distinct() {
    let device = 0xCAFE;
    let shared_val = 0xBEEF;

    // Interaction nullifier: Poseidon(shared_val [commit], device, nonce=0)
    let interaction_null = compute_nullifier(shared_val, device, 0);

    // Session nullifier: Poseidon(device, shared_val [session_id], domain_sep)
    let session_null = compute_session_nullifier(device, shared_val);

    assert!(
        interaction_null != session_null,
        "Interaction and session nullifiers must be in separate domains",
    );
}

// =============================================================
// derive_nullifier — mandated property tests
// =============================================================
//
// The four sections below map directly to the security properties
// documented in the source:
//   [SP-A] Determinism
//   [SP-B] Uniqueness (notification_id sensitivity)
//   [SP-C] Nonce blinding
//   [SP-D] Non-zero output
//
// Button: left=50 right=150 top=180 bottom=220
// =============================================================

// ─────────────────────────────────────────────────────────────
// [SP-A] Determinism
// ─────────────────────────────────────────────────────────────

/// [SP-A] Same inputs always produce the same nullifier.
///
/// SECURITY RATIONALE: The on-chain registry verifies a submitted
/// nullifier by looking it up in a nullifier set.  Both the prover
/// (off-chain) and the verifier (on-chain) must compute the identical
/// value from the same inputs.  Any non-determinism would break the
/// rejection check and allow replays.
#[test]
fn test_derive_nullifier_determinism() {
    // 0xDE7_1CE  = "device" mnemonic, all valid hex (D,E,7,1,C,E)
    let device: felt252 = 0xDE71CE;
    // 0xA0B1     = notification mnemonic, valid hex
    let notif: felt252  = 0xA0B1;
    // 0xBEEF_CAFE = classic test constant, all valid hex
    let nonce: felt252  = 0xBEEF_CAFE;

    let n1 = derive_nullifier(device, notif, nonce);
    let n2 = derive_nullifier(device, notif, nonce);

    // [SP-A] Any deviation here would mean the on-chain verifier and
    // the off-chain prover would compute different values — a
    // broken protocol that cannot enforce replay prevention.
    assert!(n1 == n2, "[SP-A] derive_nullifier must be deterministic");
}

// ─────────────────────────────────────────────────────────────
// [SP-B] Different notification_ids produce different nullifiers
// ─────────────────────────────────────────────────────────────

/// [SP-B] Different notification_ids must produce different nullifiers.
///
/// SECURITY RATIONALE: If two distinct notifications could produce the
/// same nullifier, an attacker could satisfy notification A, post its
/// nullifier, and then claim that nullifier also covers notification B
/// — a cross-notification replay.  Poseidon's avalanche property
/// ensures a single-bit change in notification_id changes the entire
/// output, making this attack computationally infeasible.
#[test]
fn test_derive_nullifier_different_notification_ids() {
    let device: felt252 = 0xDE71CE;
    let nonce: felt252  = 0xBEEF_CAFE;

    let n_notif_a = derive_nullifier(device, 0xAAAA, nonce);
    let n_notif_b = derive_nullifier(device, 0xBBBB, nonce);

    // [SP-B] A collision here would allow one nullifier to "cover"
    // two different notifications, breaking replay protection.
    assert!(
        n_notif_a != n_notif_b,
        "[SP-B] Different notification_ids must produce different nullifiers",
    );
}

/// [SP-B] Even a 1-bit difference in notification_id must change the nullifier
/// (avalanche / strict sensitivity check).
#[test]
fn test_derive_nullifier_one_bit_flip_in_notification_id() {
    let device: felt252 = 0x1234;
    let nonce: felt252  = 0xABCD;

    let n1 = derive_nullifier(device, 0x0001, nonce);
    let n2 = derive_nullifier(device, 0x0002, nonce); // lowest bit flipped

    assert!(
        n1 != n2,
        "[SP-B] A 1-bit flip in notification_id must change the nullifier (avalanche)",
    );
}

// ─────────────────────────────────────────────────────────────
// [SP-C] Different nonces produce different nullifiers
// ─────────────────────────────────────────────────────────────

/// [SP-C] Different nonces must produce different nullifiers.
///
/// SECURITY RATIONALE: The nonce is the privacy-preserving blinding
/// factor.  If two interactions by the same device on the same
/// notification used the same nonce, they would produce identical
/// nullifiers.  Beyond the obvious replay issue, this would also allow
/// a passive observer to link the two interactions by their nullifier —
/// breaking unlinkability.  Poseidon's sensitivity to every input
/// position ensures nonce changes propagate to the full output.
#[test]
fn test_derive_nullifier_different_nonces() {
    let device: felt252 = 0xDE71CE;
    let notif: felt252  = 0xA0B1;

    let n_nonce_1 = derive_nullifier(device, notif, 0x0001);
    let n_nonce_2 = derive_nullifier(device, notif, 0x0002);

    // [SP-C] Identical nonces would make the same device's interactions
    // on the same notification produce the same nullifier — replay
    // and linkability attack vector.
    assert!(
        n_nonce_1 != n_nonce_2,
        "[SP-C] Different nonces must produce different nullifiers",
    );
}

/// [SP-C] Sequentially incrementing nonce (0x01 → 0x02 → …) must
/// produce strictly distinct nullifiers at every step.
#[test]
fn test_derive_nullifier_sequential_nonces_all_distinct() {
    let device: felt252 = 0xAABB;
    let notif: felt252  = 0xCCDD;

    let n0 = derive_nullifier(device, notif, 0x01);
    let n1 = derive_nullifier(device, notif, 0x02);
    let n2 = derive_nullifier(device, notif, 0x03);
    let n3 = derive_nullifier(device, notif, 0x04);

    assert!(n0 != n1, "[SP-C] nonce 0x01 vs 0x02 must differ");
    assert!(n1 != n2, "[SP-C] nonce 0x02 vs 0x03 must differ");
    assert!(n2 != n3, "[SP-C] nonce 0x03 vs 0x04 must differ");
    assert!(n0 != n3, "[SP-C] nonce 0x01 vs 0x04 must differ");
}

// ─────────────────────────────────────────────────────────────
// [SP-D] Nullifier is never zero for valid (non-zero) inputs
// ─────────────────────────────────────────────────────────────

/// [SP-D] Nullifier is never zero for valid inputs.
///
/// SECURITY RATIONALE: Zero is used as the "not found" sentinel in
/// on-chain registry lookups.  If a valid nullifier could be zero,
/// any uninitialized slot in the contract storage would appear to
/// "already contain" that nullifier, silently blocking a legitimate
/// proof from ever being accepted — a denial-of-service / proof
/// suppression attack.
#[test]
fn test_derive_nullifier_is_never_zero_for_valid_inputs() {
    // Three representative non-zero input sets (all valid hex)
    let n1 = derive_nullifier(0xDE71CE, 0xA0B1F, 0xB0CE);
    let n2 = derive_nullifier(0x1,      0x1,     0x1);
    let n3 = derive_nullifier(0xFF,     0xABCD,  0x9999);

    // [SP-D] A zero output here would corrupt the on-chain nullifier set.
    assert!(n1 != 0, "[SP-D] Nullifier must not be zero (input set 1)");
    assert!(n2 != 0, "[SP-D] Nullifier must not be zero (input set 2)");
    assert!(n3 != 0, "[SP-D] Nullifier must not be zero (input set 3)");
}

// ─────────────────────────────────────────────────────────────
// verify_nullifier_format tests
// ─────────────────────────────────────────────────────────────

/// verify_nullifier_format rejects zero (the invalid sentinel).
#[test]
fn test_verify_nullifier_format_rejects_zero() {
    assert!(
        !verify_nullifier_format(0),
        "verify_nullifier_format must return false for zero nullifier",
    );
}

/// verify_nullifier_format accepts any non-zero value.
#[test]
fn test_verify_nullifier_format_accepts_nonzero() {
    assert!(verify_nullifier_format(0x1),    "0x1 must be valid");
    assert!(verify_nullifier_format(0xFF),   "0xFF must be valid");
    assert!(verify_nullifier_format(0xABCD), "0xABCD must be valid");
}

/// A nullifier derived by derive_nullifier must always pass
/// verify_nullifier_format (end-to-end format check).
#[test]
fn test_derived_nullifier_always_passes_format_check() {
    let n = derive_nullifier(0xDE71CE, 0xA0B1F, 0xB0CE);
    assert!(
        verify_nullifier_format(n),
        "Any nullifier produced by derive_nullifier must pass verify_nullifier_format",
    );
}

/// verify_nullifier_format must reject zero even if all three source
/// inputs happened to be zero (degenerate / uninitialized case).
#[test]
fn test_verify_nullifier_format_manually_checks_zero_not_hash() {
    // Passing 0 directly simulates an uninitialized storage slot.
    assert!(
        !verify_nullifier_format(0),
        "verify_nullifier_format must catch a literal zero (uninitialized sentinel)",
    );
}
