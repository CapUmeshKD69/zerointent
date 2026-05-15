// ============================================================
// tests/test_range_proof.cairo
// ZeroIntent Circuits — unit tests for range_proof module
// ============================================================

use zerointent_circuits::types::{TouchEvent, ButtonBounds};
use zerointent_circuits::range_proof::{
    // new public API
    prove_x_in_bounds, prove_y_in_bounds, prove_touch_in_button, hash_bounds,
    // backward-compat helpers
    touch_in_bounds, bounds_are_valid, verify_range_proof,
};

// ─────────────────────────────────────────────────────────────
// Helper constructors
// ─────────────────────────────────────────────────────────────

fn sample_bounds() -> ButtonBounds {
    // 100×50 px button at (200, 300)
    ButtonBounds { left: 200, right: 300, top: 100, bottom: 150 }
}

fn touch_inside() -> TouchEvent {
    TouchEvent { x: 250, y: 125, timestamp: 1_000_000_u64, notification_id: 0x1 }
}

fn touch_on_left_edge() -> TouchEvent {
    TouchEvent { x: 200, y: 125, timestamp: 1_000_001_u64, notification_id: 0x1 }
}

fn touch_on_right_edge() -> TouchEvent {
    TouchEvent { x: 300, y: 125, timestamp: 1_000_002_u64, notification_id: 0x1 }
}

fn touch_outside_right() -> TouchEvent {
    TouchEvent { x: 301, y: 125, timestamp: 1_000_003_u64, notification_id: 0x1 }
}

fn touch_outside_top() -> TouchEvent {
    TouchEvent { x: 250, y: 99, timestamp: 1_000_004_u64, notification_id: 0x1 }
}

fn touch_outside_bottom() -> TouchEvent {
    TouchEvent { x: 250, y: 151, timestamp: 1_000_005_u64, notification_id: 0x1 }
}

// ─────────────────────────────────────────────────────────────
// bounds_are_valid tests
// ─────────────────────────────────────────────────────────────

#[test]
fn test_valid_bounds() {
    let b = sample_bounds();
    assert!(bounds_are_valid(b), "Valid bounds should pass");
}

#[test]
fn test_degenerate_bounds_zero_width() {
    let b = ButtonBounds { left: 100, right: 100, top: 50, bottom: 150 };
    assert!(!bounds_are_valid(b), "Zero-width bounds should be invalid");
}

#[test]
fn test_degenerate_bounds_zero_height() {
    let b = ButtonBounds { left: 100, right: 200, top: 50, bottom: 50 };
    assert!(!bounds_are_valid(b), "Zero-height bounds should be invalid");
}

#[test]
fn test_inverted_bounds() {
    let b = ButtonBounds { left: 300, right: 100, top: 200, bottom: 50 };
    assert!(!bounds_are_valid(b), "Inverted bounds should be invalid");
}

// ─────────────────────────────────────────────────────────────
// touch_in_bounds tests
// ─────────────────────────────────────────────────────────────

#[test]
fn test_touch_inside_button() {
    assert!(touch_in_bounds(touch_inside(), sample_bounds()), "Touch inside should pass");
}

#[test]
fn test_touch_on_left_edge() {
    assert!(
        touch_in_bounds(touch_on_left_edge(), sample_bounds()),
        "Touch on left edge (inclusive) should pass",
    );
}

#[test]
fn test_touch_on_right_edge() {
    assert!(
        touch_in_bounds(touch_on_right_edge(), sample_bounds()),
        "Touch on right edge (inclusive) should pass",
    );
}

#[test]
fn test_touch_outside_right() {
    assert!(
        !touch_in_bounds(touch_outside_right(), sample_bounds()),
        "Touch one pixel outside right should fail",
    );
}

#[test]
fn test_touch_outside_top() {
    assert!(
        !touch_in_bounds(touch_outside_top(), sample_bounds()),
        "Touch above button should fail",
    );
}

#[test]
fn test_touch_outside_bottom() {
    assert!(
        !touch_in_bounds(touch_outside_bottom(), sample_bounds()),
        "Touch below button should fail",
    );
}

// ─────────────────────────────────────────────────────────────
// verify_range_proof (combined) tests
// ─────────────────────────────────────────────────────────────

#[test]
fn test_full_range_proof_valid() {
    assert!(
        verify_range_proof(touch_inside(), sample_bounds()),
        "Full proof with valid inputs should pass",
    );
}

#[test]
fn test_full_range_proof_invalid_bounds() {
    let bad_bounds = ButtonBounds { left: 300, right: 100, top: 200, bottom: 50 };
    assert!(
        !verify_range_proof(touch_inside(), bad_bounds),
        "Proof with invalid bounds should fail regardless of touch position",
    );
}

#[test]
fn test_full_range_proof_touch_outside() {
    assert!(
        !verify_range_proof(touch_outside_right(), sample_bounds()),
        "Proof with touch outside bounds should fail",
    );
}

// ─────────────────────────────────────────────────────────────
// prove_x_in_bounds tests
// ─────────────────────────────────────────────────────────────

#[test]
fn test_prove_x_in_bounds_inside() {
    // x=100 is inside [50, 150]
    assert!(prove_x_in_bounds(100, 50, 150), "x=100 should be inside [50,150]");
}

#[test]
fn test_prove_x_in_bounds_left_edge() {
    // x=50 is on the left edge — inclusive
    assert!(prove_x_in_bounds(50, 50, 150), "x=50 on left edge should pass (inclusive)");
}

#[test]
fn test_prove_x_in_bounds_right_edge() {
    // x=150 is on the right edge — inclusive
    assert!(prove_x_in_bounds(150, 50, 150), "x=150 on right edge should pass (inclusive)");
}

#[test]
fn test_prove_x_in_bounds_outside_right() {
    // x=200 is outside [50, 150]
    assert!(!prove_x_in_bounds(200, 50, 150), "x=200 should be outside [50,150]");
}

#[test]
fn test_prove_x_in_bounds_outside_left() {
    assert!(!prove_x_in_bounds(49, 50, 150), "x=49 should be outside [50,150]");
}

// ─────────────────────────────────────────────────────────────
// prove_y_in_bounds tests
// ─────────────────────────────────────────────────────────────

#[test]
fn test_prove_y_in_bounds_inside() {
    // y=200 is inside [180, 220]
    assert!(prove_y_in_bounds(200, 180, 220), "y=200 should be inside [180,220]");
}

#[test]
fn test_prove_y_in_bounds_top_edge() {
    // y=180 is on the top edge — inclusive
    assert!(prove_y_in_bounds(180, 180, 220), "y=180 on top edge should pass (inclusive)");
}

#[test]
fn test_prove_y_in_bounds_bottom_edge() {
    // y=220 is on the bottom edge — inclusive
    assert!(prove_y_in_bounds(220, 180, 220), "y=220 on bottom edge should pass (inclusive)");
}

#[test]
fn test_prove_y_in_bounds_outside_below() {
    // y=300 is outside [180, 220]
    assert!(!prove_y_in_bounds(300, 180, 220), "y=300 should be outside [180,220]");
}

#[test]
fn test_prove_y_in_bounds_outside_above() {
    assert!(!prove_y_in_bounds(179, 180, 220), "y=179 should be outside [180,220]");
}

// ─────────────────────────────────────────────────────────────
// prove_touch_in_button — the 4 mandated scenarios
//
// Button definition used throughout this section:
//   left=50, right=150, top=180, bottom=220
//   (i.e. horizontal span [50,150], vertical span [180,220])
// ─────────────────────────────────────────────────────────────

/// Scenario 1 — touch(100, 200) inside button(50,150, 180,220) → TRUE
/// x=100 ∈ [50,150]  AND  y=200 ∈ [180,220]  ⟹  valid touch
#[test]
fn test_touch_100_200_in_button_50_150_180_220_is_true() {
    assert!(
        prove_touch_in_button(100, 200, 50, 150, 180, 220),
        "touch(100,200) in button(50..150, 180..220) must be true",
    );
}

/// Scenario 2 — touch(200, 200) inside button(50,150, 180,220) → FALSE
/// x=200 ∉ [50,150]  (x is outside the right edge)  ⟹  invalid touch
#[test]
fn test_touch_200_200_in_button_50_150_180_220_x_out_is_false() {
    assert!(
        !prove_touch_in_button(200, 200, 50, 150, 180, 220),
        "touch(200,200) must be false — x=200 is outside [50,150]",
    );
}

/// Scenario 3 — touch(100, 300) inside button(50,150, 180,220) → FALSE
/// x=100 ∈ [50,150] but y=300 ∉ [180,220]  ⟹  invalid touch
#[test]
fn test_touch_100_300_in_button_50_150_180_220_y_out_is_false() {
    assert!(
        !prove_touch_in_button(100, 300, 50, 150, 180, 220),
        "touch(100,300) must be false — y=300 is outside [180,220]",
    );
}

/// Scenario 4 — touch exactly at corner (50, 180) → TRUE
/// x=50 == left (inclusive boundary)  AND  y=180 == top (inclusive boundary)
/// Both axes sit exactly on their lower edges — must still be valid.
#[test]
fn test_touch_at_corner_50_180_in_button_50_150_180_220_is_true() {
    assert!(
        prove_touch_in_button(50, 180, 50, 150, 180, 220),
        "touch(50,180) at top-left corner must be true — bounds are inclusive",
    );
}

// ─────────────────────────────────────────────────────────────
// hash_bounds tests
// ─────────────────────────────────────────────────────────────

#[test]
fn test_hash_bounds_is_nonzero() {
    let h = hash_bounds(50, 150, 180, 220);
    assert!(h != 0, "hash_bounds must produce a non-zero felt252");
}

#[test]
fn test_hash_bounds_is_deterministic() {
    let h1 = hash_bounds(50, 150, 180, 220);
    let h2 = hash_bounds(50, 150, 180, 220);
    assert!(h1 == h2, "hash_bounds must be deterministic for the same inputs");
}

#[test]
fn test_hash_bounds_differs_for_different_regions() {
    let h1 = hash_bounds(50,  150, 180, 220);
    let h2 = hash_bounds(100, 200, 180, 220); // shifted left/right
    assert!(h1 != h2, "Different button regions must produce different hashes");
}

/// Swapping left↔right must change the hash (order-sensitive encoding).
#[test]
fn test_hash_bounds_is_order_sensitive() {
    let h_normal   = hash_bounds(50, 150, 180, 220);
    let h_swapped  = hash_bounds(150, 50, 180, 220); // left and right swapped
    assert!(h_normal != h_swapped, "hash_bounds must be sensitive to coordinate order");
}

/// hash_bounds and hash_utils::bounds_hash must agree (they are the same
/// Poseidon hash — this cross-module check catches any future divergence).
#[test]
fn test_hash_bounds_matches_hash_utils_bounds_hash() {
    use zerointent_circuits::hash_utils::bounds_hash as util_bounds_hash;
    let h_rp  = hash_bounds(50, 150, 180, 220);
    let h_util = util_bounds_hash(50, 150, 180, 220);
    assert!(h_rp == h_util, "range_proof::hash_bounds must equal hash_utils::bounds_hash");
}
