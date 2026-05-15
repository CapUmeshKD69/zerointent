// ============================================================
// range_proof.cairo
// ZeroIntent Circuits — coordinate range-check primitives
//
// PURPOSE
// -------
// Proves that a touch coordinate (x, y) lies inside an axis-aligned
// button bounding box without revealing the exact pixel coordinates
// to the verifier.  All functions are pure boolean / hash arithmetic —
// no syscalls, no side-effects.
//
// PUBLIC API (circuit-facing)
// ---------------------------
//   prove_x_in_bounds    — horizontal range proof
//   prove_y_in_bounds    — vertical range proof
//   prove_touch_in_button — combined 2-D hit test
//   hash_bounds          — commit to a bounding box as a single felt252
//
// INTERNAL HELPERS (kept for attestation.cairo backward compat)
//   coordinate_in_range
//   touch_in_bounds
//   bounds_are_valid
//   verify_range_proof
// ============================================================

use core::poseidon::poseidon_hash_span;
use zerointent_circuits::types::{TouchEvent, ButtonBounds};

// ─────────────────────────────────────────────────────────────
// Internal primitive
// ─────────────────────────────────────────────────────────────

/// Closed-interval membership check:  lo <= value <= hi.
/// Used as the single building block for all axis-specific proofs.
fn coordinate_in_range(value: u32, lo: u32, hi: u32) -> bool {
    value >= lo && value <= hi
}

// ─────────────────────────────────────────────────────────────
// Public API — axis-specific range proofs
// ─────────────────────────────────────────────────────────────

/// PROVES: The horizontal touch coordinate `x` falls within the
///         closed interval [left, right], i.e. the touch is inside
///         the button's horizontal span.
///
/// HIDES:  The exact value of `x`.  A verifier that sees only the
///         boolean output learns nothing about where precisely on the
///         x-axis the finger landed — only that it was somewhere
///         between `left` and `right` (inclusive).
///
/// Parameters
/// ----------
/// x     : private witness — raw horizontal pixel coordinate of the touch
/// left  : public input    — left edge of the button bounding box (pixels)
/// right : public input    — right edge of the button bounding box (pixels)
///
/// Returns `true` iff  left <= x <= right.
pub fn prove_x_in_bounds(x: u32, left: u32, right: u32) -> bool {
    coordinate_in_range(x, left, right)
}

/// PROVES: The vertical touch coordinate `y` falls within the
///         closed interval [top, bottom], i.e. the touch is inside
///         the button's vertical span.
///
/// HIDES:  The exact value of `y`.  A verifier that sees only the
///         boolean output learns nothing about where precisely on the
///         y-axis the finger landed — only that it was somewhere
///         between `top` and `bottom` (inclusive).
///
/// Parameters
/// ----------
/// y      : private witness — raw vertical pixel coordinate of the touch
/// top    : public input    — top edge of the button bounding box (pixels)
/// bottom : public input    — bottom edge of the button bounding box (pixels)
///
/// Returns `true` iff  top <= y <= bottom.
pub fn prove_y_in_bounds(y: u32, top: u32, bottom: u32) -> bool {
    coordinate_in_range(y, top, bottom)
}

/// PROVES: The touch point (touch_x, touch_y) lies within the
///         axis-aligned button rectangle defined by
///         [left, right] × [top, bottom].
///         Internally this is the conjunction of prove_x_in_bounds
///         and prove_y_in_bounds, so both axes must pass.
///
/// HIDES:  Both raw coordinates touch_x and touch_y.  The verifier
///         sees only one bit: "inside or outside".  No information
///         about the exact position within the button is revealed,
///         making it impossible to reconstruct the touch point from
///         the proof output alone.
///
/// Parameters
/// ----------
/// touch_x : private witness — horizontal pixel coordinate
/// touch_y : private witness — vertical pixel coordinate
/// left    : public input    — left edge (pixels, inclusive)
/// right   : public input    — right edge (pixels, inclusive)
/// top     : public input    — top edge (pixels, inclusive)
/// bottom  : public input    — bottom edge (pixels, inclusive)
///
/// Returns `true` iff  left <= touch_x <= right  AND  top <= touch_y <= bottom.
pub fn prove_touch_in_button(
    touch_x: u32,
    touch_y: u32,
    left: u32,
    right: u32,
    top: u32,
    bottom: u32,
) -> bool {
    prove_x_in_bounds(touch_x, left, right) && prove_y_in_bounds(touch_y, top, bottom)
}

/// PROVES: Nothing by itself — this is a commitment function, not a
///         range check.  It encodes the four bounding-box coordinates
///         into a single Poseidon hash so the prover can commit to
///         the button region without exposing each coordinate
///         independently.  The resulting felt252 is used as the
///         `bounds_hash` component inside the attestation commitment.
///
/// HIDES:  The individual values of left, right, top, bottom.  A
///         verifier who holds only the returned hash cannot recover
///         the four coordinates (Poseidon preimage resistance).
///         However, the hash is deterministic — the same button
///         region always maps to the same hash, enabling public
///         verification that a proof is for a *specific* button
///         without revealing its pixel dimensions.
///
/// Parameters
/// ----------
/// left, right, top, bottom : the four edges of the button bounding box.
///   All u32 values are widened to felt252 before hashing.
///
/// Hash layout (Poseidon sponge, in order):
///   [0] left   as felt252
///   [1] right  as felt252
///   [2] top    as felt252
///   [3] bottom as felt252
///
/// Returns `felt252` — Poseidon(left, right, top, bottom).
pub fn hash_bounds(left: u32, right: u32, top: u32, bottom: u32) -> felt252 {
    let inputs: Array<felt252> = array![
        left.into(),
        right.into(),
        top.into(),
        bottom.into(),
    ];
    poseidon_hash_span(inputs.span())
}

// ─────────────────────────────────────────────────────────────
// Backward-compatible helpers used by attestation.cairo
// ─────────────────────────────────────────────────────────────

/// Check that a touch point (via TouchEvent + ButtonBounds structs)
/// lies within button bounds.  Delegates to prove_touch_in_button.
pub fn touch_in_bounds(touch: TouchEvent, bounds: ButtonBounds) -> bool {
    prove_touch_in_button(
        touch.x, touch.y,
        bounds.left, bounds.right,
        bounds.top, bounds.bottom,
    )
}

/// Validate that a ButtonBounds rectangle is geometrically coherent
/// (non-zero width and height).
pub fn bounds_are_valid(bounds: ButtonBounds) -> bool {
    bounds.left < bounds.right && bounds.top < bounds.bottom
}

/// Full circuit gate: validate bounds geometry, then run the 2-D hit test.
/// Called from attestation::verify_attestation.
pub fn verify_range_proof(touch: TouchEvent, bounds: ButtonBounds) -> bool {
    bounds_are_valid(bounds) && touch_in_bounds(touch, bounds)
}
