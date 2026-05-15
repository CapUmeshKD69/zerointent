// ============================================================
// hash_utils.cairo
// ZeroIntent Circuits — cryptographic hashing utilities
//
// Wraps the Cairo built-in Pedersen and Poseidon hash functions
// and exposes higher-level helpers used by the attestation and
// nullifier modules.
// ============================================================

use core::pedersen::pedersen;
use core::poseidon::poseidon_hash_span;

// ─────────────────────────────────────────────────────────────
// Low-level wrappers
// ─────────────────────────────────────────────────────────────

/// Compute the Pedersen hash of two field elements.
///
/// Delegates directly to the Cairo built-in `pedersen` syscall
/// (hash_ptr). Used where two-input hashing suffices (e.g. simple
/// key derivation, leaf nodes in a Merkle tree).
///
/// # Parameters
/// - `a` : first input field element
/// - `b` : second input field element
///
/// # Returns
/// `felt252` — Pedersen(a, b)
pub fn pedersen_hash(a: felt252, b: felt252) -> felt252 {
    pedersen(a, b)
}

/// Compute the Poseidon hash of an arbitrary-length span of field elements.
///
/// Poseidon is the preferred hash function for ZK-STARK circuits because
/// its algebraic structure is highly efficient in the AIR constraint system.
/// This function wraps `poseidon_hash_span` from the Cairo standard library.
///
/// # Parameters
/// - `values` : a `Span<felt252>` of any length (including empty)
///
/// # Returns
/// `felt252` — Poseidon(values[0], values[1], …)
///
/// # Panics
/// Never panics — an empty span yields the Poseidon sponge initial state.
pub fn poseidon_hash_many(values: Span<felt252>) -> felt252 {
    poseidon_hash_span(values)
}

// ─────────────────────────────────────────────────────────────
// Domain-specific helpers
// ─────────────────────────────────────────────────────────────

/// Compute the interaction commitment hash.
///
/// Binds the notification identity, the touch timestamp, and the
/// button-bounds hash into a single field element that uniquely
/// represents "notification N was interacted with at time T within
/// button region B".
///
/// The Poseidon permutation is used so that the constraint is cheap
/// to express inside a STARK proof.
///
/// Layout of the hashed tuple (in order):
///   [0] notification_id  — felt252 from TouchEvent
///   [1] timestamp        — felt252 cast of u64 Unix-ms value
///   [2] bounds_hash      — Poseidon hash of ButtonBounds fields
///
/// # Parameters
/// - `notification_id` : identifier of the notification
/// - `timestamp`       : touch timestamp as felt252
/// - `bounds_hash`     : pre-computed hash of ButtonBounds
///
/// # Returns
/// `felt252` — Poseidon(notification_id, timestamp, bounds_hash)
pub fn commitment_hash(
    notification_id: felt252,
    timestamp: felt252,
    bounds_hash: felt252,
) -> felt252 {
    let inputs: Array<felt252> = array![notification_id, timestamp, bounds_hash];
    poseidon_hash_many(inputs.span())
}

/// Compute the Poseidon hash of a ButtonBounds struct.
///
/// Encodes the bounding box as four consecutive felt252 values so that
/// the entire region is committed to in a single field element.
///
/// Layout:
///   [0] left   (u32 → felt252)
///   [1] right  (u32 → felt252)
///   [2] top    (u32 → felt252)
///   [3] bottom (u32 → felt252)
///
/// # Parameters
/// - `left`, `right`, `top`, `bottom` : button bounds as u32 values
///
/// # Returns
/// `felt252` — Poseidon(left, right, top, bottom)
pub fn bounds_hash(left: u32, right: u32, top: u32, bottom: u32) -> felt252 {
    let inputs: Array<felt252> = array![
        left.into(),
        right.into(),
        top.into(),
        bottom.into(),
    ];
    poseidon_hash_many(inputs.span())
}
