// ============================================================
// types.cairo
// ZeroIntent Circuits — shared data structures
//
// Defines all core types used in witness generation, range
// proofs, attestation, and nullifier computation.
// ============================================================

/// A single touch-screen interaction event captured on device.
///
/// Fields
/// ------
/// x               : horizontal pixel coordinate (origin = top-left)
/// y               : vertical pixel coordinate
/// timestamp       : Unix epoch milliseconds at the moment of touch
/// notification_id : felt252 identifier of the notification that was
///                   displayed when the touch occurred
#[derive(Drop, Copy, Serde, Debug)]
pub struct TouchEvent {
    pub x: u32,
    pub y: u32,
    pub timestamp: u64,
    pub notification_id: felt252,
}

/// Axis-aligned bounding box describing the interactive region of a
/// UI button as rendered on the device screen.
///
/// Coordinate system: top-left origin, values in pixels.
///
/// Invariants (not enforced here, checked in range_proof):
///   left  < right
///   top   < bottom
#[derive(Drop, Copy, Serde, Debug)]
pub struct ButtonBounds {
    pub left: u32,
    pub right: u32,
    pub top: u32,
    pub bottom: u32,
}

/// Full witness supplied to the attestation circuit.
///
/// Combines the raw touch event, the expected button bounds,
/// and device-specific secret material so the circuit can
/// prove genuine interaction without revealing private inputs.
///
/// Fields
/// ------
/// touch           : the captured TouchEvent (private)
/// bounds          : the button's bounding box (public or private)
/// device_key_hash : Pedersen hash of the device's attestation key
///                   — acts as a device identifier without exposing
///                   the raw key
/// nonce           : per-interaction random value used to prevent
///                   commitment collisions across identical inputs
#[derive(Drop, Copy, Serde, Debug)]
pub struct AttestationWitness {
    pub touch: TouchEvent,
    pub bounds: ButtonBounds,
    pub device_key_hash: felt252,
    pub nonce: felt252,
}

/// Public outputs produced by a successful attestation proof.
///
/// Fields
/// ------
/// commitment : Poseidon hash binding notification_id, timestamp,
///              bounds_hash, device_key_hash, and nonce — uniquely
///              identifies this interaction on-chain
/// nullifier  : derived tag consumed on-chain to prevent double-spend
///              / replay of the same interaction
/// is_valid   : true iff all range checks and hash constraints pass
#[derive(Drop, Copy, Serde, Debug)]
pub struct AttestationOutput {
    pub commitment: felt252,
    pub nullifier: felt252,
    pub is_valid: bool,
}
