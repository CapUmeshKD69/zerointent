// ============================================================
// nullifier.cairo
// ZeroIntent Circuits — replay-protection nullifier computation
//
// OVERVIEW
// --------
// Derives a deterministic, one-time nullifier that is posted on-chain
// so the Starknet registry can reject any second submission of the
// same interaction (double-spend / replay prevention).
//
// PUBLIC API
// ----------
//   derive_nullifier          — primary circuit-facing function
//   verify_nullifier_format   — lightweight well-formedness check
//
// INTERNAL / BACKWARD-COMPAT
// --------------------------
//   compute_nullifier         — used by attestation.cairo
//   compute_session_nullifier — bulk-revocation helper
//
// SECURITY PROPERTIES (detailed per-function below)
// --------------------------------------------------
//   [SP-A] DETERMINISM       — same inputs → same output (required for
//                              on-chain lookup: the verifier must be
//                              able to recompute the nullifier independently)
//   [SP-B] UNIQUENESS        — different notification_ids → different
//                              nullifiers (one nullifier per interaction)
//   [SP-C] NONCE BLINDING    — different nonces → different nullifiers
//                              (prevents correlating proofs from the
//                              same device across interactions)
//   [SP-D] NON-ZERO OUTPUT   — Poseidon over StarkField never maps
//                              non-zero inputs to zero; we treat zero
//                              as an invalid sentinel to detect
//                              uninitialized / default values
//   [SP-E] PREIMAGE RESISTANCE — given only the nullifier, an observer
//                              cannot recover device_key_hash or nonce
//                              (Poseidon one-wayness over large fields)
// ============================================================

use zerointent_circuits::hash_utils::poseidon_hash_many;

// ─────────────────────────────────────────────────────────────
// Primary circuit-facing API
// ─────────────────────────────────────────────────────────────

/// Derive the per-interaction nullifier for on-chain replay prevention.
///
/// This is the primary public function for nullifier derivation.
/// It binds three inputs into a single opaque felt252 tag that the
/// Starknet registry stores and uses to reject duplicate submissions.
///
/// ## Formula
/// ```text
/// nullifier = Poseidon(device_key_hash, notification_id, nonce)
/// ```
///
/// ## Input layout (Poseidon sponge, in order)
///   [0] device_key_hash  — device identity without leaking the raw key
///   [1] notification_id  — ties the nullifier to one specific notification
///   [2] nonce            — per-interaction blinding factor
///
/// ## Security properties
///
/// [SP-A] DETERMINISM
///   Poseidon is a pure function over the StarkField.  Given the same
///   three inputs, every honest prover (and the on-chain verifier)
///   always computes the same nullifier.  This is required so the
///   registry can check "have we seen this nullifier before?" without
///   any shared mutable state between prover and verifier.
///
/// [SP-B] UNIQUENESS — notification_id sensitivity
///   If notification_id changes by even a single bit, the Poseidon
///   sponge produces a completely different output (avalanche effect).
///   This guarantees a separate nullifier for every distinct notification,
///   so a valid proof for notification A cannot be replayed as a proof
///   for notification B.
///
/// [SP-C] NONCE BLINDING
///   Even if an observer knows (device_key_hash, notification_id) they
///   still cannot predict the nullifier without knowing the nonce.  The
///   nonce is chosen fresh per interaction, so nullifiers from the same
///   device across different interactions are unlinkable.
///
/// [SP-D] NON-ZERO OUTPUT
///   Poseidon over the StarkField (p ≈ 2^251) maps the all-zero input
///   to a known non-zero constant.  For any *non-zero* combination of
///   inputs (as required by the circuit), the probability of outputting
///   zero is negligible (1/p).  We treat zero as an invalid sentinel;
///   see verify_nullifier_format.
///
/// [SP-E] PREIMAGE RESISTANCE
///   Given only the published nullifier, an adversary cannot invert
///   Poseidon to recover device_key_hash or nonce.  This protects
///   device privacy: the registry contains nullifiers, not device IDs.
///
/// # Parameters
/// - `device_key_hash`  : Pedersen hash of the device's hardware attestation key
/// - `notification_id`  : felt252 identifier of the notification being attested
/// - `nonce`            : per-interaction random blinding value (must be
///                        freshly sampled; reusing a nonce across two
///                        interactions with the same device and notification
///                        produces the same nullifier, enabling replay)
///
/// # Returns
/// `felt252` — the interaction nullifier; submit this on-chain.
pub fn derive_nullifier(
    device_key_hash: felt252,
    notification_id: felt252,
    nonce: felt252,
) -> felt252 {
    let inputs: Array<felt252> = array![device_key_hash, notification_id, nonce];
    poseidon_hash_many(inputs.span())
}

/// Check that a nullifier has valid format (non-zero sentinel check).
///
/// A zero nullifier indicates either:
///   (a) an uninitialized / default-constructed value, or
///   (b) a Cairo bug where the hash was never computed.
///
/// ## Security property
///
/// [SP-D] NON-ZERO OUTPUT (enforcement)
///   This function acts as a lightweight gate before posting to the
///   on-chain registry.  An on-chain contract should call this check
///   before inserting a nullifier into its nullifier set, because a
///   zero nullifier would make the registry accept any uninitialized
///   proof — a critical security hole.
///
///   Note: this does NOT verify that the nullifier was correctly derived
///   (that requires the full ZK proof).  It only rejects the degenerate
///   zero case, which should never occur for honest inputs.
///
/// # Parameters
/// - `nullifier` : the felt252 to check
///
/// # Returns
/// `true` iff `nullifier != 0`
pub fn verify_nullifier_format(nullifier: felt252) -> bool {
    nullifier != 0
}

// ─────────────────────────────────────────────────────────────
// Backward-compatible core derivation (used by attestation.cairo)
// ─────────────────────────────────────────────────────────────

/// Compute a nullifier bound to a pre-computed interaction commitment
/// rather than the raw notification inputs.  Called from
/// attestation::verify_attestation.
///
/// Formula:  Poseidon(commitment, device_key_hash, nonce)
///
/// This differs from derive_nullifier in input layout:
///   [0] commitment       (the output of commitment_hash)
///   [1] device_key_hash
///   [2] nonce
///
/// Both functions satisfy the same security properties [SP-A…E].
pub fn compute_nullifier(
    commitment: felt252,
    device_key_hash: felt252,
    nonce: felt252,
) -> felt252 {
    let inputs: Array<felt252> = array![commitment, device_key_hash, nonce];
    poseidon_hash_many(inputs.span())
}

// ─────────────────────────────────────────────────────────────
// Nullifier uniqueness helpers
// ─────────────────────────────────────────────────────────────

/// Derive a *session* nullifier that covers an entire device session
/// rather than a single interaction.
///
/// Used for bulk-revocation: a device can publish a session nullifier
/// to invalidate all interactions from that session simultaneously.
///
/// ## Formula
/// ```text
/// session_nullifier = Poseidon(device_key_hash, session_id, 'SESSION')
/// ```
/// where the domain separator `'SESSION'` is the felt252 encoding of
/// the ASCII string "SESSION" to prevent collision with interaction
/// nullifiers.
///
/// # Parameters
/// - `device_key_hash` : Pedersen hash of the device attestation key
/// - `session_id`      : felt252 identifier for the device session
///
/// # Returns
/// `felt252` — the session-level nullifier
pub fn compute_session_nullifier(
    device_key_hash: felt252,
    session_id: felt252,
) -> felt252 {
    // Domain separator: felt252 encoding of "SESSION"
    // 'S'=0x53 'E'=0x45 'S'=0x53 'S'=0x53 'I'=0x49 'O'=0x4F 'N'=0x4E
    let domain_sep: felt252 = 0x53455353494F4E;
    let inputs: Array<felt252> = array![device_key_hash, session_id, domain_sep];
    poseidon_hash_many(inputs.span())
}
