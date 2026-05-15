// ============================================================
// types.cairo
// ZeroIntent Registry — shared data structures
//
// Defines the on-chain storage record for a posted attestation.
// This struct is stored in the contract's LegacyMap and
// returned by get_attestation().
// ============================================================

use starknet::ContractAddress;

/// On-chain record of a successfully posted human-origin attestation.
///
/// Stored in the registry's `attestations` LegacyMap, keyed by
/// `notification_id_hash`.
///
/// Fields
/// ------
/// commitment            : Poseidon hash binding notification_id + timestamp +
///                         button-bounds hash — uniquely identifies this
///                         interaction without revealing private inputs.
/// nullifier             : one-time Poseidon tag consumed on-chain to prevent
///                         replay / double-spend of the same proof.
/// notification_id_hash  : the felt252 hash of the notification that was
///                         attested (hashed to avoid leaking the raw ID).
/// poster                : the Starknet account address that submitted the
///                         attestation (not necessarily the device — could
///                         be a relayer).
/// block_number          : the Starknet block number at the time of posting.
/// timestamp             : the Starknet block timestamp (seconds since Unix
///                         epoch) at the time of posting.
/// is_valid              : always `true` for records that pass all checks;
///                         stored explicitly so callers can distinguish
///                         "attestation exists" from "slot is empty"
///                         (LegacyMap returns zeroed structs for missing keys).
#[derive(Drop, Copy, Serde, starknet::Store)]
pub struct AttestationRecord {
    pub commitment: felt252,
    pub nullifier: felt252,
    pub notification_id_hash: felt252,
    pub poster: ContractAddress,
    pub block_number: u64,
    pub timestamp: u64,
    pub is_valid: bool,
}
