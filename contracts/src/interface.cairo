// ============================================================
// interface.cairo
// ZeroIntent Registry — public ABI / trait definition
//
// Defines the IAttestationRegistry trait that exposes the
// contract's external functions.  This trait is consumed by:
//   1. The contract implementation (registry.cairo)
//   2. Cross-contract callers via a dispatcher
//   3. Off-chain clients generating calldata
//
// All functions are documented with their authorization model
// and gas considerations.
// ============================================================

use starknet::ContractAddress;
use zerointent_registry::types::AttestationRecord;

/// The public interface of the ZeroIntent Attestation Registry.
///
/// Deployed to Starknet Sepolia as the single source of truth
/// for human-origin attestation proofs.
///
/// ## Design principles
///
/// - **Permissionless writes**: Any account can post an attestation.
///   The registry does not gate who can submit — the ZK proof itself
///   is the authorization mechanism (the contract validates nullifier
///   uniqueness, not identity).
///
/// - **Permissionless reads**: All query functions are `view` — they
///   cost zero gas and require no special permissions.
///
/// - **Append-only**: Once posted, an attestation cannot be deleted
///   or modified.  This immutability is critical for the non-membership
///   proof to have meaning (if records could be deleted, absence would
///   be ambiguous).
#[starknet::interface]
pub trait IAttestationRegistry<TContractState> {
    // ─────────────────────────────────────────────────────────
    // Write functions (require a transaction / signature)
    // ─────────────────────────────────────────────────────────

    /// Post a new human-origin attestation to the registry.
    ///
    /// ## Parameters
    /// - `commitment`           : the Poseidon commitment produced by the ZK circuit
    /// - `nullifier`            : the one-time replay-prevention tag
    /// - `notification_id_hash` : hash of the notification being attested
    ///
    /// ## Preconditions enforced on-chain
    /// 1. `commitment != 0`            — reject uninitialized values
    /// 2. `nullifier  != 0`            — reject uninitialized values
    /// 3. `notification_id_hash != 0`  — reject uninitialized values
    /// 4. `!is_nullifier_used(nullifier)` — prevent replay / double-spend
    /// 5. No existing attestation for this `notification_id_hash`
    ///    (one attestation per notification — first-write-wins)
    ///
    /// ## Side effects
    /// - Stores an `AttestationRecord` in the `attestations` map
    /// - Marks `nullifier` as used in `nullifiers_used`
    /// - Increments `total_attestations` counter
    /// - Emits `AttestationPosted` event
    ///
    /// ## Panics
    /// Panics (reverts the tx) if any precondition fails.
    fn post_attestation(
        ref self: TContractState,
        commitment: felt252,
        nullifier: felt252,
        notification_id_hash: felt252,
    );

    // ─────────────────────────────────────────────────────────
    // View functions (free, no transaction required)
    // ─────────────────────────────────────────────────────────

    /// Look up the attestation record for a notification.
    ///
    /// Returns `Option::Some(record)` if an attestation has been
    /// posted, or `Option::None` if the notification has never been
    /// attested (potential injection).
    ///
    /// ## Gas
    /// Zero — this is a storage read, not a state transition.
    fn get_attestation(
        self: @TContractState,
        notification_id_hash: felt252,
    ) -> Option<AttestationRecord>;

    /// Check whether a nullifier has already been consumed.
    ///
    /// Returns `true` if the nullifier exists in the used-nullifier set.
    /// Used by off-chain provers to avoid submitting duplicate transactions,
    /// and by the contract itself during `post_attestation`.
    fn is_nullifier_used(
        self: @TContractState,
        nullifier: felt252,
    ) -> bool;

    /// Prove that a notification has NO attestation in the registry.
    ///
    /// This is the "negative path" of ZeroIntent — the injection
    /// detection mechanism.
    ///
    /// Returns `true` if `notification_id_hash` has no attestation record
    /// (i.e. no human ever attested to replying to this notification).
    /// TRUE = injection detected.
    ///
    /// When called as a transaction (not a view), it also emits an
    /// `InjectionDetected` event as a permanent on-chain record.
    ///
    /// ## Usage
    /// ```text
    /// is_injected = registry.prove_non_membership(notification_id_hash)
    /// if is_injected:
    ///     // notification was likely sent by silent PendingIntent injection
    /// ```
    fn prove_non_membership(
        ref self: TContractState,
        notification_id_hash: felt252,
    ) -> bool;

    /// Return the total number of attestations posted to the registry.
    ///
    /// Useful for dashboards and analytics — shows how many
    /// notification interactions have been cryptographically attested.
    fn get_total_attestations(self: @TContractState) -> u64;
}
