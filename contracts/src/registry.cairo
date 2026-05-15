// ============================================================
// registry.cairo
// ZeroIntent Registry — complete, deployable Starknet contract
//
// The on-chain attestation registry.  Deployed to Starknet Sepolia,
// this contract serves as the public, tamper-proof verification layer
// for the ZeroIntent protocol.
//
// Anyone in the world can:
//   • post_attestation    — submit a human-origin proof
//   • get_attestation     — look up an attestation by notification hash
//   • is_nullifier_used   — check if a nullifier was consumed
//   • prove_non_membership — detect injection (TRUE = no attestation)
//   • get_total_attestations — counter of all posted proofs
//
// Storage layout (LegacyMap for Cairo 2.0 compatibility):
//   attestations       : LegacyMap<felt252, AttestationRecord>
//                        keyed by notification_id_hash
//   nullifiers_used    : LegacyMap<felt252, bool>
//                        consumed nullifiers (replay prevention)
//   total_attestations : u64
//                        monotonic counter
//   owner              : ContractAddress
//                        contract deployer (reserved for future admin)
// ============================================================

use starknet::ContractAddress;

#[starknet::contract]
pub mod AttestationRegistry {
    use starknet::{
        ContractAddress,
        get_caller_address,
        get_block_timestamp,
        get_block_info,
    };
    use starknet::storage::{
        StoragePointerReadAccess, StoragePointerWriteAccess,
        Map, StorageMapReadAccess, StorageMapWriteAccess,
    };

    use zerointent_registry::types::AttestationRecord;
    use zerointent_registry::events::{AttestationPosted, InjectionDetected};
    use zerointent_registry::interface::IAttestationRegistry;

    // ─────────────────────────────────────────────────────────
    // Storage
    // ─────────────────────────────────────────────────────────

    #[storage]
    struct Storage {
        /// Maps notification_id_hash → AttestationRecord.
        /// Unoccupied keys return a zeroed struct (is_valid = false).
        attestations: Map<felt252, AttestationRecord>,

        /// Set of consumed nullifiers.  Once a nullifier is posted,
        /// it is marked `true` and can never be reused.
        /// This prevents replay / double-spend attacks.
        nullifiers_used: Map<felt252, bool>,

        /// Monotonic counter of total attestations posted.
        /// Incremented by 1 on every successful post_attestation.
        total_attestations: u64,

        /// The contract deployer address.
        /// Reserved for future admin functions (e.g. emergency pause).
        /// Not used for authorization in the current version — the
        /// registry is fully permissionless.
        owner: ContractAddress,
    }

    // ─────────────────────────────────────────────────────────
    // Events
    // ─────────────────────────────────────────────────────────

    #[event]
    #[derive(Drop, starknet::Event)]
    pub enum Event {
        /// Emitted on successful post_attestation.
        AttestationPosted: AttestationPosted,
        /// Emitted when prove_non_membership finds no attestation.
        InjectionDetected: InjectionDetected,
    }

    // ─────────────────────────────────────────────────────────
    // Constructor
    // ─────────────────────────────────────────────────────────

    /// Initialize the registry.
    ///
    /// Sets the deployer as `owner`.  All maps start empty,
    /// total_attestations starts at 0.
    ///
    /// # Parameters
    /// - `owner_address` : the address to store as contract owner
    #[constructor]
    fn constructor(ref self: ContractState, owner_address: ContractAddress) {
        self.owner.write(owner_address);
    }

    // ─────────────────────────────────────────────────────────
    // External interface implementation
    // ─────────────────────────────────────────────────────────

    #[abi(embed_v0)]
    impl AttestationRegistryImpl of IAttestationRegistry<ContractState> {

        // =====================================================
        // post_attestation
        // =====================================================
        //
        // Rules enforced (in order):
        //   1. commitment           != 0   → 'Commitment must be non-zero'
        //   2. nullifier            != 0   → 'Nullifier must be non-zero'
        //   3. notification_id_hash != 0   → 'Notification ID must be non-zero'
        //   4. nullifiers_used[nullifier] == false
        //                                  → 'Nullifier already consumed'
        //   5. attestations[notification_id_hash].is_valid == false
        //                                  → 'Notification already attested'
        //
        // Side effects:
        //   • Store AttestationRecord in attestations map
        //   • Mark nullifier in nullifiers_used
        //   • Increment total_attestations
        //   • Emit AttestationPosted event
        //
        fn post_attestation(
            ref self: ContractState,
            commitment: felt252,
            nullifier: felt252,
            notification_id_hash: felt252,
        ) {
            // ── Rule 1: reject zero commitment ────────────────
            assert(commitment != 0, 'Commitment must be non-zero');

            // ── Rule 2: reject zero nullifier ─────────────────
            assert(nullifier != 0, 'Nullifier must be non-zero');

            // ── Rule 3: reject zero notification_id_hash ──────
            assert(notification_id_hash != 0, 'Notification ID must be non-zero');

            // ── Rule 4: nullifier must not be reused ──────────
            // (replay prevention — the core anti-double-spend check)
            let already_used: bool = self.nullifiers_used.read(nullifier);
            assert(!already_used, 'Nullifier already consumed');

            // ── Rule 5: one attestation per notification ──────
            // (first-write-wins — once attested, immutable)
            let existing: AttestationRecord = self.attestations.read(notification_id_hash);
            assert(!existing.is_valid, 'Notification already attested');

            // ── Capture on-chain context ──────────────────────
            let caller: ContractAddress = get_caller_address();
            let timestamp: u64 = get_block_timestamp();
            let block_info = get_block_info().unbox();
            let block_number: u64 = block_info.block_number;

            // ── Build the attestation record ──────────────────
            let record = AttestationRecord {
                commitment,
                nullifier,
                notification_id_hash,
                poster: caller,
                block_number,
                timestamp,
                is_valid: true,
            };

            // ── Write to storage ──────────────────────────────
            self.attestations.write(notification_id_hash, record);
            self.nullifiers_used.write(nullifier, true);

            let count: u64 = self.total_attestations.read();
            self.total_attestations.write(count + 1);

            // ── Emit event ────────────────────────────────────
            self.emit(AttestationPosted {
                notification_id_hash,
                commitment,
                nullifier,
                poster: caller,
                block_timestamp: timestamp,
            });
        }

        // =====================================================
        // get_attestation
        // =====================================================

        /// Look up the attestation for a notification.
        ///
        /// Returns `Some(record)` if an attestation has been posted
        /// for this notification_id_hash, `None` otherwise.
        ///
        /// Gas: zero (storage read only).
        fn get_attestation(
            self: @ContractState,
            notification_id_hash: felt252,
        ) -> Option<AttestationRecord> {
            let record: AttestationRecord = self.attestations.read(notification_id_hash);
            if record.is_valid {
                Option::Some(record)
            } else {
                Option::None
            }
        }

        // =====================================================
        // is_nullifier_used
        // =====================================================

        /// Check if a nullifier has been consumed.
        ///
        /// Returns `true` if the nullifier is in `nullifiers_used`.
        /// Gas: zero (storage read only).
        fn is_nullifier_used(
            self: @ContractState,
            nullifier: felt252,
        ) -> bool {
            self.nullifiers_used.read(nullifier)
        }

        // =====================================================
        // prove_non_membership
        // =====================================================

        /// Prove that a notification has NO attestation in the registry.
        ///
        /// Returns TRUE if NO attestation exists for this notification_id_hash.
        /// TRUE = injection detected (no human attested to this interaction).
        ///
        /// When called as a transaction, emits InjectionDetected event
        /// as a permanent, tamper-proof on-chain record of the detection.
        fn prove_non_membership(
            ref self: ContractState,
            notification_id_hash: felt252,
        ) -> bool {
            let record: AttestationRecord = self.attestations.read(notification_id_hash);
            let is_absent: bool = !record.is_valid;

            // Emit InjectionDetected only when injection is confirmed
            // (no attestation found for this notification)
            if is_absent {
                let caller: ContractAddress = get_caller_address();
                let timestamp: u64 = get_block_timestamp();

                self.emit(InjectionDetected {
                    notification_id_hash,
                    querier: caller,
                    block_timestamp: timestamp,
                });
            }

            is_absent
        }

        // =====================================================
        // get_total_attestations
        // =====================================================

        /// Return the total number of attestations posted.
        ///
        /// Monotonically increasing counter.
        /// Gas: zero (storage read only).
        fn get_total_attestations(self: @ContractState) -> u64 {
            self.total_attestations.read()
        }
    }
}
