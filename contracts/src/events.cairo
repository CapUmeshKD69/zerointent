// ============================================================
// events.cairo
// ZeroIntent Registry — on-chain event definitions
//
// Events emitted by the AttestationRegistry contract so that
// off-chain indexers (e.g. Apibara, TheGraph) can track
// attestation activity and injection detections in real time.
//
// Both events use `notification_id_hash` as a #[key] field so
// clients can efficiently filter events by notification.
// ============================================================

use starknet::ContractAddress;

// ─────────────────────────────────────────────────────────────
// AttestationPosted
// ─────────────────────────────────────────────────────────────

/// Emitted when a new human-origin attestation is successfully
/// posted to the registry.
///
/// Indexers should watch this event to build a local view of
/// all attested notifications.  The `notification_id_hash` key
/// allows filtered subscriptions (e.g. "show me all attestations
/// for notifications from app X").
///
/// Fields
/// ------
/// notification_id_hash : [indexed] hash of the notification being attested
/// commitment           : the ZK commitment binding this interaction
/// nullifier            : the one-time replay-prevention tag
/// poster               : the account address that submitted the tx
/// block_timestamp      : Starknet block timestamp at posting time
#[derive(Drop, starknet::Event)]
pub struct AttestationPosted {
    #[key]
    pub notification_id_hash: felt252,
    pub commitment: felt252,
    pub nullifier: felt252,
    pub poster: ContractAddress,
    pub block_timestamp: u64,
}

// ─────────────────────────────────────────────────────────────
// InjectionDetected
// ─────────────────────────────────────────────────────────────

/// Emitted when someone successfully proves that a notification
/// has NO attestation in the registry (non-membership proof).
///
/// This is the "negative path" of ZeroIntent: if a message was
/// sent via silent PendingIntent injection, no human touched the
/// screen, so no attestation was ever posted.  Calling
/// `prove_non_membership(notification_id_hash)` returns `true`
/// and emits this event as a public, tamper-proof record that
/// the notification was flagged as likely injected.
///
/// Fields
/// ------
/// notification_id_hash : [indexed] hash of the notification flagged
/// querier              : the account address that ran the query
/// block_timestamp      : Starknet block timestamp at detection time
#[derive(Drop, starknet::Event)]
pub struct InjectionDetected {
    #[key]
    pub notification_id_hash: felt252,
    pub querier: ContractAddress,
    pub block_timestamp: u64,
}
