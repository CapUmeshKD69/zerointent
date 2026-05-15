// ============================================================
// tests/test_registry.cairo
// ZeroIntent Registry — unit + integration tests
//
// Tests the AttestationRegistry contract via snforge cheatcodes
// (deploy, prank, warp) and the IAttestationRegistry dispatcher.
// ============================================================

use starknet::ContractAddress;
use snforge_std::{
    declare, ContractClassTrait, DeclareResultTrait,
    start_cheat_caller_address, stop_cheat_caller_address,
    start_cheat_block_timestamp, stop_cheat_block_timestamp,
};

use zerointent_registry::interface::{
    IAttestationRegistryDispatcher, IAttestationRegistryDispatcherTrait,
};

// ─────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────

fn OWNER() -> ContractAddress {
    starknet::contract_address_const::<0xAA>()
}

fn POSTER() -> ContractAddress {
    starknet::contract_address_const::<0xBEEF>()
}

fn OTHER_USER() -> ContractAddress {
    starknet::contract_address_const::<0xCAFE>()
}

/// Deploy a fresh AttestationRegistry with OWNER as owner.
fn deploy_registry() -> IAttestationRegistryDispatcher {
    let contract = declare("AttestationRegistry").unwrap().contract_class();
    // Constructor takes owner_address as a felt252 arg
    let calldata: Array<felt252> = array![OWNER().into()];
    let (address, _) = contract.deploy(@calldata).unwrap();
    IAttestationRegistryDispatcher { contract_address: address }
}

// ─────────────────────────────────────────────────────────────
// Initial state
// ─────────────────────────────────────────────────────────────

#[test]
fn test_initial_total_attestations_is_zero() {
    let reg = deploy_registry();
    assert!(reg.get_total_attestations() == 0, "Should start at 0");
}

#[test]
fn test_get_attestation_returns_none_initially() {
    let reg = deploy_registry();
    let result = reg.get_attestation(0x1234);
    assert!(result.is_none(), "No attestation should exist initially");
}

#[test]
fn test_nullifier_not_used_initially() {
    let reg = deploy_registry();
    assert!(!reg.is_nullifier_used(0xABCD), "Nullifier should not be used initially");
}

// ─────────────────────────────────────────────────────────────
// post_attestation — happy path
// ─────────────────────────────────────────────────────────────

#[test]
fn test_post_attestation_success() {
    let reg = deploy_registry();
    let poster = POSTER();

    start_cheat_caller_address(reg.contract_address, poster);
    start_cheat_block_timestamp(reg.contract_address, 1_700_000_000);

    // commitment=0xC0FFEE, nullifier=0xDEAD, notification_id_hash=0x0001
    reg.post_attestation(0xC0FFEE, 0xDEAD, 0x0001);

    stop_cheat_block_timestamp(reg.contract_address);
    stop_cheat_caller_address(reg.contract_address);

    // Verify storage
    let record = reg.get_attestation(0x0001);
    assert!(record.is_some(), "Attestation should exist after posting");

    let r = record.unwrap();
    assert!(r.commitment == 0xC0FFEE, "Commitment mismatch");
    assert!(r.nullifier == 0xDEAD, "Nullifier mismatch");
    assert!(r.notification_id_hash == 0x0001, "Notification ID hash mismatch");
    assert!(r.poster == poster, "Poster mismatch");
    assert!(r.timestamp == 1_700_000_000, "Timestamp mismatch");
    assert!(r.is_valid, "Record should be valid");
}

#[test]
fn test_post_increments_total() {
    let reg = deploy_registry();
    start_cheat_caller_address(reg.contract_address, POSTER());

    reg.post_attestation(0xAAA, 0xBBB, 0x01);
    assert!(reg.get_total_attestations() == 1, "Should be 1 after first post");

    reg.post_attestation(0xCCC, 0xDDD, 0x02);
    assert!(reg.get_total_attestations() == 2, "Should be 2 after second post");

    stop_cheat_caller_address(reg.contract_address);
}

#[test]
fn test_nullifier_marked_used_after_post() {
    let reg = deploy_registry();
    start_cheat_caller_address(reg.contract_address, POSTER());

    let nullifier: felt252 = 0xFACE;
    reg.post_attestation(0xABC, nullifier, 0x01);

    assert!(reg.is_nullifier_used(nullifier), "Nullifier should be used after posting");

    stop_cheat_caller_address(reg.contract_address);
}

// ─────────────────────────────────────────────────────────────
// post_attestation — failure cases (all 5 rules)
// ─────────────────────────────────────────────────────────────

/// Rule 1: commitment must be non-zero
#[test]
#[should_panic(expected: 'Commitment must be non-zero')]
fn test_post_rejects_zero_commitment() {
    let reg = deploy_registry();
    start_cheat_caller_address(reg.contract_address, POSTER());
    reg.post_attestation(0, 0xDEAD, 0x01);
}

/// Rule 2: nullifier must be non-zero
#[test]
#[should_panic(expected: 'Nullifier must be non-zero')]
fn test_post_rejects_zero_nullifier() {
    let reg = deploy_registry();
    start_cheat_caller_address(reg.contract_address, POSTER());
    reg.post_attestation(0xC0FFEE, 0, 0x01);
}

/// Rule 3: notification_id_hash must be non-zero
#[test]
#[should_panic(expected: 'Notification ID must be non-zero')]
fn test_post_rejects_zero_notification_id_hash() {
    let reg = deploy_registry();
    start_cheat_caller_address(reg.contract_address, POSTER());
    reg.post_attestation(0xC0FFEE, 0xDEAD, 0);
}

/// Rule 4: nullifier replay prevention
#[test]
#[should_panic(expected: 'Nullifier already consumed')]
fn test_post_rejects_duplicate_nullifier() {
    let reg = deploy_registry();
    start_cheat_caller_address(reg.contract_address, POSTER());

    reg.post_attestation(0xAAA, 0xBBB, 0x01);
    // Second post with SAME nullifier 0xBBB but different notification
    reg.post_attestation(0xCCC, 0xBBB, 0x02);
}

/// Rule 5: one attestation per notification (first-write-wins)
#[test]
#[should_panic(expected: 'Notification already attested')]
fn test_post_rejects_duplicate_notification() {
    let reg = deploy_registry();
    start_cheat_caller_address(reg.contract_address, POSTER());

    reg.post_attestation(0xAAA, 0xBBB, 0x01);
    // Second post for SAME notification_id_hash 0x01
    reg.post_attestation(0xCCC, 0xDDD, 0x01);
}

// ─────────────────────────────────────────────────────────────
// prove_non_membership — injection detection
// ─────────────────────────────────────────────────────────────

/// TRUE = injection detected (no attestation exists)
#[test]
fn test_prove_non_membership_returns_true_when_no_attestation() {
    let reg = deploy_registry();
    start_cheat_caller_address(reg.contract_address, OTHER_USER());

    let is_injected = reg.prove_non_membership(0xDEADBEEF);
    assert!(is_injected, "prove_non_membership must return TRUE when no attestation exists (injection detected)");

    stop_cheat_caller_address(reg.contract_address);
}

/// FALSE = attestation exists (legitimate human interaction)
#[test]
fn test_prove_non_membership_returns_false_when_attested() {
    let reg = deploy_registry();
    start_cheat_caller_address(reg.contract_address, POSTER());

    reg.post_attestation(0xAAA, 0xBBB, 0x01);

    stop_cheat_caller_address(reg.contract_address);

    // Now check non-membership — should be false (attestation exists)
    start_cheat_caller_address(reg.contract_address, OTHER_USER());

    let is_injected = reg.prove_non_membership(0x01);
    assert!(!is_injected, "prove_non_membership must return FALSE when attestation exists (legitimate)");

    stop_cheat_caller_address(reg.contract_address);
}

// ─────────────────────────────────────────────────────────────
// Multiple notifications — end-to-end
// ─────────────────────────────────────────────────────────────

#[test]
fn test_multiple_independent_notifications() {
    let reg = deploy_registry();
    start_cheat_caller_address(reg.contract_address, POSTER());

    reg.post_attestation(0x111, 0xA01, 0x01);
    reg.post_attestation(0x222, 0xA02, 0x02);
    reg.post_attestation(0x333, 0xA03, 0x03);

    stop_cheat_caller_address(reg.contract_address);

    assert!(reg.get_total_attestations() == 3, "Should have 3 attestations");

    let r1 = reg.get_attestation(0x01).unwrap();
    let r2 = reg.get_attestation(0x02).unwrap();
    let r3 = reg.get_attestation(0x03).unwrap();

    assert!(r1.commitment == 0x111, "Record 1 commitment");
    assert!(r2.commitment == 0x222, "Record 2 commitment");
    assert!(r3.commitment == 0x333, "Record 3 commitment");

    // Notification 0x04 was never attested — injection detection
    assert!(reg.get_attestation(0x04).is_none(), "Notification 0x04 should not exist");
}

/// Mixed scenario: post some, then check membership + non-membership
#[test]
fn test_mixed_membership_and_non_membership() {
    let reg = deploy_registry();
    start_cheat_caller_address(reg.contract_address, POSTER());

    // Post attestations for 0x01 and 0x03
    reg.post_attestation(0xAA, 0xBB, 0x01);
    reg.post_attestation(0xCC, 0xDD, 0x03);

    stop_cheat_caller_address(reg.contract_address);

    start_cheat_caller_address(reg.contract_address, OTHER_USER());

    // 0x01 is attested → non-membership = false
    assert!(!reg.prove_non_membership(0x01), "0x01 is attested, should be false");

    // 0x02 is NOT attested → non-membership = true (injection!)
    assert!(reg.prove_non_membership(0x02), "0x02 is not attested, should be true (injection)");

    // 0x03 is attested → non-membership = false
    assert!(!reg.prove_non_membership(0x03), "0x03 is attested, should be false");

    stop_cheat_caller_address(reg.contract_address);
}
