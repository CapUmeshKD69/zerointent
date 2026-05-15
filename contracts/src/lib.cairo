// ============================================================
// lib.cairo
// ZeroIntent Registry — root library entry point
//
// On-chain attestation registry deployed to Starknet Sepolia.
// Provides public verification: anyone can check whether a
// notification reply has a valid human-origin attestation, or
// prove its absence (injection detection).
//
// Module layout:
//   types      — AttestationRecord storage struct
//   events     — AttestationPosted, InjectionDetected events
//   interface  — IAttestationRegistry trait (ABI surface)
//   registry   — the contract implementation
// ============================================================

pub mod types;
pub mod events;
pub mod interface;
pub mod registry;
