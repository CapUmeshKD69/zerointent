// ============================================================
// lib.cairo
// ZeroIntent Circuits — root library entry point
//
// Module layout (dependency order):
//   types        — shared data structures
//   hash_utils   — Pedersen / Poseidon hashing helpers
//   range_proof  — coordinate range-check & bounds hashing
//   nullifier    — replay-protection nullifier computation
//   attestation  — full witness verification (uses all above)
// ============================================================

pub mod types;
pub mod hash_utils;
pub mod range_proof;
pub mod nullifier;
pub mod attestation;
pub mod runner;
