//! Signing and verifying core for the app-runtime-v1 contract.
//!
//! The crate is a types-agnostic, I/O-free implementation of the contract's
//! canonical JSON profile, digests, key derivations, compact JWS and owned
//! claim types. Crypto uses `ring` behind the default `ring` feature.

#![forbid(unsafe_code)]

pub mod digest;
pub mod jcs;
pub mod jws;
pub mod keys;
pub mod objects;
pub mod secret;
pub mod verify;

/// The commit of the contract tree the crate's vectors were copied from.
pub const CONTRACT_COMMIT: &str = "b3f9fd4df80891a22bb2253a06c1cb27cd460115";
