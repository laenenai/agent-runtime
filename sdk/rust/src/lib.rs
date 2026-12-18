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

#[cfg(feature = "client")]
pub mod client;
#[cfg(any(feature = "client", feature = "server"))]
pub mod connect;
#[cfg(feature = "server")]
pub mod server;

/// Generated Protobuf types for the contract's messages.
#[cfg(any(feature = "client", feature = "server"))]
pub mod proto {
    include!(concat!(env!("OUT_DIR"), "/_includes.rs"));
}

/// The commit of the contract tree the crate's vectors were copied from.
pub const CONTRACT_COMMIT: &str = "04ffc0cd337f909d2259ddaddc5525c1dd38c610";
