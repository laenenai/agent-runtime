//! Key derivations for the vault addresses of README §12d.2.

use sha2::{Digest, Sha256};

fn derive(prefix: &str, domain: &str, parts: &[&str]) -> String {
    let mut h = Sha256::new();
    h.update((domain.len() as u32).to_be_bytes());
    h.update(domain.as_bytes());
    for part in parts {
        h.update((part.len() as u32).to_be_bytes());
        h.update(part.as_bytes());
    }
    let digest = h.finalize();
    let mut out = String::with_capacity(prefix.len() + 32);
    out.push_str(prefix);
    for b in &digest[..16] {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// `ak`: `ap_` + first 32 hex of SHA-256("issuer", iss).
pub fn app_key(iss: &str) -> String {
    derive("ap_", "issuer", &[iss])
}

/// `tk`: `tn_` + first 32 hex of SHA-256("tenant", iss, tenant).
pub fn tenancy_key(iss: &str, tenant: &str) -> String {
    derive("tn_", "tenant", &[iss, tenant])
}

/// `pk`: `ps_` + first 32 hex of SHA-256("person", tk, sub).
pub fn person_key(tk: &str, sub: &str) -> String {
    derive("ps_", "person", &[tk, sub])
}
