//! Opaque signing key material.
//!
//! The private key never appears in `Debug`, `Display` or an error. Only the
//! key id is printable. PKCS#8 DER and PEM loaders accept P-256 (ES256) and
//! Ed25519 (EdDSA) private keys, and the parsed ring key pair is kept for
//! signing rather than re-parsed on every call.
//!
//! Our own byte buffers (PEM-decoded DER and PKCS#8 input) are wrapped in
//! `zeroize::Zeroizing`. The parsed ring key pair has internal key state that
//! ring does not expose for zeroization; that state is outside our control.

use std::fmt;

use zeroize::Zeroizing;

use crate::jws::{Algorithm, Jwk, JwsError};

/// Refusals when loading key material.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KeyError {
    #[error("invalid signing key")]
    InvalidKey,
    #[error("empty key id")]
    EmptyKid,
    #[error("ring feature disabled")]
    RingUnavailable,
}

#[cfg(feature = "ring")]
enum KeyMaterial {
    P256(ring::signature::EcdsaKeyPair),
    Ed25519(ring::signature::Ed25519KeyPair),
}

/// An opaque signing key with its key id.
///
/// The byte buffers this type reads from PEM or PKCS#8 input are wrapped in
/// `zeroize::Zeroizing` and cleared when dropped. The parsed ring key pair
/// that performs signing keeps internal key state that ring does not zeroize
/// and does not expose for us to clear. That state is outside this crate's
/// control, so `SigningKey` does not implement `ZeroizeOnDrop` and makes no
/// claim that all copies of the key are erased from memory.
pub struct SigningKey {
    kid: String,
    #[cfg(feature = "ring")]
    material: KeyMaterial,
    #[cfg(not(feature = "ring"))]
    pkcs8: Zeroizing<Vec<u8>>,
}

impl SigningKey {
    /// Load a P-256 or Ed25519 private key from PKCS#8 DER.
    pub fn from_pkcs8_der(kid: impl Into<String>, der: impl AsRef<[u8]>) -> Result<Self, KeyError> {
        let kid = kid.into();
        if kid.is_empty() {
            return Err(KeyError::EmptyKid);
        }
        if der.as_ref().is_empty() {
            return Err(KeyError::InvalidKey);
        }
        let der = Zeroizing::new(der.as_ref().to_vec());
        #[cfg(feature = "ring")]
        {
            use ring::rand::SystemRandom;
            use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair};
            if let Ok(pair) = EcdsaKeyPair::from_pkcs8(
                &ECDSA_P256_SHA256_FIXED_SIGNING,
                der.as_slice(),
                &SystemRandom::new(),
            ) {
                return Ok(Self {
                    kid,
                    material: KeyMaterial::P256(pair),
                });
            }
            if let Ok(pair) = Ed25519KeyPair::from_pkcs8_maybe_unchecked(der.as_slice()) {
                return Ok(Self {
                    kid,
                    material: KeyMaterial::Ed25519(pair),
                });
            }
            return Err(KeyError::InvalidKey);
        }
        #[cfg(not(feature = "ring"))]
        {
            Ok(Self { kid, pkcs8: der })
        }
    }

    /// Load a P-256 or Ed25519 private key from an unencrypted PKCS#8 PEM
    /// (`PRIVATE KEY`).
    pub fn from_pem(kid: impl Into<String>, pem: &str) -> Result<Self, KeyError> {
        let der = decode_pem(pem)?;
        Self::from_pkcs8_der(kid, der.as_slice())
    }

    /// Generate a fresh P-256 signing key using the platform RNG.
    #[cfg(feature = "ring")]
    pub fn generate(kid: impl Into<String>) -> Result<Self, KeyError> {
        use ring::rand::SystemRandom;
        use ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING;

        let kid = kid.into();
        if kid.is_empty() {
            return Err(KeyError::EmptyKid);
        }
        let rng = SystemRandom::new();
        let doc =
            ring::signature::EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
                .map_err(|_| KeyError::InvalidKey)?;
        Self::from_pkcs8_der(kid, doc.as_ref())
    }

    /// Generate a fresh Ed25519 signing key using the platform RNG.
    #[cfg(feature = "ring")]
    pub fn generate_ed25519(kid: impl Into<String>) -> Result<Self, KeyError> {
        use ring::rand::SystemRandom;
        use ring::signature::Ed25519KeyPair;

        let kid = kid.into();
        if kid.is_empty() {
            return Err(KeyError::EmptyKid);
        }
        let rng = SystemRandom::new();
        let doc = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| KeyError::InvalidKey)?;
        Self::from_pkcs8_der(kid, doc.as_ref())
    }

    /// The key id carried in the protected header.
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// The signing algorithm this key is for.
    pub fn algorithm(&self) -> Algorithm {
        #[cfg(feature = "ring")]
        {
            match self.material {
                KeyMaterial::P256(_) => Algorithm::Es256,
                KeyMaterial::Ed25519(_) => Algorithm::EdDsa,
            }
        }
        #[cfg(not(feature = "ring"))]
        {
            Algorithm::Es256
        }
    }

    /// Sign raw payload bytes as a compact JWS with `typ` and this key's alg.
    pub fn sign_raw(&self, typ: &str, payload: &[u8]) -> Result<String, JwsError> {
        match self.algorithm() {
            Algorithm::Es256 => crate::jws::sign_es256(self, typ, payload),
            Algorithm::EdDsa => crate::jws::sign_eddsa(self, typ, payload),
        }
    }

    /// The public JWK for this key.
    #[cfg(feature = "ring")]
    pub fn public_jwk(&self) -> Result<Jwk, KeyError> {
        use base64::Engine;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use ring::signature::KeyPair;

        match &self.material {
            KeyMaterial::P256(pair) => {
                let public = pair.public_key().as_ref();
                if public.len() != 65 {
                    return Err(KeyError::InvalidKey);
                }
                Ok(Jwk {
                    kty: "EC".into(),
                    crv: Some("P-256".into()),
                    kid: Some(self.kid.clone()),
                    alg: Some("ES256".into()),
                    x: Some(URL_SAFE_NO_PAD.encode(&public[1..33])),
                    y: Some(URL_SAFE_NO_PAD.encode(&public[33..65])),
                })
            }
            KeyMaterial::Ed25519(pair) => {
                let public = pair.public_key().as_ref();
                if public.len() != 32 {
                    return Err(KeyError::InvalidKey);
                }
                Ok(Jwk {
                    kty: "OKP".into(),
                    crv: Some("Ed25519".into()),
                    kid: Some(self.kid.clone()),
                    alg: Some("EdDSA".into()),
                    x: Some(URL_SAFE_NO_PAD.encode(public)),
                    y: None,
                })
            }
        }
    }

    #[cfg(feature = "ring")]
    pub(crate) fn ecdsa_pair(&self) -> Result<&ring::signature::EcdsaKeyPair, JwsError> {
        match &self.material {
            KeyMaterial::P256(pair) => Ok(pair),
            KeyMaterial::Ed25519(_) => Err(JwsError::Alg),
        }
    }

    #[cfg(feature = "ring")]
    pub(crate) fn ed25519_pair(&self) -> Result<&ring::signature::Ed25519KeyPair, JwsError> {
        match &self.material {
            KeyMaterial::Ed25519(pair) => Ok(pair),
            KeyMaterial::P256(_) => Err(JwsError::Alg),
        }
    }

    #[cfg(not(feature = "ring"))]
    pub(crate) fn pkcs8(&self) -> &[u8] {
        self.pkcs8.as_slice()
    }
}

fn decode_pem(pem: &str) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;

    let mut lines = pem.lines().map(str::trim);
    loop {
        let line = lines.next().ok_or(KeyError::InvalidKey)?;
        if line.is_empty() {
            continue;
        }
        let label = line
            .strip_prefix("-----BEGIN ")
            .and_then(|s| s.strip_suffix("-----"))
            .ok_or(KeyError::InvalidKey)?;
        if label != "PRIVATE KEY" {
            return Err(KeyError::InvalidKey);
        }
        break;
    }
    let end_marker = "-----END PRIVATE KEY-----";
    let mut body = Zeroizing::new(String::new());
    let mut ended = false;
    for line in lines {
        if line == end_marker {
            ended = true;
            break;
        }
        if line.starts_with("-----") {
            return Err(KeyError::InvalidKey);
        }
        body.push_str(line);
    }
    if !ended || body.is_empty() {
        return Err(KeyError::InvalidKey);
    }
    STANDARD
        .decode(body.as_bytes())
        .map(Zeroizing::new)
        .map_err(|_| KeyError::InvalidKey)
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey")
            .field("kid", &self.kid)
            .finish()
    }
}

impl fmt::Display for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SigningKey(kid={})", self.kid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_pem_returns_zeroizing() {
        let pem = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
        let der: Zeroizing<Vec<u8>> = decode_pem(pem).expect("valid PEM");
        assert_eq!(der.as_slice(), b"\0\0\0");
    }

    #[test]
    fn signing_key_has_no_zeroize_on_drop_marker() {
        let src = include_str!("secret.rs");
        let marker = concat!("impl ZeroizeOnDrop", " for SigningKey");
        assert!(
            !src.contains(marker),
            "SigningKey must not claim ZeroizeOnDrop: ring key state is not zeroized"
        );
    }
}
