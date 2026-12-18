//! Opaque ES256 signing key material.
//!
//! The private key is zeroized on drop and never appears in `Debug`, `Display`
//! or an error. Only the key id is printable.

use std::fmt;

use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::jws::{Jwk, JwsError};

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

/// An opaque ES256 signing key with its key id.
pub struct SigningKey {
    kid: String,
    pkcs8: Zeroizing<Vec<u8>>,
}

impl ZeroizeOnDrop for SigningKey {}

impl SigningKey {
    /// Load a P-256 private key from PKCS#8 DER.
    pub fn from_pkcs8_der(kid: impl Into<String>, der: impl AsRef<[u8]>) -> Result<Self, KeyError> {
        let kid = kid.into();
        if kid.is_empty() {
            return Err(KeyError::EmptyKid);
        }
        let der = der.as_ref();
        if der.is_empty() {
            return Err(KeyError::InvalidKey);
        }
        #[cfg(feature = "ring")]
        {
            use ring::rand::SystemRandom;
            use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
            let _ = EcdsaKeyPair::from_pkcs8(
                &ECDSA_P256_SHA256_FIXED_SIGNING,
                der,
                &SystemRandom::new(),
            )
            .map_err(|_| KeyError::InvalidKey)?;
        }
        Ok(Self {
            kid,
            pkcs8: Zeroizing::new(der.to_vec()),
        })
    }

    /// Generate a fresh P-256 signing key using the platform RNG.
    #[cfg(feature = "ring")]
    pub fn generate(kid: impl Into<String>) -> Result<Self, KeyError> {
        use ring::rand::SystemRandom;
        use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
        let kid = kid.into();
        if kid.is_empty() {
            return Err(KeyError::EmptyKid);
        }
        let rng = SystemRandom::new();
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|_| KeyError::InvalidKey)?;
        Self::from_pkcs8_der(kid, doc.as_ref())
    }

    /// The key id carried in the protected header.
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// Sign raw payload bytes as a compact ES256 JWS with `typ`.
    pub fn sign_raw(&self, typ: &str, payload: &[u8]) -> Result<String, JwsError> {
        crate::jws::sign_es256(self, typ, payload)
    }

    /// The public JWK for this key (ES256, P-256).
    #[cfg(feature = "ring")]
    pub fn public_jwk(&self) -> Result<Jwk, KeyError> {
        use base64::Engine;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use ring::rand::SystemRandom;
        use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
        let pair = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            &self.pkcs8,
            &SystemRandom::new(),
        )
        .map_err(|_| KeyError::InvalidKey)?;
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

    pub(crate) fn pkcs8(&self) -> &[u8] {
        self.pkcs8.as_slice()
    }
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
