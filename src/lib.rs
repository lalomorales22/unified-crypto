//! UnifiedCrypto - One cryptographic system to rule them all
//! 
//! A unified cryptographic library that automatically adapts to your needs,
//! providing quantum-resistant security with a beautiful API.

#![cfg_attr(not(feature = "std"), no_std)]
#![warn(missing_docs)]
#![deny(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;
use ring::rand::{SecureRandom, SystemRandom};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub mod api;
pub mod bridge;
pub mod core;
pub mod intent;
pub mod runtime;
pub mod transform;

// Re-export main types
pub use crate::api::builder::CryptoBuilder;
pub use crate::core::error::{Error, Result};
pub use crate::core::types::{CryptoIntent, PublicKey, SecretKey, SecurityLevel};
pub use crate::intent::engine::ContextEngine;
pub use crate::transform::{Transform, TransformResult};

/// The main unified cryptographic system
pub struct UnifiedCrypto {
    /// Context inference engine
    context: ContextEngine,
    /// Cryptographic backend
    backend: Backend,
    /// Random number generator
    rng: SystemRandom,
    /// Security level
    security_level: SecurityLevel,
}

/// Available cryptographic backends
#[derive(Debug, Clone, Copy)]
pub enum Backend {
    /// Ring library (proven, fast)
    Ring,
    /// Future: Our lattice implementation
    #[cfg(feature = "lattice")]
    Lattice,
    /// Future: Hardware security module
    #[cfg(feature = "hsm")]
    Hsm,
}

impl Default for UnifiedCrypto {
    fn default() -> Self {
        Self::new()
    }
}

impl UnifiedCrypto {
    /// Create a new unified crypto system with default settings
    pub fn new() -> Self {
        Self {
            context: ContextEngine::new(),
            backend: Backend::Ring,
            rng: SystemRandom::new(),
            security_level: SecurityLevel::default(),
        }
    }

    /// Create a new system with specific security level
    pub fn with_security(level: SecurityLevel) -> Self {
        Self {
            context: ContextEngine::new(),
            backend: Backend::Ring,
            rng: SystemRandom::new(),
            security_level: level,
        }
    }

    /// Builder pattern for advanced configuration
    pub fn builder() -> CryptoBuilder {
        CryptoBuilder::new()
    }

    /// Transform data based on inferred intent
    /// 
    /// This is the main entry point for all cryptographic operations.
    /// The system will analyze the data and context to determine the
    /// appropriate transformation.
    /// 
    /// # Example
    /// ```ignore
    /// let crypto = UnifiedCrypto::new();
    /// let encrypted = crypto.transform(b"secret data")
    ///     .for_recipient(&public_key)?;
    /// ```
    pub fn transform<'a>(&'a self, data: &'a [u8]) -> Transform<'a> {
        Transform::new(self, data)
    }

    /// Generate a new keypair
    pub fn generate_keypair(&self) -> Result<(PublicKey, SecretKey)> {
        match self.backend {
            Backend::Ring => self.generate_keypair_ring(),
            #[cfg(feature = "lattice")]
            Backend::Lattice => self.generate_keypair_lattice(),
            #[cfg(feature = "hsm")]
            Backend::Hsm => self.generate_keypair_hsm(),
        }
    }

    /// Generate random bytes
    pub fn random_bytes(&self, size: usize) -> Result<Vec<u8>> {
        let mut bytes = vec![0u8; size];
        self.rng
            .fill(&mut bytes)
            .map_err(|_| Error::RandomGenerationError)?;
        Ok(bytes)
    }

    /// Get the current backend
    pub fn backend(&self) -> Backend {
        self.backend
    }

    /// Get the security level
    pub fn security_level(&self) -> SecurityLevel {
        self.security_level
    }

    /// Set the backend
    pub fn with_backend(mut self, backend: Backend) -> Self {
        self.backend = backend;
        self
    }
    
    // Internal methods for Ring backend
    fn generate_keypair_ring(&self) -> Result<(PublicKey, SecretKey)> {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        
        let pkcs8_bytes = Ed25519KeyPair::generate_pkcs8(&self.rng)
            .map_err(|_| Error::KeyGenerationError)?;
        
        let key_pair = Ed25519KeyPair::from_pkcs8(pkcs8_bytes.as_ref())
            .map_err(|_| Error::KeyGenerationError)?;
        
        let public_key = PublicKey::from_bytes(key_pair.public_key().as_ref())?;
        let secret_key = SecretKey::from_bytes(pkcs8_bytes.as_ref())?;
        
        Ok((public_key, secret_key))
    }

    #[cfg(feature = "lattice")]
    fn generate_keypair_lattice(&self) -> Result<(PublicKey, SecretKey)> {
        use crate::core::lattice::ModuleLWE;
        
        let mlwe = ModuleLWE::from_security_level(self.security_level);
        let (lattice_pk, lattice_sk) = mlwe.generate_keypair()?;
        
        // Convert lattice keys to generic keys
        let public_key = PublicKey::from_bytes(&lattice_pk.to_bytes())?;
        let secret_key = SecretKey::from_bytes(&lattice_sk.to_bytes())?;
        
        Ok((public_key, secret_key))
    }

    #[cfg(feature = "hsm")]
    fn generate_keypair_hsm(&self) -> Result<(PublicKey, SecretKey)> {
        // Future implementation
        unimplemented!("HSM backend not yet implemented")
    }
}

/// Secure container for sensitive data
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecureData {
    data: Vec<u8>,
}

impl SecureData {
    /// Create new secure data container
    pub fn new(data: Vec<u8>) -> Self {
        Self { data }
    }

    /// Get reference to the data
    pub fn as_bytes(&self) -> &[u8] {
        &self.data
    }

    /// Consume and return the data
    pub fn into_bytes(mut self) -> Vec<u8> {
        // Take ownership of data before drop
        let data = std::mem::take(&mut self.data);
        data
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_create_unified_crypto() {
        let crypto = UnifiedCrypto::new();
        assert!(matches!(crypto.backend(), Backend::Ring));
    }

    #[test]
    fn test_generate_random_bytes() {
        let crypto = UnifiedCrypto::new();
        let bytes1 = crypto.random_bytes(32).unwrap();
        let bytes2 = crypto.random_bytes(32).unwrap();
        
        assert_eq!(bytes1.len(), 32);
        assert_eq!(bytes2.len(), 32);
        assert_ne!(bytes1, bytes2); // Should be different
    }

    #[test]
    fn test_security_levels() {
        let low = UnifiedCrypto::with_security(SecurityLevel::Low);
        let high = UnifiedCrypto::with_security(SecurityLevel::High);
        
        assert_eq!(low.security_level(), SecurityLevel::Low);
        assert_eq!(high.security_level(), SecurityLevel::High);
    }
}