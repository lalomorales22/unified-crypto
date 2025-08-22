//! Builder pattern for UnifiedCrypto configuration

use crate::{Backend, SecurityLevel, UnifiedCrypto};
use crate::intent::ContextEngine;
use ring::rand::SystemRandom;

/// Builder for configuring UnifiedCrypto
pub struct CryptoBuilder {
    backend: Backend,
    security_level: SecurityLevel,
}

impl CryptoBuilder {
    /// Create a new builder
    pub fn new() -> Self {
        Self {
            backend: Backend::Ring,
            security_level: SecurityLevel::default(),
        }
    }
    
    /// Set the backend
    pub fn backend(mut self, backend: Backend) -> Self {
        self.backend = backend;
        self
    }
    
    /// Set the security level
    pub fn security_level(mut self, level: SecurityLevel) -> Self {
        self.security_level = level;
        self
    }
    
    /// Use low security for speed
    pub fn fast(mut self) -> Self {
        self.security_level = SecurityLevel::Low;
        self
    }
    
    /// Use high security
    pub fn secure(mut self) -> Self {
        self.security_level = SecurityLevel::High;
        self
    }
    
    /// Use quantum-resistant algorithms
    pub fn quantum_resistant(mut self) -> Self {
        self.security_level = SecurityLevel::Quantum;
        self
    }
    
    /// Build the UnifiedCrypto instance
    pub fn build(self) -> UnifiedCrypto {
        UnifiedCrypto {
            context: ContextEngine::new(),
            backend: self.backend,
            rng: SystemRandom::new(),
            security_level: self.security_level,
        }
    }
}

impl Default for CryptoBuilder {
    fn default() -> Self {
        Self::new()
    }
}