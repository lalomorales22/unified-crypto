//! Core types for UnifiedCrypto

use crate::core::error::{Error, Result};
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Security level for cryptographic operations
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SecurityLevel {
    /// Low security (128-bit, fast)
    Low,
    /// Medium security (192-bit, balanced)
    Medium,
    /// High security (256-bit, slower)
    High,
    /// Quantum-resistant (256-bit post-quantum)
    Quantum,
}

impl Default for SecurityLevel {
    fn default() -> Self {
        SecurityLevel::Medium
    }
}

impl SecurityLevel {
    /// Get key size in bytes for this security level
    pub fn key_size(&self) -> usize {
        match self {
            SecurityLevel::Low => 16,
            SecurityLevel::Medium => 24,
            SecurityLevel::High => 32,
            SecurityLevel::Quantum => 32,
        }
    }
    
    /// Get recommended nonce size
    pub fn nonce_size(&self) -> usize {
        match self {
            SecurityLevel::Low => 12,
            SecurityLevel::Medium => 16,
            SecurityLevel::High => 24,
            SecurityLevel::Quantum => 32,
        }
    }
}

/// Cryptographic intent inferred from context
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CryptoIntent {
    /// General encryption
    Encrypt,
    /// Decryption
    Decrypt,
    /// Digital signature
    Sign,
    /// Signature verification
    Verify,
    /// Key derivation
    Derive,
    /// Hashing
    Hash,
    /// Transport security (network)
    Transport,
    /// Storage security (disk)
    Storage,
    /// Password hashing
    Password,
    /// General/unknown
    General,
}

/// Public key for encryption and verification
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicKey {
    bytes: Vec<u8>,
    key_type: KeyType,
}

impl PublicKey {
    /// Create from raw bytes
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() {
            return Err(Error::InvalidKeyFormat);
        }
        Ok(Self {
            bytes: bytes.to_vec(),
            key_type: KeyType::Ed25519, // Default for now
        })
    }
    
    /// Get key bytes
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
    
    /// Get key type
    pub fn key_type(&self) -> KeyType {
        self.key_type
    }
}

/// Secret key for decryption and signing
#[derive(Clone)]
pub struct SecretKey {
    bytes: Vec<u8>,
    key_type: KeyType,
}

// Manual implementation to only zeroize the bytes
impl Zeroize for SecretKey {
    fn zeroize(&mut self) {
        self.bytes.zeroize();
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl SecretKey {
    /// Create from raw bytes
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() {
            return Err(Error::InvalidKeyFormat);
        }
        Ok(Self {
            bytes: bytes.to_vec(),
            key_type: KeyType::Ed25519, // Default for now
        })
    }
    
    /// Get key bytes
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
    
    /// Get key type
    pub fn key_type(&self) -> KeyType {
        self.key_type
    }
}

/// Type of cryptographic key
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyType {
    /// Ed25519 elliptic curve
    Ed25519,
    /// X25519 for key exchange
    X25519,
    /// RSA (legacy support)
    #[allow(dead_code)]
    Rsa,
    /// Future: Kyber (lattice-based)
    #[allow(dead_code)]
    Kyber,
    /// Future: Dilithium (lattice-based signatures)
    #[allow(dead_code)]
    Dilithium,
}

/// Encrypted data container
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedData {
    /// The ciphertext
    pub ciphertext: Vec<u8>,
    /// Nonce/IV used for encryption
    pub nonce: Vec<u8>,
    /// Additional authenticated data
    pub aad: Option<Vec<u8>>,
    /// Algorithm used
    pub algorithm: Algorithm,
}

/// Digital signature
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Signature {
    /// Signature bytes
    pub bytes: Vec<u8>,
    /// Algorithm used
    pub algorithm: SignatureAlgorithm,
}

/// Encryption algorithms
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Algorithm {
    /// AES-256-GCM
    Aes256Gcm,
    /// ChaCha20-Poly1305
    ChaCha20Poly1305,
    /// Lattice-based encryption (quantum-resistant)
    Kyber768,
}

/// Signature algorithms
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignatureAlgorithm {
    /// Ed25519
    Ed25519,
    /// Future: Dilithium
    #[allow(dead_code)]
    Dilithium3,
}

/// Hash/digest output
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Digest {
    /// Hash bytes
    pub bytes: Vec<u8>,
    /// Algorithm used
    pub algorithm: HashAlgorithm,
}

/// Hash algorithms
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HashAlgorithm {
    /// SHA-256
    Sha256,
    /// SHA-384
    Sha384,
    /// SHA-512
    Sha512,
    /// BLAKE3
    Blake3,
}

/// Session keys for communication
#[derive(Debug, Zeroize, ZeroizeOnDrop)]
pub struct SessionKeys {
    /// Encryption key
    pub encryption_key: Vec<u8>,
    /// Authentication key
    pub auth_key: Vec<u8>,
    /// Optional: separate key for responses
    pub response_key: Option<Vec<u8>>,
}