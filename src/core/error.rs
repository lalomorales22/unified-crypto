//! Error types for UnifiedCrypto

use thiserror::Error;

/// Main error type for cryptographic operations
#[derive(Error, Debug)]
pub enum Error {
    /// Key generation failed
    #[error("Failed to generate key")]
    KeyGenerationError,
    
    /// Encryption failed
    #[error("Encryption failed: {0}")]
    EncryptionError(String),
    
    /// Decryption failed
    #[error("Decryption failed: {0}")]
    DecryptionError(String),
    
    /// Signature verification failed
    #[error("Signature verification failed")]
    VerificationError,
    
    /// Invalid key format
    #[error("Invalid key format")]
    InvalidKeyFormat,
    
    /// Invalid data format
    #[error("Invalid data format: {0}")]
    InvalidDataFormat(String),
    
    /// Random number generation failed
    #[error("Random generation failed")]
    RandomGenerationError,
    
    /// Context inference failed
    #[error("Could not infer cryptographic intent")]
    ContextInferenceError,
    
    /// Operation not supported with current backend
    #[error("Operation not supported with backend: {0}")]
    UnsupportedOperation(String),
    
    /// Generic internal error
    #[error("Internal error: {0}")]
    InternalError(String),
}

/// Result type alias for cryptographic operations
pub type Result<T> = std::result::Result<T, Error>;