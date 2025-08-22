//! Basic integration tests for UnifiedCrypto

use unified_crypto::{SecurityLevel, UnifiedCrypto};

#[test]
fn test_unified_encryption() {
    let crypto = UnifiedCrypto::new();
    let message = b"Hello, unified world!";
    
    // Test basic encryption
    let result = crypto.transform(message).encrypt();
    assert!(result.is_ok());
    
    let encrypted = result.unwrap();
    assert!(!encrypted.ciphertext.is_empty());
    assert!(!encrypted.nonce.is_empty());
}

#[test]
fn test_context_inference_network() {
    let crypto = UnifiedCrypto::new();
    let data = b"network data";
    
    // Network context should use transport encryption
    let result = crypto.transform(data)
        .for_network()
        .protect();
    
    assert!(result.is_ok());
}

#[test]
fn test_context_inference_storage() {
    let crypto = UnifiedCrypto::new();
    let data = b"data for storage";
    
    // Storage context
    let result = crypto.transform(data)
        .for_storage()
        .protect();
    
    assert!(result.is_ok());
}

#[test]
fn test_hashing() {
    let crypto = UnifiedCrypto::new();
    let data = b"data to hash";
    
    let result = crypto.transform(data).one_way();
    assert!(result.is_ok());
    
    let digest = result.unwrap();
    assert!(!digest.bytes.is_empty());
    
    // Hash should be deterministic
    let result2 = crypto.transform(data).one_way().unwrap();
    assert_eq!(digest.bytes, result2.bytes);
}

#[test]
fn test_key_derivation() {
    let crypto = UnifiedCrypto::new();
    let master_key = b"master-key-material";
    
    let result = crypto.transform(master_key).derive_session();
    assert!(result.is_ok());
    
    let keys = result.unwrap();
    assert_eq!(keys.encryption_key.len(), 32);
    assert_eq!(keys.auth_key.len(), 32);
    assert_ne!(keys.encryption_key, keys.auth_key);
}

#[test]
fn test_digital_signature() {
    let crypto = UnifiedCrypto::new();
    let message = b"message to sign";
    
    // Generate keypair
    let keypair_result = crypto.generate_keypair();
    assert!(keypair_result.is_ok());
    
    let (public_key, secret_key) = keypair_result.unwrap();
    
    // Sign the message
    let signature_result = crypto.transform(message)
        .prove_authorship(&secret_key);
    assert!(signature_result.is_ok());
    
    let signature = signature_result.unwrap();
    
    // Verify the signature
    let verify_result = crypto.transform(message)
        .verify_authorship(&signature, &public_key);
    assert!(verify_result.is_ok());
    assert!(verify_result.unwrap());
    
    // Verification should fail with wrong message
    let wrong_message = b"different message";
    let verify_wrong = crypto.transform(wrong_message)
        .verify_authorship(&signature, &public_key);
    assert!(verify_wrong.is_ok());
    assert!(!verify_wrong.unwrap());
}

#[test]
fn test_security_levels() {
    let low = UnifiedCrypto::with_security(SecurityLevel::Low);
    let high = UnifiedCrypto::with_security(SecurityLevel::High);
    let quantum = UnifiedCrypto::with_security(SecurityLevel::Quantum);
    
    assert_eq!(low.security_level(), SecurityLevel::Low);
    assert_eq!(high.security_level(), SecurityLevel::High);
    assert_eq!(quantum.security_level(), SecurityLevel::Quantum);
    
    // Hash algorithm should vary by security level
    let data = b"test data";
    let low_hash = low.transform(data).one_way().unwrap();
    let high_hash = high.transform(data).one_way().unwrap();
    
    // Different security levels may use different algorithms
    assert!(low_hash.algorithm != high_hash.algorithm || 
            low_hash.bytes.len() != high_hash.bytes.len());
}

#[test]
fn test_builder_pattern() {
    let crypto = UnifiedCrypto::builder()
        .secure()
        .build();
    
    assert_eq!(crypto.security_level(), SecurityLevel::High);
    
    let crypto_fast = UnifiedCrypto::builder()
        .fast()
        .build();
    
    assert_eq!(crypto_fast.security_level(), SecurityLevel::Low);
}

#[test]
fn test_random_generation() {
    let crypto = UnifiedCrypto::new();
    
    let bytes1 = crypto.random_bytes(32).unwrap();
    let bytes2 = crypto.random_bytes(32).unwrap();
    
    assert_eq!(bytes1.len(), 32);
    assert_eq!(bytes2.len(), 32);
    assert_ne!(bytes1, bytes2); // Should be different
}

#[test]
fn test_with_hints() {
    let crypto = UnifiedCrypto::new();
    let password = b"mysecretpassword";
    
    // With password hint
    let _result = crypto.transform(password)
        .with_hint("password")
        .protect();
    
    // Note: Password hashing not yet implemented, so this will fall back to encryption
    // Once implemented, it should use Argon2 or similar
}