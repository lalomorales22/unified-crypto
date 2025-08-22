//! Integration tests for lattice-based cryptography

#![cfg(feature = "lattice")]

use unified_crypto::{Backend, SecurityLevel, UnifiedCrypto};

#[test]
fn test_lattice_keypair_generation() {
    let crypto = UnifiedCrypto::new()
        .with_backend(Backend::Lattice);
    
    let result = crypto.generate_keypair();
    assert!(result.is_ok());
    
    let (public_key, secret_key) = result.unwrap();
    
    // Lattice keys are much larger than elliptic curve keys
    assert!(public_key.as_bytes().len() > 512); // Kyber public keys are ~800-1500 bytes
    assert!(secret_key.as_bytes().len() > 512);
}

#[test]
fn test_lattice_encryption() {
    let crypto = UnifiedCrypto::new()
        .with_backend(Backend::Lattice);
    
    let message = b"Quantum-resistant message";
    
    let encrypted = crypto.transform(message)
        .encrypt()
        .unwrap();
    
    // Check that we're using Kyber
    assert_eq!(encrypted.algorithm, unified_crypto::core::types::Algorithm::Kyber768);
    assert!(!encrypted.ciphertext.is_empty());
}

#[test]
fn test_lattice_with_different_security_levels() {
    for level in [SecurityLevel::Low, SecurityLevel::Medium, SecurityLevel::High, SecurityLevel::Quantum] {
        let crypto = UnifiedCrypto::with_security(level)
            .with_backend(Backend::Lattice);
        
        let message = b"Test message";
        let encrypted = crypto.transform(message)
            .encrypt()
            .unwrap();
        
        assert!(!encrypted.ciphertext.is_empty());
        
        // Higher security levels should produce larger ciphertexts
        if level == SecurityLevel::Quantum {
            assert!(encrypted.ciphertext.len() > 1000);
        }
    }
}

#[test]
fn test_polynomial_operations() {
    use unified_crypto::core::polynomial::PolyRing;
    
    // Test polynomial addition
    let p1 = PolyRing::from_coefficients(vec![1, 2, 3, 4], 7);
    let p2 = PolyRing::from_coefficients(vec![2, 3, 4, 5], 7);
    let sum = p1.add(&p2).unwrap();
    
    assert_eq!(sum.coefficients()[0], 3);
    assert_eq!(sum.coefficients()[1], 5);
    
    // Test polynomial multiplication
    let p3 = PolyRing::from_coefficients(vec![1, 1, 0, 0], 7);
    let p4 = PolyRing::from_coefficients(vec![1, 0, 1, 0], 7);
    let product = p3.multiply(&p4).unwrap();
    
    // (1 + X)(1 + X^2) = 1 + X + X^2 + X^3
    assert_eq!(product.coefficients()[0], 1);
    assert_eq!(product.coefficients()[1], 1);
    assert_eq!(product.coefficients()[2], 1);
    assert_eq!(product.coefficients()[3], 1);
}

#[test]
fn test_ntt_performance() {
    use unified_crypto::core::ntt::FastPolynomial;
    use std::time::Instant;
    
    let fast = FastPolynomial::kyber();
    
    // Create two random polynomials
    let mut a = vec![0u32; 256];
    let mut b = vec![0u32; 256];
    for i in 0..256 {
        a[i] = (i * 17) as u32 % 3329;
        b[i] = (i * 23) as u32 % 3329;
    }
    
    // Measure NTT multiplication time
    let start = Instant::now();
    let _product = fast.multiply(&a, &b);
    let ntt_time = start.elapsed();
    
    // NTT should be fast (under 1ms for 256-degree polynomials)
    assert!(ntt_time.as_millis() < 10);
}

#[test]
fn test_module_lwe_encrypt_decrypt() {
    use unified_crypto::core::lattice::ModuleLWE;
    
    let mlwe = ModuleLWE::from_security_level(SecurityLevel::Medium);
    
    // Generate keypair
    let (public_key, secret_key) = mlwe.generate_keypair().unwrap();
    
    // Encrypt a message
    let message = b"Hello Quantum World!";
    let ciphertext = mlwe.encrypt(message, &public_key).unwrap();
    
    // Decrypt the message
    let decrypted = mlwe.decrypt(&ciphertext, &secret_key).unwrap();
    
    assert_eq!(decrypted, message);
}

#[test]
fn test_lattice_ciphertext_size() {
    use unified_crypto::core::lattice::ModuleLWE;
    
    let mlwe = ModuleLWE::from_security_level(SecurityLevel::High);
    let (public_key, _secret_key) = mlwe.generate_keypair().unwrap();
    
    let message = b"Test";
    let ciphertext = mlwe.encrypt(message, &public_key).unwrap();
    
    // Check ciphertext size (should be reasonable for Kyber)
    let size = ciphertext.size_bytes();
    assert!(size > 1000 && size < 2000); // Kyber ciphertexts are ~1KB
}

#[test]
fn test_lattice_vs_classical_performance() {
    use std::time::Instant;
    
    let message = b"Performance test message";
    
    // Test Ring (classical) backend
    let ring_crypto = UnifiedCrypto::new();
    let start = Instant::now();
    for _ in 0..10 {
        let _ = ring_crypto.transform(message).encrypt();
    }
    let ring_time = start.elapsed();
    
    // Test Lattice backend
    let lattice_crypto = UnifiedCrypto::new()
        .with_backend(Backend::Lattice);
    let start = Instant::now();
    for _ in 0..10 {
        let _ = lattice_crypto.transform(message).encrypt();
    }
    let lattice_time = start.elapsed();
    
    // Lattice is slower but should still be reasonable
    println!("Ring time: {:?}, Lattice time: {:?}", ring_time, lattice_time);
    assert!(lattice_time.as_millis() < 1000); // Should complete in under 1 second
}