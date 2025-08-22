//! Demonstration of quantum-resistant cryptography with UnifiedCrypto

#[cfg(feature = "lattice")]
use unified_crypto::{Backend, SecurityLevel, UnifiedCrypto};

#[cfg(feature = "lattice")]
fn main() {
    println!("🔐 UnifiedCrypto: Quantum-Resistant Cryptography Demo\n");
    
    // Create crypto system with lattice backend
    let crypto = UnifiedCrypto::with_security(SecurityLevel::Quantum)
        .with_backend(Backend::Lattice);
    
    println!("✨ Using lattice-based cryptography (Module-LWE)");
    println!("   - Quantum-resistant by design");
    println!("   - Based on hard lattice problems");
    println!("   - NIST standardized algorithms\n");
    
    // Demonstrate encryption
    let message = b"Quantum-safe!";
    println!("📝 Original message: {}", String::from_utf8_lossy(message));
    
    match crypto.transform(message).encrypt() {
        Ok(encrypted) => {
            println!("✅ Encrypted successfully!");
            println!("   Algorithm: {:?}", encrypted.algorithm);
            println!("   Ciphertext size: {} bytes", encrypted.ciphertext.len());
            println!("   (Classical RSA-2048 would be ~256 bytes)");
            println!("   (This Kyber ciphertext is quantum-safe!)\n");
        }
        Err(e) => {
            println!("❌ Encryption failed: {}", e);
        }
    }
    
    // Compare with classical crypto
    let classical_crypto = UnifiedCrypto::with_security(SecurityLevel::High);
    
    println!("📊 Comparison with classical cryptography:");
    
    // Benchmark key generation
    use std::time::Instant;
    
    let start = Instant::now();
    let _ = classical_crypto.generate_keypair();
    let classical_time = start.elapsed();
    
    let start = Instant::now();
    let _ = crypto.generate_keypair();
    let lattice_time = start.elapsed();
    
    println!("   Key generation:");
    println!("   - Classical (Ed25519): {:?}", classical_time);
    println!("   - Quantum-resistant (Module-LWE): {:?}", lattice_time);
    
    // Show key sizes
    if let Ok((classical_pk, _)) = classical_crypto.generate_keypair() {
        if let Ok((quantum_pk, _)) = crypto.generate_keypair() {
            println!("\n   Public key sizes:");
            println!("   - Classical: {} bytes", classical_pk.as_bytes().len());
            println!("   - Quantum-resistant: {} bytes", quantum_pk.as_bytes().len());
            println!("   (Larger keys are the tradeoff for quantum resistance)");
        }
    }
    
    println!("\n🚀 The future is quantum-resistant!");
    println!("   UnifiedCrypto makes it easy to adopt post-quantum cryptography.");
}

#[cfg(not(feature = "lattice"))]
fn main() {
    println!("⚠️  Please run with --features lattice to see quantum-resistant demo");
    println!("   cargo run --example quantum_resistant --features lattice");
}