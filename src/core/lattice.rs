//! Lattice-based cryptographic primitives
//! 
//! This module implements Module-LWE (Learning With Errors) based cryptography,
//! which forms the foundation of quantum-resistant encryption and signatures.

use crate::core::error::{Error, Result};
use crate::core::polynomial::{PolyRing, PolyMatrix, PolyVector};
use crate::core::types::SecurityLevel;
use alloc::vec::Vec;
use zeroize::Zeroize;

/// Module-LWE parameters for different security levels
#[derive(Debug, Clone, Copy)]
pub struct ModuleLWEParams {
    /// Polynomial degree (must be power of 2)
    pub n: usize,
    /// Modulus
    pub q: u32,
    /// Module rank (number of polynomials)
    pub k: usize,
    /// Error distribution parameter
    pub eta: f64,
    /// Number of bits to compress ciphertext
    pub du: usize,
    /// Number of bits to compress public key
    pub dv: usize,
}

impl ModuleLWEParams {
    /// Get parameters for a security level
    pub fn from_security_level(level: SecurityLevel) -> Self {
        match level {
            SecurityLevel::Low => Self {
                n: 256,
                q: 3329,
                k: 2,
                eta: 2.0,
                du: 10,
                dv: 4,
            },
            SecurityLevel::Medium => Self {
                n: 256,
                q: 3329,
                k: 3,
                eta: 2.0,
                du: 10,
                dv: 4,
            },
            SecurityLevel::High | SecurityLevel::Quantum => Self {
                n: 256,
                q: 3329,
                k: 4,
                eta: 2.0,
                du: 11,
                dv: 5,
            },
        }
    }
}

/// Module-LWE cryptographic system
pub struct ModuleLWE {
    params: ModuleLWEParams,
}

impl ModuleLWE {
    /// Create new Module-LWE instance
    pub fn new(params: ModuleLWEParams) -> Self {
        Self { params }
    }
    
    /// Create from security level
    pub fn from_security_level(level: SecurityLevel) -> Self {
        Self::new(ModuleLWEParams::from_security_level(level))
    }
    
    /// Generate a keypair
    pub fn generate_keypair(&self) -> Result<(LatticePublicKey, LatticeSecretKey)> {
        let _rng = rand::thread_rng();
        
        // Generate random matrix A (public parameter)
        let a = PolyMatrix::random(self.params.k, self.params.k, self.params.n, self.params.q);
        
        // Sample secret from error distribution
        let s = PolyVector::sample_error(self.params.k, self.params.n, self.params.eta);
        
        // Sample error
        let e = PolyVector::sample_error(self.params.k, self.params.n, self.params.eta);
        
        // Compute public key: t = As + e
        let t = a.multiply_vector(&s)?.add(&e)?;
        
        Ok((
            LatticePublicKey {
                t,
                a: a.clone(),
                params: self.params,
            },
            LatticeSecretKey {
                s,
                params: self.params,
            },
        ))
    }
    
    /// Encrypt a message
    pub fn encrypt(&self, message: &[u8], public_key: &LatticePublicKey) -> Result<LatticeCiphertext> {
        // Encode message as polynomial
        let m_poly = self.encode_message(message)?;
        
        // Sample randomness
        let r = PolyVector::sample_error(self.params.k, self.params.n, self.params.eta);
        let e1 = PolyVector::sample_error(self.params.k, self.params.n, self.params.eta);
        let e2 = PolyRing::sample_error(self.params.n, self.params.eta);
        
        // Compute ciphertext components
        // u = A^T * r + e1
        let u = public_key.a.transpose()
            .multiply_vector(&r)?
            .add(&e1)?;
        
        // v = t^T * r + e2 + encode(m)
        let v = public_key.t.inner_product(&r)?
            .add_poly(&e2)?
            .add_poly(&m_poly)?;
        
        Ok(LatticeCiphertext {
            u: u.compress(self.params.du),
            v: v.compress(self.params.dv),
            params: self.params,
        })
    }
    
    /// Decrypt a ciphertext
    pub fn decrypt(&self, ciphertext: &LatticeCiphertext, secret_key: &LatticeSecretKey) -> Result<Vec<u8>> {
        // Decompress ciphertext
        let u = ciphertext.u.decompress(self.params.du);
        let v = ciphertext.v.decompress(self.params.dv);
        
        // Compute m = v - s^T * u
        let s_transpose_u = secret_key.s.inner_product(&u)?;
        let m_poly = v.subtract(&s_transpose_u)?;
        
        // Decode polynomial to message
        self.decode_message(&m_poly)
    }
    
    /// Encode a message as a polynomial
    fn encode_message(&self, message: &[u8]) -> Result<PolyRing> {
        if message.len() * 8 > self.params.n {
            return Err(Error::InvalidDataFormat("Message too long for encoding".into()));
        }
        
        let mut coefficients = vec![0u32; self.params.n];
        
        // Simple encoding: each byte becomes coefficients
        for (i, &byte) in message.iter().enumerate() {
            for bit in 0..8 {
                let idx = i * 8 + bit;
                if idx < self.params.n {
                    let bit_value = (byte >> bit) & 1;
                    // Scale to q/2 for a 1 bit
                    coefficients[idx] = if bit_value == 1 {
                        self.params.q / 2
                    } else {
                        0
                    };
                }
            }
        }
        
        Ok(PolyRing::from_coefficients(coefficients, self.params.q))
    }
    
    /// Decode a polynomial to a message
    fn decode_message(&self, poly: &PolyRing) -> Result<Vec<u8>> {
        let coeffs = poly.coefficients();
        let mut message = Vec::new();
        let threshold = self.params.q / 4;
        
        // Decode bits from coefficients
        let mut current_byte = 0u8;
        let mut bit_count = 0;
        
        for &coeff in coeffs.iter() {
            // Decode bit: closer to 0 or q/2?
            let bit = if coeff > threshold && coeff < self.params.q - threshold {
                1
            } else {
                0
            };
            
            current_byte |= bit << bit_count;
            bit_count += 1;
            
            if bit_count == 8 {
                if current_byte == 0 {
                    break; // End of message
                }
                message.push(current_byte);
                current_byte = 0;
                bit_count = 0;
            }
        }
        
        Ok(message)
    }
}

/// Lattice-based public key
pub struct LatticePublicKey {
    /// Public key polynomial vector
    t: PolyVector,
    /// Public matrix A
    a: PolyMatrix,
    /// Parameters
    #[allow(dead_code)]
    params: ModuleLWEParams,
}

impl LatticePublicKey {
    /// Serialize to bytes
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend(self.t.to_bytes());
        bytes.extend(self.a.to_bytes());
        bytes
    }
    
    /// Get size in bytes
    pub fn size_bytes(&self) -> usize {
        self.t.size_bytes() + self.a.size_bytes()
    }
}

/// Lattice-based secret key
pub struct LatticeSecretKey {
    /// Secret polynomial vector
    s: PolyVector,
    /// Parameters
    #[allow(dead_code)]
    params: ModuleLWEParams,
}

impl Drop for LatticeSecretKey {
    fn drop(&mut self) {
        self.s.zeroize();
    }
}

impl LatticeSecretKey {
    /// Serialize to bytes (be careful with this!)
    pub fn to_bytes(&self) -> Vec<u8> {
        self.s.to_bytes()
    }
}

/// Lattice-based ciphertext
#[derive(Clone)]
pub struct LatticeCiphertext {
    /// First component (compressed)
    u: PolyVector,
    /// Second component (compressed)  
    v: PolyRing,
    /// Parameters
    #[allow(dead_code)]
    params: ModuleLWEParams,
}

impl LatticeCiphertext {
    /// Get size in bytes
    pub fn size_bytes(&self) -> usize {
        self.u.size_bytes() + self.v.size_bytes()
    }
    
    /// Serialize to bytes
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend(self.u.to_bytes());
        bytes.extend(self.v.to_bytes());
        bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_module_lwe_params() {
        let params = ModuleLWEParams::from_security_level(SecurityLevel::Medium);
        assert_eq!(params.n, 256);
        assert_eq!(params.q, 3329);
        assert_eq!(params.k, 3);
    }
    
    #[test]
    fn test_keypair_generation() {
        let mlwe = ModuleLWE::from_security_level(SecurityLevel::Low);
        let result = mlwe.generate_keypair();
        assert!(result.is_ok());
        
        let (pk, sk) = result.unwrap();
        assert!(pk.size_bytes() > 0);
        assert!(sk.to_bytes().len() > 0);
    }
    
    #[test]
    fn test_message_encoding() {
        let mlwe = ModuleLWE::from_security_level(SecurityLevel::Low);
        let message = b"Hello";
        
        let encoded = mlwe.encode_message(message);
        assert!(encoded.is_ok());
        
        let poly = encoded.unwrap();
        let decoded = mlwe.decode_message(&poly);
        assert!(decoded.is_ok());
        assert_eq!(decoded.unwrap(), message);
    }
}