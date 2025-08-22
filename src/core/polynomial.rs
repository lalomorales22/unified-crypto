//! Polynomial ring operations for lattice-based cryptography
//! 
//! Implements polynomial arithmetic in the ring R_q = Z_q[X]/(X^n + 1)

use crate::core::error::{Error, Result};
use alloc::vec::Vec;
use rand::Rng;
use zeroize::Zeroize;

/// A polynomial in the ring R_q = Z_q[X]/(X^n + 1)
#[derive(Clone, Debug, PartialEq)]
pub struct PolyRing {
    /// Coefficients of the polynomial
    coeffs: Vec<u32>,
    /// Modulus q
    q: u32,
    /// Degree n (must be power of 2)
    n: usize,
}

impl PolyRing {
    /// Create a new polynomial from coefficients
    pub fn from_coefficients(coeffs: Vec<u32>, q: u32) -> Self {
        let n = coeffs.len();
        assert!(n.is_power_of_two(), "Polynomial degree must be power of 2");
        
        // Reduce coefficients modulo q
        let reduced_coeffs: Vec<u32> = coeffs.iter().map(|&c| c % q).collect();
        
        Self {
            coeffs: reduced_coeffs,
            q,
            n,
        }
    }
    
    /// Create a zero polynomial
    pub fn zero(n: usize, q: u32) -> Self {
        Self::from_coefficients(vec![0; n], q)
    }
    
    /// Create a random polynomial
    pub fn random(n: usize, q: u32) -> Self {
        let mut rng = rand::thread_rng();
        let coeffs: Vec<u32> = (0..n).map(|_| rng.gen_range(0..q)).collect();
        Self::from_coefficients(coeffs, q)
    }
    
    /// Sample from error distribution (centered binomial)
    pub fn sample_error(n: usize, eta: f64) -> Self {
        let mut rng = rand::thread_rng();
        let mut coeffs = vec![0u32; n];
        
        for i in 0..n {
            // Centered binomial distribution
            let mut sum = 0i32;
            let k = (eta * 2.0) as usize;
            
            for _ in 0..k {
                if rng.gen_bool(0.5) {
                    sum += 1;
                } else {
                    sum -= 1;
                }
            }
            
            // Map to positive range [0, q)
            coeffs[i] = ((sum + 3329) as u32) % 3329;
        }
        
        Self::from_coefficients(coeffs, 3329)
    }
    
    /// Add two polynomials
    pub fn add(&self, other: &Self) -> Result<Self> {
        if self.n != other.n || self.q != other.q {
            return Err(Error::InternalError("Polynomial dimension mismatch".into()));
        }
        
        let coeffs: Vec<u32> = self.coeffs
            .iter()
            .zip(&other.coeffs)
            .map(|(&a, &b)| (a + b) % self.q)
            .collect();
        
        Ok(Self::from_coefficients(coeffs, self.q))
    }
    
    /// Add a polynomial (consuming self)
    pub fn add_poly(mut self, other: &Self) -> Result<Self> {
        if self.n != other.n || self.q != other.q {
            return Err(Error::InternalError("Polynomial dimension mismatch".into()));
        }
        
        for (a, &b) in self.coeffs.iter_mut().zip(&other.coeffs) {
            *a = (*a + b) % self.q;
        }
        
        Ok(self)
    }
    
    /// Subtract two polynomials
    pub fn subtract(&self, other: &Self) -> Result<Self> {
        if self.n != other.n || self.q != other.q {
            return Err(Error::InternalError("Polynomial dimension mismatch".into()));
        }
        
        let coeffs: Vec<u32> = self.coeffs
            .iter()
            .zip(&other.coeffs)
            .map(|(&a, &b)| {
                if a >= b {
                    a - b
                } else {
                    self.q - (b - a)
                }
            })
            .collect();
        
        Ok(Self::from_coefficients(coeffs, self.q))
    }
    
    /// Multiply two polynomials (naive O(n^2) for now)
    pub fn multiply(&self, other: &Self) -> Result<Self> {
        if self.n != other.n || self.q != other.q {
            return Err(Error::InternalError("Polynomial dimension mismatch".into()));
        }
        
        let mut result = vec![0u64; self.n];
        
        // Naive polynomial multiplication
        for i in 0..self.n {
            for j in 0..self.n {
                let prod = (self.coeffs[i] as u64) * (other.coeffs[j] as u64);
                let idx = (i + j) % self.n;
                
                // Handle reduction by X^n + 1
                if i + j >= self.n {
                    // Coefficient wraps around with negation
                    result[idx] = (result[idx] + self.q as u64 - prod % self.q as u64) % self.q as u64;
                } else {
                    result[idx] = (result[idx] + prod) % self.q as u64;
                }
            }
        }
        
        let coeffs: Vec<u32> = result.iter().map(|&c| c as u32).collect();
        Ok(Self::from_coefficients(coeffs, self.q))
    }
    
    /// Compress polynomial coefficients
    pub fn compress(&self, d: usize) -> Self {
        let scale = (1 << d) as f64 / self.q as f64;
        let coeffs: Vec<u32> = self.coeffs
            .iter()
            .map(|&c| {
                let compressed = ((c as f64 * scale).round() as u32) % (1 << d);
                compressed
            })
            .collect();
        
        Self {
            coeffs,
            q: 1 << d,
            n: self.n,
        }
    }
    
    /// Decompress polynomial coefficients
    pub fn decompress(&self, d: usize) -> Self {
        let scale = 3329f64 / (1 << d) as f64;
        let coeffs: Vec<u32> = self.coeffs
            .iter()
            .map(|&c| ((c as f64 * scale).round() as u32) % 3329)
            .collect();
        
        Self::from_coefficients(coeffs, 3329)
    }
    
    /// Get coefficients
    pub fn coefficients(&self) -> &[u32] {
        &self.coeffs
    }
    
    /// Get size in bytes
    pub fn size_bytes(&self) -> usize {
        self.coeffs.len() * 4
    }
    
    /// Serialize to bytes
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(self.size_bytes());
        for &coeff in &self.coeffs {
            bytes.extend(&coeff.to_le_bytes());
        }
        bytes
    }
}

impl Zeroize for PolyRing {
    fn zeroize(&mut self) {
        self.coeffs.zeroize();
    }
}

/// A vector of polynomials
#[derive(Clone, Debug)]
pub struct PolyVector {
    /// Vector of polynomials
    polys: Vec<PolyRing>,
    /// Length of vector
    k: usize,
}

impl PolyVector {
    /// Create from polynomials
    pub fn from_polynomials(polys: Vec<PolyRing>) -> Self {
        let k = polys.len();
        Self { polys, k }
    }
    
    /// Create zero vector
    pub fn zero(k: usize, n: usize, q: u32) -> Self {
        let polys = vec![PolyRing::zero(n, q); k];
        Self::from_polynomials(polys)
    }
    
    /// Sample from error distribution
    pub fn sample_error(k: usize, n: usize, eta: f64) -> Self {
        let polys: Vec<PolyRing> = (0..k)
            .map(|_| PolyRing::sample_error(n, eta))
            .collect();
        Self::from_polynomials(polys)
    }
    
    /// Add two vectors
    pub fn add(&self, other: &Self) -> Result<Self> {
        if self.k != other.k {
            return Err(Error::InternalError("Vector dimension mismatch".into()));
        }
        
        let polys: Result<Vec<_>> = self.polys
            .iter()
            .zip(&other.polys)
            .map(|(a, b)| a.add(b))
            .collect();
        
        Ok(Self::from_polynomials(polys?))
    }
    
    /// Inner product with another vector
    pub fn inner_product(&self, other: &Self) -> Result<PolyRing> {
        if self.k != other.k {
            return Err(Error::InternalError("Vector dimension mismatch".into()));
        }
        
        let products: Result<Vec<_>> = self.polys
            .iter()
            .zip(&other.polys)
            .map(|(a, b)| a.multiply(b))
            .collect();
        
        let products = products?;
        
        // Sum all products
        products.into_iter()
            .reduce(|acc, p| acc.add(&p).unwrap())
            .ok_or_else(|| Error::InternalError("Empty vector".into()))
    }
    
    /// Compress all polynomials
    pub fn compress(&self, d: usize) -> Self {
        let polys: Vec<_> = self.polys.iter().map(|p| p.compress(d)).collect();
        Self::from_polynomials(polys)
    }
    
    /// Decompress all polynomials
    pub fn decompress(&self, d: usize) -> Self {
        let polys: Vec<_> = self.polys.iter().map(|p| p.decompress(d)).collect();
        Self::from_polynomials(polys)
    }
    
    /// Get size in bytes
    pub fn size_bytes(&self) -> usize {
        self.polys.iter().map(|p| p.size_bytes()).sum()
    }
    
    /// Serialize to bytes
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        for poly in &self.polys {
            bytes.extend(poly.to_bytes());
        }
        bytes
    }
}

impl Zeroize for PolyVector {
    fn zeroize(&mut self) {
        for poly in &mut self.polys {
            poly.zeroize();
        }
    }
}

/// A matrix of polynomials
#[derive(Clone, Debug)]
pub struct PolyMatrix {
    /// Matrix of polynomials (row-major)
    polys: Vec<Vec<PolyRing>>,
    /// Number of rows
    rows: usize,
    /// Number of columns
    cols: usize,
}

impl PolyMatrix {
    /// Create from polynomials
    pub fn from_polynomials(polys: Vec<Vec<PolyRing>>) -> Self {
        let rows = polys.len();
        let cols = if rows > 0 { polys[0].len() } else { 0 };
        Self { polys, rows, cols }
    }
    
    /// Create random matrix
    pub fn random(rows: usize, cols: usize, n: usize, q: u32) -> Self {
        let polys: Vec<Vec<_>> = (0..rows)
            .map(|_| {
                (0..cols)
                    .map(|_| PolyRing::random(n, q))
                    .collect()
            })
            .collect();
        Self::from_polynomials(polys)
    }
    
    /// Transpose the matrix
    pub fn transpose(&self) -> Self {
        let mut transposed = vec![vec![]; self.cols];
        
        for i in 0..self.rows {
            for j in 0..self.cols {
                transposed[j].push(self.polys[i][j].clone());
            }
        }
        
        Self::from_polynomials(transposed)
    }
    
    /// Multiply matrix by vector
    pub fn multiply_vector(&self, v: &PolyVector) -> Result<PolyVector> {
        if self.cols != v.k {
            return Err(Error::InternalError("Matrix-vector dimension mismatch".into()));
        }
        
        let mut result = Vec::new();
        
        for row in &self.polys {
            let row_vec = PolyVector::from_polynomials(row.clone());
            result.push(row_vec.inner_product(v)?);
        }
        
        Ok(PolyVector::from_polynomials(result))
    }
    
    /// Get size in bytes
    pub fn size_bytes(&self) -> usize {
        self.polys.iter()
            .flat_map(|row| row.iter())
            .map(|p| p.size_bytes())
            .sum()
    }
    
    /// Serialize to bytes
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        for row in &self.polys {
            for poly in row {
                bytes.extend(poly.to_bytes());
            }
        }
        bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_polynomial_addition() {
        let p1 = PolyRing::from_coefficients(vec![1, 2, 3, 4], 7);
        let p2 = PolyRing::from_coefficients(vec![2, 3, 4, 5], 7);
        
        let sum = p1.add(&p2).unwrap();
        assert_eq!(sum.coefficients(), &[3, 5, 0, 2]); // mod 7
    }
    
    #[test]
    fn test_polynomial_multiplication() {
        let p1 = PolyRing::from_coefficients(vec![1, 1, 0, 0], 7);
        let p2 = PolyRing::from_coefficients(vec![1, 0, 1, 0], 7);
        
        let product = p1.multiply(&p2).unwrap();
        // (1 + X)(1 + X^2) = 1 + X + X^2 + X^3
        assert_eq!(product.coefficients(), &[1, 1, 1, 1]);
    }
    
    #[test]
    fn test_compression() {
        let poly = PolyRing::from_coefficients(vec![3329, 1664, 832, 416], 3329);
        let compressed = poly.compress(4);
        let decompressed = compressed.decompress(4);
        
        // Check that compression preserves approximate values
        for (orig, decomp) in poly.coefficients().iter().zip(decompressed.coefficients()) {
            let diff = if orig > decomp { orig - decomp } else { decomp - orig };
            assert!(diff < 500); // Allow some error from compression
        }
    }
}