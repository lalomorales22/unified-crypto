//! Number Theoretic Transform for fast polynomial multiplication
//! 
//! NTT is the finite field analogue of FFT, enabling O(n log n) polynomial multiplication

use alloc::vec::Vec;

/// Parameters for NTT
pub struct NTTParams {
    /// Prime modulus (must be 1 mod 2n)
    pub q: u32,
    /// Polynomial degree (must be power of 2)
    pub n: usize,
    /// Primitive 2n-th root of unity mod q
    pub root: u32,
    /// Precomputed powers of root
    pub root_powers: Vec<u32>,
    /// Precomputed powers of inverse root
    pub inv_root_powers: Vec<u32>,
}

impl NTTParams {
    /// Create NTT parameters for Kyber
    pub fn kyber() -> Self {
        let q = 3329u32;
        let n = 256;
        let root = 17u32; // primitive 512th root of unity mod 3329
        
        // Precompute powers of root
        let mut root_powers = vec![1u32; n];
        let mut current = 1u32;
        for i in 0..n {
            root_powers[i] = current;
            current = (current as u64 * root as u64 % q as u64) as u32;
        }
        
        // Compute inverse root
        let inv_root = mod_inverse(root, q);
        
        // Precompute powers of inverse root
        let mut inv_root_powers = vec![1u32; n];
        current = 1;
        for i in 0..n {
            inv_root_powers[i] = current;
            current = (current as u64 * inv_root as u64 % q as u64) as u32;
        }
        
        Self {
            q,
            n,
            root,
            root_powers,
            inv_root_powers,
        }
    }
}

/// Number Theoretic Transform
pub struct NTT {
    params: NTTParams,
}

impl NTT {
    /// Create new NTT instance
    pub fn new(params: NTTParams) -> Self {
        Self { params }
    }
    
    /// Create NTT for Kyber parameters
    pub fn kyber() -> Self {
        Self::new(NTTParams::kyber())
    }
    
    /// Forward NTT transform (polynomial -> NTT domain)
    pub fn forward(&self, coeffs: &[u32]) -> Vec<u32> {
        assert_eq!(coeffs.len(), self.params.n);
        let mut result = coeffs.to_vec();
        
        self.ntt_internal(&mut result, &self.params.root_powers);
        result
    }
    
    /// Inverse NTT transform (NTT domain -> polynomial)
    pub fn inverse(&self, coeffs: &[u32]) -> Vec<u32> {
        assert_eq!(coeffs.len(), self.params.n);
        let mut result = coeffs.to_vec();
        
        self.ntt_internal(&mut result, &self.params.inv_root_powers);
        
        // Scale by 1/n
        let n_inv = mod_inverse(self.params.n as u32, self.params.q);
        for coeff in &mut result {
            *coeff = ((*coeff as u64 * n_inv as u64) % self.params.q as u64) as u32;
        }
        
        result
    }
    
    /// Multiply two polynomials in NTT domain (pointwise)
    pub fn multiply_ntt(&self, a_ntt: &[u32], b_ntt: &[u32]) -> Vec<u32> {
        assert_eq!(a_ntt.len(), self.params.n);
        assert_eq!(b_ntt.len(), self.params.n);
        
        a_ntt.iter()
            .zip(b_ntt.iter())
            .map(|(&a, &b)| {
                ((a as u64 * b as u64) % self.params.q as u64) as u32
            })
            .collect()
    }
    
    /// Fast polynomial multiplication using NTT
    pub fn multiply_poly(&self, a: &[u32], b: &[u32]) -> Vec<u32> {
        let a_ntt = self.forward(a);
        let b_ntt = self.forward(b);
        let product_ntt = self.multiply_ntt(&a_ntt, &b_ntt);
        self.inverse(&product_ntt)
    }
    
    /// Internal NTT implementation (Cooley-Tukey algorithm)
    fn ntt_internal(&self, coeffs: &mut [u32], twiddles: &[u32]) {
        let n = self.params.n;
        let q = self.params.q;
        
        // Bit-reversal permutation
        bit_reverse(coeffs);
        
        // Cooley-Tukey NTT
        let mut len = 2;
        while len <= n {
            let half = len / 2;
            let step = n / len;
            
            for start in (0..n).step_by(len) {
                let mut w_idx = 0;
                
                for j in 0..half {
                    let w = twiddles[w_idx];
                    let u = coeffs[start + j];
                    let v = coeffs[start + j + half];
                    let v_times_w = ((v as u64 * w as u64) % q as u64) as u32;
                    
                    coeffs[start + j] = (u + v_times_w) % q;
                    coeffs[start + j + half] = if u >= v_times_w {
                        u - v_times_w
                    } else {
                        q - (v_times_w - u)
                    };
                    
                    w_idx += step;
                }
            }
            
            len *= 2;
        }
    }
}

/// Bit-reversal permutation
fn bit_reverse(coeffs: &mut [u32]) {
    let n = coeffs.len();
    let log_n = n.trailing_zeros();
    
    for i in 0..n {
        let j = reverse_bits(i as u32, log_n) as usize;
        if i < j {
            coeffs.swap(i, j);
        }
    }
}

/// Reverse bits of a number
fn reverse_bits(mut x: u32, bits: u32) -> u32 {
    let mut result = 0;
    for _ in 0..bits {
        result = (result << 1) | (x & 1);
        x >>= 1;
    }
    result
}

/// Compute modular inverse using extended Euclidean algorithm
fn mod_inverse(a: u32, m: u32) -> u32 {
    let mut a = a as i64;
    let mut m = m as i64;
    let m0 = m;
    let mut x0 = 0i64;
    let mut x1 = 1i64;
    
    if m == 1 {
        return 0;
    }
    
    while a > 1 {
        let q = a / m;
        let t = m;
        m = a % m;
        a = t;
        
        let t = x0;
        x0 = x1 - q * x0;
        x1 = t;
    }
    
    if x1 < 0 {
        x1 += m0;
    }
    
    x1 as u32
}

/// Fast NTT-based polynomial operations
pub struct FastPolynomial {
    ntt: NTT,
}

impl FastPolynomial {
    /// Create with Kyber parameters
    pub fn kyber() -> Self {
        Self {
            ntt: NTT::kyber(),
        }
    }
    
    /// Fast multiplication of two polynomials
    pub fn multiply(&self, a: &[u32], b: &[u32]) -> Vec<u32> {
        self.ntt.multiply_poly(a, b)
    }
    
    /// Fast multiplication of multiple polynomials
    pub fn multiply_many(&self, polys: &[Vec<u32>]) -> Vec<u32> {
        if polys.is_empty() {
            return vec![1; 256]; // Identity
        }
        
        // Convert all to NTT domain
        let ntt_polys: Vec<_> = polys.iter()
            .map(|p| self.ntt.forward(p))
            .collect();
        
        // Multiply in NTT domain
        let mut result = ntt_polys[0].clone();
        for i in 1..ntt_polys.len() {
            result = self.ntt.multiply_ntt(&result, &ntt_polys[i]);
        }
        
        // Convert back
        self.ntt.inverse(&result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_ntt_inverse() {
        let ntt = NTT::kyber();
        let mut original = vec![0u32; 256];
        for i in 0..8 {
            original[i] = (i + 1) as u32;
        }
        
        let forward = ntt.forward(&original);
        let inverse = ntt.inverse(&forward);
        
        // Should recover original
        for i in 0..8 {
            assert_eq!(original[i], inverse[i]);
        }
    }
    
    #[test]
    fn test_ntt_multiplication() {
        let fast = FastPolynomial::kyber();
        
        // Simple test: (1 + x)(1 + x) = 1 + 2x + x^2
        let mut a = vec![0u32; 256];
        let mut b = vec![0u32; 256];
        a[0] = 1;
        a[1] = 1;
        b[0] = 1;
        b[1] = 1;
        
        let product = fast.multiply(&a, &b);
        
        assert_eq!(product[0], 1);
        assert_eq!(product[1], 2);
        assert_eq!(product[2], 1);
        assert_eq!(product[3], 0);
    }
    
    #[test]
    fn test_bit_reverse() {
        assert_eq!(reverse_bits(0b0001, 4), 0b1000);
        assert_eq!(reverse_bits(0b0110, 4), 0b0110);
        assert_eq!(reverse_bits(0b1010, 4), 0b0101);
    }
}