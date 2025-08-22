//! Transform API - the beautiful fluent interface for cryptographic operations

use crate::core::error::{Error, Result};
use crate::core::types::{
    Algorithm, CryptoIntent, Digest, EncryptedData, HashAlgorithm, PublicKey, SecretKey,
    SessionKeys, Signature, SignatureAlgorithm,
};
use crate::intent::hints::Hints;
use crate::UnifiedCrypto;
#[cfg(feature = "lattice")]
use crate::Backend;
use alloc::vec::Vec;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use ring::digest;
use ring::rand::SecureRandom;

/// Transform builder for fluent API
pub struct Transform<'a> {
    system: &'a UnifiedCrypto,
    data: &'a [u8],
    intent: Option<CryptoIntent>,
    hints: Hints,
}

impl<'a> Transform<'a> {
    /// Create new transform
    pub fn new(system: &'a UnifiedCrypto, data: &'a [u8]) -> Self {
        Self {
            system,
            data,
            intent: None,
            hints: Hints::default(),
        }
    }
    
    /// Provide a hint about the data
    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hints.add_user_hint(hint.into());
        self
    }
    
    /// Specify that this is network data
    pub fn for_network(mut self) -> Self {
        self.hints.is_network_context = true;
        self.intent = Some(CryptoIntent::Transport);
        self
    }
    
    /// Specify that this is for storage
    pub fn for_storage(mut self) -> Self {
        self.hints.is_storage_context = true;
        self.intent = Some(CryptoIntent::Storage);
        self
    }
    
    /// Encrypt for a specific recipient
    pub fn for_recipient(mut self, recipient: &PublicKey) -> Result<EncryptedData> {
        self.intent = Some(CryptoIntent::Encrypt);
        self.encrypt_for_public_key(recipient)
    }
    
    /// Encrypt with a symmetric key
    pub fn encrypt(mut self) -> Result<EncryptedData> {
        self.intent = Some(CryptoIntent::Encrypt);
        self.encrypt_symmetric()
    }
    
    /// Decrypt with a secret key
    pub fn decrypt_with(mut self, key: &SecretKey) -> Result<Vec<u8>> {
        self.intent = Some(CryptoIntent::Decrypt);
        self.decrypt_asymmetric(key)
    }
    
    /// Decrypt encrypted data
    pub fn decrypt(mut self, encrypted: &EncryptedData) -> Result<Vec<u8>> {
        self.intent = Some(CryptoIntent::Decrypt);
        self.decrypt_symmetric(encrypted)
    }
    
    /// Create a digital signature
    pub fn prove_authorship(mut self, key: &SecretKey) -> Result<Signature> {
        self.intent = Some(CryptoIntent::Sign);
        self.sign_with_key(key)
    }
    
    /// Verify a signature
    pub fn verify_authorship(mut self, signature: &Signature, key: &PublicKey) -> Result<bool> {
        self.intent = Some(CryptoIntent::Verify);
        self.verify_signature(signature, key)
    }
    
    /// Derive session keys
    pub fn derive_session(mut self) -> Result<SessionKeys> {
        self.intent = Some(CryptoIntent::Derive);
        self.derive_keys()
    }
    
    /// Create a one-way hash
    pub fn one_way(mut self) -> Result<Digest> {
        self.intent = Some(CryptoIntent::Hash);
        self.hash_data()
    }
    
    /// Hash a password (slow, for storage)
    pub fn hash_password(mut self) -> Result<String> {
        self.intent = Some(CryptoIntent::Password);
        self.hash_password_argon2()
    }
    
    /// Let the system decide what to do
    pub fn protect(mut self) -> Result<TransformResult> {
        // Infer intent from context
        let inferred_intent = self.system.context.infer(self.data, &self.hints);
        self.intent = Some(inferred_intent);
        
        match inferred_intent {
            CryptoIntent::Encrypt | CryptoIntent::Transport | CryptoIntent::Storage => {
                let encrypted = self.encrypt_symmetric()?;
                Ok(TransformResult::Encrypted(encrypted))
            }
            CryptoIntent::Hash => {
                let digest = self.hash_data()?;
                Ok(TransformResult::Hashed(digest))
            }
            _ => {
                // Default to encryption for protection
                let encrypted = self.encrypt_symmetric()?;
                Ok(TransformResult::Encrypted(encrypted))
            }
        }
    }
    
    // Internal implementation methods
    
    fn encrypt_symmetric(&self) -> Result<EncryptedData> {
        // Check if we should use lattice crypto
        #[cfg(feature = "lattice")]
        if matches!(self.system.backend(), Backend::Lattice) {
            return self.encrypt_lattice();
        }
        
        // Use ChaCha20-Poly1305 for speed
        let algorithm = Algorithm::ChaCha20Poly1305;
        
        // Generate random key
        let mut key_bytes = vec![0u8; 32];
        self.system.rng
            .fill(&mut key_bytes)
            .map_err(|_| Error::RandomGenerationError)?;
        
        // Generate nonce
        let mut nonce_bytes = vec![0u8; 12];
        self.system.rng
            .fill(&mut nonce_bytes)
            .map_err(|_| Error::RandomGenerationError)?;
        
        // Create cipher
        let unbound_key = UnboundKey::new(&CHACHA20_POLY1305, &key_bytes)
            .map_err(|_| Error::EncryptionError("Invalid key".into()))?;
        let key = LessSafeKey::new(unbound_key);
        
        // Encrypt
        let nonce = Nonce::try_assume_unique_for_key(&nonce_bytes)
            .map_err(|_| Error::EncryptionError("Invalid nonce".into()))?;
        
        let mut ciphertext = self.data.to_vec();
        key.seal_in_place_append_tag(nonce, Aad::empty(), &mut ciphertext)
            .map_err(|_| Error::EncryptionError("Encryption failed".into()))?;
        
        Ok(EncryptedData {
            ciphertext,
            nonce: nonce_bytes,
            aad: None,
            algorithm,
        })
    }
    
    fn encrypt_for_public_key(&self, _recipient: &PublicKey) -> Result<EncryptedData> {
        // For now, just use symmetric encryption
        // In the future, this would use hybrid encryption
        self.encrypt_symmetric()
    }
    
    fn decrypt_symmetric(&self, _encrypted: &EncryptedData) -> Result<Vec<u8>> {
        // This is a placeholder - in real implementation, we'd need the key
        Err(Error::DecryptionError("Key required for decryption".into()))
    }
    
    fn decrypt_asymmetric(&self, _key: &SecretKey) -> Result<Vec<u8>> {
        // Placeholder for asymmetric decryption
        Err(Error::DecryptionError("Not yet implemented".into()))
    }
    
    fn sign_with_key(&self, key: &SecretKey) -> Result<Signature> {
        use ring::signature::Ed25519KeyPair;
        
        let key_pair = Ed25519KeyPair::from_pkcs8(key.as_bytes())
            .map_err(|_| Error::InvalidKeyFormat)?;
        
        let sig = key_pair.sign(self.data);
        
        Ok(Signature {
            bytes: sig.as_ref().to_vec(),
            algorithm: SignatureAlgorithm::Ed25519,
        })
    }
    
    fn verify_signature(&self, signature: &Signature, public_key: &PublicKey) -> Result<bool> {
        use ring::signature;
        
        let public_key_bytes = public_key.as_bytes();
        let peer_public_key = signature::UnparsedPublicKey::new(
            &signature::ED25519,
            public_key_bytes,
        );
        
        peer_public_key
            .verify(self.data, &signature.bytes)
            .map(|_| true)
            .or(Ok(false))
    }
    
    fn derive_keys(&self) -> Result<SessionKeys> {
        use ring::digest;
        
        // Simple key derivation using SHA-256
        // In production, use proper KDF
        let enc_material = digest::digest(&digest::SHA256, 
            &[self.data, b"encryption"].concat());
        let auth_material = digest::digest(&digest::SHA256, 
            &[self.data, b"authentication"].concat());
        
        Ok(SessionKeys {
            encryption_key: enc_material.as_ref()[..32].to_vec(),
            auth_key: auth_material.as_ref()[..32].to_vec(),
            response_key: None,
        })
    }
    
    fn hash_data(&self) -> Result<Digest> {
        let algorithm = match self.system.security_level() {
            crate::SecurityLevel::Low => HashAlgorithm::Sha256,
            crate::SecurityLevel::Medium => HashAlgorithm::Sha384,
            crate::SecurityLevel::High | crate::SecurityLevel::Quantum => HashAlgorithm::Sha512,
        };
        
        let ring_algo = match algorithm {
            HashAlgorithm::Sha256 => &digest::SHA256,
            HashAlgorithm::Sha384 => &digest::SHA384,
            HashAlgorithm::Sha512 => &digest::SHA512,
            HashAlgorithm::Blake3 => {
                return Err(Error::UnsupportedOperation("BLAKE3 not yet supported".into()))
            }
        };
        
        let digest = digest::digest(ring_algo, self.data);
        
        Ok(Digest {
            bytes: digest.as_ref().to_vec(),
            algorithm,
        })
    }
    
    fn hash_password_argon2(&self) -> Result<String> {
        // Placeholder - would use argon2 crate
        Err(Error::UnsupportedOperation("Password hashing not yet implemented".into()))
    }
    
    #[cfg(feature = "lattice")]
    fn encrypt_lattice(&self) -> Result<EncryptedData> {
        use crate::core::lattice::ModuleLWE;
        
        let mlwe = ModuleLWE::from_security_level(self.system.security_level());
        let (pk, _sk) = mlwe.generate_keypair()?;
        
        let ciphertext = mlwe.encrypt(self.data, &pk)?;
        
        Ok(EncryptedData {
            ciphertext: ciphertext.to_bytes(),
            nonce: vec![],  // Lattice doesn't use separate nonce
            aad: None,
            algorithm: Algorithm::Kyber768,
        })
    }
}

/// Result of a transformation
#[derive(Debug)]
pub enum TransformResult {
    /// Data was encrypted
    Encrypted(EncryptedData),
    /// Data was hashed
    Hashed(Digest),
    /// Data was signed
    Signed(Signature),
    /// Keys were derived
    DerivedKeys(SessionKeys),
}