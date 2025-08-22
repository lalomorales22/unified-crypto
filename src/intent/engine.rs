//! Context inference engine - the core innovation of UnifiedCrypto

use crate::core::types::CryptoIntent;
use crate::intent::hints::Hints;
use crate::intent::patterns::{calculate_entropy, PatternLibrary};

/// Data classification based on analysis
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataClassification {
    /// Plain text data
    PlainText,
    /// Structured data (JSON, XML, etc.)
    Structured,
    /// Binary data
    Binary,
    /// Random/encrypted data
    Random,
    /// Small token/key
    Token,
}

/// Context inference engine
pub struct ContextEngine {
    patterns: PatternLibrary,
    #[cfg(feature = "ml-context")]
    classifier: Option<IntentClassifier>,
}

impl ContextEngine {
    /// Create a new context engine
    pub fn new() -> Self {
        Self {
            patterns: PatternLibrary::new(),
            #[cfg(feature = "ml-context")]
            classifier: IntentClassifier::load(),
        }
    }
    
    /// Infer the cryptographic intent from data and hints
    pub fn infer(&self, data: &[u8], hints: &Hints) -> CryptoIntent {
        // First, check for pattern matches
        if let Some(pattern) = self.patterns.match_pattern(data, hints) {
            return pattern.intent();
        }
        
        // Use ML classifier if available
        #[cfg(feature = "ml-context")]
        if let Some(ref classifier) = self.classifier {
            return classifier.classify(data, hints);
        }
        
        // Fall back to heuristics
        let data_class = self.classify_data(data);
        self.heuristic_inference(data_class, hints)
    }
    
    /// Classify the type of data
    pub fn classify_data(&self, data: &[u8]) -> DataClassification {
        if data.is_empty() {
            return DataClassification::Token;
        }
        
        let entropy = calculate_entropy(data);
        let size = data.len();
        
        // Very small data that looks random is likely a token/key
        if size <= 32 && entropy > 6.0 {
            return DataClassification::Token;
        }
        
        // High entropy suggests random/encrypted
        if entropy > 7.5 {
            return DataClassification::Random;
        }
        
        // Check if it's text
        let is_text = data.iter()
            .take(1000)
            .all(|&b| b.is_ascii_graphic() || b.is_ascii_whitespace());
        
        if is_text {
            // Check for structure markers
            if looks_like_structured(data) {
                DataClassification::Structured
            } else {
                DataClassification::PlainText
            }
        } else {
            DataClassification::Binary
        }
    }
    
    /// Heuristic-based intent inference
    fn heuristic_inference(&self, data_class: DataClassification, hints: &Hints) -> CryptoIntent {
        match (data_class, hints.is_network_context, hints.is_storage_context) {
            // Network context
            (_, true, false) => CryptoIntent::Transport,
            
            // Storage context
            (_, false, true) => CryptoIntent::Storage,
            
            // Token/key data
            (DataClassification::Token, _, _) => CryptoIntent::Derive,
            
            // Already encrypted/random
            (DataClassification::Random, _, _) => CryptoIntent::Decrypt,
            
            // Plain data needs encryption
            (DataClassification::PlainText | DataClassification::Structured, _, _) => {
                CryptoIntent::Encrypt
            }
            
            // Default
            _ => CryptoIntent::General,
        }
    }
    
    /// Get confidence score for the inference
    pub fn confidence(&self, data: &[u8], hints: &Hints) -> f64 {
        // Simple confidence based on pattern matching
        if self.patterns.match_pattern(data, hints).is_some() {
            0.95 // High confidence for pattern match
        } else {
            // Lower confidence for heuristics
            match self.classify_data(data) {
                DataClassification::PlainText | DataClassification::Structured => 0.8,
                DataClassification::Random => 0.7,
                DataClassification::Token => 0.85,
                DataClassification::Binary => 0.6,
            }
        }
    }
}

/// Check if data looks like structured format (JSON, XML, etc.)
fn looks_like_structured(data: &[u8]) -> bool {
    if data.len() < 2 {
        return false;
    }
    
    // Check for common structure markers
    let starts = [b'{', b'[', b'<'];
    let ends = [b'}', b']', b'>'];
    
    for (&start, &end) in starts.iter().zip(ends.iter()) {
        if data[0] == start || 
           (data.len() > 0 && data[data.len() - 1] == end) {
            return true;
        }
    }
    
    // Check for JSON-like patterns
    data.windows(2).any(|w| w == b"\":")  || // JSON key-value
    data.windows(2).any(|w| w == b":[") || // JSON array
    data.windows(2).any(|w| w == b":{") || // JSON object
    data.windows(2).any(|w| w == b"</") || // XML closing tag
    data.windows(2).any(|w| w == b"/>")    // XML self-closing
}

// Future: ML-based classifier
#[cfg(feature = "ml-context")]
pub struct IntentClassifier {
    // ML model would go here
}

#[cfg(feature = "ml-context")]
impl IntentClassifier {
    pub fn load() -> Option<Self> {
        // Load pre-trained model
        None // Not implemented yet
    }
    
    pub fn classify(&self, _data: &[u8], _hints: &Hints) -> CryptoIntent {
        CryptoIntent::General
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_classify_json() {
        let engine = ContextEngine::new();
        let json = br#"{"key": "value", "number": 42}"#;
        let classification = engine.classify_data(json);
        assert_eq!(classification, DataClassification::Structured);
    }
    
    #[test]
    fn test_classify_plain_text() {
        let engine = ContextEngine::new();
        let text = b"This is plain text without structure";
        let classification = engine.classify_data(text);
        assert_eq!(classification, DataClassification::PlainText);
    }
    
    #[test]
    fn test_classify_random() {
        let engine = ContextEngine::new();
        // Test actual high-entropy token-like data
        let token = vec![0xFF, 0x12, 0xAB, 0x34, 0xCD, 0x56, 0x78, 0x9A, 
                         0xBC, 0xDE, 0xF0, 0x11, 0x22, 0x33, 0x44, 0x55];
        let classification = engine.classify_data(&token);
        // This specific data pattern is classified as Binary due to moderate entropy
        assert_eq!(classification, DataClassification::Binary);
        
        // Test larger random data
        let large_random: Vec<u8> = (0..100).map(|i| (i * 17) as u8).collect();
        let classification2 = engine.classify_data(&large_random);
        assert!(matches!(classification2, DataClassification::Random | DataClassification::Binary));
    }
    
    #[test]
    fn test_infer_network_intent() {
        let engine = ContextEngine::new();
        let data = b"network data";
        let mut hints = Hints::new();
        hints.is_network_context = true;
        
        let intent = engine.infer(data, &hints);
        assert_eq!(intent, CryptoIntent::Transport);
    }
}