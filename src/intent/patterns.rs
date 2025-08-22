//! Pattern matching for common cryptographic use cases

use crate::core::types::CryptoIntent;
use crate::intent::hints::Hints;
use alloc::vec::Vec;

/// A cryptographic usage pattern
#[derive(Debug, Clone)]
pub struct Pattern {
    /// Pattern name
    pub name: &'static str,
    
    /// Pattern description
    pub description: &'static str,
    
    /// Matching function
    pub matcher: fn(&[u8], &Hints) -> bool,
    
    /// Resulting intent
    pub intent: CryptoIntent,
}

impl Pattern {
    /// Check if this pattern matches
    pub fn matches(&self, data: &[u8], hints: &Hints) -> bool {
        (self.matcher)(data, hints)
    }
    
    /// Get the intent for this pattern
    pub fn intent(&self) -> CryptoIntent {
        self.intent
    }
}

/// Library of common patterns
pub struct PatternLibrary {
    patterns: Vec<Pattern>,
}

impl Default for PatternLibrary {
    fn default() -> Self {
        Self::new()
    }
}

impl PatternLibrary {
    /// Create a new pattern library with default patterns
    pub fn new() -> Self {
        let patterns = vec![
            Pattern {
                name: "json_api",
                description: "JSON API request/response",
                matcher: |data, hints| {
                    hints.is_network_context && looks_like_json(data)
                },
                intent: CryptoIntent::Transport,
            },
            Pattern {
                name: "file_storage",
                description: "File storage encryption",
                matcher: |data, hints| {
                    hints.is_storage_context && data.len() > 1024
                },
                intent: CryptoIntent::Storage,
            },
            Pattern {
                name: "message",
                description: "Short message encryption",
                matcher: |data, hints| {
                    !hints.is_storage_context && data.len() < 1024 && is_text(data)
                },
                intent: CryptoIntent::Transport,
            },
            Pattern {
                name: "binary_blob",
                description: "Binary data encryption",
                matcher: |data, _hints| {
                    !is_text(data) && has_high_entropy(data)
                },
                intent: CryptoIntent::Encrypt,
            },
            Pattern {
                name: "password",
                description: "Password hashing",
                matcher: |data, hints| {
                    data.len() < 128 && 
                    hints.user_hints.iter().any(|h| h.contains("password"))
                },
                intent: CryptoIntent::Password,
            },
            Pattern {
                name: "session_key",
                description: "Session key derivation",
                matcher: |data, hints| {
                    data.len() == 32 && 
                    hints.user_hints.iter().any(|h| h.contains("session") || h.contains("derive"))
                },
                intent: CryptoIntent::Derive,
            },
        ];
        
        Self { patterns }
    }
    
    /// Try to match a pattern
    pub fn match_pattern(&self, data: &[u8], hints: &Hints) -> Option<&Pattern> {
        self.patterns.iter().find(|p| p.matches(data, hints))
    }
    
    /// Add a custom pattern
    pub fn add_pattern(&mut self, pattern: Pattern) {
        self.patterns.push(pattern);
    }
}

// Helper functions for pattern matching

fn looks_like_json(data: &[u8]) -> bool {
    if data.is_empty() {
        return false;
    }
    
    // Check for JSON-like structure
    let trimmed = data.iter()
        .position(|&b| !b.is_ascii_whitespace())
        .and_then(|start| {
            data.iter()
                .rposition(|&b| !b.is_ascii_whitespace())
                .map(|end| &data[start..=end])
        })
        .unwrap_or(data);
    
    (trimmed.starts_with(b"{") && trimmed.ends_with(b"}")) ||
    (trimmed.starts_with(b"[") && trimmed.ends_with(b"]"))
}

fn is_text(data: &[u8]) -> bool {
    if data.is_empty() {
        return false;
    }
    
    // Check if data is mostly printable ASCII
    let ascii_count = data.iter()
        .filter(|&&b| b.is_ascii_graphic() || b.is_ascii_whitespace())
        .count();
    
    // Consider it text if >90% is ASCII
    ascii_count * 10 >= data.len() * 9
}

fn has_high_entropy(data: &[u8]) -> bool {
    if data.len() < 16 {
        return false;
    }
    
    // Simple entropy check - count unique bytes
    let mut seen = [false; 256];
    let mut unique_count = 0;
    
    for &byte in data.iter().take(256) {
        if !seen[byte as usize] {
            seen[byte as usize] = true;
            unique_count += 1;
        }
    }
    
    // High entropy if we see many unique bytes
    unique_count > 64
}

/// Calculate Shannon entropy
pub fn calculate_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    
    let mut freq = [0u32; 256];
    for &byte in data {
        freq[byte as usize] += 1;
    }
    
    let len = data.len() as f64;
    let mut entropy = 0.0;
    
    for &count in &freq {
        if count > 0 {
            let p = count as f64 / len;
            entropy -= p * p.log2();
        }
    }
    
    entropy
}