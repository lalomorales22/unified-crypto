//! Hints for context inference

use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

/// Hints about the cryptographic context
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Hints {
    /// Is this for network communication?
    pub is_network_context: bool,
    
    /// Is this for storage/persistence?
    pub is_storage_context: bool,
    
    /// Is this real-time/low-latency?
    pub is_realtime: bool,
    
    /// Expected data size (if known)
    pub expected_size: Option<usize>,
    
    /// User-provided hints
    pub user_hints: Vec<String>,
    
    /// Platform information
    pub platform: Platform,
    
    /// Performance preference
    pub performance: PerformancePreference,
}

impl Hints {
    /// Create new hints
    pub fn new() -> Self {
        Self::default()
    }
    
    /// Add a user hint
    pub fn add_user_hint(&mut self, hint: String) {
        self.user_hints.push(hint);
    }
    
    /// Set network context
    pub fn network(mut self) -> Self {
        self.is_network_context = true;
        self
    }
    
    /// Set storage context
    pub fn storage(mut self) -> Self {
        self.is_storage_context = true;
        self
    }
    
    /// Set realtime requirement
    pub fn realtime(mut self) -> Self {
        self.is_realtime = true;
        self.performance = PerformancePreference::Speed;
        self
    }
}

/// Platform information
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Platform {
    /// Is this mobile?
    pub is_mobile: bool,
    
    /// Is this embedded/IoT?
    pub is_embedded: bool,
    
    /// Has hardware acceleration?
    pub has_hardware_crypto: bool,
    
    /// Available CPU cores
    pub cpu_cores: Option<usize>,
    
    /// Available memory (MB)
    pub available_memory: Option<usize>,
}

/// Performance preference
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PerformancePreference {
    /// Optimize for speed
    Speed,
    /// Optimize for security
    Security,
    /// Balance both
    Balanced,
}

impl Default for PerformancePreference {
    fn default() -> Self {
        PerformancePreference::Balanced
    }
}