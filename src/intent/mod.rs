//! Intent inference and context analysis

pub mod engine;
pub mod hints;
pub mod patterns;

pub use engine::ContextEngine;
pub use hints::Hints;
pub use patterns::{Pattern, PatternLibrary};