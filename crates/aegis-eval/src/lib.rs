//! # aegis-eval
//!
//! Low-latency LLM & agent guardrails and deterministic evaluation engine written in Rust.
//!
//! ## Modules
//! - [`guardrails`] — Validated PII/secret detection, prompt-injection heuristics, reversible
//!   token vaulting, and chunk-safe streaming redaction.
//! - [`eval`] — Exact/normalized match, ROUGE-L, BLEU, Levenshtein, RAG grounding, structural
//!   JSON diffs, agent tool-call grading, and Rayon-parallel batch evaluation suites.

pub mod error;
pub mod eval;
pub mod guardrails;

pub use error::{AegisError, Result};
