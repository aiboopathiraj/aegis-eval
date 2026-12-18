use thiserror::Error;

/// Errors returned by `aegis-eval` guardrails and evaluation APIs.
#[derive(Debug, Error)]
pub enum AegisError {
    /// A user-supplied regex pattern failed to compile.
    #[error("invalid regex pattern for rule '{rule_id}': {source}")]
    InvalidRegex {
        rule_id: String,
        #[source]
        source: regex::Error,
    },

    /// JSON input failed to parse.
    #[error("invalid JSON ({context}): {source}")]
    InvalidJson {
        context: String,
        #[source]
        source: serde_json::Error,
    },

    /// Invalid configuration or input parameters.
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),
}

/// Crate-wide result alias.
pub type Result<T> = std::result::Result<T, AegisError>;
