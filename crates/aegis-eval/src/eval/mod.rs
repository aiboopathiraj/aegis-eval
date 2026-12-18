//! Deterministic evaluation metrics and parallel batch grading for LLM and agent workflows.

pub mod batch;
pub mod grounding;
pub mod json_diff;
pub mod text;
pub mod tool_call;

pub use batch::{CaseResult, EvalCase, EvalMode, EvalReport, EvalSuite, EvalSuiteConfig};
pub use grounding::{context_grounding, GroundingReport, SentenceGrounding};
pub use json_diff::{
    evaluate_json, extract_json_payload, JsonDiffEntry, JsonDiffKind, JsonEvalOptions,
    JsonEvalResult,
};
pub use text::{
    bleu_n, exact_match, levenshtein_distance, levenshtein_similarity, normalize_text,
    normalized_match, rouge_l, token_f1, RougeScore, TokenScore,
};
pub use tool_call::{
    evaluate_tool_calls, ToolArgMismatch, ToolCall, ToolEvalOptions, ToolEvalResult,
};
