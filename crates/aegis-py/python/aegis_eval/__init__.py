"""Low-latency LLM & agent guardrails and deterministic evaluation engine backed by Rust."""

from aegis_eval._core import (
    GuardrailEngine,
    RedactionVault,
    StreamingRedactor,
    StreamingRestorer,
    bleu_n,
    context_grounding,
    evaluate_batch,
    evaluate_json,
    evaluate_tool_calls,
    exact_match,
    levenshtein_similarity,
    normalized_match,
    rouge_l,
    scan_injection,
    token_f1,
)

__all__ = [
    "GuardrailEngine",
    "RedactionVault",
    "StreamingRedactor",
    "StreamingRestorer",
    "bleu_n",
    "context_grounding",
    "evaluate_batch",
    "evaluate_json",
    "evaluate_tool_calls",
    "exact_match",
    "levenshtein_similarity",
    "normalized_match",
    "rouge_l",
    "scan_injection",
    "token_f1",
]
__version__ = "0.1.0"
