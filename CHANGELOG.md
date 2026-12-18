# Changelog

All notable changes to `aegis-eval` will be documented in this file.

## [0.1.0] - 2026-12-18

### Added
- **Guardrails (`aegis_eval::guardrails`):**
  - Validated PII & secret detectors (Luhn credit cards, SSN bounds, IPv4, email, phone, OpenAI/Anthropic/AWS/GitHub/Stripe/Slack/Google keys, JWTs, PEM private keys, context-anchored high-entropy secrets).
  - Custom regex rules (`CustomRule`) and exact/regex allowlists.
  - Multi-pattern Aho-Corasick prompt injection detector with base64 decoding and invisible Unicode smuggling checks.
  - Reversible `RedactionVault` and chunk-safe `StreamingRedactor` / `StreamingRestorer`.
- **Deterministic Evaluations (`aegis_eval::eval`):**
  - Exact/normalized match, Levenshtein similarity, Token F1, ROUGE-L, and smoothed BLEU-n.
  - Sentence-level RAG `context_grounding` check with citation awareness.
  - Structural JSON diffing (`evaluate_json`) with markdown fence extraction and path assertions.
  - Unordered/ordered agent `evaluate_tool_calls` grading with subset argument matching.
  - Rayon-parallel `EvalSuite` runner with p50/p95 summary metrics.
- **CLI (`aegis-cli`):** `scan`, `stream-redact`, `eval`, and `json-diff` subcommands.
- **Python bindings (`aegis-py`):** Native `PyO3` / `maturin` wheel with `.pyi` stubs and GIL-free parallel batching.
