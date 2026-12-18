# Evaluations Guide

The `eval` module provides fast, deterministic, zero-API-call grading for LLM CI pipelines and agent regression suites.

## Supported Evaluators

### 1. Text & String Metrics (`aegis_eval::eval::text`)
- `exact_match(predicted, target, case_sensitive, trim)`
- `normalized_match(predicted, target)` — lowercases, strips punctuation, and collapses whitespace (standard QA normalization).
- `levenshtein_similarity(a, b)` — Unicode char-level normalized edit similarity in `0.0..=1.0`.
- `token_f1(predicted, target)` — multiset bag-of-words precision, recall, and F1.
- `rouge_l(predicted, target)` — Longest Common Subsequence (LCS) precision, recall, and F1 over normalized tokens.
- `bleu_n(predicted, target, max_n)` — smoothed sentence BLEU with brevity penalty.

### 2. RAG Grounding (`aegis_eval::eval::grounding`)
`context_grounding(response, contexts, support_threshold)` splits the generated response into sentences, strips citation markers (`[1]`, `[doc_2]`), and computes per-sentence content-token and bigram coverage against retrieved chunks. It surfaces:
- `supported_ratio`: fraction of sentences meeting `support_threshold`.
- `citation_ratio`: fraction of sentences carrying citation markers.
- `unsupported_sentences`: exact sentences likely hallucinated or ungrounded.

### 3. Structural JSON Evaluation (`aegis_eval::eval::json_diff`)
`evaluate_json(predicted_raw, expected_raw, options)`:
- Automatically strips ````json ... ```` markdown fences or surrounding prose when `extract_fenced = true`.
- Validates dot/bracket `required_paths` (e.g. `user.email`, `items[0].id`).
- Computes structural diffs with exact JSON paths (`$.user.role`, `$.items[1]`), distinguishing `MissingKey`, `UnexpectedKey`, `TypeMismatch`, `ValueMismatch`, `LengthMismatch`, and `MissingRequiredPath`.
- Supports `allow_extra_keys`, `ignore_array_order`, and `float_tolerance`.

### 4. Agent Tool-Call Grading (`aegis_eval::eval::tool_call`)
`evaluate_tool_calls(predicted, expected, options)` grades function/tool invocations:
- **Unordered mode (`strict_order = false`, default):** Handles parallel tool calls fairly—exact `(name, arguments)` matches are paired first, then remaining same-name calls are paired to surface exact `ToolArgMismatch` diffs.
- **Subset argument checking (`subset_arguments = true`, default):** Verifies required expected arguments without penalizing optional extra fields.
- Returns `precision`, `recall`, `f1`, `missing_calls`, `extra_calls`, and `argument_mismatches`.

### 5. Parallel Batch Runner (`EvalSuite`)
`EvalSuite::run(&cases)` evaluates thousands of `EvalCase` records across all cores using `rayon` and produces `pass_rate`, `mean_score`, `p50_score`, `p95_score`, `elapsed_ms`, and per-case failure diagnostics. Optionally enforces guardrails (`enforce_guardrails = true`) to fail any case containing prompt injection or high-severity secrets.
