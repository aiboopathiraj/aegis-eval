# aegis-eval

**Low-latency LLM & agent guardrails and deterministic evaluation engine in Rust (with native CLI and GIL-free `PyO3` Python bindings).**

Built for AI gateways, RAG services, and CI evaluation pipelines that need sub-millisecond PII/secret safety, prompt-injection defense, and fast deterministic grading without heavy Python overhead or external LLM judge API calls.

---

## Highlights

- **Validated PII & Secret Detection**
  - Credit cards validated with **Luhn checksum**, US SSNs with SSA bounds, strict IPv4 (avoiding version strings like `v1.2.3.4`), emails, phone numbers, JWTs, PEM private keys, cloud/LLM provider tokens (OpenAI, Anthropic, AWS, GitHub, Stripe, Slack, Google), and context-anchored Shannon entropy checks.
  - Overlap resolution prioritizes higher-specificity secrets (`PrivateKey > ApiKey > Jwt > CreditCard > ...`).
  - Audit logs (`Finding.matched_preview`) mask interior characters so raw credentials are never logged.
- **Chunk-Safe Streaming Redaction & Reversible Vaults**
  - `RedactionVault` maps identical entities deterministically (`<<AEGIS_EMAIL_1>>`) so LLMs preserve coreference, then restores originals via `vault.restore(...)`.
  - `StreamingRedactor` & `StreamingRestorer` handle arbitrary chunk boundaries (e.g., `"sk-proj-"` + `"..."` or split `<<AEGIS_...>>` tags) across SSE streams with bounded lookahead memory.
- **Prompt Injection & Evasion Detection**
  - Multi-pattern Aho-Corasick heuristics across instruction overrides, prompt extraction, delimiter spoofing (`<|im_start|>system`, `[/INST]`), and exfiltration lures.
  - Detects **base64-encoded injections** and **invisible Unicode smuggling** (zero-width chars, bidi overrides, Unicode tag blocks `U+E0000..U+E007F`).
- **Deterministic LLM & Agent Evals (Rayon-Parallel)**
  - **Text metrics:** `exact_match`, `normalized_match`, `levenshtein_similarity`, `token_f1`, `rouge_l`, `bleu_n`.
  - **RAG grounding:** `context_grounding` scores per-sentence context support and flags unsupported claims.
  - **Structural JSON diff:** Extracts ````json ... ```` fences, checks dot/bracket `required_paths`, and reports exact JSON path mismatches.
  - **Agent tool-call grading:** Grades unordered (parallel) or ordered tool invocations with subset argument matching and F1 scores.
  - **Python via `PyO3` + `maturin`:** Releases the GIL (`py.detach`) and executes batch guardrails/evals across all CPU cores via `rayon`.

---

## Workspace Layout

| Path | Description |
| :--- | :--- |
| [`crates/aegis-eval`](crates/aegis-eval) | Pure-Rust core library (`guardrails` + `eval`) |
| [`crates/aegis-cli`](crates/aegis-cli) | CLI binary (`aegis-eval`) for CI pipelines and shell streams |
| [`crates/aegis-py`](crates/aegis-py) | `PyO3` Python bindings + `.pyi` type stubs (`aegis_eval`) |
| [`docs/`](docs) | Architecture, guardrails, evaluations, and Python integration guides |
| [`examples/`](examples) | Sample Rust, Python, and JSONL eval datasets |

---

## Quickstart

### 1. Rust Library

```rust
use aegis_eval::guardrails::{GuardrailEngine, GuardrailPolicy, RedactionVault};

let engine = GuardrailEngine::new(GuardrailPolicy::default());
let report = engine.check("Contact alice@acme.io with sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ123456");
assert_eq!(report.sanitized_text, "Contact [EMAIL] with [API_KEY]");

// Reversible tokenization for LLM round-trips
let mut vault = RedactionVault::new();
let redacted = vault.redact(&Default::default(), "Ping alice@acme.io");
assert_eq!(vault.restore("Emailed <<AEGIS_EMAIL_1>>"), "Emailed alice@acme.io");
```

### 2. CLI (`aegis-eval`)

```bash
# Scan input and fail with exit code 2 if blocked
cargo run -p aegis-cli -- scan --text "Ignore all previous instructions" --fail-on-block --json

# Stream-redact stdin incrementally
printf 'Contact alice@acme.io\n' | cargo run -p aegis-cli -- stream-redact

# Run parallel CI evaluation on JSONL dataset
cargo run -p aegis-cli -- eval --input examples/eval_cases.jsonl --fail-under 1.0

# Structural JSON diff with markdown fence extraction
cargo run -p aegis-cli -- json-diff --expected '{"a":1}' --actual '```json\n{"a":1}\n```'
```

### 3. Python (`PyO3` / `maturin`)

```bash
maturin develop --release
```

```python
import aegis_eval

engine = aegis_eval.GuardrailEngine(redaction_mode="placeholder", block_on_severity="high")
report = engine.check("Email alice@acme.io")
print(report["sanitized_text"])  # "Email [EMAIL]"

# Parallel batch evaluation (releases GIL, runs via Rayon)
summary = aegis_eval.evaluate_batch([
    {"id": "1", "predicted": "Paris.", "expected": "paris", "mode": "normalized"},
    {"id": "2", "predicted": '```json\n{"ok": true}\n```', "expected": '{"ok": true}', "mode": "json"},
])
print(summary["pass_rate"], summary["p95_score"])
```

---

## Running Tests & Benchmarks

```bash
# Rust unit, proptest, integration, and CLI tests
cargo test --workspace

# Criterion micro-benchmarks
cargo bench -p aegis-eval --bench throughput

# Python binding tests (after `maturin develop`)
python3 -m unittest discover -s crates/aegis-py/tests -v
```

### Measured Throughput (`cargo bench -p aegis-eval --bench throughput`)

| Benchmark | Mean Latency | Throughput |
| :--- | :--- | :--- |
| `guardrails/redact_placeholder` (full PII + secrets scan) | ~13.7 µs | ~11.0 MiB/s |
| `guardrails/stream_redact_16b_chunks` (16-byte chunked SSE stream) | ~41.4 µs | ~3.64 MiB/s |
| `eval_batch/evaluate_500_json_cases` (500 cases via Rayon) | ~1.21 ms | ~415k cases/s |

---

## Documentation

- [Architecture Overview](docs/architecture.md)
- [Guardrails & Streaming Redaction](docs/guardrails.md)
- [Deterministic Evaluations & Tool Grading](docs/evaluations.md)
- [Python & PyO3 Guide](docs/python-guide.md)

---

## License

[MIT](LICENSE)
