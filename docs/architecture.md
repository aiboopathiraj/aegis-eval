# Architecture

`aegis-eval` is organized as a three-crate Cargo workspace so the core engine remains pure, dependency-light Rust while serving native Rust applications, CI pipelines, and Python AI stacks equally well.

```
┌──────────────────────────────────────────────────────────┐
│                 Python AI Stack (PyO3)                   │
│   FastAPI / LangChain / pytest / CI eval scripts         │
│   `crates/aegis-py` (`aegis_eval._core` + `.pyi` stubs)  │
└───────────────────────────┬──────────────────────────────┘
                            │ zero-GIL `py.detach`
┌───────────────────────────▼──────────────────────────────┐
│               Core Engine (`aegis-eval`)                 │
│                                                          │
│  guardrails/                       eval/                 │
│   ├── detectors (PII + secrets)     ├── text metrics     │
│   ├── injection (AC + obfuscation)  ├── grounding        │
│   ├── redactor + RedactionVault     ├── json_diff        │
│   └── stream (chunk-safe SSE)       ├── tool_call        │
│                                     └── batch (Rayon)    │
└───────────────────────────▲──────────────────────────────┘
                            │
┌───────────────────────────┴──────────────────────────────┐
│                 CLI (`aegis-cli`)                        │
│   `aegis-eval scan | stream-redact | eval | json-diff`   │
└──────────────────────────────────────────────────────────┘
```

## Key Design Decisions

### 1. Validated Detection Instead of Raw Regex
Regex alone generates high false-positive rates in real logs and prompts. `Detector` combines fast pattern matching with structural validation:
- **Credit cards:** 13–19 digits passing the **Luhn checksum** and non-uniform-digit checks.
- **US SSNs:** Excludes invalid area/group/serial blocks (`000`, `666`, `9xx`, `00`, `0000`).
- **IPv4:** Strict `u8` octet parsing excluding leading-zero anomalies and `v1.2.3.4` version prefixes.
- **High-entropy secrets:** Context-anchored (`api_key`, `secret`, `token`, `bearer`, etc.) with Shannon entropy (`>= 3.5` bits/char) and mixed character-class checks.
- **Overlap resolution:** Candidates are ranked by entity specificity (`PrivateKey > ApiKey > Jwt > CreditCard > Ssn > Email > Custom > Phone > Ipv4 > HighEntropySecret`) and span length so specific secrets always win over generic matches.

### 2. Chunk-Safe Streaming (`StreamingRedactor` & `StreamingRestorer`)
LLM token streams frequently split secrets or vault tokens across chunk boundaries (e.g., `"sk-proj-"` + `"abc..."` or `"<"` + `"<AEGIS_EMAIL_1>>"`).
- `StreamingRedactor` keeps a bounded trailing lookahead (`holdback_bytes`, default `128`) and pulls the flush boundary backward if an active match or unclosed `-----BEGIN ... PRIVATE KEY-----` block straddles the cut, bounded by `max_buffer_bytes` (`16 KiB` default) to prevent unbounded memory growth.
- `StreamingRestorer` scans for incomplete `<<AEGIS_...>>` prefixes at the chunk tail and flushes all preceding bytes immediately.

### 3. GIL-Free Parallel Python Bindings
Every compute-heavy method in `crates/aegis-py` (`GuardrailEngine::check`, `check_batch`, `evaluate_json`, `evaluate_tool_calls`, `evaluate_batch`) releases Python's GIL via `py.detach(...)` and fans out work across CPU cores using `rayon`.
