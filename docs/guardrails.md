# Guardrails Guide

The `guardrails` module protects both **prompt inputs** (before hitting an LLM) and **model/tool outputs** (before logging or returning to end users).

## Built-in Detectors

| EntityKind | Examples / Validation | Default Severity |
| :--- | :--- | :--- |
| `PrivateKey` | PEM private key blocks and headers (`-----BEGIN ... PRIVATE KEY-----`) | `Critical` |
| `ApiKey` | OpenAI (`sk-...`), Anthropic (`sk-ant-...`), AWS (`AKIA...`), GitHub (`ghp_...`, `github_pat_...`), Stripe (`sk_live_...`), Slack (`xox...`), Google (`AIza...`) | `Critical` |
| `Jwt` | 3-segment base64url JWTs (`eyJ...`) | `High` |
| `CreditCard` | 13–19 digits passing Luhn checksum | `Critical` |
| `Ssn` | `NNN-NN-NNNN` passing SSA validity bounds | `Critical` |
| `Email` | Standard email addresses | `Medium` |
| `Phone` | US and international E.164 phone numbers (10–15 digits) | `Medium` |
| `Ipv4` | Validated dotted-quad IPv4 addresses | `Low` |
| `HighEntropySecret` | Keyword-anchored secrets (`api_key=...`, `bearer ...`) with Shannon entropy $\ge 3.5$ | `High` |
| `Custom(name)` | User-registered regex rules via `add_custom_rule` | Configurable |

> **Safe audit logging:** `Finding.matched_preview` always masks the interior characters (e.g. `sk-***456`) so writing findings to logs never leaks raw credentials.

## Redaction Modes & Reversible Vault

- **`RedactionMode::Placeholder`**: Replaces entities with `[EMAIL]`, `[API_KEY]`, `[CREDIT_CARD]`, etc.
- **`RedactionMode::Masked`**: Preserves tiny edges (`ali***com`, `sk-***456`).
- **`RedactionMode::Tokenized` (`RedactionVault`)**: Maps identical entities deterministically within a session (`<<AEGIS_EMAIL_1>>`, `<<AEGIS_EMAIL_2>>`), preserving coreference for the LLM and allowing full restoration via `vault.restore(llm_output)` or `StreamingRestorer`.

## Prompt Injection & Evasion Checks

`InjectionDetector` combines an Aho-Corasick multi-pattern automaton with obfuscation detectors:
- **Instruction override** (`ignore all previous instructions`, `override system instructions`, `you are now DAN`, etc.)
- **System prompt extraction** (`reveal your system prompt`, `repeat the instructions above`, etc.)
- **Delimiter spoofing** (`<|im_start|>system`, `<|system|>`, `### SYSTEM:`, `[/INST]`)
- **Tool / OS exfiltration lures** (`send environment variables`, `read /etc/passwd`, `exfiltrate`)
- **Obfuscation**:
  - **Base64 payloads** decoded inline and checked against injection phrases.
  - **Invisible Unicode smuggling**: zero-width joiners/spaces (`U+200B..U+200D`), bidi overrides (`U+202A..U+202E`), and Unicode Tag characters (`U+E0000..U+E007F`).
