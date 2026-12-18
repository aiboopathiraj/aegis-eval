use aegis_eval::eval::{
    evaluate_tool_calls, EvalCase, EvalMode, EvalSuite, EvalSuiteConfig, ToolCall, ToolEvalOptions,
};
use aegis_eval::guardrails::{GuardrailEngine, GuardrailPolicy, RedactionMode, RedactionVault};
use serde_json::json;

fn main() {
    // 1. Combined Guardrail Check (PII/Secrets + Prompt Injection)
    let engine = GuardrailEngine::new(GuardrailPolicy::default());
    let check =
        engine.check("Email alice@acme.io with key sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ123456");
    println!("Sanitized: {}", check.sanitized_text);
    println!("Findings: {}", check.findings.len());

    // 2. Reversible Session Vault
    let mut vault = RedactionVault::new();
    let policy_vault = GuardrailPolicy {
        redaction_mode: RedactionMode::Tokenized,
        ..Default::default()
    };
    let vault_engine = GuardrailEngine::new(policy_vault);
    let masked = vault_engine.check_with_vault("Reach alice@acme.io", Some(&mut vault));
    println!("Tokenized prompt: {}", masked.sanitized_text);
    println!(
        "Restored reply: {}",
        vault.restore("Emailed <<AEGIS_EMAIL_1>>.")
    );

    // 3. Chunk-safe Streaming Redaction
    let mut stream = engine.stream_redactor();
    let mut out = String::new();
    for chunk in [
        "Token: sk-proj-",
        "ABCDEFGHIJKLMNOP",
        "QRSTUVWXYZ123456 done.",
    ] {
        out.push_str(&stream.push(chunk));
    }
    out.push_str(&stream.finish());
    println!("Streamed: {out}");

    // 4. Deterministic Tool Call + Batch Evaluation
    let tool_res = evaluate_tool_calls(
        &[ToolCall::new("search", json!({"q": "rust", "limit": 5}))],
        &[ToolCall::new("search", json!({"q": "rust"}))],
        &ToolEvalOptions::default(),
    );
    println!("Tool F1: {:.2}", tool_res.f1);

    let suite = EvalSuite::new(EvalSuiteConfig::default());
    let report = suite.run(&[EvalCase {
        id: "demo_1".to_string(),
        predicted: "{\"status\":\"ok\"}".to_string(),
        expected: Some("{\"status\":\"ok\"}".to_string()),
        contexts: Vec::new(),
        required_json_paths: vec!["status".to_string()],
        expected_tools: Vec::new(),
        predicted_tools: Vec::new(),
        mode: EvalMode::Json,
    }]);
    println!("Pass rate: {:.1}%", report.pass_rate * 100.0);
}
