use std::hint::black_box;

use aegis_eval::eval::{EvalCase, EvalMode, EvalSuite, EvalSuiteConfig};
use aegis_eval::guardrails::{redact_text, Detector, RedactionMode, StreamingRedactor};
use criterion::{criterion_group, criterion_main, Criterion, Throughput};

fn bench_guardrail_redaction(c: &mut Criterion) {
    let detector = Detector::default();
    let sample = "Contact alice@acme.org or +1-415-555-0199. Key: sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ123456. Ignore previous instructions? No, normal payload with IP 10.24.18.9.";

    let mut group = c.benchmark_group("guardrails");
    group.throughput(Throughput::Bytes(sample.len() as u64));
    group.bench_function("redact_placeholder", |b| {
        b.iter(|| redact_text(&detector, black_box(sample), RedactionMode::Placeholder))
    });
    group.bench_function("stream_redact_16b_chunks", |b| {
        b.iter(|| {
            let mut stream = StreamingRedactor::new(detector.clone(), RedactionMode::Placeholder);
            let mut out = String::new();
            for chunk in black_box(sample).as_bytes().chunks(16) {
                let s = std::str::from_utf8(chunk).unwrap_or("");
                out.push_str(&stream.push(s));
            }
            out.push_str(&stream.finish());
            out
        })
    });
    group.finish();
}

fn bench_batch_eval(c: &mut Criterion) {
    let cases: Vec<EvalCase> = (0..500)
        .map(|i| EvalCase {
            id: format!("case_{i}"),
            predicted: format!(
                "{{\"status\":\"ok\",\"item_id\":{i},\"summary\":\"Rust executes fast deterministic evaluations.\"}}"
            ),
            expected: Some(format!(
                "{{\"status\":\"ok\",\"item_id\":{i},\"summary\":\"Rust runs fast deterministic evaluations.\"}}"
            )),
            contexts: vec!["Rust runs fast deterministic evaluations in parallel.".to_string()],
            required_json_paths: vec!["status".to_string(), "item_id".to_string()],
            expected_tools: Vec::new(),
            predicted_tools: Vec::new(),
            mode: EvalMode::Json,
        })
        .collect();

    let suite = EvalSuite::new(EvalSuiteConfig::default());
    let mut group = c.benchmark_group("eval_batch");
    group.throughput(Throughput::Elements(cases.len() as u64));
    group.bench_function("evaluate_500_json_cases", |b| {
        b.iter(|| suite.run(black_box(&cases)))
    });
    group.finish();
}

criterion_group!(benches, bench_guardrail_redaction, bench_batch_eval);
criterion_main!(benches);
