use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use aegis_eval::eval::{evaluate_json, EvalCase, EvalSuite, EvalSuiteConfig, JsonEvalOptions};
use aegis_eval::guardrails::{
    Detector, DetectorConfig, GuardrailEngine, GuardrailPolicy, RedactionMode, Severity,
    StreamingRedactor,
};
use clap::{value_parser, Arg, ArgAction, ArgMatches, Command};

fn build_cli() -> Command {
    Command::new("aegis-eval")
        .version(env!("CARGO_PKG_VERSION"))
        .about("Low-latency LLM & agent guardrails and deterministic evaluation engine")
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(
            Command::new("scan")
                .about("Scan text or a file for PII, secrets, and prompt injection")
                .arg(
                    Arg::new("text")
                        .long("text")
                        .help("Raw text to scan (defaults to stdin)"),
                )
                .arg(
                    Arg::new("file")
                        .long("file")
                        .short('f')
                        .value_parser(value_parser!(PathBuf))
                        .help("File path to read input from"),
                )
                .arg(
                    Arg::new("mode")
                        .long("mode")
                        .value_parser(["placeholder", "masked", "tokenized"])
                        .default_value("placeholder")
                        .help("Redaction output mode"),
                )
                .arg(
                    Arg::new("block_threshold")
                        .long("block-threshold")
                        .value_parser(value_parser!(f64))
                        .default_value("0.55")
                        .help("Prompt-injection block threshold (0.0..=1.0)"),
                )
                .arg(
                    Arg::new("block_high_secrets")
                        .long("block-high-secrets")
                        .action(ArgAction::SetTrue)
                        .help("Also block when PII/secret severity is high or critical"),
                )
                .arg(
                    Arg::new("json")
                        .long("json")
                        .action(ArgAction::SetTrue)
                        .help("Print full structured JSON report"),
                )
                .arg(
                    Arg::new("fail_on_block")
                        .long("fail-on-block")
                        .action(ArgAction::SetTrue)
                        .help("Exit with code 2 when guardrail policy blocks input"),
                ),
        )
        .subcommand(
            Command::new("stream-redact")
                .about("Stream-redact stdin lines incrementally without full buffering")
                .arg(
                    Arg::new("mode")
                        .long("mode")
                        .value_parser(["placeholder", "masked"])
                        .default_value("placeholder")
                        .help("Redaction output mode"),
                )
                .arg(
                    Arg::new("holdback_bytes")
                        .long("holdback-bytes")
                        .value_parser(value_parser!(usize))
                        .default_value("128")
                        .help("Trailing byte lookahead window before flushing safe prefix"),
                ),
        )
        .subcommand(
            Command::new("eval")
                .about("Run a parallel batch evaluation suite from a JSON array or JSONL file")
                .arg(
                    Arg::new("input")
                        .long("input")
                        .short('i')
                        .required(true)
                        .value_parser(value_parser!(PathBuf))
                        .help("Path to JSON array or JSONL file of EvalCase entries"),
                )
                .arg(
                    Arg::new("threshold")
                        .long("threshold")
                        .value_parser(value_parser!(f64))
                        .default_value("0.70")
                        .help("Minimum per-case score to pass (0.0..=1.0)"),
                )
                .arg(
                    Arg::new("enforce_guardrails")
                        .long("enforce-guardrails")
                        .action(ArgAction::SetTrue)
                        .help("Fail cases triggering prompt injection or guardrail blocks"),
                )
                .arg(
                    Arg::new("json")
                        .long("json")
                        .action(ArgAction::SetTrue)
                        .help("Print full JSON report instead of summary"),
                )
                .arg(
                    Arg::new("fail_under")
                        .long("fail-under")
                        .value_parser(value_parser!(f64))
                        .help("Exit with code 2 if pass_rate is below this value"),
                ),
        )
        .subcommand(
            Command::new("json-diff")
                .about("Structurally compare two JSON payloads (supports fenced markdown)")
                .arg(
                    Arg::new("expected")
                        .long("expected")
                        .required(true)
                        .help("Expected JSON string or @path/to/file.json"),
                )
                .arg(
                    Arg::new("actual")
                        .long("actual")
                        .required(true)
                        .help("Actual JSON string or @path/to/file.json"),
                )
                .arg(
                    Arg::new("allow_extra")
                        .long("allow-extra")
                        .action(ArgAction::SetTrue)
                        .help("Allow keys in actual not present in expected"),
                )
                .arg(
                    Arg::new("ignore_array_order")
                        .long("ignore-array-order")
                        .action(ArgAction::SetTrue)
                        .help("Compare arrays without regard to element order"),
                ),
        )
}

fn main() -> ExitCode {
    let matches = build_cli().get_matches();
    match run(&matches) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(1)
        }
    }
}

fn run(matches: &ArgMatches) -> Result<ExitCode, String> {
    match matches.subcommand() {
        Some(("scan", sub)) => cmd_scan(sub),
        Some(("stream-redact", sub)) => cmd_stream_redact(sub),
        Some(("eval", sub)) => cmd_eval(sub),
        Some(("json-diff", sub)) => cmd_json_diff(sub),
        _ => Err("unknown subcommand".to_string()),
    }
}

fn parse_mode(s: &str) -> RedactionMode {
    match s {
        "masked" => RedactionMode::Masked,
        "tokenized" => RedactionMode::Tokenized,
        _ => RedactionMode::Placeholder,
    }
}

fn cmd_scan(sub: &ArgMatches) -> Result<ExitCode, String> {
    let text = sub.get_one::<String>("text").cloned();
    let file = sub.get_one::<PathBuf>("file").cloned();
    let mode_str = sub
        .get_one::<String>("mode")
        .map(String::as_str)
        .unwrap_or("placeholder");
    let block_threshold = *sub.get_one::<f64>("block_threshold").unwrap_or(&0.55);
    let block_high_secrets = sub.get_flag("block_high_secrets");
    let json = sub.get_flag("json");
    let fail_on_block = sub.get_flag("fail_on_block");

    let input = read_text_input(text, file)?;
    let mut policy = GuardrailPolicy {
        redaction_mode: parse_mode(mode_str),
        block_on_severity: if block_high_secrets {
            Some(Severity::High)
        } else {
            None
        },
        ..Default::default()
    };
    policy.injection.block_threshold = block_threshold;

    let engine = GuardrailEngine::new(policy);
    let report = engine.check(&input);

    if json {
        let formatted = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
        println!("{formatted}");
    } else {
        println!("{}", report.sanitized_text);
    }

    if fail_on_block && report.blocked {
        return Ok(ExitCode::from(2));
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_stream_redact(sub: &ArgMatches) -> Result<ExitCode, String> {
    let mode_str = sub
        .get_one::<String>("mode")
        .map(String::as_str)
        .unwrap_or("placeholder");
    let holdback_bytes = *sub.get_one::<usize>("holdback_bytes").unwrap_or(&128);

    let mut stream = StreamingRedactor::new(
        Detector::new(DetectorConfig::default()),
        parse_mode(mode_str),
    )
    .with_holdback(holdback_bytes);

    let stdin = io::stdin();
    let mut stdout = io::stdout();
    for line in stdin.lock().lines() {
        let mut line = line.map_err(|e| e.to_string())?;
        line.push('\n');
        let out = stream.push(&line);
        if !out.is_empty() {
            stdout
                .write_all(out.as_bytes())
                .map_err(|e| e.to_string())?;
            stdout.flush().map_err(|e| e.to_string())?;
        }
    }
    let tail = stream.finish();
    if !tail.is_empty() {
        stdout
            .write_all(tail.as_bytes())
            .map_err(|e| e.to_string())?;
        stdout.flush().map_err(|e| e.to_string())?;
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_eval(sub: &ArgMatches) -> Result<ExitCode, String> {
    let input = sub
        .get_one::<PathBuf>("input")
        .ok_or_else(|| "missing --input".to_string())?;
    let threshold = *sub.get_one::<f64>("threshold").unwrap_or(&0.70);
    let enforce_guardrails = sub.get_flag("enforce_guardrails");
    let json = sub.get_flag("json");
    let fail_under = sub.get_one::<f64>("fail_under").copied();

    let raw = fs::read_to_string(input)
        .map_err(|e| format!("failed to read {}: {e}", input.display()))?;
    let cases = parse_eval_cases(&raw)?;

    let config = EvalSuiteConfig {
        pass_threshold: threshold,
        enforce_guardrails,
        ..Default::default()
    };

    let suite = EvalSuite::new(config);
    let report = suite.run(&cases);

    if json {
        let formatted = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
        println!("{formatted}");
    } else {
        println!(
            "Evaluated {} case(s) in {:.2}ms | Passed: {}/{} ({:.1}%) | Mean: {:.3} | p50: {:.3} | p95: {:.3}",
            report.total,
            report.elapsed_ms,
            report.passed,
            report.total,
            report.pass_rate * 100.0,
            report.mean_score,
            report.p50_score,
            report.p95_score
        );
        for res in report.results.iter().filter(|r| !r.passed) {
            println!(
                "  FAIL [{}] score={:.3} reasons={}",
                res.id,
                res.score,
                res.failure_reasons.join("; ")
            );
        }
    }

    if let Some(min_rate) = fail_under {
        if report.pass_rate < min_rate {
            return Ok(ExitCode::from(2));
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_json_diff(sub: &ArgMatches) -> Result<ExitCode, String> {
    let expected = sub
        .get_one::<String>("expected")
        .ok_or_else(|| "missing --expected".to_string())?;
    let actual = sub
        .get_one::<String>("actual")
        .ok_or_else(|| "missing --actual".to_string())?;
    let allow_extra = sub.get_flag("allow_extra");
    let ignore_array_order = sub.get_flag("ignore_array_order");

    let exp_str = load_arg_or_file(expected)?;
    let act_str = load_arg_or_file(actual)?;
    let opts = JsonEvalOptions {
        extract_fenced: true,
        allow_extra_keys: allow_extra,
        ignore_array_order,
        ..Default::default()
    };
    let res = evaluate_json(&act_str, Some(&exp_str), &opts);
    let formatted = serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?;
    println!("{formatted}");
    if res.passed {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(2))
    }
}

fn read_text_input(text: Option<String>, file: Option<PathBuf>) -> Result<String, String> {
    if let Some(t) = text {
        return Ok(t);
    }
    if let Some(path) = file {
        return fs::read_to_string(&path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()));
    }
    let mut buf = String::new();
    io::stdin()
        .read_to_string(&mut buf)
        .map_err(|e| format!("failed to read stdin: {e}"))?;
    Ok(buf)
}

fn load_arg_or_file(arg: &str) -> Result<String, String> {
    if let Some(path) = arg.strip_prefix('@') {
        fs::read_to_string(path).map_err(|e| format!("failed to read {path}: {e}"))
    } else {
        Ok(arg.to_string())
    }
}

fn parse_eval_cases(raw: &str) -> Result<Vec<EvalCase>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if trimmed.starts_with('[') {
        serde_json::from_str(trimmed).map_err(|e| format!("invalid JSON array of EvalCase: {e}"))
    } else {
        trimmed
            .lines()
            .filter(|l| !l.trim().is_empty())
            .enumerate()
            .map(|(idx, line)| {
                serde_json::from_str(line)
                    .map_err(|e| format!("invalid JSONL on line {}: {e}", idx + 1))
            })
            .collect()
    }
}
