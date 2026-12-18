use std::time::Instant;

use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::eval::grounding::context_grounding;
use crate::eval::json_diff::{evaluate_json, JsonEvalOptions};
use crate::eval::text::{exact_match, levenshtein_similarity, normalized_match, rouge_l, token_f1};
use crate::eval::tool_call::{evaluate_tool_calls, ToolCall, ToolEvalOptions};
use crate::guardrails::{GuardrailEngine, GuardrailPolicy};

/// Primary scoring strategy for a single [`EvalCase`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvalMode {
    Exact,
    Normalized,
    #[default]
    TextMetrics,
    Json,
    ToolCalls,
    Grounding,
    Composite,
}

/// One evaluation test case inside a batch [`EvalSuite`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvalCase {
    pub id: String,
    #[serde(default)]
    pub predicted: String,
    #[serde(default)]
    pub expected: Option<String>,
    #[serde(default)]
    pub contexts: Vec<String>,
    #[serde(default)]
    pub required_json_paths: Vec<String>,
    #[serde(default)]
    pub expected_tools: Vec<ToolCall>,
    #[serde(default)]
    pub predicted_tools: Vec<ToolCall>,
    #[serde(default)]
    pub mode: EvalMode,
}

/// Configuration for [`EvalSuite`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvalSuiteConfig {
    /// Minimum score (`0.0..=1.0`) required for a case to pass.
    pub pass_threshold: f64,
    pub json_options: JsonEvalOptions,
    pub tool_options: ToolEvalOptions,
    /// Minimum sentence-level context token coverage for grounding checks.
    pub grounding_threshold: f64,
    /// When `true`, fail cases that trigger prompt injection or guardrail severity blocks.
    pub enforce_guardrails: bool,
    pub guardrail_policy: GuardrailPolicy,
}

impl Default for EvalSuiteConfig {
    fn default() -> Self {
        Self {
            pass_threshold: 0.70,
            json_options: JsonEvalOptions::default(),
            tool_options: ToolEvalOptions::default(),
            grounding_threshold: 0.50,
            enforce_guardrails: false,
            guardrail_policy: GuardrailPolicy::default(),
        }
    }
}

/// Per-case evaluation output with score breakdown and failure reasons.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CaseResult {
    pub id: String,
    pub mode: EvalMode,
    pub score: f64,
    pub passed: bool,
    pub exact_match: Option<bool>,
    pub normalized_match: Option<bool>,
    pub token_f1: Option<f64>,
    pub rouge_l_f1: Option<f64>,
    pub levenshtein_sim: Option<f64>,
    pub json_score: Option<f64>,
    pub tool_f1: Option<f64>,
    pub grounding_ratio: Option<f64>,
    pub guardrail_blocked: Option<bool>,
    pub failure_reasons: Vec<String>,
}

/// Aggregate summary returned by [`EvalSuite::run`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvalReport {
    pub total: usize,
    pub passed: usize,
    pub failed: usize,
    pub pass_rate: f64,
    pub mean_score: f64,
    pub min_score: f64,
    pub max_score: f64,
    pub p50_score: f64,
    pub p95_score: f64,
    pub elapsed_ms: f64,
    pub results: Vec<CaseResult>,
}

/// Parallel batch evaluation runner powered by Rayon.
#[derive(Debug, Clone)]
pub struct EvalSuite {
    config: EvalSuiteConfig,
    guardrails: GuardrailEngine,
}

impl Default for EvalSuite {
    fn default() -> Self {
        Self::new(EvalSuiteConfig::default())
    }
}

impl EvalSuite {
    /// Creates a new suite with the given configuration.
    pub fn new(config: EvalSuiteConfig) -> Self {
        let guardrails = GuardrailEngine::new(config.guardrail_policy.clone());
        Self { config, guardrails }
    }

    /// Evaluates all `cases` in parallel and returns aggregate percentile and pass-rate metrics.
    pub fn run(&self, cases: &[EvalCase]) -> EvalReport {
        let start = Instant::now();
        let results: Vec<CaseResult> = cases
            .par_iter()
            .map(|case| self.evaluate_case(case))
            .collect();
        let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;

        let total = results.len();
        if total == 0 {
            return EvalReport {
                total: 0,
                passed: 0,
                failed: 0,
                pass_rate: 1.0,
                mean_score: 0.0,
                min_score: 0.0,
                max_score: 0.0,
                p50_score: 0.0,
                p95_score: 0.0,
                elapsed_ms,
                results,
            };
        }

        let passed = results.iter().filter(|r| r.passed).count();
        let failed = total - passed;

        let mut scores: Vec<f64> = results.iter().map(|r| r.score).collect();
        scores.sort_by(|a, b| a.total_cmp(b));

        let sum: f64 = scores.iter().sum();
        let mean_score = sum / total as f64;
        let min_score = scores[0];
        let max_score = scores[total - 1];
        let p50_score = percentile_sorted(&scores, 0.50);
        let p95_score = percentile_sorted(&scores, 0.95);

        EvalReport {
            total,
            passed,
            failed,
            pass_rate: passed as f64 / total as f64,
            mean_score,
            min_score,
            max_score,
            p50_score,
            p95_score,
            elapsed_ms,
            results,
        }
    }

    fn evaluate_case(&self, case: &EvalCase) -> CaseResult {
        let mut res = CaseResult {
            id: case.id.clone(),
            mode: case.mode,
            score: 0.0,
            passed: false,
            exact_match: None,
            normalized_match: None,
            token_f1: None,
            rouge_l_f1: None,
            levenshtein_sim: None,
            json_score: None,
            tool_f1: None,
            grounding_ratio: None,
            guardrail_blocked: None,
            failure_reasons: Vec::new(),
        };

        let mut sub_scores = Vec::new();
        let exp_str = case.expected.as_deref();

        if matches!(
            case.mode,
            EvalMode::Exact | EvalMode::Normalized | EvalMode::TextMetrics | EvalMode::Composite
        ) {
            if let Some(target) = exp_str {
                let em = exact_match(&case.predicted, target, true, true);
                let nm = normalized_match(&case.predicted, target);
                let tf1 = token_f1(&case.predicted, target).f1;
                let rl = rouge_l(&case.predicted, target).f1;
                let lev = levenshtein_similarity(&case.predicted, target);

                res.exact_match = Some(em);
                res.normalized_match = Some(nm);
                res.token_f1 = Some(tf1);
                res.rouge_l_f1 = Some(rl);
                res.levenshtein_sim = Some(lev);

                match case.mode {
                    EvalMode::Exact => sub_scores.push(if em { 1.0 } else { 0.0 }),
                    EvalMode::Normalized => sub_scores.push(if nm { 1.0 } else { 0.0 }),
                    EvalMode::TextMetrics | EvalMode::Composite => {
                        sub_scores.push(0.45 * tf1 + 0.35 * rl + 0.20 * lev);
                    }
                    _ => {}
                }
            } else if case.mode != EvalMode::Composite {
                res.failure_reasons
                    .push("missing 'expected' string for text evaluation".to_string());
            }
        }

        if matches!(case.mode, EvalMode::Json | EvalMode::Composite)
            && (case.mode == EvalMode::Json || !case.required_json_paths.is_empty())
        {
            let mut opts = self.config.json_options.clone();
            if !case.required_json_paths.is_empty() {
                opts.required_paths = case.required_json_paths.clone();
            }
            let json_res = evaluate_json(&case.predicted, exp_str, &opts);
            res.json_score = Some(json_res.similarity_score);
            sub_scores.push(json_res.similarity_score);
            if let Some(err) = json_res.parse_error {
                res.failure_reasons.push(format!("json error: {err}"));
            } else if !json_res.diffs.is_empty() {
                res.failure_reasons
                    .push(format!("{} json structural diff(s)", json_res.diffs.len()));
            }
        }

        if matches!(case.mode, EvalMode::ToolCalls | EvalMode::Composite)
            && (case.mode == EvalMode::ToolCalls
                || !case.expected_tools.is_empty()
                || !case.predicted_tools.is_empty())
        {
            let tool_res = evaluate_tool_calls(
                &case.predicted_tools,
                &case.expected_tools,
                &self.config.tool_options,
            );
            res.tool_f1 = Some(tool_res.f1);
            sub_scores.push(tool_res.f1);
            if !tool_res.passed {
                res.failure_reasons.push(format!(
                    "tool mismatch (missing={}, extra={}, arg_diffs={})",
                    tool_res.missing_calls.len(),
                    tool_res.extra_calls.len(),
                    tool_res.argument_mismatches.len()
                ));
            }
        }

        if matches!(case.mode, EvalMode::Grounding | EvalMode::Composite)
            && (case.mode == EvalMode::Grounding || !case.contexts.is_empty())
        {
            let ctx_refs: Vec<&str> = case.contexts.iter().map(String::as_str).collect();
            let g = context_grounding(&case.predicted, &ctx_refs, self.config.grounding_threshold);
            res.grounding_ratio = Some(g.supported_ratio);
            sub_scores.push(g.supported_ratio);
            if !g.unsupported_sentences.is_empty() {
                res.failure_reasons.push(format!(
                    "{} unsupported sentence(s)",
                    g.unsupported_sentences.len()
                ));
            }
        }

        let mut score = if sub_scores.is_empty() {
            0.0
        } else {
            sub_scores.iter().sum::<f64>() / sub_scores.len() as f64
        };

        if self.config.enforce_guardrails {
            let g_report = self.guardrails.check(&case.predicted);
            res.guardrail_blocked = Some(g_report.blocked);
            if g_report.blocked {
                score = 0.0;
                res.failure_reasons.extend(g_report.block_reasons);
            }
        }

        res.score = score.clamp(0.0, 1.0);
        res.passed = res.score >= self.config.pass_threshold && res.guardrail_blocked != Some(true);
        if !res.passed && res.failure_reasons.is_empty() {
            res.failure_reasons.push(format!(
                "score {:.3} below pass_threshold {:.3}",
                res.score, self.config.pass_threshold
            ));
        }
        res
    }
}

fn percentile_sorted(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    if sorted.len() == 1 {
        return sorted[0];
    }
    let rank = p.clamp(0.0, 1.0) * (sorted.len() - 1) as f64;
    let lo = rank.floor() as usize;
    let hi = rank.ceil() as usize;
    let frac = rank - lo as f64;
    sorted[lo] + (sorted[hi] - sorted[lo]) * frac
}
