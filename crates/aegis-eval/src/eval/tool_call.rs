use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::eval::json_diff::{compare_values, DiffStats, JsonDiffEntry, JsonEvalOptions};

/// Representation of a single agent tool/function call.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolCall {
    pub name: String,
    #[serde(default = "default_args")]
    pub arguments: Value,
}

fn default_args() -> Value {
    Value::Object(serde_json::Map::new())
}

impl ToolCall {
    /// Creates a new tool call specification.
    pub fn new(name: impl Into<String>, arguments: Value) -> Self {
        Self {
            name: name.into(),
            arguments,
        }
    }
}

/// Options controlling agent tool-call sequence and argument grading.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolEvalOptions {
    /// Require tool calls to appear in the exact order of `expected`.
    pub strict_order: bool,
    /// Allow predicted tool calls that do not correspond to any expected call.
    pub allow_extra_calls: bool,
    /// When `true`, extra arguments in predicted tool calls are ignored (subset check).
    pub subset_arguments: bool,
    /// Tolerance for numeric argument comparisons.
    pub float_tolerance: f64,
}

impl Default for ToolEvalOptions {
    fn default() -> Self {
        Self {
            strict_order: false,
            allow_extra_calls: false,
            subset_arguments: true,
            float_tolerance: 1e-6,
        }
    }
}

/// Diagnostic detailing an argument mismatch on a matched tool name.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolArgMismatch {
    pub tool_name: String,
    pub expected_index: usize,
    pub predicted_index: usize,
    pub diffs: Vec<JsonDiffEntry>,
}

/// Grading report for predicted vs expected agent tool calls.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolEvalResult {
    pub passed: bool,
    pub precision: f64,
    pub recall: f64,
    pub f1: f64,
    pub matched_calls: usize,
    pub expected_calls: usize,
    pub predicted_calls: usize,
    pub missing_calls: Vec<String>,
    pub extra_calls: Vec<String>,
    pub argument_mismatches: Vec<ToolArgMismatch>,
}

/// Grades predicted agent tool invocations against expected tool calls.
pub fn evaluate_tool_calls(
    predicted: &[ToolCall],
    expected: &[ToolCall],
    options: &ToolEvalOptions,
) -> ToolEvalResult {
    if expected.is_empty() && predicted.is_empty() {
        return ToolEvalResult {
            passed: true,
            precision: 1.0,
            recall: 1.0,
            f1: 1.0,
            matched_calls: 0,
            expected_calls: 0,
            predicted_calls: 0,
            missing_calls: Vec::new(),
            extra_calls: Vec::new(),
            argument_mismatches: Vec::new(),
        };
    }

    let json_opts = JsonEvalOptions {
        extract_fenced: false,
        allow_extra_keys: options.subset_arguments,
        ignore_array_order: false,
        float_tolerance: options.float_tolerance,
        required_paths: Vec::new(),
    };

    if options.strict_order {
        return grade_ordered(predicted, expected, options, &json_opts);
    }
    grade_unordered(predicted, expected, options, &json_opts)
}

fn grade_ordered(
    predicted: &[ToolCall],
    expected: &[ToolCall],
    options: &ToolEvalOptions,
    json_opts: &JsonEvalOptions,
) -> ToolEvalResult {
    let mut matched = 0usize;
    let mut missing_calls = Vec::new();
    let mut extra_calls = Vec::new();
    let mut argument_mismatches = Vec::new();

    let min_len = predicted.len().min(expected.len());
    for i in 0..min_len {
        let exp = &expected[i];
        let pred = &predicted[i];
        if exp.name != pred.name {
            missing_calls.push(exp.name.clone());
            extra_calls.push(pred.name.clone());
            continue;
        }
        let diffs = diff_args(&exp.arguments, &pred.arguments, json_opts);
        if diffs.is_empty() {
            matched += 1;
        } else {
            argument_mismatches.push(ToolArgMismatch {
                tool_name: exp.name.clone(),
                expected_index: i,
                predicted_index: i,
                diffs,
            });
        }
    }

    for exp in expected.iter().skip(min_len) {
        missing_calls.push(exp.name.clone());
    }
    for pred in predicted.iter().skip(min_len) {
        extra_calls.push(pred.name.clone());
    }

    finalize_result(
        matched,
        expected.len(),
        predicted.len(),
        missing_calls,
        extra_calls,
        argument_mismatches,
        options.allow_extra_calls,
    )
}

fn grade_unordered(
    predicted: &[ToolCall],
    expected: &[ToolCall],
    options: &ToolEvalOptions,
    json_opts: &JsonEvalOptions,
) -> ToolEvalResult {
    let mut pred_used = vec![false; predicted.len()];
    let mut exp_matched = vec![false; expected.len()];
    let mut matched = 0usize;
    let mut argument_mismatches = Vec::new();

    // Pass 1: exact (name + arguments) matches.
    for (ei, exp) in expected.iter().enumerate() {
        for (pi, pred) in predicted.iter().enumerate() {
            if pred_used[pi] || exp.name != pred.name {
                continue;
            }
            if diff_args(&exp.arguments, &pred.arguments, json_opts).is_empty() {
                pred_used[pi] = true;
                exp_matched[ei] = true;
                matched += 1;
                break;
            }
        }
    }

    // Pass 2: pair remaining same-name calls to surface crisp argument diagnostics.
    let mut missing_calls = Vec::new();
    for (ei, exp) in expected.iter().enumerate() {
        if exp_matched[ei] {
            continue;
        }
        let mut paired = None;
        for (pi, pred) in predicted.iter().enumerate() {
            if !pred_used[pi] && pred.name == exp.name {
                paired = Some((pi, diff_args(&exp.arguments, &pred.arguments, json_opts)));
                break;
            }
        }
        if let Some((pi, diffs)) = paired {
            pred_used[pi] = true;
            exp_matched[ei] = true;
            argument_mismatches.push(ToolArgMismatch {
                tool_name: exp.name.clone(),
                expected_index: ei,
                predicted_index: pi,
                diffs,
            });
        } else {
            missing_calls.push(exp.name.clone());
        }
    }

    let extra_calls: Vec<String> = predicted
        .iter()
        .enumerate()
        .filter(|(pi, _)| !pred_used[*pi])
        .map(|(_, p)| p.name.clone())
        .collect();

    finalize_result(
        matched,
        expected.len(),
        predicted.len(),
        missing_calls,
        extra_calls,
        argument_mismatches,
        options.allow_extra_calls,
    )
}

fn diff_args(expected: &Value, actual: &Value, json_opts: &JsonEvalOptions) -> Vec<JsonDiffEntry> {
    let mut diffs = Vec::new();
    let mut stats = DiffStats::default();
    compare_values("$args", expected, actual, json_opts, &mut diffs, &mut stats);
    diffs
}

fn finalize_result(
    matched_calls: usize,
    expected_calls: usize,
    predicted_calls: usize,
    missing_calls: Vec<String>,
    extra_calls: Vec<String>,
    argument_mismatches: Vec<ToolArgMismatch>,
    allow_extra_calls: bool,
) -> ToolEvalResult {
    let precision = if predicted_calls == 0 {
        if expected_calls == 0 {
            1.0
        } else {
            0.0
        }
    } else {
        matched_calls as f64 / predicted_calls as f64
    };

    let recall = if expected_calls == 0 {
        1.0
    } else {
        matched_calls as f64 / expected_calls as f64
    };

    let f1 = if precision + recall == 0.0 {
        0.0
    } else {
        2.0 * precision * recall / (precision + recall)
    };

    let passed = missing_calls.is_empty()
        && argument_mismatches.is_empty()
        && (allow_extra_calls || extra_calls.is_empty());

    ToolEvalResult {
        passed,
        precision,
        recall,
        f1,
        matched_calls,
        expected_calls,
        predicted_calls,
        missing_calls,
        extra_calls,
        argument_mismatches,
    }
}
