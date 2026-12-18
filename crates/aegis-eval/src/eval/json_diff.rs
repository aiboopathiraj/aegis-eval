use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Options controlling structural JSON evaluation and comparison.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonEvalOptions {
    /// Extract JSON embedded inside markdown code fences or surrounding prose.
    pub extract_fenced: bool,
    /// Allow keys in the predicted JSON object that are absent from `expected`.
    pub allow_extra_keys: bool,
    /// Compare JSON arrays as order-independent multisets when `true`.
    pub ignore_array_order: bool,
    /// Numeric equality tolerance for floating-point values.
    pub float_tolerance: f64,
    /// Dot/bracket JSON paths required to exist (e.g. `"user.email"`, `"items[0].id"`).
    pub required_paths: Vec<String>,
}

impl Default for JsonEvalOptions {
    fn default() -> Self {
        Self {
            extract_fenced: true,
            allow_extra_keys: false,
            ignore_array_order: false,
            float_tolerance: 1e-6,
            required_paths: Vec::new(),
        }
    }
}

/// Kind of structural difference detected between predicted and expected JSON.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JsonDiffKind {
    MissingKey,
    UnexpectedKey,
    TypeMismatch,
    ValueMismatch,
    LengthMismatch,
    MissingRequiredPath,
}

/// Concrete path-level mismatch reported by [`evaluate_json`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonDiffEntry {
    pub path: String,
    pub kind: JsonDiffKind,
    pub expected: Option<String>,
    pub actual: Option<String>,
}

/// Outcome of JSON syntax, required-path, and structural comparison evaluation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonEvalResult {
    pub valid_json: bool,
    pub passed: bool,
    pub similarity_score: f64,
    pub diffs: Vec<JsonDiffEntry>,
    pub parse_error: Option<String>,
}

/// Extracts JSON payload from markdown code fences (````json ... ````) or surrounding prose.
pub fn extract_json_payload(raw: &str) -> &str {
    let trimmed = raw.trim();
    if (trimmed.starts_with('{') || trimmed.starts_with('['))
        && serde_json::from_str::<Value>(trimmed).is_ok()
    {
        return trimmed;
    }

    // Check ```json ... ``` or ``` ... ``` fences first.
    if let Some(fence_start) = trimmed.find("```") {
        let after_ticks = &trimmed[fence_start + 3..];
        let body_start = after_ticks.find('\n').map_or(0, |idx| idx + 1);
        let body = &after_ticks[body_start..];
        if let Some(fence_end) = body.find("```") {
            let candidate = body[..fence_end].trim();
            if !candidate.is_empty() {
                return candidate;
            }
        }
    }

    // Fallback: locate outermost {...} or [...] slice.
    let obj_bounds = trimmed.find('{').zip(trimmed.rfind('}'));
    let arr_bounds = trimmed.find('[').zip(trimmed.rfind(']'));
    let span = match (obj_bounds, arr_bounds) {
        (Some((os, oe)), Some((as_, ae))) => {
            if os <= as_ && oe > os {
                Some((os, oe))
            } else if ae > as_ {
                Some((as_, ae))
            } else {
                None
            }
        }
        (Some((os, oe)), None) if oe > os => Some((os, oe)),
        (None, Some((as_, ae))) if ae > as_ => Some((as_, ae)),
        _ => None,
    };

    if let Some((start, end)) = span {
        return trimmed[start..=end].trim();
    }
    trimmed
}

/// Validates JSON syntax, required paths, and optional structural equality against `expected_raw`.
pub fn evaluate_json(
    predicted_raw: &str,
    expected_raw: Option<&str>,
    options: &JsonEvalOptions,
) -> JsonEvalResult {
    let pred_slice = if options.extract_fenced {
        extract_json_payload(predicted_raw)
    } else {
        predicted_raw.trim()
    };

    let pred_val = match serde_json::from_str::<Value>(pred_slice) {
        Ok(v) => v,
        Err(err) => {
            return JsonEvalResult {
                valid_json: false,
                passed: false,
                similarity_score: 0.0,
                diffs: Vec::new(),
                parse_error: Some(err.to_string()),
            };
        }
    };

    let mut diffs = Vec::new();
    let mut required_hits = 0usize;
    for path in &options.required_paths {
        if lookup_path(&pred_val, path).is_some() {
            required_hits += 1;
        } else {
            diffs.push(JsonDiffEntry {
                path: format!("$.{path}"),
                kind: JsonDiffKind::MissingRequiredPath,
                expected: Some("present".to_string()),
                actual: None,
            });
        }
    }

    if let Some(exp_raw) = expected_raw {
        let exp_slice = if options.extract_fenced {
            extract_json_payload(exp_raw)
        } else {
            exp_raw.trim()
        };
        let exp_val = match serde_json::from_str::<Value>(exp_slice) {
            Ok(v) => v,
            Err(err) => {
                return JsonEvalResult {
                    valid_json: true,
                    passed: false,
                    similarity_score: 0.0,
                    diffs,
                    parse_error: Some(format!("expected JSON invalid: {err}")),
                };
            }
        };

        let mut stats = DiffStats::default();
        compare_values("$", &exp_val, &pred_val, options, &mut diffs, &mut stats);

        let structural_score = if stats.total_units == 0 {
            1.0
        } else {
            stats.matched_units as f64 / stats.total_units as f64
        };
        let req_penalty = if options.required_paths.is_empty() {
            1.0
        } else {
            required_hits as f64 / options.required_paths.len() as f64
        };
        let similarity_score = (structural_score * req_penalty).clamp(0.0, 1.0);

        return JsonEvalResult {
            valid_json: true,
            passed: diffs.is_empty(),
            similarity_score,
            diffs,
            parse_error: None,
        };
    }

    let similarity_score = if options.required_paths.is_empty() {
        1.0
    } else {
        required_hits as f64 / options.required_paths.len() as f64
    };

    JsonEvalResult {
        valid_json: true,
        passed: diffs.is_empty(),
        similarity_score,
        diffs,
        parse_error: None,
    }
}

/// Checks if a dot/bracket path like `user.profile.email` or `items[0].id` resolves to a value.
pub fn lookup_path<'a>(mut value: &'a Value, path: &str) -> Option<&'a Value> {
    if path.is_empty() {
        return Some(value);
    }
    for segment in path.split('.') {
        if let Some(bracket_idx) = segment.find('[') {
            let key = &segment[..bracket_idx];
            if !key.is_empty() {
                value = value.get(key)?;
            }
            let mut rest = &segment[bracket_idx..];
            while rest.starts_with('[') {
                let close = rest.find(']')?;
                let index: usize = rest[1..close].parse().ok()?;
                value = value.get(index)?;
                rest = &rest[close + 1..];
            }
            if !rest.is_empty() {
                return None;
            }
        } else {
            value = value.get(segment)?;
        }
    }
    Some(value)
}

#[derive(Default)]
pub(crate) struct DiffStats {
    pub total_units: usize,
    pub matched_units: usize,
}

pub(crate) fn compare_values(
    path: &str,
    expected: &Value,
    actual: &Value,
    options: &JsonEvalOptions,
    diffs: &mut Vec<JsonDiffEntry>,
    stats: &mut DiffStats,
) {
    match (expected, actual) {
        (Value::Object(exp_map), Value::Object(act_map)) => {
            if exp_map.is_empty() && act_map.is_empty() {
                stats.total_units += 1;
                stats.matched_units += 1;
                return;
            }
            for (k, exp_child) in exp_map {
                let child_path = format!("{path}.{k}");
                match act_map.get(k) {
                    Some(act_child) => {
                        compare_values(&child_path, exp_child, act_child, options, diffs, stats);
                    }
                    None => {
                        stats.total_units += count_leaves(exp_child);
                        diffs.push(JsonDiffEntry {
                            path: child_path,
                            kind: JsonDiffKind::MissingKey,
                            expected: Some(exp_child.to_string()),
                            actual: None,
                        });
                    }
                }
            }
            if !options.allow_extra_keys {
                for (k, act_child) in act_map {
                    if !exp_map.contains_key(k) {
                        stats.total_units += 1;
                        diffs.push(JsonDiffEntry {
                            path: format!("{path}.{k}"),
                            kind: JsonDiffKind::UnexpectedKey,
                            expected: None,
                            actual: Some(act_child.to_string()),
                        });
                    }
                }
            }
        }
        (Value::Array(exp_arr), Value::Array(act_arr)) => {
            if exp_arr.is_empty() && act_arr.is_empty() {
                stats.total_units += 1;
                stats.matched_units += 1;
                return;
            }
            if options.ignore_array_order {
                compare_unordered_arrays(path, exp_arr, act_arr, options, diffs, stats);
                return;
            }
            if exp_arr.len() != act_arr.len() {
                diffs.push(JsonDiffEntry {
                    path: path.to_string(),
                    kind: JsonDiffKind::LengthMismatch,
                    expected: Some(exp_arr.len().to_string()),
                    actual: Some(act_arr.len().to_string()),
                });
            }
            let min_len = exp_arr.len().min(act_arr.len());
            for i in 0..min_len {
                let elem_path = format!("{path}[{i}]");
                compare_values(&elem_path, &exp_arr[i], &act_arr[i], options, diffs, stats);
            }
            for item in exp_arr.iter().skip(min_len) {
                stats.total_units += count_leaves(item);
            }
            if act_arr.len() > exp_arr.len() {
                stats.total_units += act_arr.len() - exp_arr.len();
            }
        }
        (Value::Number(e), Value::Number(a)) => {
            stats.total_units += 1;
            if numbers_equal(e, a, options.float_tolerance) {
                stats.matched_units += 1;
            } else {
                diffs.push(JsonDiffEntry {
                    path: path.to_string(),
                    kind: JsonDiffKind::ValueMismatch,
                    expected: Some(e.to_string()),
                    actual: Some(a.to_string()),
                });
            }
        }
        _ if same_json_variant(expected, actual) => {
            stats.total_units += 1;
            if expected == actual {
                stats.matched_units += 1;
            } else {
                diffs.push(JsonDiffEntry {
                    path: path.to_string(),
                    kind: JsonDiffKind::ValueMismatch,
                    expected: Some(expected.to_string()),
                    actual: Some(actual.to_string()),
                });
            }
        }
        _ => {
            stats.total_units += count_leaves(expected);
            diffs.push(JsonDiffEntry {
                path: path.to_string(),
                kind: JsonDiffKind::TypeMismatch,
                expected: Some(json_type_name(expected).to_string()),
                actual: Some(json_type_name(actual).to_string()),
            });
        }
    }
}

fn compare_unordered_arrays(
    path: &str,
    exp_arr: &[Value],
    act_arr: &[Value],
    options: &JsonEvalOptions,
    diffs: &mut Vec<JsonDiffEntry>,
    stats: &mut DiffStats,
) {
    if exp_arr.len() != act_arr.len() {
        diffs.push(JsonDiffEntry {
            path: path.to_string(),
            kind: JsonDiffKind::LengthMismatch,
            expected: Some(exp_arr.len().to_string()),
            actual: Some(act_arr.len().to_string()),
        });
    }

    let mut used = vec![false; act_arr.len()];
    for (ei, exp_item) in exp_arr.iter().enumerate() {
        let mut matched_idx = None;
        for (ai, act_item) in act_arr.iter().enumerate() {
            if used[ai] {
                continue;
            }
            let mut probe_diffs = Vec::new();
            let mut probe_stats = DiffStats::default();
            compare_values(
                path,
                exp_item,
                act_item,
                options,
                &mut probe_diffs,
                &mut probe_stats,
            );
            if probe_diffs.is_empty() {
                matched_idx = Some(ai);
                break;
            }
        }
        if let Some(ai) = matched_idx {
            used[ai] = true;
            let leaves = count_leaves(exp_item);
            stats.total_units += leaves;
            stats.matched_units += leaves;
        } else {
            stats.total_units += count_leaves(exp_item);
            diffs.push(JsonDiffEntry {
                path: format!("{path}[{ei}]"),
                kind: JsonDiffKind::ValueMismatch,
                expected: Some(exp_item.to_string()),
                actual: None,
            });
        }
    }
    for (ai, &was_used) in used.iter().enumerate() {
        if !was_used {
            stats.total_units += 1;
            diffs.push(JsonDiffEntry {
                path: format!("{path}[{ai}]"),
                kind: JsonDiffKind::UnexpectedKey,
                expected: None,
                actual: Some(act_arr[ai].to_string()),
            });
        }
    }
}

fn numbers_equal(e: &serde_json::Number, a: &serde_json::Number, tol: f64) -> bool {
    if e == a {
        return true;
    }
    match (e.as_f64(), a.as_f64()) {
        (Some(ef), Some(af)) => (ef - af).abs() <= tol,
        _ => false,
    }
}

fn same_json_variant(a: &Value, b: &Value) -> bool {
    matches!(
        (a, b),
        (Value::Null, Value::Null)
            | (Value::Bool(_), Value::Bool(_))
            | (Value::String(_), Value::String(_))
            | (Value::Number(_), Value::Number(_))
            | (Value::Array(_), Value::Array(_))
            | (Value::Object(_), Value::Object(_))
    )
}

fn json_type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn count_leaves(v: &Value) -> usize {
    match v {
        Value::Object(map) if !map.is_empty() => map.values().map(count_leaves).sum(),
        Value::Array(arr) if !arr.is_empty() => arr.iter().map(count_leaves).sum(),
        _ => 1,
    }
}
