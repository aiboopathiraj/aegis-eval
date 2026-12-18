use std::collections::HashSet;

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyDict, PyList};
use rayon::prelude::*;
use serde::Serialize;
use serde_json::Value;

use ::aegis_eval::eval::{
    bleu_n as rs_bleu_n, context_grounding as rs_context_grounding,
    evaluate_json as rs_evaluate_json, evaluate_tool_calls as rs_evaluate_tool_calls,
    exact_match as rs_exact_match, levenshtein_similarity as rs_levenshtein_similarity,
    normalized_match as rs_normalized_match, rouge_l as rs_rouge_l, token_f1 as rs_token_f1,
    EvalCase, EvalSuite, EvalSuiteConfig, JsonEvalOptions, ToolCall, ToolEvalOptions,
};
use ::aegis_eval::guardrails::{
    CustomRule, Detector, DetectorConfig, GuardrailEngine as RsGuardrailEngine, GuardrailPolicy,
    InjectionConfig, InjectionDetector, RedactionMode, RedactionVault as RsRedactionVault,
    Severity, StreamingRedactor as RsStreamingRedactor, StreamingRestorer as RsStreamingRestorer,
};

fn to_py_err(msg: impl ToString) -> PyErr {
    PyValueError::new_err(msg.to_string())
}

fn parse_redaction_mode(mode: &str) -> PyResult<RedactionMode> {
    match mode.to_ascii_lowercase().as_str() {
        "placeholder" => Ok(RedactionMode::Placeholder),
        "masked" => Ok(RedactionMode::Masked),
        "tokenized" => Ok(RedactionMode::Tokenized),
        other => Err(to_py_err(format!(
            "unknown redaction_mode '{other}', expected 'placeholder', 'masked', or 'tokenized'"
        ))),
    }
}

fn parse_severity(sev: &str) -> PyResult<Severity> {
    match sev.to_ascii_lowercase().as_str() {
        "low" => Ok(Severity::Low),
        "medium" => Ok(Severity::Medium),
        "high" => Ok(Severity::High),
        "critical" => Ok(Severity::Critical),
        other => Err(to_py_err(format!(
            "unknown severity '{other}', expected 'low', 'medium', 'high', or 'critical'"
        ))),
    }
}

fn serialize_to_py<'py, T: Serialize>(py: Python<'py>, value: &T) -> PyResult<Bound<'py, PyAny>> {
    let json_val = serde_json::to_value(value).map_err(to_py_err)?;
    json_value_to_py(py, &json_val)
}

fn json_value_to_py<'py>(py: Python<'py>, value: &Value) -> PyResult<Bound<'py, PyAny>> {
    match value {
        Value::Null => Ok(py.None().into_bound(py)),
        Value::Bool(b) => Ok(PyBool::new(py, *b).to_owned().into_any()),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(i.into_pyobject(py)?.into_any())
            } else if let Some(u) = n.as_u64() {
                Ok(u.into_pyobject(py)?.into_any())
            } else if let Some(f) = n.as_f64() {
                Ok(f.into_pyobject(py)?.into_any())
            } else {
                Ok(py.None().into_bound(py))
            }
        }
        Value::String(s) => Ok(s.into_pyobject(py)?.into_any()),
        Value::Array(arr) => {
            let list = PyList::empty(py);
            for item in arr {
                list.append(json_value_to_py(py, item)?)?;
            }
            Ok(list.into_any())
        }
        Value::Object(map) => {
            let dict = PyDict::new(py);
            for (k, v) in map {
                dict.set_item(k, json_value_to_py(py, v)?)?;
            }
            Ok(dict.into_any())
        }
    }
}

fn py_to_json_value(obj: &Bound<'_, PyAny>) -> PyResult<Value> {
    // Use Python's fast json.dumps or direct recursive conversion for common JSON primitives.
    if obj.is_none() {
        return Ok(Value::Null);
    }
    if let Ok(b) = obj.extract::<bool>() {
        return Ok(Value::Bool(b));
    }
    if let Ok(i) = obj.extract::<i64>() {
        return Ok(Value::Number(i.into()));
    }
    if let Ok(f) = obj.extract::<f64>() {
        return serde_json::Number::from_f64(f)
            .map(Value::Number)
            .ok_or_else(|| to_py_err("non-finite float cannot be serialized to JSON"));
    }
    if let Ok(s) = obj.extract::<String>() {
        return Ok(Value::String(s));
    }
    if let Ok(list) = obj.cast::<PyList>() {
        let mut arr = Vec::with_capacity(list.len());
        for item in list.iter() {
            arr.push(py_to_json_value(&item)?);
        }
        return Ok(Value::Array(arr));
    }
    if let Ok(dict) = obj.cast::<PyDict>() {
        let mut map = serde_json::Map::new();
        for (k, v) in dict.iter() {
            let key = k.extract::<String>()?;
            map.insert(key, py_to_json_value(&v)?);
        }
        return Ok(Value::Object(map));
    }
    Err(to_py_err("unsupported Python type for JSON conversion"))
}

/// High-speed LLM guardrail engine combining PII/secret redaction and prompt-injection checks.
#[pyclass]
struct GuardrailEngine {
    inner: RsGuardrailEngine,
}

#[pymethods]
impl GuardrailEngine {
    #[new]
    #[pyo3(signature = (
        redaction_mode = "placeholder",
        block_threshold = 0.55,
        block_on_severity = None,
        detect_high_entropy = true,
        allowlist = None
    ))]
    fn new(
        redaction_mode: &str,
        block_threshold: f64,
        block_on_severity: Option<&str>,
        detect_high_entropy: bool,
        allowlist: Option<Vec<String>>,
    ) -> PyResult<Self> {
        let mut policy = GuardrailPolicy {
            redaction_mode: parse_redaction_mode(redaction_mode)?,
            block_on_severity: block_on_severity.map(parse_severity).transpose()?,
            ..Default::default()
        };
        policy.injection.block_threshold = block_threshold;
        policy.detector.detect_high_entropy_secrets = detect_high_entropy;
        if let Some(items) = allowlist {
            policy.detector.allowlist = items.into_iter().collect::<HashSet<_>>();
        }
        Ok(Self {
            inner: RsGuardrailEngine::new(policy),
        })
    }

    fn add_custom_rule(
        &mut self,
        rule_id: String,
        entity_name: String,
        pattern: String,
        severity: &str,
    ) -> PyResult<()> {
        let sev = parse_severity(severity)?;
        self.inner
            .detector_mut()
            .add_custom_rule(CustomRule {
                rule_id,
                entity_name,
                pattern,
                severity: sev,
            })
            .map_err(to_py_err)
    }

    fn add_allowlist_pattern(&mut self, pattern: &str) -> PyResult<()> {
        self.inner
            .detector_mut()
            .add_allowlist_pattern(pattern)
            .map_err(to_py_err)
    }

    fn check<'py>(&self, py: Python<'py>, text: &str) -> PyResult<Bound<'py, PyAny>> {
        let report = py.detach(|| self.inner.check(text));
        serialize_to_py(py, &report)
    }

    fn check_batch<'py>(&self, py: Python<'py>, texts: Vec<String>) -> PyResult<Bound<'py, PyAny>> {
        let reports = py.detach(|| {
            texts
                .par_iter()
                .map(|t| self.inner.check(t))
                .collect::<Vec<_>>()
        });
        serialize_to_py(py, &reports)
    }
}

/// Reversible PII/secret tokenization vault for a prompt/response session.
#[pyclass]
struct RedactionVault {
    detector: Detector,
    inner: RsRedactionVault,
}

#[pymethods]
impl RedactionVault {
    #[new]
    #[pyo3(signature = (detect_high_entropy = true))]
    fn new(detect_high_entropy: bool) -> Self {
        let cfg = DetectorConfig {
            detect_high_entropy_secrets: detect_high_entropy,
            ..Default::default()
        };
        Self {
            detector: Detector::new(cfg),
            inner: RsRedactionVault::new(),
        }
    }

    fn redact<'py>(&mut self, py: Python<'py>, text: &str) -> PyResult<Bound<'py, PyAny>> {
        let res = self.inner.redact(&self.detector, text);
        serialize_to_py(py, &res)
    }

    fn restore(&self, text: &str) -> String {
        self.inner.restore(text)
    }

    fn __len__(&self) -> usize {
        self.inner.len()
    }
}

/// Chunk-safe streaming PII and secret redactor for LLM SSE token streams.
#[pyclass]
struct StreamingRedactor {
    inner: RsStreamingRedactor,
}

#[pymethods]
impl StreamingRedactor {
    #[new]
    #[pyo3(signature = (mode = "placeholder", holdback_bytes = 128, detect_high_entropy = true))]
    fn new(mode: &str, holdback_bytes: usize, detect_high_entropy: bool) -> PyResult<Self> {
        let cfg = DetectorConfig {
            detect_high_entropy_secrets: detect_high_entropy,
            ..Default::default()
        };
        let inner = RsStreamingRedactor::new(Detector::new(cfg), parse_redaction_mode(mode)?)
            .with_holdback(holdback_bytes);
        Ok(Self { inner })
    }

    #[staticmethod]
    #[pyo3(signature = (vault, holdback_bytes = 128))]
    fn with_vault(vault: &RedactionVault, holdback_bytes: usize) -> Self {
        let inner = RsStreamingRedactor::with_vault(vault.detector.clone(), vault.inner.clone())
            .with_holdback(holdback_bytes);
        Self { inner }
    }

    fn push(&mut self, chunk: &str) -> String {
        self.inner.push(chunk)
    }

    fn finish(&mut self) -> String {
        self.inner.finish()
    }

    fn findings<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        serialize_to_py(py, &self.inner.findings())
    }
}

/// Streaming vault restorer that rehydrates `<<AEGIS_...>>` placeholders across chunks.
#[pyclass]
struct StreamingRestorer {
    inner: RsStreamingRestorer,
}

#[pymethods]
impl StreamingRestorer {
    #[new]
    fn new(vault: &RedactionVault) -> Self {
        Self {
            inner: RsStreamingRestorer::new(vault.inner.clone()),
        }
    }

    fn push(&mut self, chunk: &str) -> String {
        self.inner.push(chunk)
    }

    fn finish(&mut self) -> String {
        self.inner.finish()
    }
}

#[pyfunction]
#[pyo3(signature = (text, block_threshold = 0.55))]
fn scan_injection<'py>(
    py: Python<'py>,
    text: &str,
    block_threshold: f64,
) -> PyResult<Bound<'py, PyAny>> {
    let cfg = InjectionConfig {
        block_threshold,
        ..Default::default()
    };
    let detector = InjectionDetector::new(cfg);
    let report = py.detach(|| detector.scan(text));
    serialize_to_py(py, &report)
}

#[pyfunction]
#[pyo3(signature = (predicted, target, case_sensitive = true, trim = true))]
fn exact_match(predicted: &str, target: &str, case_sensitive: bool, trim: bool) -> bool {
    rs_exact_match(predicted, target, case_sensitive, trim)
}

#[pyfunction]
fn normalized_match(predicted: &str, target: &str) -> bool {
    rs_normalized_match(predicted, target)
}

#[pyfunction]
fn levenshtein_similarity(a: &str, b: &str) -> f64 {
    rs_levenshtein_similarity(a, b)
}

#[pyfunction]
fn token_f1<'py>(py: Python<'py>, predicted: &str, target: &str) -> PyResult<Bound<'py, PyAny>> {
    let score = rs_token_f1(predicted, target);
    serialize_to_py(py, &score)
}

#[pyfunction]
fn rouge_l<'py>(py: Python<'py>, predicted: &str, target: &str) -> PyResult<Bound<'py, PyAny>> {
    let score = rs_rouge_l(predicted, target);
    serialize_to_py(py, &score)
}

#[pyfunction]
#[pyo3(signature = (predicted, target, max_n = 4))]
fn bleu_n(predicted: &str, target: &str, max_n: usize) -> f64 {
    rs_bleu_n(predicted, target, max_n)
}

#[pyfunction]
#[pyo3(signature = (response, contexts, support_threshold = 0.5))]
fn context_grounding<'py>(
    py: Python<'py>,
    response: &str,
    contexts: Vec<String>,
    support_threshold: f64,
) -> PyResult<Bound<'py, PyAny>> {
    let report = py.detach(|| {
        let refs: Vec<&str> = contexts.iter().map(String::as_str).collect();
        rs_context_grounding(response, &refs, support_threshold)
    });
    serialize_to_py(py, &report)
}

#[pyfunction]
#[pyo3(signature = (
    predicted_raw,
    expected_raw = None,
    extract_fenced = true,
    allow_extra_keys = false,
    ignore_array_order = false,
    float_tolerance = 1e-6,
    required_paths = None
))]
#[allow(clippy::too_many_arguments)]
fn evaluate_json<'py>(
    py: Python<'py>,
    predicted_raw: &str,
    expected_raw: Option<&str>,
    extract_fenced: bool,
    allow_extra_keys: bool,
    ignore_array_order: bool,
    float_tolerance: f64,
    required_paths: Option<Vec<String>>,
) -> PyResult<Bound<'py, PyAny>> {
    let opts = JsonEvalOptions {
        extract_fenced,
        allow_extra_keys,
        ignore_array_order,
        float_tolerance,
        required_paths: required_paths.unwrap_or_default(),
    };
    let result = py.detach(|| rs_evaluate_json(predicted_raw, expected_raw, &opts));
    serialize_to_py(py, &result)
}

#[pyfunction]
#[pyo3(signature = (
    predicted,
    expected,
    strict_order = false,
    allow_extra_calls = false,
    subset_arguments = true,
    float_tolerance = 1e-6
))]
fn evaluate_tool_calls<'py>(
    py: Python<'py>,
    predicted: &Bound<'py, PyList>,
    expected: &Bound<'py, PyList>,
    strict_order: bool,
    allow_extra_calls: bool,
    subset_arguments: bool,
    float_tolerance: f64,
) -> PyResult<Bound<'py, PyAny>> {
    let pred_val = py_to_json_value(predicted.as_any())?;
    let exp_val = py_to_json_value(expected.as_any())?;
    let pred_calls: Vec<ToolCall> = serde_json::from_value(pred_val).map_err(to_py_err)?;
    let exp_calls: Vec<ToolCall> = serde_json::from_value(exp_val).map_err(to_py_err)?;

    let opts = ToolEvalOptions {
        strict_order,
        allow_extra_calls,
        subset_arguments,
        float_tolerance,
    };
    let result = py.detach(|| rs_evaluate_tool_calls(&pred_calls, &exp_calls, &opts));
    serialize_to_py(py, &result)
}

#[pyfunction]
#[pyo3(signature = (cases, pass_threshold = 0.70, enforce_guardrails = false))]
fn evaluate_batch<'py>(
    py: Python<'py>,
    cases: &Bound<'py, PyList>,
    pass_threshold: f64,
    enforce_guardrails: bool,
) -> PyResult<Bound<'py, PyAny>> {
    let cases_json = py_to_json_value(cases.as_any())?;
    let parsed_cases: Vec<EvalCase> = serde_json::from_value(cases_json).map_err(to_py_err)?;

    let config = EvalSuiteConfig {
        pass_threshold,
        enforce_guardrails,
        ..Default::default()
    };

    let report = py.detach(|| {
        let suite = EvalSuite::new(config);
        suite.run(&parsed_cases)
    });
    serialize_to_py(py, &report)
}

#[pymodule]
fn _core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<GuardrailEngine>()?;
    m.add_class::<RedactionVault>()?;
    m.add_class::<StreamingRedactor>()?;
    m.add_class::<StreamingRestorer>()?;
    m.add_function(wrap_pyfunction!(scan_injection, m)?)?;
    m.add_function(wrap_pyfunction!(exact_match, m)?)?;
    m.add_function(wrap_pyfunction!(normalized_match, m)?)?;
    m.add_function(wrap_pyfunction!(levenshtein_similarity, m)?)?;
    m.add_function(wrap_pyfunction!(token_f1, m)?)?;
    m.add_function(wrap_pyfunction!(rouge_l, m)?)?;
    m.add_function(wrap_pyfunction!(bleu_n, m)?)?;
    m.add_function(wrap_pyfunction!(context_grounding, m)?)?;
    m.add_function(wrap_pyfunction!(evaluate_json, m)?)?;
    m.add_function(wrap_pyfunction!(evaluate_tool_calls, m)?)?;
    m.add_function(wrap_pyfunction!(evaluate_batch, m)?)?;
    Ok(())
}
