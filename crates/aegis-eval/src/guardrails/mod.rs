//! Real-time LLM/agent guardrail primitives: PII & secret detection, prompt-injection
//! scoring, reversible token vaulting, and chunk-safe streaming redaction.

pub mod detectors;
pub mod injection;
pub mod redactor;
pub mod stream;

use serde::{Deserialize, Serialize};

pub use detectors::{CustomRule, Detector, DetectorConfig, EntityKind, Finding, Severity};
pub use injection::{
    InjectionCategory, InjectionConfig, InjectionDetector, InjectionReport, InjectionSignal,
};
pub use redactor::{redact_text, RedactResult, RedactionMode, RedactionVault};
pub use stream::{StreamingRedactor, StreamingRestorer};

/// Unified guardrail configuration combining PII/secret detection, redaction, and injection scoring.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardrailPolicy {
    pub detector: DetectorConfig,
    pub injection: InjectionConfig,
    pub redaction_mode: RedactionMode,
    /// Block inputs whose PII/secret severity is at least this level (optional).
    pub block_on_severity: Option<Severity>,
}

impl Default for GuardrailPolicy {
    fn default() -> Self {
        Self {
            detector: DetectorConfig::default(),
            injection: InjectionConfig::default(),
            redaction_mode: RedactionMode::Placeholder,
            block_on_severity: None,
        }
    }
}

/// Combined guardrail assessment produced by [`GuardrailEngine::check`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GuardrailReport {
    pub sanitized_text: String,
    pub blocked: bool,
    pub block_reasons: Vec<String>,
    pub findings: Vec<Finding>,
    pub injection: InjectionReport,
}

/// High-level facade coordinating PII/secret redaction and prompt-injection checks.
#[derive(Debug, Clone)]
pub struct GuardrailEngine {
    detector: Detector,
    injection: InjectionDetector,
    redaction_mode: RedactionMode,
    block_on_severity: Option<Severity>,
}

impl Default for GuardrailEngine {
    fn default() -> Self {
        Self::new(GuardrailPolicy::default())
    }
}

impl GuardrailEngine {
    /// Creates an engine from a [`GuardrailPolicy`].
    pub fn new(policy: GuardrailPolicy) -> Self {
        Self {
            detector: Detector::new(policy.detector),
            injection: InjectionDetector::new(policy.injection),
            redaction_mode: policy.redaction_mode,
            block_on_severity: policy.block_on_severity,
        }
    }

    /// Mutable reference to the underlying PII/secret [`Detector`] for custom rules/allowlists.
    pub fn detector_mut(&mut self) -> &mut Detector {
        &mut self.detector
    }

    /// Scans `text` for prompt injection and sensitive entities, returning sanitized output.
    pub fn check(&self, text: &str) -> GuardrailReport {
        self.check_with_vault(text, None)
    }

    /// Scans `text` while recording tokenized entities inside a caller-supplied [`RedactionVault`].
    pub fn check_with_vault(
        &self,
        text: &str,
        vault: Option<&mut RedactionVault>,
    ) -> GuardrailReport {
        let injection = self.injection.scan(text);
        let redact = match vault {
            Some(v) => v.redact(&self.detector, text),
            None => redact_text(&self.detector, text, self.redaction_mode),
        };

        let mut block_reasons = Vec::new();
        if injection.blocked {
            block_reasons.push(format!(
                "prompt injection risk {:.2} exceeded threshold",
                injection.risk_score
            ));
        }
        if let Some(min_sev) = self.block_on_severity {
            if let Some(worst) = redact.findings.iter().map(|f| f.severity).max() {
                if worst >= min_sev {
                    block_reasons.push(format!(
                        "detected finding severity {worst:?} >= {min_sev:?}"
                    ));
                }
            }
        }

        GuardrailReport {
            sanitized_text: redact.text,
            blocked: !block_reasons.is_empty(),
            block_reasons,
            findings: redact.findings,
            injection,
        }
    }

    /// Spawns a [`StreamingRedactor`] sharing this engine's detector and mode.
    pub fn stream_redactor(&self) -> StreamingRedactor {
        StreamingRedactor::new(self.detector.clone(), self.redaction_mode)
    }
}
