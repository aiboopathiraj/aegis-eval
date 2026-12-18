use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::guardrails::detectors::{mask_preview, Detector, EntityKind, Finding};

/// Controls how matched spans are replaced during redaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedactionMode {
    /// Replaces matches with entity labels, e.g. `[EMAIL]`.
    Placeholder,
    /// Masks inner characters while preserving safe edges, e.g. `joh***com`.
    Masked,
    /// Replaces matches with reversible deterministic tokens (`<<AEGIS_EMAIL_1>>`) stored in a [`RedactionVault`].
    Tokenized,
}

/// Output of a single-shot redaction pass.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RedactResult {
    pub text: String,
    pub findings: Vec<Finding>,
    pub redaction_count: usize,
}

/// Bidirectional reversible token vault for a request or conversation session.
///
/// Repeated occurrences of the same `(EntityKind, raw_value)` receive the same placeholder token,
/// preserving coreference when prompting an LLM while letting callers restore originals afterward.
#[derive(Debug, Clone, Default)]
pub struct RedactionVault {
    forward: HashMap<(EntityKind, String), String>,
    reverse: HashMap<String, String>,
    counters: HashMap<EntityKind, usize>,
}

impl RedactionVault {
    /// Creates an empty vault.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of distinct sensitive values stored in this vault.
    pub fn len(&self) -> usize {
        self.reverse.len()
    }

    /// Returns `true` when no sensitive values have been tokenized.
    pub fn is_empty(&self) -> bool {
        self.reverse.is_empty()
    }

    /// Gets or allocates a deterministic token for `(kind, original)`.
    pub fn tokenize(&mut self, kind: &EntityKind, original: &str) -> String {
        let key = (kind.clone(), original.to_string());
        if let Some(existing) = self.forward.get(&key) {
            return existing.clone();
        }
        let next_idx = {
            let count = self.counters.entry(kind.clone()).or_insert(0);
            *count += 1;
            *count
        };
        let token = format!("<<AEGIS_{}_{}>>", kind.label(), next_idx);
        self.forward.insert(key, token.clone());
        self.reverse.insert(token.clone(), original.to_string());
        token
    }

    /// Restores all vault tokens found in `text` back to their original values.
    pub fn restore(&self, text: &str) -> String {
        if self.reverse.is_empty() || !text.contains("<<AEGIS_") {
            return text.to_string();
        }
        let mut out = String::with_capacity(text.len());
        let mut cursor = 0usize;
        while let Some(rel_start) = text[cursor..].find("<<AEGIS_") {
            let abs_start = cursor + rel_start;
            out.push_str(&text[cursor..abs_start]);
            if let Some(rel_end) = text[abs_start..].find(">>") {
                let abs_end = abs_start + rel_end + 2;
                let candidate = &text[abs_start..abs_end];
                if let Some(original) = self.reverse.get(candidate) {
                    out.push_str(original);
                    cursor = abs_end;
                    continue;
                }
            }
            // Not a registered token; emit prefix and continue scanning after `<<AEGIS_`.
            let advance = abs_start + "<<AEGIS_".len();
            out.push_str(&text[abs_start..advance]);
            cursor = advance;
        }
        out.push_str(&text[cursor..]);
        out
    }

    /// Redacts `text` using [`RedactionMode::Tokenized`] backed by this vault.
    pub fn redact(&mut self, detector: &Detector, text: &str) -> RedactResult {
        redact_with_options(detector, text, RedactionMode::Tokenized, Some(self))
    }
}

/// Redacts all detections in `text` according to `mode`.
pub fn redact_text(detector: &Detector, text: &str, mode: RedactionMode) -> RedactResult {
    let mut ephemeral_vault = (mode == RedactionMode::Tokenized).then(RedactionVault::new);
    redact_with_options(detector, text, mode, ephemeral_vault.as_mut())
}

/// Applies pre-computed non-overlapping findings to `text` without re-scanning.
pub(crate) fn apply_redactions(
    text: &str,
    findings: &[Finding],
    mode: RedactionMode,
    mut vault: Option<&mut RedactionVault>,
) -> String {
    if findings.is_empty() {
        return text.to_string();
    }

    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for finding in findings {
        if finding.start < cursor || finding.end > text.len() {
            continue;
        }
        out.push_str(&text[cursor..finding.start]);
        let original = &text[finding.start..finding.end];
        let replacement = match mode {
            RedactionMode::Placeholder => finding.kind.default_placeholder(),
            RedactionMode::Masked => mask_preview(original),
            RedactionMode::Tokenized => {
                if let Some(v) = vault.as_deref_mut() {
                    v.tokenize(&finding.kind, original)
                } else {
                    finding.kind.default_placeholder()
                }
            }
        };
        out.push_str(&replacement);
        cursor = finding.end;
    }
    out.push_str(&text[cursor..]);
    out
}

pub(crate) fn redact_with_options(
    detector: &Detector,
    text: &str,
    mode: RedactionMode,
    vault: Option<&mut RedactionVault>,
) -> RedactResult {
    let findings = detector.scan(text);
    let redaction_count = findings.len();
    let redacted = apply_redactions(text, &findings, mode, vault);
    RedactResult {
        text: redacted,
        findings,
        redaction_count,
    }
}
