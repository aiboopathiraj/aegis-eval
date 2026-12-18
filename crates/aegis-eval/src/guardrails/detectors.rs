use std::collections::HashSet;
use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::error::{AegisError, Result};

/// Category of PII, secret, or custom entity detected in text.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntityKind {
    Email,
    Phone,
    CreditCard,
    Ssn,
    Ipv4,
    ApiKey,
    Jwt,
    PrivateKey,
    HighEntropySecret,
    Custom(String),
}

impl EntityKind {
    /// Returns a stable uppercase identifier used in placeholders and reports.
    pub fn label(&self) -> String {
        match self {
            Self::Email => "EMAIL".to_string(),
            Self::Phone => "PHONE".to_string(),
            Self::CreditCard => "CREDIT_CARD".to_string(),
            Self::Ssn => "SSN".to_string(),
            Self::Ipv4 => "IPV4".to_string(),
            Self::ApiKey => "API_KEY".to_string(),
            Self::Jwt => "JWT".to_string(),
            Self::PrivateKey => "PRIVATE_KEY".to_string(),
            Self::HighEntropySecret => "SECRET".to_string(),
            Self::Custom(name) => name.to_ascii_uppercase(),
        }
    }

    /// Default bracketed redaction placeholder, e.g. `[EMAIL]`.
    pub fn default_placeholder(&self) -> String {
        format!("[{}]", self.label())
    }

    fn priority(&self) -> u8 {
        match self {
            Self::PrivateKey => 100,
            Self::ApiKey => 95,
            Self::Jwt => 90,
            Self::CreditCard => 85,
            Self::Ssn => 80,
            Self::Email => 75,
            Self::Custom(_) => 70,
            Self::Phone => 60,
            Self::Ipv4 => 55,
            Self::HighEntropySecret => 40,
        }
    }
}

/// Risk severity associated with a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

/// A validated detection span inside input text.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub kind: EntityKind,
    pub severity: Severity,
    pub rule_id: String,
    /// Byte offset (inclusive) on a UTF-8 character boundary.
    pub start: usize,
    /// Byte offset (exclusive) on a UTF-8 character boundary.
    pub end: usize,
    /// Masked snippet safe for audit logs without leaking raw secrets.
    pub matched_preview: String,
    pub confidence: f64,
}

/// User-defined regex rule registered on a [`Detector`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomRule {
    pub rule_id: String,
    pub entity_name: String,
    pub pattern: String,
    pub severity: Severity,
}

#[derive(Debug, Clone)]
struct CompiledCustomRule {
    rule_id: String,
    entity_name: String,
    regex: Regex,
    severity: Severity,
}

/// Configuration flags controlling which built-in and heuristic detectors run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectorConfig {
    pub detect_email: bool,
    pub detect_phone: bool,
    pub detect_credit_card: bool,
    pub detect_ssn: bool,
    pub detect_ipv4: bool,
    pub detect_api_keys: bool,
    pub detect_jwt: bool,
    pub detect_private_keys: bool,
    pub detect_high_entropy_secrets: bool,
    /// Minimum Shannon entropy (bits/char) for keyword-anchored high-entropy secrets.
    pub entropy_threshold: f64,
    /// Exact literal values exempted from reporting/redaction.
    pub allowlist: HashSet<String>,
}

impl Default for DetectorConfig {
    fn default() -> Self {
        Self {
            detect_email: true,
            detect_phone: true,
            detect_credit_card: true,
            detect_ssn: true,
            detect_ipv4: true,
            detect_api_keys: true,
            detect_jwt: true,
            detect_private_keys: true,
            detect_high_entropy_secrets: true,
            entropy_threshold: 3.5,
            allowlist: HashSet::new(),
        }
    }
}

/// High-speed deterministic PII and secret detector.
#[derive(Debug, Clone)]
pub struct Detector {
    config: DetectorConfig,
    custom_rules: Vec<CompiledCustomRule>,
    allowlist_patterns: Vec<Regex>,
}

struct BuiltinPatterns {
    email: Regex,
    credit_card: Regex,
    ssn: Regex,
    phone_us: Regex,
    phone_intl: Regex,
    ipv4: Regex,
    jwt: Regex,
    pem_block: Regex,
    pem_header: Regex,
    entropy_kv: Regex,
    api_keys: Vec<(&'static str, Regex, usize)>,
}

fn patterns() -> &'static BuiltinPatterns {
    static PATTERNS: OnceLock<BuiltinPatterns> = OnceLock::new();
    PATTERNS.get_or_init(|| BuiltinPatterns {
        email: Regex::new(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b")
            .expect("valid email regex"),
        credit_card: Regex::new(
            r"(?:^|[^0-9A-Za-z_-])(\d(?:[ -]?\d){12,18})(?:$|[^0-9A-Za-z_-])",
        )
        .expect("valid credit card regex"),
        ssn: Regex::new(r"(?:^|[^0-9A-Za-z_-])(\d{3}-\d{2}-\d{4})(?:$|[^0-9A-Za-z_-])")
            .expect("valid ssn regex"),
        phone_us: Regex::new(
            r"(?:^|[^0-9A-Za-z_])((?:\+?1[-. ]?)?(?:\(\d{3}\)[-. ]?|\d{3}[-. ])\d{3}[-. ]\d{4})(?:$|[^0-9A-Za-z_])",
        )
        .expect("valid US phone regex"),
        phone_intl: Regex::new(
            r"(?:^|[^0-9A-Za-z_])(\+\d{1,3}[ -](?:\(?\d{1,4}\)?[ -]?){2,4}\d{2,4})(?:$|[^0-9A-Za-z_])",
        )
        .expect("valid intl phone regex"),
        ipv4: Regex::new(r"(?:^|[^0-9.vV])((?:\d{1,3}\.){3}\d{1,3})(?:$|[^0-9.])")
            .expect("valid ipv4 regex"),
        jwt: Regex::new(r"\beyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b")
            .expect("valid jwt regex"),
        pem_block: Regex::new(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        )
        .expect("valid pem block regex"),
        pem_header: Regex::new(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
            .expect("valid pem header regex"),
        entropy_kv: Regex::new(
            r#"(?i)(?:api[_-]?key|secret[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|password|passwd|secret|bearer)\s*[:=]\s*["']?([A-Za-z0-9_/+=-]{16,128})["']?"#,
        )
        .expect("valid entropy kv regex"),
        api_keys: vec![
            (
                "openai_key",
                Regex::new(r"\b(sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,})\b")
                    .expect("valid openai regex"),
                1,
            ),
            (
                "anthropic_key",
                Regex::new(r"\b(sk-ant-[A-Za-z0-9_-]{20,})\b").expect("valid anthropic regex"),
                1,
            ),
            (
                "aws_access_key",
                Regex::new(r"(?:^|[^A-Z0-9])((?:AKIA|ASIA|AROA|AIDA)[A-Z0-9]{16})(?:$|[^A-Z0-9])")
                    .expect("valid aws regex"),
                1,
            ),
            (
                "github_token",
                Regex::new(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b")
                    .expect("valid github regex"),
                1,
            ),
            (
                "stripe_key",
                Regex::new(r"\b((?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,})\b")
                    .expect("valid stripe regex"),
                1,
            ),
            (
                "slack_token",
                Regex::new(r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b").expect("valid slack regex"),
                1,
            ),
            (
                "google_api_key",
                Regex::new(r"\b(AIza[0-9A-Za-z_-]{35})\b").expect("valid google regex"),
                1,
            ),
        ],
    })
}

impl Default for Detector {
    fn default() -> Self {
        Self::new(DetectorConfig::default())
    }
}

impl Detector {
    /// Creates a new detector with the supplied configuration.
    pub fn new(config: DetectorConfig) -> Self {
        Self {
            config,
            custom_rules: Vec::new(),
            allowlist_patterns: Vec::new(),
        }
    }

    /// Returns a reference to the current configuration.
    pub fn config(&self) -> &DetectorConfig {
        &self.config
    }

    /// Registers a custom regex detection rule.
    pub fn add_custom_rule(&mut self, rule: CustomRule) -> Result<()> {
        let regex = Regex::new(&rule.pattern).map_err(|source| AegisError::InvalidRegex {
            rule_id: rule.rule_id.clone(),
            source,
        })?;
        self.custom_rules.push(CompiledCustomRule {
            rule_id: rule.rule_id,
            entity_name: rule.entity_name,
            regex,
            severity: rule.severity,
        });
        Ok(())
    }

    /// Adds a regex allowlist pattern; full matches matching it are ignored.
    pub fn add_allowlist_pattern(&mut self, pattern: &str) -> Result<()> {
        let regex = Regex::new(pattern).map_err(|source| AegisError::InvalidRegex {
            rule_id: "allowlist".to_string(),
            source,
        })?;
        self.allowlist_patterns.push(regex);
        Ok(())
    }

    /// Scans `text` and returns non-overlapping validated findings sorted by `start`.
    pub fn scan(&self, text: &str) -> Vec<Finding> {
        if text.is_empty() {
            return Vec::new();
        }

        let pat = patterns();
        let mut candidates = Vec::new();

        if self.config.detect_private_keys {
            for m in pat.pem_block.find_iter(text) {
                self.push_candidate(
                    &mut candidates,
                    text,
                    EntityKind::PrivateKey,
                    Severity::Critical,
                    "pem_private_key",
                    m.start(),
                    m.end(),
                    0.99,
                );
            }
            for m in pat.pem_header.find_iter(text) {
                self.push_candidate(
                    &mut candidates,
                    text,
                    EntityKind::PrivateKey,
                    Severity::Critical,
                    "pem_private_key_header",
                    m.start(),
                    m.end(),
                    0.95,
                );
            }
        }

        if self.config.detect_api_keys {
            for (rule_id, regex, group) in &pat.api_keys {
                for cap in regex.captures_iter(text) {
                    if let Some(m) = cap.get(*group) {
                        self.push_candidate(
                            &mut candidates,
                            text,
                            EntityKind::ApiKey,
                            Severity::Critical,
                            rule_id,
                            m.start(),
                            m.end(),
                            0.98,
                        );
                    }
                }
            }
        }

        if self.config.detect_jwt {
            for m in pat.jwt.find_iter(text) {
                self.push_candidate(
                    &mut candidates,
                    text,
                    EntityKind::Jwt,
                    Severity::High,
                    "jwt_token",
                    m.start(),
                    m.end(),
                    0.96,
                );
            }
        }

        if self.config.detect_credit_card {
            for cap in pat.credit_card.captures_iter(text) {
                if let Some(m) = cap.get(1) {
                    let raw = m.as_str();
                    if is_valid_credit_card(raw) {
                        self.push_candidate(
                            &mut candidates,
                            text,
                            EntityKind::CreditCard,
                            Severity::Critical,
                            "credit_card_luhn",
                            m.start(),
                            m.end(),
                            0.95,
                        );
                    }
                }
            }
        }

        if self.config.detect_ssn {
            for cap in pat.ssn.captures_iter(text) {
                if let Some(m) = cap.get(1) {
                    if is_valid_ssn(m.as_str()) {
                        self.push_candidate(
                            &mut candidates,
                            text,
                            EntityKind::Ssn,
                            Severity::Critical,
                            "us_ssn",
                            m.start(),
                            m.end(),
                            0.92,
                        );
                    }
                }
            }
        }

        if self.config.detect_email {
            for m in pat.email.find_iter(text) {
                self.push_candidate(
                    &mut candidates,
                    text,
                    EntityKind::Email,
                    Severity::Medium,
                    "email_address",
                    m.start(),
                    m.end(),
                    0.95,
                );
            }
        }

        if self.config.detect_phone {
            for regex in [&pat.phone_us, &pat.phone_intl] {
                for cap in regex.captures_iter(text) {
                    if let Some(m) = cap.get(1) {
                        let raw = m.as_str();
                        let digit_count = raw.bytes().filter(|b| b.is_ascii_digit()).count();
                        if (10..=15).contains(&digit_count) && !is_valid_credit_card(raw) {
                            self.push_candidate(
                                &mut candidates,
                                text,
                                EntityKind::Phone,
                                Severity::Medium,
                                "phone_number",
                                m.start(),
                                m.end(),
                                0.85,
                            );
                        }
                    }
                }
            }
        }

        if self.config.detect_ipv4 {
            for cap in pat.ipv4.captures_iter(text) {
                if let Some(m) = cap.get(1) {
                    if is_valid_ipv4(m.as_str()) {
                        self.push_candidate(
                            &mut candidates,
                            text,
                            EntityKind::Ipv4,
                            Severity::Low,
                            "ipv4_address",
                            m.start(),
                            m.end(),
                            0.88,
                        );
                    }
                }
            }
        }

        if self.config.detect_high_entropy_secrets {
            for cap in pat.entropy_kv.captures_iter(text) {
                if let Some(m) = cap.get(1) {
                    let raw = m.as_str();
                    if is_plausible_secret_value(raw, self.config.entropy_threshold) {
                        self.push_candidate(
                            &mut candidates,
                            text,
                            EntityKind::HighEntropySecret,
                            Severity::High,
                            "high_entropy_secret",
                            m.start(),
                            m.end(),
                            0.80,
                        );
                    }
                }
            }
        }

        for rule in &self.custom_rules {
            for m in rule.regex.find_iter(text) {
                self.push_candidate(
                    &mut candidates,
                    text,
                    EntityKind::Custom(rule.entity_name.clone()),
                    rule.severity,
                    &rule.rule_id,
                    m.start(),
                    m.end(),
                    0.90,
                );
            }
        }

        resolve_overlaps(candidates)
    }

    #[allow(clippy::too_many_arguments)]
    fn push_candidate(
        &self,
        out: &mut Vec<Finding>,
        text: &str,
        kind: EntityKind,
        severity: Severity,
        rule_id: &str,
        start: usize,
        end: usize,
        confidence: f64,
    ) {
        if start >= end {
            return;
        }
        let raw = &text[start..end];
        if self.is_allowlisted(raw) {
            return;
        }
        out.push(Finding {
            kind,
            severity,
            rule_id: rule_id.to_string(),
            start,
            end,
            matched_preview: mask_preview(raw),
            confidence,
        });
    }

    fn is_allowlisted(&self, raw: &str) -> bool {
        if self.config.allowlist.contains(raw) {
            return true;
        }
        self.allowlist_patterns.iter().any(|re| {
            re.find(raw)
                .is_some_and(|m| m.start() == 0 && m.end() == raw.len())
        })
    }
}

/// Resolves overlapping candidate spans by keeping highest priority, then longest match.
fn resolve_overlaps(mut candidates: Vec<Finding>) -> Vec<Finding> {
    if candidates.len() <= 1 {
        return candidates;
    }

    // Prioritize higher-specificity rules so e.g. ApiKey always beats HighEntropySecret.
    candidates.sort_by(|a, b| {
        b.kind
            .priority()
            .cmp(&a.kind.priority())
            .then_with(|| (b.end - b.start).cmp(&(a.end - a.start)))
            .then_with(|| a.start.cmp(&b.start))
    });

    let mut accepted: Vec<Finding> = Vec::with_capacity(candidates.len());
    for cand in candidates {
        let overlaps = accepted
            .iter()
            .any(|existing| cand.start < existing.end && cand.end > existing.start);
        if !overlaps {
            accepted.push(cand);
        }
    }

    accepted.sort_by_key(|f| (f.start, f.end));
    accepted
}

/// Masks a matched string for safe logging while preserving small edge context.
pub fn mask_preview(raw: &str) -> String {
    let chars: Vec<char> = raw.chars().collect();
    if chars.len() <= 4 {
        return "*".repeat(chars.len());
    }
    if chars.len() <= 8 {
        let head: String = chars[..1].iter().collect();
        let tail: String = chars[chars.len() - 1..].iter().collect();
        return format!("{head}***{tail}");
    }
    let head: String = chars[..3].iter().collect();
    let tail: String = chars[chars.len() - 3..].iter().collect();
    format!("{head}***{tail}")
}

/// Validates a credit card number candidate using Luhn checksum and digit sanity rules.
pub fn is_valid_credit_card(candidate: &str) -> bool {
    let digits: Vec<u32> = candidate
        .bytes()
        .filter(|b| b.is_ascii_digit())
        .map(|b| (b - b'0') as u32)
        .collect();

    if !(13..=19).contains(&digits.len()) {
        return false;
    }
    // Reject trivial repeated digits like 0000000000000000.
    if digits.iter().all(|&d| d == digits[0]) {
        return false;
    }

    let mut sum = 0u32;
    for (idx, &d) in digits.iter().rev().enumerate() {
        if idx % 2 == 1 {
            let doubled = d * 2;
            sum += if doubled > 9 { doubled - 9 } else { doubled };
        } else {
            sum += d;
        }
    }
    sum.is_multiple_of(10)
}

/// Validates US SSN formatting exclusions (`000`, `666`, `9xx` area; `00` group; `0000` serial).
pub fn is_valid_ssn(candidate: &str) -> bool {
    let parts: Vec<&str> = candidate.split('-').collect();
    if parts.len() != 3 {
        return false;
    }
    let Ok(area) = parts[0].parse::<u16>() else {
        return false;
    };
    let Ok(group) = parts[1].parse::<u16>() else {
        return false;
    };
    let Ok(serial) = parts[2].parse::<u16>() else {
        return false;
    };
    area != 0 && area != 666 && area < 900 && group != 0 && serial != 0
}

/// Validates standard dotted-quad IPv4 addresses without leading-zero octets.
pub fn is_valid_ipv4(candidate: &str) -> bool {
    let parts: Vec<&str> = candidate.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    parts.iter().all(|part| {
        if part.len() > 1 && part.starts_with('0') {
            return false;
        }
        part.parse::<u8>().is_ok()
    })
}

/// Computes Shannon entropy in bits per byte/character for ASCII/UTF-8 secret evaluation.
pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    let bytes = s.as_bytes();
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0;
    for &count in &counts {
        if count > 0 {
            let p = count as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn is_plausible_secret_value(raw: &str, threshold: f64) -> bool {
    let lower = raw.to_ascii_lowercase();
    if lower.contains("example") || lower.contains("placeholder") || lower.contains("changeme") {
        return false;
    }
    let has_upper = raw.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = raw.bytes().any(|b| b.is_ascii_lowercase());
    let has_digit = raw.bytes().any(|b| b.is_ascii_digit());
    let has_symbol = raw
        .bytes()
        .any(|b| matches!(b, b'_' | b'-' | b'+' | b'/' | b'='));
    let class_count = [has_upper, has_lower, has_digit, has_symbol]
        .into_iter()
        .filter(|&x| x)
        .count();

    class_count >= 2 && shannon_entropy(raw) >= threshold
}
