use crate::guardrails::detectors::{Detector, Finding};
use crate::guardrails::redactor::{apply_redactions, RedactionMode, RedactionVault};

const DEFAULT_HOLDBACK_BYTES: usize = 128;
const DEFAULT_MAX_BUFFER_BYTES: usize = 16 * 1024;

/// Streaming PII/secret redactor for chunked LLM / SSE token outputs.
///
/// Retains a bounded lookahead tail so secrets or identifiers split across chunk boundaries
/// (such as `"sk-proj-"` + `"abc..."` or split email addresses) are caught without buffering
/// the entire generation.
#[derive(Debug, Clone)]
pub struct StreamingRedactor {
    detector: Detector,
    mode: RedactionMode,
    vault: Option<RedactionVault>,
    buffer: String,
    holdback_bytes: usize,
    max_buffer_bytes: usize,
    findings: Vec<Finding>,
    emitted_raw_offset: usize,
}

impl StreamingRedactor {
    /// Creates a streaming redactor with default holdback (`128` bytes).
    pub fn new(detector: Detector, mode: RedactionMode) -> Self {
        let vault = (mode == RedactionMode::Tokenized).then(RedactionVault::new);
        Self {
            detector,
            mode,
            vault,
            buffer: String::new(),
            holdback_bytes: DEFAULT_HOLDBACK_BYTES,
            max_buffer_bytes: DEFAULT_MAX_BUFFER_BYTES,
            findings: Vec::new(),
            emitted_raw_offset: 0,
        }
    }

    /// Creates a streaming redactor using a caller-owned [`RedactionVault`] seed.
    pub fn with_vault(detector: Detector, vault: RedactionVault) -> Self {
        Self {
            detector,
            mode: RedactionMode::Tokenized,
            vault: Some(vault),
            buffer: String::new(),
            holdback_bytes: DEFAULT_HOLDBACK_BYTES,
            max_buffer_bytes: DEFAULT_MAX_BUFFER_BYTES,
            findings: Vec::new(),
            emitted_raw_offset: 0,
        }
    }

    /// Overrides the trailing lookahead holdback window in bytes.
    pub fn with_holdback(mut self, holdback_bytes: usize) -> Self {
        self.holdback_bytes = holdback_bytes;
        self
    }

    /// Overrides the hard upper bound on un-flushed buffer memory.
    pub fn with_max_buffer_bytes(mut self, max_buffer_bytes: usize) -> Self {
        self.max_buffer_bytes = max_buffer_bytes.max(self.holdback_bytes.max(64));
        self
    }

    /// Feeds the next stream chunk and returns the newly safe, redacted output prefix.
    pub fn push(&mut self, chunk: &str) -> String {
        if chunk.is_empty() {
            return String::new();
        }
        self.buffer.push_str(chunk);
        self.flush_safe_prefix()
    }

    /// Flushes all remaining buffered text at end-of-stream.
    pub fn finish(&mut self) -> String {
        if self.buffer.is_empty() {
            return String::new();
        }
        let findings = self.detector.scan(&self.buffer);
        let redacted = apply_redactions(&self.buffer, &findings, self.mode, self.vault.as_mut());
        self.record_findings(&findings);
        self.emitted_raw_offset += self.buffer.len();
        self.buffer.clear();
        redacted
    }

    /// Returns all findings redacted so far with byte offsets relative to the full raw stream.
    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }

    /// Returns a reference to the internal [`RedactionVault`] when in [`RedactionMode::Tokenized`].
    pub fn vault(&self) -> Option<&RedactionVault> {
        self.vault.as_ref()
    }

    fn flush_safe_prefix(&mut self) -> String {
        let len = self.buffer.len();
        if len <= self.holdback_bytes {
            return String::new();
        }

        let findings = self.detector.scan(&self.buffer);
        let mut safe_end = floor_char_boundary(&self.buffer, len - self.holdback_bytes);

        // Hold unclosed PEM blocks so multi-line private keys redact cleanly as one span.
        if let Some(begin_idx) = self.buffer.rfind("-----BEGIN ") {
            let tail = &self.buffer[begin_idx..];
            if !tail.contains("-----END ") && len - begin_idx < self.max_buffer_bytes {
                safe_end = safe_end.min(begin_idx);
            }
        }

        // Never slice through an active match unless the hard memory cap is exceeded.
        for f in &findings {
            if f.start < safe_end && f.end > safe_end && len - f.start < self.max_buffer_bytes {
                safe_end = f.start;
            }
        }

        safe_end = floor_char_boundary(&self.buffer, safe_end);
        if safe_end == 0 {
            return String::new();
        }

        let prefix_findings: Vec<Finding> =
            findings.into_iter().filter(|f| f.end <= safe_end).collect();

        let redacted = apply_redactions(
            &self.buffer[..safe_end],
            &prefix_findings,
            self.mode,
            self.vault.as_mut(),
        );
        self.record_findings(&prefix_findings);
        self.emitted_raw_offset += safe_end;
        self.buffer.drain(..safe_end);
        redacted
    }

    fn record_findings(&mut self, local_findings: &[Finding]) {
        for f in local_findings {
            let mut global = f.clone();
            global.start += self.emitted_raw_offset;
            global.end += self.emitted_raw_offset;
            self.findings.push(global);
        }
    }
}

/// Streaming companion to [`RedactionVault`] that restores `<<AEGIS_...>>` tokens
/// across chunked LLM outputs without leaking partial placeholder tags.
#[derive(Debug, Clone)]
pub struct StreamingRestorer {
    vault: RedactionVault,
    buffer: String,
}

impl StreamingRestorer {
    /// Creates a streaming restorer backed by a populated [`RedactionVault`].
    pub fn new(vault: RedactionVault) -> Self {
        Self {
            vault,
            buffer: String::new(),
        }
    }

    /// Feeds the next chunk and returns restored text safe to emit immediately.
    pub fn push(&mut self, chunk: &str) -> String {
        if chunk.is_empty() {
            return String::new();
        }
        self.buffer.push_str(chunk);

        // Hold back only if a partial `<<AEGIS_...` token might still be arriving.
        let safe_end = find_safe_restore_boundary(&self.buffer);
        if safe_end == 0 {
            return String::new();
        }
        let restored = self.vault.restore(&self.buffer[..safe_end]);
        self.buffer.drain(..safe_end);
        restored
    }

    /// Flushes and restores any remaining tail bytes at end-of-stream.
    pub fn finish(&mut self) -> String {
        if self.buffer.is_empty() {
            return String::new();
        }
        let restored = self.vault.restore(&self.buffer);
        self.buffer.clear();
        restored
    }
}

fn find_safe_restore_boundary(buf: &str) -> usize {
    let tag_prefix = "<<AEGIS_";
    if let Some(last_open) = buf.rfind("<<") {
        let tail = &buf[last_open..];
        // Complete token inside tail? Wait until after `>>` only if it's still unclosed.
        if !tail.contains(">>") && tail.len() <= 64 {
            let could_be_aegis = if tail.len() <= tag_prefix.len() {
                tag_prefix.starts_with(tail)
            } else {
                tail.starts_with(tag_prefix)
            };
            if could_be_aegis {
                return floor_char_boundary(buf, last_open);
            }
        }
    }
    // Also handle a lone trailing '<' which could start "<<AEGIS_".
    if buf.ends_with('<') {
        return buf.len() - 1;
    }
    buf.len()
}

fn floor_char_boundary(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}
