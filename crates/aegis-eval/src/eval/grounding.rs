use std::collections::HashSet;

use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

use crate::eval::text::tokenize_normalized;

/// Per-sentence grounding diagnostics against retrieved source contexts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SentenceGrounding {
    pub sentence: String,
    pub token_coverage: f64,
    pub bigram_coverage: f64,
    pub supported: bool,
    pub has_citation: bool,
}

/// Grounding & hallucination-risk report for a RAG or grounded response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GroundingReport {
    /// Fraction of sentences considered supported by `contexts` (`0.0..=1.0`).
    pub supported_ratio: f64,
    pub mean_token_coverage: f64,
    pub citation_ratio: f64,
    pub unsupported_sentences: Vec<String>,
    pub sentences: Vec<SentenceGrounding>,
}

const STOPWORDS: &[&str] = &[
    "a", "an", "and", "are", "as", "at", "be", "but", "by", "for", "from", "has", "have", "he",
    "in", "is", "it", "its", "of", "on", "or", "she", "that", "the", "their", "there", "these",
    "they", "this", "to", "was", "were", "will", "with",
];

fn citation_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\[(?:\d+|doc[_-]?\d+|source[_-]?\d+)\]").expect("valid citation regex")
    })
}

/// Measures lexical & bigram support of `response` sentences against `contexts`.
///
/// Sentences whose content-token coverage meets `support_threshold` (typical: `0.5`)
/// are marked `supported = true`.
pub fn context_grounding(
    response: &str,
    contexts: &[&str],
    support_threshold: f64,
) -> GroundingReport {
    let sentences = split_sentences(response);
    if sentences.is_empty() {
        return GroundingReport {
            supported_ratio: 1.0,
            mean_token_coverage: 1.0,
            citation_ratio: 0.0,
            unsupported_sentences: Vec::new(),
            sentences: Vec::new(),
        };
    }

    let stopwords: HashSet<&str> = STOPWORDS.iter().copied().collect();
    let mut ctx_tokens: HashSet<String> = HashSet::new();
    let mut ctx_bigrams: HashSet<(String, String)> = HashSet::new();

    for ctx in contexts {
        let toks = tokenize_normalized(ctx);
        for tok in &toks {
            if !stopwords.contains(tok.as_str()) {
                ctx_tokens.insert(tok.clone());
            }
        }
        for win in toks.windows(2) {
            ctx_bigrams.insert((win[0].clone(), win[1].clone()));
        }
    }

    let cit_re = citation_regex();
    let mut details = Vec::with_capacity(sentences.len());
    let mut unsupported_sentences = Vec::new();
    let mut coverage_sum = 0.0;
    let mut supported_count = 0usize;
    let mut cited_count = 0usize;

    for sent in sentences {
        let has_citation = cit_re.is_match(&sent);
        if has_citation {
            cited_count += 1;
        }
        let cleaned = cit_re.replace_all(&sent, " ");
        let all_tokens = tokenize_normalized(&cleaned);
        let content_tokens: Vec<String> = all_tokens
            .iter()
            .filter(|t| !stopwords.contains(t.as_str()))
            .cloned()
            .collect();

        let token_coverage = if content_tokens.is_empty() {
            1.0
        } else {
            let hits = content_tokens
                .iter()
                .filter(|t| ctx_tokens.contains(t.as_str()))
                .count();
            hits as f64 / content_tokens.len() as f64
        };

        let bigram_coverage = if all_tokens.len() < 2 {
            token_coverage
        } else {
            let total_bg = all_tokens.len() - 1;
            let hits = all_tokens
                .windows(2)
                .filter(|w| ctx_bigrams.contains(&(w[0].clone(), w[1].clone())))
                .count();
            hits as f64 / total_bg as f64
        };

        let supported = token_coverage >= support_threshold;
        if supported {
            supported_count += 1;
        } else {
            unsupported_sentences.push(sent.clone());
        }
        coverage_sum += token_coverage;

        details.push(SentenceGrounding {
            sentence: sent,
            token_coverage,
            bigram_coverage,
            supported,
            has_citation,
        });
    }

    let n = details.len() as f64;
    GroundingReport {
        supported_ratio: supported_count as f64 / n,
        mean_token_coverage: coverage_sum / n,
        citation_ratio: cited_count as f64 / n,
        unsupported_sentences,
        sentences: details,
    }
}

fn split_sentences(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    for ch in text.chars() {
        if matches!(ch, '.' | '!' | '?' | '\n') {
            let trimmed = current.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.to_string());
            }
            current.clear();
        } else {
            current.push(ch);
        }
    }
    let trimmed = current.trim();
    if !trimmed.is_empty() {
        out.push(trimmed.to_string());
    }
    out
}
