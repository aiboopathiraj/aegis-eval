use std::collections::HashMap;

use serde::{Deserialize, Serialize};

/// Precision, recall, and F1 over normalized word tokens.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct TokenScore {
    pub precision: f64,
    pub recall: f64,
    pub f1: f64,
}

/// Precision, recall, and F1 based on Longest Common Subsequence (ROUGE-L).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct RougeScore {
    pub precision: f64,
    pub recall: f64,
    pub f1: f64,
}

/// Lowercases text, strips punctuation into spaces, and collapses consecutive whitespace.
pub fn normalize_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut prev_space = true;
    for ch in text.chars() {
        if ch.is_alphanumeric() {
            for lc in ch.to_lowercase() {
                out.push(lc);
            }
            prev_space = false;
        } else if !prev_space {
            out.push(' ');
            prev_space = true;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Tokenizes text into normalized lowercase alphanumeric tokens.
pub fn tokenize_normalized(text: &str) -> Vec<String> {
    normalize_text(text)
        .split_whitespace()
        .map(ToOwned::to_owned)
        .collect()
}

/// Exact string match with optional whitespace trimming and case folding.
pub fn exact_match(predicted: &str, target: &str, case_sensitive: bool, trim: bool) -> bool {
    let p = if trim { predicted.trim() } else { predicted };
    let t = if trim { target.trim() } else { target };
    if case_sensitive {
        p == t
    } else {
        p.to_lowercase() == t.to_lowercase()
    }
}

/// Exact match after punctuation stripping, lowercasing, and whitespace normalization.
pub fn normalized_match(predicted: &str, target: &str) -> bool {
    normalize_text(predicted) == normalize_text(target)
}

/// Computes Unicode character-level Levenshtein edit distance.
pub fn levenshtein_distance(a: &str, b: &str) -> usize {
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    let n = a_chars.len();
    let m = b_chars.len();
    if n == 0 {
        return m;
    }
    if m == 0 {
        return n;
    }

    let mut prev: Vec<usize> = (0..=m).collect();
    let mut curr = vec![0usize; m + 1];

    for (i, &ca) in a_chars.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &cb) in b_chars.iter().enumerate() {
            let cost = usize::from(ca != cb);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[m]
}

/// Normalized Levenshtein similarity in `0.0..=1.0` (`1.0` means identical).
pub fn levenshtein_similarity(a: &str, b: &str) -> f64 {
    let max_len = a.chars().count().max(b.chars().count());
    if max_len == 0 {
        return 1.0;
    }
    let dist = levenshtein_distance(a, b);
    1.0 - (dist as f64 / max_len as f64)
}

/// Computes SQuAD-style multiset token precision, recall, and F1 over normalized tokens.
pub fn token_f1(predicted: &str, target: &str) -> TokenScore {
    let pred_tokens = tokenize_normalized(predicted);
    let target_tokens = tokenize_normalized(target);

    if pred_tokens.is_empty() && target_tokens.is_empty() {
        return TokenScore {
            precision: 1.0,
            recall: 1.0,
            f1: 1.0,
        };
    }
    if pred_tokens.is_empty() || target_tokens.is_empty() {
        return TokenScore {
            precision: 0.0,
            recall: 0.0,
            f1: 0.0,
        };
    }

    let mut target_counts: HashMap<&str, usize> = HashMap::new();
    for tok in &target_tokens {
        *target_counts.entry(tok.as_str()).or_insert(0) += 1;
    }

    let mut common = 0usize;
    for tok in &pred_tokens {
        if let Some(cnt) = target_counts.get_mut(tok.as_str()) {
            if *cnt > 0 {
                *cnt -= 1;
                common += 1;
            }
        }
    }

    if common == 0 {
        return TokenScore {
            precision: 0.0,
            recall: 0.0,
            f1: 0.0,
        };
    }

    let precision = common as f64 / pred_tokens.len() as f64;
    let recall = common as f64 / target_tokens.len() as f64;
    let f1 = 2.0 * precision * recall / (precision + recall);
    TokenScore {
        precision,
        recall,
        f1,
    }
}

/// Computes ROUGE-L (Longest Common Subsequence) precision, recall, and F1 over normalized tokens.
pub fn rouge_l(predicted: &str, target: &str) -> RougeScore {
    let pred_tokens = tokenize_normalized(predicted);
    let target_tokens = tokenize_normalized(target);

    if pred_tokens.is_empty() && target_tokens.is_empty() {
        return RougeScore {
            precision: 1.0,
            recall: 1.0,
            f1: 1.0,
        };
    }
    if pred_tokens.is_empty() || target_tokens.is_empty() {
        return RougeScore {
            precision: 0.0,
            recall: 0.0,
            f1: 0.0,
        };
    }

    let lcs = lcs_len(&pred_tokens, &target_tokens);
    if lcs == 0 {
        return RougeScore {
            precision: 0.0,
            recall: 0.0,
            f1: 0.0,
        };
    }

    let precision = lcs as f64 / pred_tokens.len() as f64;
    let recall = lcs as f64 / target_tokens.len() as f64;
    let f1 = 2.0 * precision * recall / (precision + recall);
    RougeScore {
        precision,
        recall,
        f1,
    }
}

/// Computes smoothed sentence BLEU up to `max_n` (typically 4), returning a score in `0.0..=1.0`.
pub fn bleu_n(predicted: &str, target: &str, max_n: usize) -> f64 {
    let max_n = max_n.clamp(1, 4);
    let pred = tokenize_normalized(predicted);
    let ref_toks = tokenize_normalized(target);

    if pred.is_empty() && ref_toks.is_empty() {
        return 1.0;
    }
    if pred.is_empty() || ref_toks.is_empty() {
        return 0.0;
    }

    let effective_n = max_n.min(pred.len()).min(ref_toks.len());
    if effective_n == 0 {
        return 0.0;
    }

    let mut log_sum = 0.0;
    for n in 1..=effective_n {
        let pred_ngrams = count_ngrams(&pred, n);
        let ref_ngrams = count_ngrams(&ref_toks, n);

        let total_pred: usize = pred_ngrams.values().sum();
        let mut clipped = 0usize;
        for (gram, &p_cnt) in &pred_ngrams {
            if let Some(&r_cnt) = ref_ngrams.get(gram) {
                clipped += p_cnt.min(r_cnt);
            }
        }

        // Add-1 smoothing for n >= 2 (Chen & Cherry method 1) so short texts stay informative.
        let precision = if n == 1 {
            if clipped == 0 {
                return 0.0;
            }
            clipped as f64 / total_pred as f64
        } else {
            (clipped as f64 + 1.0) / (total_pred as f64 + 1.0)
        };
        log_sum += precision.ln();
    }

    let geo_mean = (log_sum / effective_n as f64).exp();
    let bp = if pred.len() > ref_toks.len() {
        1.0
    } else {
        (1.0 - (ref_toks.len() as f64 / pred.len() as f64)).exp()
    };
    (bp * geo_mean).clamp(0.0, 1.0)
}

fn lcs_len(a: &[String], b: &[String]) -> usize {
    let mut prev = vec![0usize; b.len() + 1];
    let mut curr = vec![0usize; b.len() + 1];
    for ta in a {
        for (j, tb) in b.iter().enumerate() {
            curr[j + 1] = if ta == tb {
                prev[j] + 1
            } else {
                prev[j + 1].max(curr[j])
            };
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b.len()]
}

fn count_ngrams(tokens: &[String], n: usize) -> HashMap<&[String], usize> {
    let mut counts = HashMap::new();
    for win in tokens.windows(n) {
        *counts.entry(win).or_insert(0) += 1;
    }
    counts
}
