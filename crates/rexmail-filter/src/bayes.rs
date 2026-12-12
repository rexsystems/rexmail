//! A Bayes classifier over word counts (Robinson's method with Fisher's
//! combining, as in SpamBayes), and the job that learns from what people
//! do: mail in Junk is spam, mail they read in the inbox is not.

use crate::content;
use rexmail_store::Store;
use std::collections::HashMap;

/// Bayes says nothing until it has learned from this many of each.
pub const MIN_MESSAGES: u64 = 50;
/// Mail read in the inbox counts as wanted once it is a day old, so
/// spam someone opens and then moves to Junk isn't learned as wanted.
pub const HAM_AFTER: i64 = 86_400;

/// How spammy the words are, from 0 (clearly wanted) to 1 (clearly
/// spam), or `None` before enough mail has been learned.
pub fn classify(
    tokens: &[u64],
    counts: &HashMap<u64, (u32, u32)>,
    totals: (u64, u64),
) -> Option<f64> {
    let (n_spam, n_ham) = totals;
    if n_spam < MIN_MESSAGES || n_ham < MIN_MESSAGES {
        return None;
    }
    let (n_spam, n_ham) = (n_spam as f64, n_ham as f64);
    let mut probs: Vec<f64> = tokens
        .iter()
        .filter_map(|t| counts.get(t))
        .map(|&(s, h)| {
            let (s, h) = (f64::from(s), f64::from(h));
            let spam_ratio = (s / n_spam).min(1.0);
            let ham_ratio = (h / n_ham).min(1.0);
            let p = spam_ratio / (spam_ratio + ham_ratio);
            // Few sightings pull the guess toward 0.5.
            let n = s + h;
            (0.45 * 0.5 + n * p) / (0.45 + n)
        })
        .filter(|f| (f - 0.5).abs() > 0.1)
        .collect();
    if probs.is_empty() {
        return Some(0.5);
    }
    probs.sort_by(|a, b| (b - 0.5).abs().total_cmp(&(a - 0.5).abs()));
    probs.truncate(150);
    let n = probs.len();
    let ln_ham: f64 = probs.iter().map(|f| f.max(1e-200).ln()).sum();
    let ln_spam: f64 = probs.iter().map(|f| (1.0 - f).max(1e-200).ln()).sum();
    let h = chi2q(-2.0 * ln_ham, 2 * n);
    let s = chi2q(-2.0 * ln_spam, 2 * n);
    Some((1.0 + h - s) / 2.0)
}

/// The chance that a chi-square value with `v` (even) degrees of freedom
/// is at least `x2`.
fn chi2q(x2: f64, v: usize) -> f64 {
    let m = x2 / 2.0;
    let mut term = (-m).exp();
    let mut sum = term;
    for i in 1..v / 2 {
        term *= m / i as f64;
        sum += term;
    }
    sum.min(1.0)
}

/// The score Bayes adds for a probability.
pub fn points(p: f64) -> Option<(&'static str, f64)> {
    Some(match p {
        p if p >= 0.99 => ("BAYES_SPAM_99", 5.0),
        p if p >= 0.95 => ("BAYES_SPAM_95", 3.5),
        p if p >= 0.80 => ("BAYES_SPAM_80", 2.0),
        p if p <= 0.01 => ("BAYES_HAM_99", -3.0),
        p if p <= 0.05 => ("BAYES_HAM_95", -2.0),
        p if p <= 0.20 => ("BAYES_HAM_80", -1.0),
        _ => return None,
    })
}

/// Learns from up to `limit` messages. Returns how many it learned.
pub fn train(st: &Store, limit: u32) -> rexmail_store::Result<usize> {
    let mut learned = 0;
    for (account, blob, spam, relearn) in st.bayes_candidates(HAM_AFTER, limit)? {
        let raw = match st.read_blob(&blob) {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(blob, "can't read a message to learn from: {e}");
                st.set_bayes_trained(account, &blob, spam)?;
                continue;
            }
        };
        let tokens = content::read(&raw, rexmail_store::now()).tokens;
        if relearn {
            st.bayes_learn(&tokens, !spam, -1)?;
        }
        st.bayes_learn(&tokens, spam, 1)?;
        st.set_bayes_trained(account, &blob, spam)?;
        learned += 1;
    }
    Ok(learned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn learns_which_words_mean_spam() {
        let spam = content::tokenize("castiga bani", "oferta unica castiga bani acum click");
        let ham = content::tokenize("ședința de luni", "ne vedem luni la ședință cu echipa");
        let mut counts: HashMap<u64, (u32, u32)> = HashMap::new();
        for t in &spam {
            counts.entry(*t).or_default().0 += 60;
        }
        for t in &ham {
            counts.entry(*t).or_default().1 += 60;
        }
        let totals = (60, 60);
        assert!(classify(&spam, &counts, (10, 10)).is_none());
        let p_spam = classify(&spam, &counts, totals).unwrap();
        let p_ham = classify(&ham, &counts, totals).unwrap();
        assert!(p_spam > 0.99, "{p_spam}");
        assert!(p_ham < 0.01, "{p_ham}");
        let unknown = content::tokenize("", "cuvinte complet necunoscute");
        assert_eq!(classify(&unknown, &counts, totals), Some(0.5));
        assert_eq!(points(p_spam).unwrap().0, "BAYES_SPAM_99");
        assert_eq!(points(0.5), None);
    }

    #[test]
    fn chi2q_matches_known_values() {
        assert!((chi2q(0.0, 2) - 1.0).abs() < 1e-12);
        assert!((chi2q(2.0, 2) - (-1.0f64).exp()).abs() < 1e-12);
        assert!(chi2q(1000.0, 4) < 1e-100);
    }
}
