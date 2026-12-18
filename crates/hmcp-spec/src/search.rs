//! Ranked text search over operations, for `describe`.
use crate::Operation;
use std::collections::HashMap;

const K1: f64 = 1.2;
const B: f64 = 0.75;

/// Lower-case word tokens; camelCase and snake_case split, a plural trailing "s" folded.
fn tokens(text: &str) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut out: Vec<String> = Vec::new();
    let mut cur = String::new();
    let flush = |cur: &mut String, out: &mut Vec<String>| {
        if !cur.is_empty() {
            out.push(stem(&cur.to_lowercase()));
            cur.clear();
        }
    };
    for i in 0..chars.len() {
        let c = chars[i];
        if !c.is_alphanumeric() {
            flush(&mut cur, &mut out);
            continue;
        }
        if let Some(&prev) = cur.chars().last().as_ref() {
            let next_lower = chars.get(i + 1).is_some_and(|n| n.is_lowercase());
            // fooBar -> foo|Bar, and HTTPServer -> HTTP|Server
            if (prev.is_lowercase() && c.is_uppercase())
                || (prev.is_uppercase() && c.is_uppercase() && next_lower)
            {
                flush(&mut cur, &mut out);
            }
        }
        cur.push(c);
    }
    flush(&mut cur, &mut out);
    out
}

fn stem(t: &str) -> String {
    if t.len() > 4 && t.ends_with("ies") {
        format!("{}y", &t[..t.len() - 3])
    } else if t.len() > 3 && t.ends_with('s') && !t.ends_with("ss") {
        t[..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

/// Indices into `ops`, best match first. Operation id, tags and summary count most, then the path, then the
/// description (a weighted BM25). Ties break by operation id, so the order is deterministic. An empty query returns the
/// first `limit` operations by id; otherwise only operations that match at least one word are returned.
pub fn search_operations(ops: &[Operation], query: &str, limit: usize) -> Vec<usize> {
    if limit == 0 {
        return Vec::new();
    }
    let q: Vec<String> = {
        let mut t = tokens(query);
        t.sort();
        t.dedup();
        t
    };
    let by_id =
        |a: &usize, b: &usize| (&ops[*a].operation_id, *a).cmp(&(&ops[*b].operation_id, *b));
    if q.is_empty() {
        let mut all: Vec<usize> = (0..ops.len()).collect();
        all.sort_by(by_id);
        all.truncate(limit);
        return all;
    }

    // Weighted term frequencies per operation.
    let mut tfs: Vec<HashMap<String, f64>> = Vec::with_capacity(ops.len());
    let mut lens: Vec<f64> = Vec::with_capacity(ops.len());
    for o in ops {
        let mut tf: HashMap<String, f64> = HashMap::new();
        let mut len = 0.0;
        let mut add = |text: &str, w: f64| {
            for t in tokens(text) {
                *tf.entry(t).or_insert(0.0) += w;
                len += w;
            }
        };
        add(&o.operation_id, 3.0);
        add(&o.summary, 2.0);
        for t in &o.tags {
            add(t, 2.0);
        }
        add(&o.path, 1.5);
        add(&o.description, 1.0);
        tfs.push(tf);
        lens.push(len);
    }
    let n = ops.len() as f64;
    let avg = (lens.iter().sum::<f64>() / n.max(1.0)).max(1.0);
    let idf: Vec<f64> = q
        .iter()
        .map(|t| {
            let df = tfs.iter().filter(|tf| tf.contains_key(t)).count() as f64;
            (1.0 + (n - df + 0.5) / (df + 0.5)).ln()
        })
        .collect();

    let mut scored: Vec<(usize, f64)> = Vec::new();
    for (i, tf) in tfs.iter().enumerate() {
        let mut score = 0.0;
        for (t, idf) in q.iter().zip(&idf) {
            if let Some(&f) = tf.get(t) {
                score += idf * f * (K1 + 1.0) / (f + K1 * (1.0 - B + B * lens[i] / avg));
            }
        }
        if score > 0.0 {
            scored.push((i, score));
        }
    }
    scored.sort_by(|a, b| {
        b.1.partial_cmp(&a.1)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| by_id(&a.0, &b.0))
    });
    scored.truncate(limit);
    scored.into_iter().map(|(i, _)| i).collect()
}
