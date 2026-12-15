// SPDX-License-Identifier: LicenseRef-CAPHTECH-Enterprise
// Copyright (c) 2026 CAPH TECH Inc. All rights reserved.
// Governed by LICENSE-ENTERPRISE.md.

//! Enterprise instruction-exact code coverage aggregation and dead/unexercised path audit.

use crate::emu::{Observation, Stop};
use crate::judge::{ClaimSummary, Eval};
use crate::run::Loaded;
use crate::spec::sha256_hex;
use serde_json::json;
use std::collections::BTreeMap;
use std::path::Path;

/// Code bytes covered by the instructions any case executed `(address, size)`, and the gaps left.
pub fn compute_coverage(l: &Loaded, observations: &[Observation]) -> (serde_json::Value, Vec<String>) {
    let mut insns: BTreeMap<u64, u64> = BTreeMap::new();
    for &(a, n) in observations.iter().flat_map(|o| &o.visited) {
        let e = insns.entry(a).or_insert(0);
        *e = (*e).max(n);
    }
    let mut ranges: Vec<(u64, u64)> = l.image.code_ranges.iter().copied().filter(|(lo, hi)| hi > lo).collect();
    ranges.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (lo, hi) in ranges {
        match merged.last_mut() {
            Some(last) if lo <= last.1 => last.1 = last.1.max(hi),
            _ => merged.push((lo, hi)),
        }
    }
    let (mut total_bytes, mut executed_pcs, mut executed_bytes) = (0u64, 0u64, 0u64);
    let mut gaps: Vec<serde_json::Value> = Vec::new();
    let mut unexercised = false;
    let mut gap = |from: u64, to: u64| {
        unexercised |= to - from >= 16;
        gaps.push(json!({
            "start": l.image.locate(from),
            "end": l.image.locate(to),
            "start_addr": format!("0x{from:x}"),
            "end_addr": format!("0x{to:x}"),
            "bytes": to - from,
        }));
    };
    for (lo, hi) in merged {
        total_bytes += hi - lo;
        let mut cursor = lo;
        for (&a, &n) in insns.range(lo..hi) {
            executed_pcs += 1;
            let end = a.saturating_add(n).min(hi);
            if a > cursor {
                gap(cursor, a);
            }
            executed_bytes += end.saturating_sub(a.max(cursor));
            cursor = cursor.max(end);
        }
        if cursor < hi {
            gap(cursor, hi);
        }
    }
    let pct = if total_bytes == 0 {
        0.0
    } else {
        ((executed_bytes as f64 * 10000.0) / total_bytes as f64).round() / 100.0
    };
    let warnings = if !observations.is_empty() && unexercised {
        vec!["UNEXERCISED_CODE_PATH".to_string()]
    } else {
        Vec::new()
    };
    let cov = json!({
        "total_code_bytes": total_bytes,
        "executed_pcs": executed_pcs,
        "executed_bytes": executed_bytes,
        "coverage_pct": pct,
        "unexecuted_ranges": gaps,
    });
    (cov, warnings)
}

/// Comparative instruction-exact code coverage and unexercised fallback-path warnings for `mukoz compare`.
pub fn compute_comparative_coverage(
    ref_l: &Loaded,
    ref_emulated: bool,
    ref_observations: &[Observation],
    cand_l: &Loaded,
    cand_emulated: bool,
    cand_observations: &[Observation],
) -> (serde_json::Value, Vec<String>, Option<serde_json::Value>) {
    let mut warnings = Vec::new();
    let ref_cov = if ref_emulated {
        let ref_ran = ref_observations
            .iter()
            .any(|o| !matches!(o.stop, Stop::SetupError { .. } | Stop::EngineError { .. }));
        let (cov, w) = compute_coverage(ref_l, ref_observations);
        if ref_ran && w.iter().any(|x| x == "UNEXERCISED_CODE_PATH") {
            warnings.push("REFERENCE_UNEXERCISED_CODE_PATH".to_string());
        }
        cov
    } else {
        json!(null)
    };
    let (cand_cov, cand_cov_opt) = if cand_emulated {
        let cand_ran = cand_observations
            .iter()
            .any(|o| !matches!(o.stop, Stop::SetupError { .. } | Stop::EngineError { .. }));
        let (cov, w) = compute_coverage(cand_l, cand_observations);
        if cand_ran && w.iter().any(|x| x == "UNEXERCISED_CODE_PATH") {
            warnings.push("CANDIDATE_UNEXERCISED_CODE_PATH".to_string());
        }
        (cov.clone(), Some(cov))
    } else {
        (json!(null), None)
    };
    let coverage = json!({
        "reference": ref_cov,
        "candidate": cand_cov,
    });
    (coverage, warnings, cand_cov_opt)
}

/// Whether `executed / total` is below `min_pct` percent, judged on the exact byte counts.
///
/// `coverage_pct` in the report is rounded to two decimals for display; gating on it would accept
/// e.g. 19999 of 20000 bytes (99.995%, shown as `100.0`) under `--min-cand-coverage 100`.
/// No code bytes at all is never enough coverage.
fn coverage_below_minimum(executed: u64, total: u64, min_pct: f64) -> bool {
    total == 0 || (executed as f64) * 100.0 < min_pct * (total as f64)
}

pub struct CoverageGateOutcome {
    pub summary: ClaimSummary,
    pub finding: Option<serde_json::Value>,
    pub store_item: Option<(String, serde_json::Value)>,
}

/// Evaluate `audit.candidate_coverage` when `--min-cand-coverage <pct>` is requested in `mukoz compare`.
#[allow(clippy::too_many_arguments)]
pub fn eval_candidate_coverage_gate(
    min_pct: f64,
    run_id: &str,
    context: &str,
    cand_suite: &Path,
    cand_l: &Loaded,
    cand_target: &str,
    cand_platform: serde_json::Value,
    cand_emulated: bool,
    cand_cov_opt: Option<&serde_json::Value>,
    cand_observations: &[Observation],
    cand_emu_cases: usize,
    completed: usize,
    skipped: usize,
) -> anyhow::Result<CoverageGateOutcome> {
    let mut s = ClaimSummary {
        property: "audit.candidate_coverage".into(),
        evaluation: Eval::NotEvaluated,
        cases_satisfied: 0,
        cases_violated: 0,
        cases_inconclusive: 0,
        cases_not_evaluated: skipped,
        inconclusive_reasons: BTreeMap::new(),
        not_evaluated_reasons: BTreeMap::new(),
        counterexamples: Vec::new(),
    };
    let mut finding = None;
    let mut store_item = None;

    if completed == 0 {
        s.evaluation = Eval::NotEvaluated;
    } else if !cand_emulated || cand_emu_cases == 0 || cand_cov_opt.is_none() {
        s.evaluation = Eval::NotEvaluated;
        s.cases_not_evaluated = completed + skipped;
        s.not_evaluated_reasons.insert("EMULATED_COVERAGE_UNAVAILABLE".into(), completed);
    } else if cand_emu_cases < completed {
        let missing = completed - cand_emu_cases;
        s.evaluation = Eval::NotEvaluated;
        s.cases_not_evaluated = missing + skipped;
        s.not_evaluated_reasons.insert("EMULATED_COVERAGE_UNAVAILABLE".into(), missing);
    } else if skipped > 0 {
        s.evaluation = Eval::NotEvaluated;
        s.cases_not_evaluated = skipped;
        s.not_evaluated_reasons.insert("FAIL_FAST_SKIPPED".into(), skipped);
    } else {
        let incomplete = cand_observations
            .iter()
            .filter(|o| !matches!(o.stop, Stop::Returned | Stop::Exited { .. }))
            .count();
        if incomplete > 0 {
            s.evaluation = Eval::NotEvaluated;
            s.cases_not_evaluated = incomplete;
            s.not_evaluated_reasons.insert("INCOMPLETE_CANDIDATE_EXECUTION".into(), incomplete);
        } else {
            let cand_cov = cand_cov_opt.expect("cand_cov_opt checked Some");
            let cov_pct = cand_cov["coverage_pct"].as_f64().unwrap_or(0.0);
            let executed = cand_cov["executed_bytes"].as_u64().unwrap_or(0);
            let total = cand_cov["total_code_bytes"].as_u64().unwrap_or(0);
            if coverage_below_minimum(executed, total, min_pct) {
                s.evaluation = Eval::Violated;
                s.cases_violated = completed;
                let fd_id = format!(
                    "fd-{}",
                    &sha256_hex(format!("{run_id}audit.candidate_coverage").as_bytes())[..12]
                );
                let detail = json!({
                    "coverage_pct": cov_pct,
                    "min_required_pct": min_pct,
                    "total_code_bytes": cand_cov["total_code_bytes"],
                    "executed_bytes": cand_cov["executed_bytes"],
                    "executed_pcs": cand_cov["executed_pcs"],
                    "unexecuted_ranges": cand_cov["unexecuted_ranges"],
                });
                let item = json!({
                    "kind": "finding",
                    "id": fd_id,
                    "run_id": run_id,
                    "subject_context": context,
                    "suite": std::fs::canonicalize(cand_suite)?.display().to_string(),
                    "artifact": {
                        "path": std::fs::canonicalize(&cand_l.artifact_path)?.display().to_string(),
                        "digest": cand_l.artifact_digest,
                    },
                    "modules": cand_l.modules.iter().map(|(n, p)| json!({
                        "name": n,
                        "path": std::fs::canonicalize(p).map(|p| p.display().to_string()).unwrap_or_default(),
                    })).collect::<Vec<_>>(),
                    "contract": { "id": cand_l.contract.id, "digest": cand_l.contract.digest },
                    "binding": { "id": cand_l.binding.id, "digest": cand_l.binding.digest },
                    "target": cand_target,
                    "property": "audit.candidate_coverage",
                    "failure_predicate": "COVERAGE_BELOW_MINIMUM",
                    "detail": detail,
                    "execution_platform": cand_platform,
                    "executor": "emulated",
                });
                finding = Some(json!({
                    "finding_id": fd_id,
                    "property": "audit.candidate_coverage",
                    "reason": "COVERAGE_BELOW_MINIMUM",
                    "detail": detail,
                }));
                store_item = Some((fd_id, item));
            } else {
                s.evaluation = Eval::SatisfiedInScope;
                s.cases_satisfied = completed;
            }
        }
    }

    Ok(CoverageGateOutcome { summary: s, finding, store_item })
}

#[cfg(test)]
mod tests {
    use super::coverage_below_minimum;

    #[test]
    fn gate_uses_exact_bytes_not_the_rounded_percentage() {
        // 99.995% is displayed as 100.0 but is below a 100% minimum.
        assert!(coverage_below_minimum(19_999, 20_000, 100.0));
        assert!(!coverage_below_minimum(19_999, 20_000, 99.99));
        assert!(!coverage_below_minimum(20_000, 20_000, 100.0));
        assert!(!coverage_below_minimum(95, 100, 95.0));
        assert!(coverage_below_minimum(94, 100, 95.0));
        assert!(coverage_below_minimum(0, 0, 0.01));
    }
}
