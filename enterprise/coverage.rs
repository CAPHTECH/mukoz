// SPDX-License-Identifier: LicenseRef-CAPHTECH-Enterprise
// Copyright (c) 2026 CAPH TECH Inc. All rights reserved.
// Governed by LICENSE-ENTERPRISE.md.

//! Enterprise instruction-exact code coverage aggregation and dead/unexercised path audit.

use crate::emu::Observation;
use crate::run::Loaded;
use serde_json::json;
use std::collections::BTreeMap;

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
