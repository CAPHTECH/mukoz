//! Security hygiene checks on compiled/binary routines:
//! - `security.trace_oblivious`: ISA-level control-flow and memory-access trace independence of `secret` inputs
//! - `security.stack_secret_free`: secret-independence of any stack residue left below entry SP on return
//! - `security.stack_zeroed`: every stack byte written below entry SP is zeroed on return

use crate::emu::{Executor, Observation, Stop, TraceMode};
use crate::expr::{self, EvalCtx, Ty, Value, mask};
use crate::judge::{CaseClaim, Eval};
use crate::plan::{Case, SplitMix64};
use crate::run::{Loaded, requires_hold, values_json};
use crate::spec::{Contract, Isa, Suite, VarType, SecuritySpec};
use serde_json::{Value as J, json};
use std::collections::BTreeMap;

pub const PROP_TRACE_OBLIVIOUS: &str = "security.trace_oblivious";
pub const PROP_STACK_SECRET_FREE: &str = "security.stack_secret_free";
pub const PROP_STACK_ZEROED: &str = "security.stack_zeroed";

pub fn properties(contract: &Contract) -> Vec<String> {
    let mut out = Vec::new();
    if contract.security.trace_oblivious {
        out.push(PROP_TRACE_OBLIVIOUS.to_string());
    }
    if contract.security.stack_secret_free {
        out.push(PROP_STACK_SECRET_FREE.to_string());
    }
    if contract.security.stack_zeroed {
        out.push(PROP_STACK_ZEROED.to_string());
    }
    out
}

pub fn is_paired_property(property: &str) -> bool {
    matches!(property, PROP_TRACE_OBLIVIOUS | PROP_STACK_SECRET_FREE)
}

fn claim(property: &str, eval: Eval, reason: Option<&str>, detail: Option<J>) -> CaseClaim {
    CaseClaim { property: property.to_string(), eval, reason: reason.map(str::to_string), detail }
}

pub fn stop_reason(stop: &Stop) -> Option<&'static str> {
    match stop {
        Stop::Returned | Stop::Exited { .. } => None,
        Stop::UnsupportedSyscall { .. } => Some("UNSUPPORTED_DURING_RUN"),
        Stop::OutputLimit { .. } => Some("OUTPUT_LIMIT"),
        Stop::BadReturn { .. } => Some("BAD_RETURN"),
        Stop::MemoryViolation { .. } => Some("STOPPED_BY_MEMORY_VIOLATION"),
        Stop::LeftCode { .. } => Some("LEFT_CODE_REGION"),
        Stop::InvalidInstruction { .. } => Some("UNSUPPORTED_DURING_RUN"),
        Stop::ForbiddenEffect { .. } => Some("STOPPED_BY_FORBIDDEN_EFFECT"),
        Stop::ReservedRegisterUsed { .. } => Some("STOPPED_BY_RESERVED_REGISTER"),
        Stop::BudgetExhausted { .. } => Some("BUDGET_EXHAUSTED"),
        Stop::Timeout { .. } => Some("TIMEOUT"),
        Stop::EngineError { .. } => Some("ENGINE_ERROR"),
        Stop::SetupError { .. } => Some("SETUP_ERROR"),
    }
}

fn sp_offset(addr: u64, entry_sp: u64) -> i64 {
    (addr as i128 - entry_sp as i128) as i64
}

fn insn_json(l: &Loaded, addr: u64) -> J {
    let max_w = match l.binding.target.isa {
        Isa::Aarch64 => 4,
        Isa::X86_64 => 15,
    };
    let bytes = (1..=max_w)
        .rev()
        .find_map(|n| l.image.code_bytes(addr, n))
        .map(expr::hex)
        .unwrap_or_default();
    json!({
        "offset": l.image.locate(addr),
        "bytes": bytes,
    })
}

pub fn judge_stack_zeroed(obs: &Observation, contract: &Contract, case: &Case) -> CaseClaim {
    if !matches!(obs.stop, Stop::Returned) {
        return claim(PROP_STACK_ZEROED, Eval::Inconclusive, stop_reason(&obs.stop), None);
    }
    if !obs.stack_watch_supported {
        return claim(PROP_STACK_ZEROED, Eval::Inconclusive, Some("STACK_WATCH_UNAVAILABLE"), None);
    }
    let Some(bytes) = &obs.stack_after else {
        return claim(PROP_STACK_ZEROED, Eval::Inconclusive, Some("OBSERVATION_ERROR"), None);
    };
    if bytes.is_empty() || bytes.iter().all(|&b| b == 0) {
        return claim(PROP_STACK_ZEROED, Eval::SatisfiedInScope, None, None);
    }
    let (lo, _) = obs.stack_written_range.unwrap_or((obs.entry_sp, obs.entry_sp));
    let nonzero_bytes = bytes.iter().filter(|&&b| b != 0).count();
    let first_idx = bytes.iter().position(|&b| b != 0).unwrap_or(0);
    let mut dirty_ranges = Vec::new();
    let mut i = 0;
    while i < bytes.len() && dirty_ranges.len() < 8 {
        if bytes[i] == 0 {
            i += 1;
            continue;
        }
        let s = i;
        while i < bytes.len() && bytes[i] != 0 {
            i += 1;
        }
        let hex_end = i.min(s + 64);
        dirty_ranges.push(json!({
            "sp_offset": sp_offset(lo + s as u64, obs.entry_sp),
            "len": i - s,
            "hex": expr::hex(&bytes[s..hex_end]),
        }));
    }
    let mut secret_matches = Vec::new();
    for (prefix, m) in [("input", &contract.inputs), ("before", &contract.state)] {
        for (name, vt) in m {
            if !vt.secret || vt.ty != Ty::Bytes {
                continue;
            }
            let key = format!("{prefix}.{name}");
            if let Some(Value::Bytes(sb)) = case.values.get(&key) {
                if sb.len() >= 4 && bytes.len() >= sb.len() {
                    if let Some(pos) = bytes.windows(sb.len()).position(|w| w == sb.as_slice()) {
                        secret_matches.push(json!({
                            "variable": key,
                            "sp_offset": sp_offset(lo + pos as u64, obs.entry_sp),
                            "len": sb.len(),
                        }));
                    }
                }
            }
        }
    }
    claim(
        PROP_STACK_ZEROED,
        Eval::Violated,
        Some("STACK_RESIDUE_NONZERO"),
        Some(json!({
            "nonzero_bytes": nonzero_bytes,
            "stack_written_bytes": bytes.len(),
            "first_sp_offset": sp_offset(lo + first_idx as u64, obs.entry_sp),
            "dirty_ranges": dirty_ranges,
            "secret_matches": secret_matches,
        })),
    )
}

fn adjust_byte(b: u8, alphabet: Option<&str>) -> u8 {
    match alphabet {
        Some("nonzero") => if b == 0 { 1 } else { b },
        Some("ascii") => 0x20 + (b % 95),
        _ => b,
    }
}

fn flip_byte(b: u8, alphabet: Option<&str>) -> u8 {
    match alphabet {
        Some("ascii") => {
            let flipped = if b >= 0x20 && b <= 0x7e { 0x20 + (((b - 0x20) ^ 1) % 95) } else { 0x41 };
            if flipped == b { if b == b'a' { b'b' } else { b'a' } } else { flipped }
        }
        Some("nonzero") => {
            let flipped = b ^ 1;
            if flipped == 0 { 2 } else { flipped }
        }
        _ => b ^ 1,
    }
}

fn mutate_bytes(orig: &[u8], strategy: usize, alphabet: Option<&str>, rng: &mut SplitMix64) -> Vec<u8> {
    let n = orig.len();
    if n == 0 {
        return Vec::new();
    }
    let mut out = orig.to_vec();
    match strategy % 5 {
        0 => {
            for b in &mut out {
                *b = match alphabet {
                    Some("ascii") => {
                        let base = b.wrapping_sub(0x20) % 95;
                        0x20 + ((base ^ 0x3f) % 95)
                    }
                    Some("nonzero") => {
                        let inv = *b ^ 0xff;
                        if inv == 0 { 1 } else { inv }
                    }
                    _ => *b ^ 0xff,
                };
            }
        }
        1 => out[0] = flip_byte(out[0], alphabet),
        2 => out[n - 1] = flip_byte(out[n - 1], alphabet),
        3 => out[n / 2] = flip_byte(out[n / 2], alphabet),
        _ => {
            for b in &mut out {
                *b = adjust_byte((rng.next() & 0xff) as u8, alphabet);
            }
            if out == orig {
                out[0] = flip_byte(out[0], alphabet);
            }
        }
    }
    out
}

fn eval_bv_max(suite: &Suite, name: &str, w: u8, values: &expr::ValEnv) -> u64 {
    let m = mask(w);
    let Some(src) = suite.vars.get(name).and_then(|g| g.max.as_deref()) else {
        return m;
    };
    let empty = BTreeMap::new();
    let Ok(e) = expr::parse(src) else { return m };
    match expr::eval(&e, &EvalCtx { vars: values, region_addrs: &empty }) {
        Ok(Value::Bv(_, x)) => x.min(m),
        _ => m,
    }
}

fn mutate_bv(orig: u64, cap: u64, variant: usize, rng: &mut SplitMix64) -> Option<u64> {
    let random = if cap == u64::MAX { rng.next() } else { rng.below(cap + 1) };
    let cands = if orig == 0 {
        [1, cap, 2, random]
    } else {
        [0, orig ^ 1, orig ^ cap, random]
    };
    for offset in 0..cands.len() {
        let pick = cands[(variant + offset) % cands.len()];
        if pick != orig && pick <= cap {
            return Some(pick);
        }
    }
    None
}

fn secrets(contract: &Contract) -> impl Iterator<Item = (String, String, VarType)> + '_ {
    [("input", &contract.inputs), ("before", &contract.state)].into_iter().flat_map(|(prefix, vars)| {
        vars.iter().filter(|(_, vt)| vt.secret).map(move |(name, &vt)| (format!("{prefix}.{name}"), name.clone(), vt))
    })
}

pub fn valid_pair(contract: &Contract, base: &Case, alt: &Case) -> bool {
    base.filler_seed == alt.filler_seed && base.values != alt.values
        && requires_hold(contract, &alt.values)
        && base.values.iter().all(|(key, value)| {
            let Some(other) = alt.values.get(key) else { return false };
            value == other || (secrets(contract).any(|(k, _, _)| k == *key)
                && !matches!((value, other), (Value::Bytes(a), Value::Bytes(b)) if a.len() != b.len()))
        })
}

pub fn pairs(contract: &Contract, suite: &Suite, base: &Case, idx: usize) -> Vec<Case> {
    if !contract.security.paired() {
        return Vec::new();
    }
    if let Some(values) = &base.paired_values {
        return vec![Case {
            id: format!("{}-secpair", base.id),
            origin: base.origin.clone(),
            values: values.clone(),
            filler_seed: base.filler_seed,
            paired_values: None,
        }];
    }
    // idx counts generated cases only, so adding regressions does not change the probes.
    let vars: Vec<_> = secrets(contract).collect();
    // Preserve the original joint or equal-buffer probe, then isolate each secret.
    let mut out: Vec<_> = mutate(contract, suite, base, idx, &vars).into_iter().collect();
    if vars.len() > 1 {
        for var in &vars {
            if let Some(alt) = mutate(contract, suite, base, idx, std::slice::from_ref(var))
                && !out.iter().any(|c| c.values == alt.values)
            {
                out.push(alt);
            }
        }
    }
    out
}

fn mutate(contract: &Contract, suite: &Suite, base: &Case, seed_idx: usize, secrets: &[(String, String, VarType)]) -> Option<Case> {
    let secret_bytes_keys: Vec<(String, String)> = secrets
        .iter()
        .filter(|(k, _, vt)| vt.ty == Ty::Bytes && matches!(base.values.get(k), Some(Value::Bytes(b)) if !b.is_empty()))
        .map(|(k, n, _)| (k.clone(), n.clone()))
        .collect();

    let mut rng = SplitMix64::new(base.filler_seed ^ (seed_idx as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x517cc1b727220a95);

    for variant in 0..12usize {
        let mut alt_values = base.values.clone();
        // When there are multiple secret byte buffers of the same length (e.g. ct_memcmp),
        // also generate equal vs single-byte-differing pairs at first/middle/last byte.
        if secret_bytes_keys.len() >= 2 && variant < 3 {
            let (k0, _) = &secret_bytes_keys[0];
            let (k1, n1) = &secret_bytes_keys[1];
            if let (Some(Value::Bytes(b0)), Some(Value::Bytes(b1))) = (base.values.get(k0), base.values.get(k1)) {
                if b0.len() == b1.len() && !b0.is_empty() {
                    let alpha = suite.vars.get(n1).and_then(|g| g.bytes.as_deref());
                    let mutated = match variant {
                        0 => {
                            if b0 != b1 {
                                b0.clone()
                            } else {
                                let mut c = b0.clone();
                                c[0] = flip_byte(c[0], alpha);
                                c
                            }
                        }
                        1 => {
                            let mut c = b0.clone();
                            let last = c.len() - 1;
                            c[last] = flip_byte(c[last], alpha);
                            c
                        }
                        _ => {
                            let mut c = b0.clone();
                            let mid = c.len() / 2;
                            c[mid] = flip_byte(c[mid], alpha);
                            c
                        }
                    };
                    alt_values.insert(k1.clone(), Value::Bytes(mutated));
                    if alt_values != base.values && requires_hold(contract, &alt_values) {
                        return Some(Case {
                            id: format!("{}-secpair", base.id),
                            origin: base.origin.clone(),
                            values: alt_values,
                            filler_seed: base.filler_seed,
                            paired_values: None,
                        });
                    }
                }
            }
        }

        for (key, name, vt) in secrets {
            let Some(cur) = base.values.get(key) else { continue };
            match (cur, vt.ty) {
                (Value::Bool(b), Ty::Bool) => {
                    alt_values.insert(key.clone(), Value::Bool(!b));
                }
                (Value::Bv(w, v), Ty::Bv(_)) => {
                    let max_val = eval_bv_max(suite, name, *w, &base.values);
                    if let Some(nv) = mutate_bv(*v, max_val, variant + seed_idx, &mut rng) {
                        alt_values.insert(key.clone(), Value::bv(*w, nv));
                    }
                }
                (Value::Bytes(b), Ty::Bytes) if !b.is_empty() => {
                    let alpha = suite.vars.get(name).and_then(|g| g.bytes.as_deref());
                    let nb = mutate_bytes(b, variant + seed_idx, alpha, &mut rng);
                    alt_values.insert(key.clone(), Value::Bytes(nb));
                }
                _ => {}
            }
        }
        if alt_values != base.values && requires_hold(contract, &alt_values) {
            return Some(Case {
                id: format!("{}-secpair", base.id),
                origin: base.origin.clone(),
                values: alt_values,
                filler_seed: base.filler_seed,
                paired_values: None,
            });
        }
    }
    None
}

pub fn judge_trace_oblivious(
    l: &Loaded,
    exec: &Executor,
    base: &Case,
    alt: &Case,
    obs_a: &Observation,
    obs_b: &Observation,
    collect_detail: bool,
) -> CaseClaim {
    let (Some(pc_ha), Some(mem_ha)) = (&obs_a.trace_pc_hash, &obs_a.trace_mem_hash) else {
        return claim(PROP_TRACE_OBLIVIOUS, Eval::Inconclusive, Some("TRACE_UNAVAILABLE"), None);
    };
    let (Some(pc_hb), Some(mem_hb)) = (&obs_b.trace_pc_hash, &obs_b.trace_mem_hash) else {
        return claim(PROP_TRACE_OBLIVIOUS, Eval::Inconclusive, Some("TRACE_UNAVAILABLE"), None);
    };

    let ret_a = matches!(obs_a.stop, Stop::Returned);
    let ret_b = matches!(obs_b.stop, Stop::Returned);
    if std::mem::discriminant(&obs_a.stop) != std::mem::discriminant(&obs_b.stop) {
        return claim(
            PROP_TRACE_OBLIVIOUS,
            Eval::Violated,
            Some("SECRET_DEPENDENT_STOP"),
            Some(json!({
                "stop_a": obs_a.stop,
                "stop_b": obs_b.stop,
                "case_a_inputs": values_json(base),
                "case_b_inputs": values_json(alt),
            })),
        );
    }
    if !ret_a || !ret_b {
        return claim(PROP_TRACE_OBLIVIOUS, Eval::Inconclusive, stop_reason(&obs_a.stop), None);
    }

    if pc_ha == pc_hb && mem_ha == mem_hb {
        return claim(PROP_TRACE_OBLIVIOUS, Eval::SatisfiedInScope, None, None);
    }

    let pc_differs = pc_ha != pc_hb;
    let default_reason = if pc_differs { "SECRET_DEPENDENT_CONTROL_FLOW" } else { "SECRET_DEPENDENT_MEMORY_ACCESS" };

    if !collect_detail {
        return claim(
            PROP_TRACE_OBLIVIOUS,
            Eval::Violated,
            Some(default_reason),
            Some(json!({
                "case_a_inputs": values_json(base),
                "case_b_inputs": values_json(alt),
            })),
        );
    }

    let full_a = exec.run_with_trace(base, TraceMode::Full, false);
    let full_b = exec.run_with_trace(alt, TraceMode::Full, false);

    if let (Some(pcs_a), Some(pcs_b)) = (&full_a.trace_pcs, &full_b.trace_pcs) {
        let min_len = pcs_a.len().min(pcs_b.len());
        let first_diff = (0..min_len).find(|&i| pcs_a[i] != pcs_b[i]).or_else(|| (pcs_a.len() != pcs_b.len()).then_some(min_len));
        if let Some(step) = first_diff {
            let mut detail = json!({
                "kind": "control_flow",
                "step": step,
                "instructions_a": full_a.instructions,
                "instructions_b": full_b.instructions,
                "case_a_inputs": values_json(base),
                "case_b_inputs": values_json(alt),
            });
            if step > 0 {
                if let Some(&prev_pc) = pcs_a.get(step - 1) {
                    detail["branch_insn"] = insn_json(l, prev_pc);
                }
            }
            if let Some(&pa) = pcs_a.get(step) {
                detail["pc_a"] = insn_json(l, pa);
            }
            if let Some(&pb) = pcs_b.get(step) {
                detail["pc_b"] = insn_json(l, pb);
            }
            return claim(PROP_TRACE_OBLIVIOUS, Eval::Violated, Some("SECRET_DEPENDENT_CONTROL_FLOW"), Some(detail));
        }
    }

    if let (Some(mem_a), Some(mem_b)) = (&full_a.trace_mem, &full_b.trace_mem) {
        let min_len = mem_a.len().min(mem_b.len());
        let first_diff = (0..min_len).find(|&i| mem_a[i] != mem_b[i]).or_else(|| (mem_a.len() != mem_b.len()).then_some(min_len));
        if let Some(idx) = first_diff {
            let step = mem_a.get(idx).or_else(|| mem_b.get(idx)).map(|m| m.0).unwrap_or(0);
            let mut detail = json!({
                "kind": "memory_access",
                "access_index": idx,
                "step": step,
                "instructions_a": full_a.instructions,
                "instructions_b": full_b.instructions,
                "case_a_inputs": values_json(base),
                "case_b_inputs": values_json(alt),
            });
            if let Some(pcs_a) = &full_a.trace_pcs {
                if let Some(&pc) = pcs_a.get(step as usize) {
                    detail["insn"] = insn_json(l, pc);
                }
            }
            if let Some(&(sa, aa, sza, wa)) = mem_a.get(idx) {
                detail["access_a"] = json!({ "step": sa, "write": wa, "addr": format!("0x{aa:x}"), "size": sza });
            }
            if let Some(&(sb, ab, szb, wb)) = mem_b.get(idx) {
                detail["access_b"] = json!({ "step": sb, "write": wb, "addr": format!("0x{ab:x}"), "size": szb });
            }
            return claim(PROP_TRACE_OBLIVIOUS, Eval::Violated, Some("SECRET_DEPENDENT_MEMORY_ACCESS"), Some(detail));
        }
    }

    claim(
        PROP_TRACE_OBLIVIOUS,
        Eval::Violated,
        Some(default_reason),
        Some(json!({
            "kind": if pc_differs { "control_flow" } else { "memory_access" },
            "divergence_after_trace_cap": full_a.trace_truncated || full_b.trace_truncated,
            "instructions_a": full_a.instructions,
            "instructions_b": full_b.instructions,
            "case_a_inputs": values_json(base),
            "case_b_inputs": values_json(alt),
        })),
    )
}

pub fn judge_stack_secret_free(base: &Case, alt: &Case, obs_a: &Observation, obs_b: &Observation) -> CaseClaim {
    if !matches!(obs_a.stop, Stop::Returned) {
        return claim(PROP_STACK_SECRET_FREE, Eval::Inconclusive, stop_reason(&obs_a.stop), None);
    }
    if !matches!(obs_b.stop, Stop::Returned) {
        return claim(PROP_STACK_SECRET_FREE, Eval::Inconclusive, stop_reason(&obs_b.stop), None);
    }
    if !obs_a.stack_watch_supported || !obs_b.stack_watch_supported {
        return claim(PROP_STACK_SECRET_FREE, Eval::Inconclusive, Some("STACK_WATCH_UNAVAILABLE"), None);
    }
    let (Some(bytes_a), Some(bytes_b)) = (&obs_a.stack_after, &obs_b.stack_after) else {
        return claim(PROP_STACK_SECRET_FREE, Eval::Inconclusive, Some("OBSERVATION_ERROR"), None);
    };

    let (alo, ahi) = match obs_a.stack_written_range {
        Some((lo, hi)) if hi > lo => (lo, hi),
        _ => (obs_a.entry_sp, obs_a.entry_sp),
    };
    let (blo, bhi) = match obs_b.stack_written_range {
        Some((lo, hi)) if hi > lo => (lo, hi),
        _ => (obs_b.entry_sp, obs_b.entry_sp),
    };

    let u_lo = if alo < ahi && blo < bhi {
        alo.min(blo)
    } else if alo < ahi {
        alo
    } else if blo < bhi {
        blo
    } else {
        return claim(PROP_STACK_SECRET_FREE, Eval::SatisfiedInScope, None, None);
    };
    let u_hi = ahi.max(bhi);
    if u_hi <= u_lo {
        return claim(PROP_STACK_SECRET_FREE, Eval::SatisfiedInScope, None, None);
    }

    let byte_at = |lo: u64, hi: u64, bytes: &[u8], addr: u64| -> u8 {
        if addr >= lo && addr < hi {
            bytes.get((addr - lo) as usize).copied().unwrap_or(0)
        } else {
            0
        }
    };

    let total_len = (u_hi - u_lo) as usize;
    let mut diff_bytes = 0usize;
    let mut first_diff_addr = None;
    let mut diff_ranges = Vec::new();
    let mut i = 0usize;
    while i < total_len {
        let addr = u_lo + i as u64;
        let ba = byte_at(alo, ahi, bytes_a, addr);
        let bb = byte_at(blo, bhi, bytes_b, addr);
        if ba == bb {
            i += 1;
            continue;
        }
        if first_diff_addr.is_none() {
            first_diff_addr = Some(addr);
        }
        let s = i;
        let mut ha = Vec::new();
        let mut hb = Vec::new();
        while i < total_len {
            let ca = byte_at(alo, ahi, bytes_a, u_lo + i as u64);
            let cb = byte_at(blo, bhi, bytes_b, u_lo + i as u64);
            if ca == cb {
                break;
            }
            diff_bytes += 1;
            if ha.len() < 64 {
                ha.push(ca);
                hb.push(cb);
            }
            i += 1;
        }
        if diff_ranges.len() < 8 {
            diff_ranges.push(json!({
                "sp_offset": sp_offset(u_lo + s as u64, obs_a.entry_sp),
                "len": i - s,
                "hex_a": expr::hex(&ha),
                "hex_b": expr::hex(&hb),
            }));
        }
    }

    if diff_bytes == 0 {
        return claim(PROP_STACK_SECRET_FREE, Eval::SatisfiedInScope, None, None);
    }

    claim(
        PROP_STACK_SECRET_FREE,
        Eval::Violated,
        Some("SECRET_STACK_RESIDUE"),
        Some(json!({
            "differing_bytes": diff_bytes,
            "first_sp_offset": sp_offset(first_diff_addr.unwrap_or(u_lo), obs_a.entry_sp),
            "diff_ranges": diff_ranges,
            "case_a_inputs": values_json(base),
            "case_b_inputs": values_json(alt),
        })),
    )
}

pub fn observe(exec: &Executor, case: &Case, spec: SecuritySpec) -> Observation {
    let mode = if spec.trace_oblivious { TraceMode::Hash } else { TraceMode::Off };
    exec.run_with_trace(case, mode, spec.stack_zeroed || spec.stack_secret_free)
}

// Summaries count base cases. Retain the first witness at the strongest evaluation.
fn merge(claims: &mut Vec<CaseClaim>, next: CaseClaim) {
    if let Some(old) = claims.iter_mut().find(|c| c.property == next.property) {
        if next.eval == Eval::Violated && old.eval != Eval::Violated
            || next.eval == Eval::Inconclusive && old.eval == Eval::SatisfiedInScope {
            *old = next;
        }
    } else {
        claims.push(next);
    }
}

#[derive(Default)]
pub struct Checks {
    pub evaluated: usize,
    pub skipped: usize,
    trace_violations: usize,
}

impl Checks {
    pub fn evaluate(&mut self, l: &Loaded, exec: &Executor, base: &Case, obs: Option<&Observation>, pairs: &[Case], claims: &mut Vec<CaseClaim>) {
        let spec = l.contract.security;
        if !spec.any() { return; }
        let Some(obs) = obs else {
            for property in properties(&l.contract) {
                claims.push(claim(&property, Eval::NotEvaluated, Some("OUTSIDE_NATIVE_ROUTINE_OBSERVATION"), None));
            }
            return;
        };
        if spec.stack_zeroed {
            claims.push(judge_stack_zeroed(obs, &l.contract, base));
        }
        self.evaluated += pairs.len();
        self.skipped += usize::from(spec.paired() && pairs.is_empty());
        let mut trace_failed = false;
        for alt in pairs {
            let other = observe(exec, alt, SecuritySpec { stack_zeroed: false, ..spec });
            if spec.trace_oblivious {
                let detail = !trace_failed && self.trace_violations < crate::run::CX_PER_PROPERTY;
                let tc = judge_trace_oblivious(l, exec, base, alt, obs, &other, detail);
                trace_failed |= tc.eval == Eval::Violated;
                merge(claims, tc);
            }
            if spec.stack_secret_free {
                merge(claims, judge_stack_secret_free(base, alt, obs, &other));
            }
        }
        self.trace_violations += usize::from(trace_failed);
    }
}

pub fn attach_pair(base: &Case, c: &CaseClaim, finding: &mut J, item: &mut J) {
    if is_paired_property(&c.property) {
        let values = c.detail.as_ref().and_then(|d| d.get("case_b_inputs"))
            .expect("paired violation has a witness");
        finding["paired_inputs"] = values.clone();
        item["paired_case"] = json!({
            "id": format!("{}-secpair", base.id),
            "values": values,
            "filler_seed": format!("0x{:016x}", base.filler_seed),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_mutation_uses_an_inclusive_limit() {
        let mut rng = SplitMix64::new(42);
        assert_eq!(mutate_bv(0, 0, 0, &mut rng), None);
        assert_eq!(mutate_bv(0, 2, 0, &mut rng), Some(1));
        assert_eq!(mutate_bv(0, 2, 1, &mut rng), Some(2));
        assert!(mutate_bv(1, u64::MAX, 3, &mut rng).is_some());
    }
}
