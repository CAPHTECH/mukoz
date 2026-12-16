//! `compare`: cross-artifact contract-level output equivalence and performance/size feedback.

use crate::emu::{self, Executor, Observation, Stop};
use crate::expr::{self, Ty};
use crate::image::Image;
use crate::judge::{self, Admission, CaseClaim, ClaimSummary, Eval};
use crate::plan::{self, Case};
use crate::run::{
    self, CX_PER_PROPERTY, EVALUATOR_VERSION, Loaded, NATIVE_TIMEOUT_LIMIT, Platform,
};
use crate::spec::sha256_hex;
use crate::store::{REGRESSION_LIMIT, Store};
use anyhow::{Result, bail};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub struct CompareOpts<'a> {
    pub policy: Option<&'a Path>,
    pub ref_suite: &'a Path,
    pub cand_suite: &'a Path,
    pub ref_artifact: Option<&'a Path>,
    pub cand_artifact: Option<&'a Path>,
    pub max_insn_ratio: Option<f64>,
    pub min_cand_coverage: Option<f64>,
    pub fail_fast: bool,
    pub store: &'a Store,
}

fn code_bytes_of(image: &Image) -> u64 {
    let mut ranges: Vec<(u64, u64)> = image.code_ranges.iter().copied().filter(|(lo, hi)| hi > lo).collect();
    ranges.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (lo, hi) in ranges {
        match merged.last_mut() {
            Some(last) if lo <= last.1 => last.1 = last.1.max(hi),
            _ => merged.push((lo, hi)),
        }
    }
    merged.into_iter().map(|(lo, hi)| hi - lo).sum()
}

fn compare_context(
    ref_l: &Loaded,
    cand_l: &Loaded,
    max_insn_ratio: Option<f64>,
    min_cand_coverage: Option<f64>,
) -> String {
    let ratio_str = max_insn_ratio.map_or_else(|| "none".to_string(), |r| format!("{r:.17e}"));
    let cov_line = min_cand_coverage
        .map(|c| format!("min_cand_coverage={c:.17e}\n"))
        .unwrap_or_default();
    let s = format!(
        "contract={}\nref_artifact={}\nref_binding={}\nref_suite={}\ncand_artifact={}\ncand_binding={}\ncand_suite={}\nmax_insn_ratio={}\n{cov_line}generator={}\nengine={}\nevaluator={}\n",
        ref_l.contract.digest,
        ref_l.artifact_digest,
        ref_l.binding.digest,
        ref_l.suite.digest,
        cand_l.artifact_digest,
        cand_l.binding.digest,
        cand_l.suite.digest,
        ratio_str,
        plan::GENERATOR_VERSION,
        emu::engine_id(),
        EVALUATOR_VERSION
    );
    sha256_hex(s.as_bytes())
}

/// Evaluate `equivalence.outputs` at the contract-variable level (`result.*`, `after.*`, and process outputs).
pub(crate) fn eval_equivalence(
    ref_l: &Loaded,
    cand_l: &Loaded,
    case: &Case,
    ref_obs: &Observation,
    cand_obs: &Observation,
) -> CaseClaim {
    let ref_done = matches!(ref_obs.stop, Stop::Returned | Stop::Exited { .. });
    let cand_done = matches!(cand_obs.stop, Stop::Returned | Stop::Exited { .. });
    if !ref_done || !cand_done {
        let reason = match (ref_done, cand_done) {
            (false, true) => "REFERENCE_DID_NOT_COMPLETE",
            (true, false) => "CANDIDATE_DID_NOT_COMPLETE",
            (false, false) => "NEITHER_COMPLETED",
            (true, true) => unreachable!(),
        };
        return CaseClaim {
            property: "equivalence.outputs".into(),
            eval: Eval::Inconclusive,
            reason: Some(reason.into()),
            detail: Some(json!({
                "ref_stop": ref_obs.stop,
                "cand_stop": cand_obs.stop,
            })),
        };
    }

    let results_ty: BTreeMap<String, Ty> = ref_l.contract.results.iter().map(|(k, v)| (k.clone(), v.ty)).collect();
    let state_ty: BTreeMap<String, Ty> = ref_l.contract.state.iter().map(|(k, v)| (k.clone(), v.ty)).collect();
    let ref_env = match emu::post_values(&ref_l.binding, case, ref_obs, &results_ty, &state_ty) {
        Ok(e) => e,
        Err(m) => {
            return CaseClaim {
                property: "equivalence.outputs".into(),
                eval: Eval::Inconclusive,
                reason: Some("OBSERVATION_ERROR".into()),
                detail: Some(json!({ "side": "reference", "error": m })),
            };
        }
    };
    let cand_env = match emu::post_values(&cand_l.binding, case, cand_obs, &results_ty, &state_ty) {
        Ok(e) => e,
        Err(m) => {
            return CaseClaim {
                property: "equivalence.outputs".into(),
                eval: Eval::Inconclusive,
                reason: Some("OBSERVATION_ERROR".into()),
                detail: Some(json!({ "side": "candidate", "error": m })),
            };
        }
    };

    let mut diffs = Vec::new();
    for name in ref_l.contract.results.keys() {
        let key = format!("result.{name}");
        let rv = ref_env.get(&key);
        let cv = cand_env.get(&key);
        if rv != cv {
            diffs.push(json!({
                "variable": key,
                "reference": rv.map(|v| v.to_json()),
                "candidate": cv.map(|v| v.to_json()),
            }));
        }
    }
    for name in ref_l.contract.state.keys() {
        let key = format!("after.{name}");
        let rv = ref_env.get(&key);
        let cv = cand_env.get(&key);
        if rv != cv {
            diffs.push(json!({
                "variable": key,
                "reference": rv.map(|v| v.to_json()),
                "candidate": cv.map(|v| v.to_json()),
            }));
        }
    }

    if let (Some(rp), Some(cp)) = (&ref_obs.process, &cand_obs.process) {
        if rp.exit_status != cp.exit_status {
            diffs.push(json!({
                "process": "exit_status",
                "reference": rp.exit_status,
                "candidate": cp.exit_status,
            }));
        }
        let show = |b: &[u8]| json!({ "text": String::from_utf8_lossy(b), "hex": expr::hex(b), "len": b.len() });
        if rp.stdout != cp.stdout {
            diffs.push(json!({ "process": "stdout", "reference": show(&rp.stdout), "candidate": show(&cp.stdout) }));
        }
        if rp.stderr != cp.stderr {
            diffs.push(json!({ "process": "stderr", "reference": show(&rp.stderr), "candidate": show(&cp.stderr) }));
        }
        let ref_files: BTreeMap<&str, &(bool, Vec<u8>)> = ref_l
            .binding
            .files
            .iter()
            .filter_map(|f| rp.files.get(&f.name).map(|v| (f.path.as_str(), v)))
            .collect();
        let cand_files: BTreeMap<&str, &(bool, Vec<u8>)> = cand_l
            .binding
            .files
            .iter()
            .filter_map(|f| cp.files.get(&f.name).map(|v| (f.path.as_str(), v)))
            .collect();
        let all_paths: BTreeSet<&str> = ref_files.keys().chain(cand_files.keys()).copied().collect();
        for path in all_paths {
            let rf = ref_files.get(path).copied();
            let cf = cand_files.get(path).copied();
            if rf != cf {
                diffs.push(json!({
                    "process_file": path,
                    "reference": rf.map(|(ex, d)| json!({ "exists": ex, "data": show(d) })),
                    "candidate": cf.map(|(ex, d)| json!({ "exists": ex, "data": show(d) })),
                }));
            }
        }
    }

    if diffs.is_empty() {
        CaseClaim {
            property: "equivalence.outputs".into(),
            eval: Eval::SatisfiedInScope,
            reason: None,
            detail: None,
        }
    } else {
        CaseClaim {
            property: "equivalence.outputs".into(),
            eval: Eval::Violated,
            reason: Some("OUTPUT_MISMATCH".into()),
            detail: Some(json!({ "differences": diffs })),
        }
    }
}

pub(crate) fn load_reference_from_item(ref_val: &serde_json::Value) -> Result<Loaded> {
    let suite_path = PathBuf::from(ref_val["suite"].as_str().unwrap_or_default());
    let art = PathBuf::from(ref_val["artifact"]["path"].as_str().unwrap_or_default());
    let modules: Vec<(String, PathBuf)> = ref_val["modules"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|m| Some((m["name"].as_str()?.to_string(), PathBuf::from(m["path"].as_str()?))))
                .collect()
        })
        .unwrap_or_default();
    run::load(&suite_path, Some(&art), &modules)
}

struct SideRunner<'a> {
    l: &'a Loaded,
    exec: Executor<'a>,
    platform: Platform,
    properties: Vec<String>,
    emulated: bool,
    differential: bool,
    native_wall: u64,
    native_timeouts: usize,
    native_process: bool,
    exe: Vec<u8>,
    security: crate::security::Checks,
    divergent: Vec<(usize, Observation)>,
}

impl<'a> SideRunner<'a> {
    fn new(l: &'a Loaded, store: &Store, policy: Option<&Path>) -> Result<Self> {
        let exec = Executor {
            image: &l.image,
            contract: &l.contract,
            binding: &l.binding,
            insn_limit: l.suite.limits.instructions_per_case,
            timeout_ms: l.suite.limits.wall_ms_per_case,
            vary_placement: l.suite.vary_placement,
        };
        let mut properties = judge::machine_properties(&l.binding, &l.image.monitors);
        properties.extend(judge::semantic_properties(&l.contract));
        properties.extend(crate::security::properties(&l.contract));
        let platform = run::platform_for(l, store, policy)?;
        let emulated = platform.executors.iter().any(|e| e == "emulated");
        let differential = emulated && platform.native.is_some();
        if differential {
            properties.push(run::differential_property(platform.native.as_deref().unwrap_or_default()));
        }
        let native_wall = match &platform.native_state {
            Some(Ok(p)) => p.max_wall_ms_per_case.map_or(l.suite.limits.wall_ms_per_case, |z| z.min(l.suite.limits.wall_ms_per_case)),
            _ => l.suite.limits.wall_ms_per_case,
        };
        let native_process = platform.native.as_deref() == Some("native-process");
        let exe = if native_process { crate::nproc::executable(&l.binding, &l.image, &l.artifact) } else { Vec::new() };
        Ok(Self {
            l,
            exec,
            platform,
            properties,
            emulated,
            differential,
            native_wall,
            native_timeouts: 0,
            native_process,
            exe,
            security: Default::default(),
            divergent: Vec::new(),
        })
    }

    fn run_case(&mut self, idx: usize, case: &Case, pairs: &[Case]) -> (Vec<CaseClaim>, Observation, Option<u64>) {
        let obs_e = self.emulated.then(|| crate::security::observe(&self.exec, case, self.l.contract.security));
        let emu_insns = obs_e
            .as_ref()
            .filter(|o| !matches!(o.stop, Stop::SetupError { .. } | Stop::EngineError { .. }))
            .map(|o| o.instructions);
        let emulated_nonterminating = obs_e.as_ref().is_some_and(|e| run::stop_class(&e.stop) == "nonterminating");
        let native_skip: Option<&str> = if !self.platform.native_ok() {
            None
        } else if self.native_timeouts >= NATIVE_TIMEOUT_LIMIT {
            Some("NATIVE_TIMEOUT_LIMIT")
        } else if emulated_nonterminating {
            Some("EMULATED_NONTERMINATING")
        } else {
            None
        };
        let obs_n = if self.platform.native_ok() && native_skip.is_none() {
            let (obs, applied) = if self.native_process {
                let r = crate::nproc::run(&self.exe, &self.l.contract, &self.l.binding, case, self.native_wall);
                (r.obs, r.applied_isolation)
            } else {
                let r = crate::native::run(&self.l.image, &self.l.binding, case, self.l.suite.vary_placement, self.native_wall);
                (r.obs, r.applied_isolation)
            };
            self.platform.applied_isolation = applied;
            if matches!(obs.stop, Stop::Timeout { .. }) {
                self.native_timeouts += 1;
            }
            Some(obs)
        } else {
            None
        };

        let mut claims = match (&obs_e, &obs_n) {
            (Some(e), _) => judge::judge_case(&self.l.contract, &self.l.binding, case, e),
            (None, Some(n)) if self.native_process => run::native_process_claims(self.l, case, n),
            (None, Some(n)) => run::native_routine_claims(self.l, case, n),
            (None, None) => {
                let why = native_skip
                    .map(str::to_string)
                    .or_else(|| self.platform.native_state.as_ref().and_then(|r| r.as_ref().err()).cloned())
                    .unwrap_or_default();
                self.properties
                    .iter()
                    .filter(|p| !judge::is_conditional(p) && p.as_str() != crate::security::PROP_STACK_ZEROED)
                    .map(|p| CaseClaim {
                        property: p.clone(),
                        eval: Eval::NotEvaluated,
                        reason: Some(run::reason_code(&why)),
                        detail: Some(json!({ "why": why })),
                    })
                    .collect()
            }
        };
        if self.differential {
            let native = self.platform.native.clone().unwrap_or_default();
            claims.push(match (&obs_e, &obs_n) {
                (Some(e), Some(n)) => {
                    let c = run::compare(self.l, &native, e, n);
                    if c.eval == Eval::Inconclusive && self.divergent.len() < CX_PER_PROPERTY {
                        self.divergent.push((idx, n.clone()));
                    }
                    c
                }
                _ => {
                    let why = native_skip
                        .map(str::to_string)
                        .or_else(|| self.platform.native_state.as_ref().and_then(|r| r.as_ref().err()).cloned())
                        .unwrap_or_default();
                    CaseClaim {
                        property: run::differential_property(&native),
                        eval: Eval::NotEvaluated,
                        reason: Some(run::reason_code(&why)),
                        detail: Some(json!({ "why": why })),
                    }
                }
            });
        }
        self.security.evaluate(self.l, &self.exec, case, obs_e.as_ref(), pairs, &mut claims);
        let obs = match (obs_e, obs_n) {
            (Some(e), _) => e,
            (None, Some(n)) => n,
            (None, None) => Observation::empty(Stop::SetupError { error: "not executed".into() }),
        };
        (claims, obs, emu_insns)
    }
}

pub fn compare(o: &CompareOpts) -> Result<(serde_json::Value, Admission)> {
    if let Some(limit) = o.max_insn_ratio {
        if !limit.is_finite() || limit <= 0.0 {
            bail!("USAGE: --max-insn-ratio needs a finite number > 0.0, got {limit}");
        }
    }
    if let Some(pct) = o.min_cand_coverage {
        if !pct.is_finite() || pct <= 0.0 || pct > 100.0 {
            bail!("USAGE: --min-cand-coverage needs a finite percentage in (0.0, 100.0], got {pct}");
        }
        #[cfg(not(feature = "enterprise"))]
        bail!(
            "ENTERPRISE_FEATURE_REQUIRED: candidate code-coverage gating (`--min-cand-coverage`) requires Mukoz Enterprise (rebuild with `--features enterprise`; see LICENSE-ENTERPRISE.md)"
        );
    }

    let ref_l = run::load(o.ref_suite, o.ref_artifact, &[])?;
    let cand_l = run::load(o.cand_suite, o.cand_artifact, &[])?;
    if ref_l.contract.digest != cand_l.contract.digest {
        bail!(
            "CONTRACT_MISMATCH: reference suite binds contract `{}` ({}) but candidate suite binds `{}` ({})",
            ref_l.contract.id,
            ref_l.contract.digest,
            cand_l.contract.id,
            cand_l.contract.digest
        );
    }

    let ref_target = ref_l.binding.target.text.clone();
    let cand_target = cand_l.binding.target.text.clone();
    let mut reg_map: BTreeMap<String, Case> = BTreeMap::new();
    let mut reg_na = 0usize;
    if ref_l.suite.include_regressions {
        let (regs, na) = o.store.load_regressions(&ref_l.contract, &ref_target)?;
        if regs.len() > REGRESSION_LIMIT {
            bail!(
                "REGRESSION_LIMIT_EXCEEDED: {} regression cases for {} / {ref_target} (limit {REGRESSION_LIMIT}); prune explicitly with `mukoz regressions prune`, they are never thinned silently",
                regs.len(),
                ref_l.contract.id
            );
        }
        reg_na += na;
        for (id, c) in regs {
            reg_map.entry(id.clone()).or_insert(Case { id, ..c });
        }
    }
    if cand_l.suite.include_regressions && (!ref_l.suite.include_regressions || cand_target != ref_target) {
        let (regs, na) = o.store.load_regressions(&cand_l.contract, &cand_target)?;
        if regs.len() > REGRESSION_LIMIT {
            bail!(
                "REGRESSION_LIMIT_EXCEEDED: {} regression cases for {} / {cand_target} (limit {REGRESSION_LIMIT}); prune explicitly with `mukoz regressions prune`, they are never thinned silently",
                regs.len(),
                cand_l.contract.id
            );
        }
        reg_na += na;
        for (id, c) in regs {
            reg_map.entry(id.clone()).or_insert(Case { id, ..c });
        }
    }
    let reg_count = reg_map.len();
    let union_regs: Vec<Case> = reg_map.into_values().collect();
    let generated = plan::generate(&ref_l.contract, &ref_l.suite, union_regs, reg_na)?;

    o.store.put_object(&ref_l.artifact)?;
    o.store.put_object(&cand_l.artifact)?;
    let context = compare_context(&ref_l, &cand_l, o.max_insn_ratio, o.min_cand_coverage);
    let started = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_nanos();
    let run_id = format!("run-{}", &sha256_hex(format!("{context}{started}").as_bytes())[..12]);

    let mut ref_side = SideRunner::new(&ref_l, o.store, o.policy)?;
    let mut cand_side = SideRunner::new(&cand_l, o.store, o.policy)?;

    let mut ref_per_case: Vec<(String, Vec<CaseClaim>)> = Vec::new();
    let mut cand_per_case: Vec<(String, Vec<CaseClaim>)> = Vec::new();
    let mut equiv_per_case: Vec<(String, Vec<CaseClaim>)> = Vec::new();
    let mut ref_observations: Vec<Observation> = Vec::new();
    let mut cand_observations: Vec<Observation> = Vec::new();
    let mut ref_emu_insns: Vec<Option<u64>> = Vec::new();
    let mut cand_emu_insns: Vec<Option<u64>> = Vec::new();

    let mut skipped = 0usize;
    let total = generated.cases.len();
    for (i, case) in generated.cases.iter().enumerate() {
        let pairs = if ref_side.emulated || cand_side.emulated {
            crate::security::pairs(&ref_l.contract, &ref_l.suite, case, i.saturating_sub(generated.stats.regression_cases))
        } else {
            Vec::new()
        };
        let (r_claims, r_obs, r_insns) = ref_side.run_case(i, case, &pairs);
        let (c_claims, c_obs, c_insns) = cand_side.run_case(i, case, &pairs);
        let eq_claim = eval_equivalence(&ref_l, &cand_l, case, &r_obs, &c_obs);

        let failed = r_claims.iter().any(|c| c.eval == Eval::Violated)
            || c_claims.iter().any(|c| c.eval == Eval::Violated)
            || eq_claim.eval == Eval::Violated;

        ref_per_case.push((case.id.clone(), r_claims));
        cand_per_case.push((case.id.clone(), c_claims));
        equiv_per_case.push((case.id.clone(), vec![eq_claim]));
        ref_observations.push(r_obs);
        cand_observations.push(c_obs);
        ref_emu_insns.push(r_insns);
        cand_emu_insns.push(c_insns);

        if failed && o.fail_fast {
            skipped = total - i - 1;
            break;
        }
    }

    let completed = equiv_per_case.len();
    let ref_code_bytes = code_bytes_of(&ref_l.image);
    let cand_code_bytes = code_bytes_of(&cand_l.image);
    let code_bytes_delta = cand_code_bytes as i64 - ref_code_bytes as i64;

    let ref_counts: Vec<u64> = ref_emu_insns.iter().filter_map(|&x| x).collect();
    let cand_counts: Vec<u64> = cand_emu_insns.iter().filter_map(|&x| x).collect();
    let all_emulated_present = completed > 0
        && ref_counts.len() == completed
        && cand_counts.len() == completed;
    let all_completed_cleanly = completed > 0
        && ref_observations.iter().all(|o| matches!(o.stop, Stop::Returned | Stop::Exited { .. }))
        && cand_observations.iter().all(|o| matches!(o.stop, Stop::Returned | Stop::Exited { .. }));

    let ref_stats = run::insn_stats(&ref_counts);
    let cand_stats = run::insn_stats(&cand_counts);
    let total_insn_ratio: Option<f64> = match (&ref_stats, &cand_stats) {
        (Some(rs), Some(cs)) if all_emulated_present && rs.total > 0 => Some(cs.total as f64 / rs.total as f64),
        _ => None,
    };
    let mut max_case_insn_ratio: Option<f64> = None;
    let mut worst_case_idx: Option<(usize, f64)> = None;
    if all_emulated_present {
        for i in 0..completed {
            if let (Some(ri), Some(ci)) = (ref_emu_insns[i], cand_emu_insns[i]) {
                if ri > 0 {
                    let r = ci as f64 / ri as f64;
                    max_case_insn_ratio = Some(max_case_insn_ratio.map_or(r, |m| m.max(r)));
                    match worst_case_idx {
                        None => worst_case_idx = Some((i, r)),
                        Some((_, best_r)) if r > best_r => worst_case_idx = Some((i, r)),
                        _ => {}
                    }
                }
            }
        }
    }

    let mut ref_summaries = judge::aggregate(&ref_side.properties, &ref_per_case, skipped);
    for s in &mut ref_summaries {
        s.property = format!("reference/{}", s.property);
    }
    let mut cand_summaries = judge::aggregate(&cand_side.properties, &cand_per_case, skipped);
    for s in &mut cand_summaries {
        s.property = format!("candidate/{}", s.property);
    }
    let equiv_summaries = judge::aggregate(&["equivalence.outputs".to_string()], &equiv_per_case, skipped);

    let mut summaries: Vec<ClaimSummary> = Vec::new();
    summaries.extend(ref_summaries);
    summaries.extend(cand_summaries);
    summaries.extend(equiv_summaries);

    let mut perf_finding: Option<serde_json::Value> = None;
    if let Some(limit) = o.max_insn_ratio {
        let mut s = ClaimSummary {
            property: "performance.insn_ratio".into(),
            evaluation: Eval::NotEvaluated,
            cases_satisfied: 0,
            cases_violated: 0,
            cases_inconclusive: 0,
            cases_not_evaluated: skipped,
            inconclusive_reasons: BTreeMap::new(),
            not_evaluated_reasons: BTreeMap::new(),
            counterexamples: Vec::new(),
        };
        if completed == 0 {
            s.evaluation = Eval::NotEvaluated;
        } else if !all_emulated_present {
            s.evaluation = Eval::Inconclusive;
            s.cases_inconclusive = completed;
            s.inconclusive_reasons.insert("EMULATED_INSTRUCTIONS_UNAVAILABLE".into(), completed);
        } else if let Some(ratio) = total_insn_ratio {
            if ratio > limit {
                s.evaluation = Eval::Violated;
                let over_cases = (0..completed)
                    .filter(|&i| match (ref_emu_insns[i], cand_emu_insns[i]) {
                        (Some(ri), Some(ci)) if ri > 0 => (ci as f64 / ri as f64) > limit,
                        _ => false,
                    })
                    .count()
                    .max(1);
                s.cases_violated = over_cases;
                s.cases_satisfied = completed.saturating_sub(over_cases);

                let w_idx = worst_case_idx.map_or(0, |(idx, _)| idx);
                let w_case = &generated.cases[w_idx];
                let r_insns = ref_emu_insns[w_idx].unwrap_or(0);
                let c_insns = cand_emu_insns[w_idx].unwrap_or(0);
                let cx_id = format!("cx-{}", &sha256_hex(format!("{run_id}{}performance.insn_ratio", w_case.id).as_bytes())[..12]);
                let detail = json!({
                    "total_insn_ratio": ratio,
                    "max_insn_ratio": limit,
                    "ref_total_instructions": ref_stats.as_ref().map(|x| x.total),
                    "cand_total_instructions": cand_stats.as_ref().map(|x| x.total),
                    "max_case_insn_ratio": max_case_insn_ratio,
                    "worst_case_id": w_case.id,
                });
                let item = json!({
                    "kind": "counterexample",
                    "id": cx_id,
                    "run_id": run_id,
                    "subject_context": context,
                    "suite": std::fs::canonicalize(o.cand_suite)?.display().to_string(),
                    "artifact": {
                        "path": std::fs::canonicalize(&cand_l.artifact_path)?.display().to_string(),
                        "digest": cand_l.artifact_digest,
                    },
                    "modules": cand_l.modules.iter().map(|(n, p)| json!({ "name": n, "path": std::fs::canonicalize(p).map(|p| p.display().to_string()).unwrap_or_default() })).collect::<Vec<_>>(),
                    "contract": { "id": cand_l.contract.id, "digest": cand_l.contract.digest },
                    "binding": { "id": cand_l.binding.id, "digest": cand_l.binding.digest },
                    "target": cand_target,
                    "property": "performance.insn_ratio",
                    "failure_predicate": "INSN_RATIO_EXCEEDED",
                    "case": {
                        "id": w_case.id,
                        "origin": w_case.origin,
                        "values": run::values_json(w_case),
                        "filler_seed": format!("0x{:016x}", w_case.filler_seed),
                    },
                    "ref_instructions": r_insns,
                    "cand_instructions": c_insns,
                    "stop": cand_observations[w_idx].stop,
                    "detail": detail,
                    "recent_instructions": cand_observations[w_idx].recent,
                    "execution_platform": cand_side.platform.json(),
                    "executor": "emulated",
                });
                o.store.put_item(&cx_id, &item)?;
                s.counterexamples.push(cx_id.clone());
                perf_finding = Some(json!({
                    "counterexample_id": cx_id,
                    "property": "performance.insn_ratio",
                    "case_id": w_case.id,
                    "case_origin": w_case.origin,
                    "inputs": run::values_json(w_case),
                    "reason": "INSN_RATIO_EXCEEDED",
                    "detail": detail,
                    "ref_instructions": r_insns,
                    "cand_instructions": c_insns,
                }));
            } else if skipped > 0 {
                s.evaluation = Eval::NotEvaluated;
                s.not_evaluated_reasons.insert("FAIL_FAST_SKIPPED".into(), skipped);
            } else if !all_completed_cleanly {
                s.evaluation = Eval::Inconclusive;
                s.cases_inconclusive = completed;
                s.inconclusive_reasons.insert("INCOMPLETE_EXECUTION".into(), completed);
            } else {
                s.evaluation = Eval::SatisfiedInScope;
                s.cases_satisfied = completed;
            }
        } else {
            s.evaluation = Eval::Inconclusive;
            s.cases_inconclusive = completed;
            s.inconclusive_reasons.insert("ZERO_REFERENCE_INSTRUCTIONS".into(), completed);
        }
        summaries.push(s);
    }

    // Comparative code coverage & unexercised fallback-path audit (Mukoz Enterprise).
    #[cfg(feature = "enterprise")]
    let (coverage, warnings, mut cov_finding) = {
        let (cov, warns, cand_cov_opt) = crate::enterprise::coverage::compute_comparative_coverage(
            &ref_l,
            ref_side.emulated,
            &ref_observations,
            &cand_l,
            cand_side.emulated,
            &cand_observations,
        );
        let mut finding_out = None;
        if let Some(min_pct) = o.min_cand_coverage {
            let outcome = crate::enterprise::coverage::eval_candidate_coverage_gate(
                min_pct,
                &run_id,
                &context,
                o.cand_suite,
                &cand_l,
                &cand_target,
                cand_side.platform.json(),
                cand_side.emulated,
                cand_cov_opt.as_ref(),
                &cand_observations,
                cand_counts.len(),
                completed,
                skipped,
            )?;
            if let Some((fd_id, item)) = outcome.store_item {
                o.store.put_item(&fd_id, &item)?;
            }
            finding_out = outcome.finding;
            summaries.push(outcome.summary);
        }
        (cov, warns, finding_out)
    };
    #[cfg(not(feature = "enterprise"))]
    let (coverage, warnings) = (json!(null), Vec::<String>::new());

    let generated_total = total + generated.stats.excluded_by_requires;
    let (mut admission, mut reasons) = judge::admit(&summaries, total, generated_total, ref_l.suite.limits.min_admitted_cases);
    for site in run::unsupported_sites(&generated.cases, &ref_observations) {
        reasons.push(format!("reference: {site}"));
    }
    for site in run::unsupported_sites(&generated.cases, &cand_observations) {
        reasons.push(format!("candidate: {site}"));
    }

    let qualify_side = |emulated: bool, isa: crate::spec::Isa, adm: &mut Admission, reasons: &mut Vec<String>| -> serde_json::Value {
        if !emulated {
            return json!(null);
        }
        let (q, ran_now, ok) = crate::qualify::ensure(o.store, isa);
        if let Err(e) = &ok {
            if *adm != Admission::Reject {
                *adm = Admission::Hold;
            }
            if !reasons.contains(e) {
                reasons.insert(0, e.clone());
            }
        }
        json!({
            "qualified": ok.is_ok(),
            "run_during_this_check": ran_now,
            "test_set": q["test_set"],
            "vectors": q["vectors"],
            "native_cross_check_passed": q["native_cross_check"]["passed"],
            "unsupported_by_engine": q["unsupported_by_engine"],
            "record": format!("host/{}.json", crate::qualify::record_name(isa)),
        })
    };
    let ref_qual = qualify_side(ref_side.emulated, ref_l.binding.target.isa, &mut admission, &mut reasons);
    let cand_qual = qualify_side(cand_side.emulated, cand_l.binding.target.isa, &mut admission, &mut reasons);

    // Store counterexamples & emit inline findings.
    let mut findings = Vec::new();
    let mut new_regressions = 0usize;
    let mut regressions_not_stored = 0usize;

    let mut store_reg = |contract: &crate::spec::Contract, target: &str, case: &Case, cx_id: &str, item: &serde_json::Value| -> Result<()> {
        match o.store.add_regression(contract, target, case, cx_id, item.get("paired_case")) {
            Ok(true) => new_regressions += 1,
            Ok(false) => {}
            Err(e) if e.to_string().starts_with("REGRESSION_LIMIT_EXCEEDED") => regressions_not_stored += 1,
            Err(e) => return Err(e),
        }
        Ok(())
    };

    for s in summaries.iter_mut().filter(|s| s.evaluation == Eval::Violated) {
        if s.property == "performance.insn_ratio" {
            if let Some(f) = perf_finding.take() {
                findings.push(f);
            }
            continue;
        }
        #[cfg(feature = "enterprise")]
        if s.property == "audit.candidate_coverage" {
            if let Some(f) = cov_finding.take() {
                findings.push(f);
            }
            continue;
        }
        if s.property == "equivalence.outputs" {
            for (idx, (case_id, claims)) in equiv_per_case.iter().enumerate() {
                if s.counterexamples.len() >= CX_PER_PROPERTY {
                    break;
                }
                let Some(c) = claims.iter().find(|c| c.property == "equivalence.outputs" && c.eval == Eval::Violated) else {
                    continue;
                };
                let case = &generated.cases[idx];
                let r_obs = &ref_observations[idx];
                let c_obs = &cand_observations[idx];
                let r_insns = ref_emu_insns[idx];
                let c_insns = cand_emu_insns[idx];
                let ref_obs_json = run::observed_json(&ref_l, case, r_obs);
                let cand_obs_json = run::observed_json(&cand_l, case, c_obs);
                let cx_id = format!("cx-{}", &sha256_hex(format!("{run_id}{case_id}equivalence.outputs").as_bytes())[..12]);
                let finding = json!({
                    "counterexample_id": cx_id,
                    "property": "equivalence.outputs",
                    "case_id": case_id,
                    "case_origin": case.origin,
                    "inputs": run::values_json(case),
                    "reason": c.reason,
                    "detail": c.detail,
                    "ref_observed": ref_obs_json,
                    "cand_observed": cand_obs_json,
                    "ref_instructions": r_insns,
                    "cand_instructions": c_insns,
                    "ref_stop": r_obs.stop,
                    "cand_stop": c_obs.stop,
                    "recent_instructions": c_obs.recent.iter().rev().take(16).rev().collect::<Vec<_>>(),
                    "ref_recent_instructions": r_obs.recent.iter().rev().take(16).rev().collect::<Vec<_>>(),
                });
                let item = json!({
                    "kind": "counterexample",
                    "id": cx_id,
                    "run_id": run_id,
                    "subject_context": context,
                    "suite": std::fs::canonicalize(o.cand_suite)?.display().to_string(),
                    "artifact": {
                        "path": std::fs::canonicalize(&cand_l.artifact_path)?.display().to_string(),
                        "digest": cand_l.artifact_digest,
                    },
                    "modules": cand_l.modules.iter().map(|(n, p)| json!({ "name": n, "path": std::fs::canonicalize(p).map(|p| p.display().to_string()).unwrap_or_default() })).collect::<Vec<_>>(),
                    "reference": {
                        "suite": std::fs::canonicalize(o.ref_suite)?.display().to_string(),
                        "artifact": {
                            "path": std::fs::canonicalize(&ref_l.artifact_path)?.display().to_string(),
                            "digest": ref_l.artifact_digest,
                        },
                        "modules": ref_l.modules.iter().map(|(n, p)| json!({ "name": n, "path": std::fs::canonicalize(p).map(|p| p.display().to_string()).unwrap_or_default() })).collect::<Vec<_>>(),
                        "binding": { "id": ref_l.binding.id, "digest": ref_l.binding.digest },
                        "target": ref_target,
                        "stop": r_obs.stop,
                        "observed": ref_obs_json,
                        "instructions": r_insns,
                        "recent_instructions": r_obs.recent,
                    },
                    "contract": { "id": cand_l.contract.id, "digest": cand_l.contract.digest },
                    "binding": { "id": cand_l.binding.id, "digest": cand_l.binding.digest },
                    "target": cand_target,
                    "property": "equivalence.outputs",
                    "failure_predicate": c.reason,
                    "case": {
                        "id": case_id,
                        "origin": case.origin,
                        "values": run::values_json(case),
                        "filler_seed": format!("0x{:016x}", case.filler_seed),
                    },
                    "registers_in": c_obs.regs_in.iter().map(|(k, v)| (k.clone(), json!(format!("0x{v:016x}")))).collect::<serde_json::Map<_, _>>(),
                    "registers_out": c_obs.regs_out.iter().map(|(k, v)| (k.clone(), json!(format!("0x{v:016x}")))).collect::<serde_json::Map<_, _>>(),
                    "stop": c_obs.stop,
                    "detail": c.detail,
                    "ref_observed": ref_obs_json,
                    "cand_observed": cand_obs_json,
                    "ref_instructions": r_insns,
                    "cand_instructions": c_insns,
                    "recent_instructions": c_obs.recent,
                    "execution_platform": cand_side.platform.json(),
                    "executor": if cand_side.emulated { "emulated" } else { cand_side.platform.native.as_deref().unwrap_or_default() },
                });
                o.store.put_item(&cx_id, &item)?;
                store_reg(&cand_l.contract, &cand_target, case, &cx_id, &item)?;
                if ref_target != cand_target {
                    store_reg(&ref_l.contract, &ref_target, case, &cx_id, &item)?;
                }
                s.counterexamples.push(cx_id);
                if !findings.iter().any(|f: &serde_json::Value| f["property"] == json!("equivalence.outputs")) {
                    findings.push(finding);
                }
            }
            continue;
        }

        // Per-side contract/machine claims (`reference/<prop>` or `candidate/<prop>`).
        let (is_ref, raw_prop) = if let Some(p) = s.property.strip_prefix("reference/") {
            (true, p.to_string())
        } else if let Some(p) = s.property.strip_prefix("candidate/") {
            (false, p.to_string())
        } else {
            continue;
        };
        let (side_l, side_suite, side_per_case, side_obs, side_platform, side_emulated, side_target) = if is_ref {
            (&ref_l, o.ref_suite, &ref_per_case, &ref_observations, &ref_side.platform, ref_side.emulated, &ref_target)
        } else {
            (&cand_l, o.cand_suite, &cand_per_case, &cand_observations, &cand_side.platform, cand_side.emulated, &cand_target)
        };
        for (idx, (case_id, claims)) in side_per_case.iter().enumerate() {
            if s.counterexamples.len() >= CX_PER_PROPERTY {
                break;
            }
            let Some(c) = claims.iter().find(|c| c.property == raw_prop && c.eval == Eval::Violated) else {
                continue;
            };
            let case = &generated.cases[idx];
            let obs = &side_obs[idx];
            let cx_id = format!("cx-{}", &sha256_hex(format!("{run_id}{case_id}{}", s.property).as_bytes())[..12]);
            let mut finding = json!({
                "counterexample_id": cx_id,
                "property": s.property,
                "case_id": case_id,
                "case_origin": case.origin,
                "inputs": run::values_json(case),
                "stop": obs.stop,
                "reason": c.reason,
                "detail": c.detail,
                "observed": if matches!(obs.stop, Stop::Returned | Stop::Exited { .. }) || obs.process.is_some() { run::observed_json(side_l, case, obs) } else { json!(null) },
                "monitors": obs.monitors,
                "instructions_executed": obs.instructions,
                "recent_instructions": obs.recent.iter().rev().take(16).rev().collect::<Vec<_>>(),
            });
            let mut item = json!({
                "kind": "counterexample",
                "id": cx_id,
                "run_id": run_id,
                "subject_context": context,
                "suite": std::fs::canonicalize(side_suite)?.display().to_string(),
                "artifact": {
                    "path": std::fs::canonicalize(&side_l.artifact_path)?.display().to_string(),
                    "digest": side_l.artifact_digest,
                },
                "modules": side_l.modules.iter().map(|(n, p)| json!({ "name": n, "path": std::fs::canonicalize(p).map(|p| p.display().to_string()).unwrap_or_default() })).collect::<Vec<_>>(),
                "contract": { "id": side_l.contract.id, "digest": side_l.contract.digest },
                "binding": { "id": side_l.binding.id, "digest": side_l.binding.digest },
                "target": side_target,
                "property": s.property,
                "failure_predicate": c.reason,
                "case": {
                    "id": case_id,
                    "origin": case.origin,
                    "values": run::values_json(case),
                    "filler_seed": format!("0x{:016x}", case.filler_seed),
                },
                "registers_in": obs.regs_in.iter().map(|(k, v)| (k.clone(), json!(format!("0x{v:016x}")))).collect::<serde_json::Map<_, _>>(),
                "registers_out": obs.regs_out.iter().map(|(k, v)| (k.clone(), json!(format!("0x{v:016x}")))).collect::<serde_json::Map<_, _>>(),
                "stop": obs.stop,
                "detail": c.detail,
                "recent_instructions": obs.recent,
                "execution_platform": side_platform.json(),
                "executor": if side_emulated { "emulated" } else { side_platform.native.as_deref().unwrap_or_default() },
            });
            crate::security::attach_pair(case, c, &mut finding, &mut item);
            o.store.put_item(&cx_id, &item)?;
            store_reg(&side_l.contract, side_target, case, &cx_id, &item)?;
            s.counterexamples.push(cx_id);
            if !findings.iter().any(|f: &serde_json::Value| f["property"] == json!(s.property)) {
                findings.push(finding);
            }
        }
    }

    for (prefix, div_list, side_obs, side_per_case, side_platform) in [
        ("reference", &ref_side.divergent, &ref_observations, &ref_per_case, &ref_side.platform),
        ("candidate", &cand_side.divergent, &cand_observations, &cand_per_case, &cand_side.platform),
    ] {
        let mut div_ids = Vec::new();
        let native = side_platform.native.clone().unwrap_or_default();
        let raw_diff_prop = run::differential_property(&native);
        let full_diff_prop = format!("{prefix}/{raw_diff_prop}");
        for (idx, n) in div_list {
            let case = &generated.cases[*idx];
            let e = &side_obs[*idx];
            let c = side_per_case[*idx].1.iter().find(|c| c.property == raw_diff_prop).cloned();
            let dv_id = format!("dv-{}", &sha256_hex(format!("{run_id}{prefix}{}", case.id).as_bytes())[..12]);
            let side = |obs: &Observation| {
                json!({
                    "stop": obs.stop,
                    "registers_out": obs.regs_out.iter().map(|(k, v)| (k.clone(), json!(format!("0x{v:016x}")))).collect::<serde_json::Map<_, _>>(),
                    "flags_out": format!("0x{:x}", obs.flags_out),
                    "regions_out": obs.regions_out.iter().map(|(k, v)| (k.clone(), json!(expr::hex(v)))).collect::<serde_json::Map<_, _>>(),
                })
            };
            let item = json!({
                "kind": "divergence",
                "id": dv_id,
                "run_id": run_id,
                "subject_context": context,
                "property": full_diff_prop,
                "reason": c.as_ref().and_then(|c| c.reason.clone()),
                "detail": c.as_ref().and_then(|c| c.detail.clone()),
                "case": {
                    "id": case.id,
                    "origin": case.origin,
                    "values": run::values_json(case),
                    "filler_seed": format!("0x{:016x}", case.filler_seed),
                },
                "registers_in": e.regs_in.iter().map(|(k, v)| (k.clone(), json!(format!("0x{v:016x}")))).collect::<serde_json::Map<_, _>>(),
                "emulated": side(e),
                native.as_str(): side(n),
                "recent_instructions_emulated": e.recent,
                "note": "the cause (subject, binding, ABI, engine or CPU) is not determined; this is not a counterexample against the contract",
            });
            o.store.put_item(&dv_id, &item)?;
            div_ids.push(dv_id);
        }
        if !div_ids.is_empty() {
            if let Some(s) = summaries.iter_mut().find(|s| s.property == full_diff_prop) {
                s.counterexamples = div_ids;
            }
        }
    }

    let failed_cases = (0..completed)
        .filter(|&i| {
            ref_per_case[i].1.iter().any(|c| c.eval == Eval::Violated)
                || cand_per_case[i].1.iter().any(|c| c.eval == Eval::Violated)
                || equiv_per_case[i].1.iter().any(|c| c.eval == Eval::Violated)
        })
        .count();

    let mut limitations = vec!["enumerated_cases_not_exhaustive".to_string()];
    if ref_side.platform.native.is_none() && cand_side.platform.native.is_none() {
        limitations.push("emulated_only_not_native_execution".into());
    }
    if regressions_not_stored > 0 {
        limitations.push(format!(
            "regression_limit_reached_{regressions_not_stored}_new_cases_not_stored (limit {REGRESSION_LIMIT}; prune with `mukoz regressions prune`)"
        ));
    }
    if !ref_l.suite.include_regressions || !cand_l.suite.include_regressions {
        limitations.push("regression_cases_excluded".into());
    }
    if skipped > 0 {
        limitations.push(format!("fail_fast_skipped_{skipped}_cases"));
    }
    if let Some(n) = generated.stats.boundary_product_exceeded_at {
        limitations.push(format!(
            "boundary_product_reduced_to_one_variable_at_a_time: product reached {n} cases, over max_cases/2 = {}",
            (ref_l.suite.limits.max_cases / 2).max(1)
        ));
    }
    if generated.stats.excluded_by_requires > 0 {
        limitations.push(format!("requires_excluded_{}_of_{generated_total}_generated_cases", generated.stats.excluded_by_requires));
    }

    let ref_indep = run::independence_of(&ref_l.suite)?;
    let cand_indep = run::independence_of(&cand_l.suite)?;
    let independence = if ref_indep["value"] == "self" {
        ref_indep
    } else {
        cand_indep
    };
    if independence["value"] == "self" && admission == Admission::AcceptWithinScope {
        let allowed = crate::policy::Policy::find(o.policy, &o.store.root)?.is_some_and(|p| p.allow_self_accept);
        if !allowed {
            admission = Admission::Hold;
            reasons.push(
                "SELF_CHECK_ONLY: the checker is the same Mukoz version as the subject (docs/06 6.9); \
                 rerun with a previous version listed in the suite's checkers file, or set allow_self_accept in policy.toml"
                    .into(),
            );
        }
    }

    let stats_json = |st: &Option<run::InsnStats>| match st {
        Some(x) => json!({
            "min": x.min,
            "median": x.median,
            "max": x.max,
            "total": x.total,
        }),
        None => json!(null),
    };

    if ref_l.contract.security.trace_oblivious {
        limitations.push("trace_oblivious_isa_level_only".into());
    }
    if ref_l.contract.security.stack_secret_free || ref_l.contract.security.stack_zeroed {
        limitations.push("stack_check_emulated_only".into());
    }
    let mut data = json!({
        "run_id": run_id,
        "execution": "completed",
        "assessment": {
            "edition": crate::EDITION,
            "admission": admission,
            "reasons": reasons,
            "context_match": true,
            "release_authorized": false,
            "independence": independence,
            "subject_context": context,
            "scope": {
                "contract": ref_l.contract.id,
                "contract_digest": ref_l.contract.digest,
                "evaluator": EVALUATOR_VERSION,
                "reference": {
                    "suite": o.ref_suite.display().to_string(),
                    "suite_digest": ref_l.suite.digest,
                    "binding": ref_l.binding.id,
                    "binding_digest": ref_l.binding.digest,
                    "target": ref_target,
                    "artifact": {
                        "path": ref_l.artifact_path.display().to_string(),
                        "digest": ref_l.artifact_digest,
                        "bytes": ref_l.artifact.len(),
                    },
                    "code_bytes": ref_code_bytes,
                    "platform": ref_side.platform.json(),
                    "engine_qualification": ref_qual,
                },
                "candidate": {
                    "suite": o.cand_suite.display().to_string(),
                    "suite_digest": cand_l.suite.digest,
                    "binding": cand_l.binding.id,
                    "binding_digest": cand_l.binding.digest,
                    "target": cand_target,
                    "artifact": {
                        "path": cand_l.artifact_path.display().to_string(),
                        "digest": cand_l.artifact_digest,
                        "bytes": cand_l.artifact.len(),
                    },
                    "code_bytes": cand_code_bytes,
                    "platform": cand_side.platform.json(),
                    "engine_qualification": cand_qual,
                },
                "max_insn_ratio": o.max_insn_ratio,
                "min_cand_coverage": o.min_cand_coverage,
                "quantification": "enumerated_cases_not_exhaustive",
                "generator": plan::GENERATOR_VERSION,
                "cases_planned": total,
                "cases_completed": completed,
                "cases_failed": failed_cases,
                "cases_skipped": skipped,
                "plan_stats": generated.stats,
                "input_summary": plan::input_summary(&generated.cases),
                "regression_cases_run": reg_count.min(completed),
                "new_regression_cases": new_regressions,
            },
            "limitations": limitations,
        },
        "comparison": {
            "ref_code_bytes": ref_code_bytes,
            "cand_code_bytes": cand_code_bytes,
            "code_bytes_delta": code_bytes_delta,
            "cases_compared": completed,
            "ref_instructions": stats_json(&ref_stats),
            "cand_instructions": stats_json(&cand_stats),
            "total_insn_ratio": total_insn_ratio,
            "max_case_insn_ratio": max_case_insn_ratio,
        },
        "coverage": coverage,
        "warnings": warnings,
        "claims": summaries,
        "findings": findings,
    });
    if ref_l.contract.security.paired() {
        for (name, side) in [("reference", &ref_side), ("candidate", &cand_side)] {
            let scope = &mut data["assessment"]["scope"][name];
            scope["security_pairs_evaluated"] = json!(side.security.evaluated);
            scope["security_pairs_skipped_no_distinct_secret"] = json!(side.security.skipped);
        }
    }
    o.store.put_item(&run_id, &json!({ "kind": "compare", "data": data }))?;
    Ok((data, admission))
}
