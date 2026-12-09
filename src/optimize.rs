//! ⑧ Deletion-only greedy search in binary space with `run::check` as the oracle. Owned by WS3.

use crate::judge::Admission;
use crate::run::{self, CheckOpts};
use crate::spec::{Entry, Format, Isa, sha256_hex};
use crate::store::Store;
use anyhow::{Result, bail};
use serde_json::json;
use std::path::{Path, PathBuf};

/// The search's own store and candidate file, removed when the search ends.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `mukoz optimize`: the smallest artifact found that still gets ACCEPT_WITHIN_SCOPE.
///
/// Greedy like `run::shrink`: try removing one 4-byte word at a time and keep a removal only when the
/// candidate gets ACCEPT_WITHIN_SCOPE; stop when a full pass removes nothing or `budget` checks are used.
/// The seed and every candidate are checked against a scratch store, so their counterexamples and
/// regression cases never reach `store`; only the winner is checked against `store`, and it is written to
/// `out` only when that check gets ACCEPT_WITHIN_SCOPE (otherwise OPTIMIZE_NOT_ACCEPTED).
pub fn optimize(suite: &Path, seed: &Path, budget: usize, out: Option<&Path>, store: &Store) -> Result<serde_json::Value> {
    let l = run::load(suite, Some(seed), &[])?;
    let b = &l.binding;
    if b.target.isa != Isa::Aarch64 || b.target.format != Format::Raw || b.link.is_some() || !matches!(b.entry, Entry::Offset(0)) || !b.code_regions.is_empty() || !b.patches.is_empty() || l.suite.base_slot.is_some() {
        bail!("UNSUPPORTED_FEATURE: optimize needs a raw aarch64 routine entered at offset 0, without a link file, code regions, [[patch]], or [artifact] slot (target {})", b.target.text);
    }
    if !l.artifact.len().is_multiple_of(4) {
        bail!("UNSUPPORTED_FEATURE: the seed is {} bytes, not whole 4-byte words", l.artifact.len());
    }
    let words: Vec<&[u8]> = l.artifact.chunks(4).collect();
    let started = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_nanos();
    let scratch = Scratch(std::env::temp_dir().join(format!("mukoz-optimize-{}-{started}", std::process::id())));
    std::fs::create_dir_all(&scratch.0)?;
    let candidate = scratch.0.join("candidate.bin");
    let mut checks = 0usize;
    // Regression cases are cleared before each check: every candidate runs the same plan, and the cases
    // other candidates failed cannot accumulate past the regression limit.
    let accepts = |code: &[u8], checks: &mut usize| -> Result<bool> {
        *checks += 1;
        let regressions = scratch.0.join("store").join("regressions");
        if regressions.exists() {
            std::fs::remove_dir_all(&regressions)?;
        }
        let st = Store::open(&scratch.0.join("store"))?;
        std::fs::write(&candidate, code)?;
        match run::check(&CheckOpts { policy: None, suite, artifact: Some(&candidate), modules: &[], fail_fast: true, store: &st }) {
            Ok((_, adm)) => Ok(adm == Admission::AcceptWithinScope),
            // A trial deletion (e.g., removing the trailing RET) may fail `[artifact] sfi_profile`;
            // keep the word and continue searching rather than aborting.
            Err(e) if format!("{e:#}").starts_with("SFI_VIOLATION:") => Ok(false),
            Err(e) => Err(e),
        }
    };
    let assemble = |kept: &[usize]| kept.iter().flat_map(|&i| words[i].iter().copied()).collect::<Vec<u8>>();
    if !accepts(&l.artifact, &mut checks)? {
        bail!("SEED_NOT_ACCEPTED: `{}` does not get ACCEPT_WITHIN_SCOPE under {}; optimize keeps only candidates that do", seed.display(), suite.display());
    }
    let mut kept: Vec<usize> = (0..words.len()).collect();
    let mut exhausted = false;
    'outer: loop {
        let mut changed = false;
        let mut i = 0;
        while i < kept.len() && kept.len() > 1 {
            if checks >= budget {
                exhausted = true;
                break 'outer;
            }
            let mut trial = kept.clone();
            trial.remove(i);
            if accepts(&assemble(&trial), &mut checks)? {
                kept = trial;
                changed = true;
            } else {
                i += 1;
            }
        }
        if !changed {
            break;
        }
    }
    let best = assemble(&kept);
    std::fs::write(&candidate, &best)?;
    let (data, admission) = run::check(&CheckOpts { policy: None, suite, artifact: Some(&candidate), modules: &[], fail_fast: false, store })?;
    if admission != Admission::AcceptWithinScope {
        bail!(
            "OPTIMIZE_NOT_ACCEPTED: the winner ({} of {} bytes) gets {} against {} (run {}); nothing was written",
            best.len(),
            l.artifact.len(),
            serde_json::to_value(admission)?.as_str().unwrap_or_default(),
            store.root.display(),
            data["run_id"].as_str().unwrap_or_default()
        );
    }
    if let Some(p) = out {
        std::fs::write(p, &best)?;
    }
    Ok(json!({
        "seed": { "path": seed.display().to_string(), "digest": l.artifact_digest },
        "seed_bytes": l.artifact.len(),
        "best_bytes": best.len(),
        "best_digest": sha256_hex(&best),
        "out": out.map(|p| p.display().to_string()),
        "removed_offsets": (0..words.len()).filter(|i| !kept.contains(i)).map(|i| i * 4).collect::<Vec<_>>(),
        "checks_used": checks,
        "budget": budget,
        "completed": !exhausted,
        "admission": admission,
        "run_id": data["run_id"],
        "search": "greedy deletion of single 4-byte words; a deletion is kept only when the candidate gets ACCEPT_WITHIN_SCOPE (checked against a scratch store, fail-fast); the winner is checked against the store in full",
    }))
}
