//! ⑤ Narrow library API for in-process callers (docs/13-design-review.md D3). Owned by WS3.
//!
//! The emulator still runs as a separate process (one per calling process, kept warm between calls). It is
//! located as for the CLI: `$MUKOZ_EMU`, else `mukoz-emu-icicle` next to the running executable, else on
//! `PATH`. A program that is not installed next to `mukoz-emu-icicle` (an integration test, for instance)
//! sets `MUKOZ_EMU`.

use std::path::{Path, PathBuf};

/// Options for [`check_with_options`], matching the CLI `check` flags.
#[derive(Clone, Debug, Default)]
pub struct CheckOptions<'a> {
    /// Override the trial-zone policy path (`--policy`).
    pub policy: Option<&'a Path>,
    /// Replace link-file modules by name (`--module name=path`).
    pub modules: Vec<(&'a str, &'a Path)>,
    /// Stop at the first counterexample (`--fail-fast`).
    pub fail_fast: bool,
}

/// `mukoz check <suite> [--artifact <artifact>] --store <store>`: the `data` object the CLI prints (the
/// admission is `data.assessment.admission`). Errors carry the CLI's error-code prefix.
pub fn check(suite: &Path, artifact: Option<&Path>, store: &Path) -> anyhow::Result<serde_json::Value> {
    check_with_options(suite, artifact, store, &CheckOptions::default())
}

/// `mukoz check <suite> [--artifact <artifact>] [--policy <policy>] [--module <name>=<path>]... [--fail-fast] --store <store>`.
///
/// Reuses the persistent emulator worker in the calling process and returns the `data` object the CLI prints.
pub fn check_with_options(
    suite: &Path,
    artifact: Option<&Path>,
    store: &Path,
    options: &CheckOptions<'_>,
) -> anyhow::Result<serde_json::Value> {
    let st = crate::store::Store::open(store)?;
    let modules: Vec<(String, PathBuf)> =
        options.modules.iter().map(|(name, path)| ((*name).to_string(), (*path).to_path_buf())).collect();
    let o = crate::run::CheckOpts {
        policy: options.policy,
        suite,
        artifact,
        modules: &modules,
        fail_fast: options.fail_fast,
        store: &st,
    };
    Ok(crate::run::check(&o)?.0)
}

/// Options for [`compare_with_options`], matching the CLI `compare` flags.
#[derive(Clone, Debug, Default)]
pub struct CompareOptions<'a> {
    /// Override the reference suite's `[artifact] path` (`--ref-artifact`).
    pub ref_artifact: Option<&'a Path>,
    /// Override the candidate suite's `[artifact] path` (`--artifact`).
    pub artifact: Option<&'a Path>,
    /// Gate candidate dynamic instructions against `cand_total / ref_total <= limit` (`--max-insn-ratio`).
    pub max_insn_ratio: Option<f64>,
    /// Gate candidate emulated code coverage against `coverage_pct >= pct` in `(0.0, 100.0]`
    /// (`--min-cand-coverage`; requires Mukoz Enterprise).
    pub min_cand_coverage: Option<f64>,
    /// Override the trial-zone policy path (`--policy`).
    pub policy: Option<&'a Path>,
    /// Stop at the first counterexample (`--fail-fast`).
    pub fail_fast: bool,
}

/// `mukoz compare <ref_suite> <cand_suite> [--ref-artifact <file>] [--artifact <file>] --store <store>`:
/// cross-artifact contract-level output equivalence and quantitative compiler-feedback comparison.
pub fn compare(
    ref_suite: &Path,
    cand_suite: &Path,
    ref_artifact: Option<&Path>,
    artifact: Option<&Path>,
    store: &Path,
) -> anyhow::Result<serde_json::Value> {
    compare_with_options(
        ref_suite,
        cand_suite,
        store,
        &CompareOptions { ref_artifact, artifact, ..Default::default() },
    )
}

/// `mukoz compare <ref_suite> <cand_suite> [--ref-artifact <file>] [--artifact <file>] [--max-insn-ratio <f64>] [--min-cand-coverage <pct>] [--policy <policy>] [--fail-fast] --store <store>`.
pub fn compare_with_options(
    ref_suite: &Path,
    cand_suite: &Path,
    store: &Path,
    options: &CompareOptions<'_>,
) -> anyhow::Result<serde_json::Value> {
    let st = crate::store::Store::open(store)?;
    let o = crate::compare::CompareOpts {
        policy: options.policy,
        ref_suite,
        cand_suite,
        ref_artifact: options.ref_artifact,
        cand_artifact: options.artifact,
        max_insn_ratio: options.max_insn_ratio,
        min_cand_coverage: options.min_cand_coverage,
        fail_fast: options.fail_fast,
        store: &st,
    };
    Ok(crate::compare::compare(&o)?.0)
}

/// `mukoz consistency <suite> [--store <store>]`: whether the contract's claims contradict each other
/// at a planned case (`data.verdict`: `CONTRADICTION`, certified; `NO_CONTRADICTION_FOUND`; `UNDECIDED`).
/// Runs nothing; without `store` nothing is written. The SAT solver and proof checker are found
/// through `$MUKOZ_SAT_SOLVER` / `$MUKOZ_DRAT_CHECKER`, else next to the running executable, else on PATH.
pub fn consistency(suite: &Path, store: Option<&Path>) -> anyhow::Result<serde_json::Value> {
    let st = store.map(crate::store::Store::open).transpose()?;
    crate::consistency::consistency(suite, st.as_ref())
}

/// `mukoz show <id> [--page <n>] [--disasm] --store <store>`: retrieve a stored run, finding, or
/// counterexample with lists paged to 32 items.
pub fn show(id: &str, page: Option<usize>, disasm: bool, store: &Path) -> anyhow::Result<serde_json::Value> {
    let st = crate::store::Store::open(store)?;
    crate::show::show(&st, id, page, disasm)
}

/// `mukoz shrink <counterexample-id> [--budget <executions>] --store <store>`: greedily shrink a
/// counterexample (default budget 400 executions).
pub fn shrink(counterexample_id: &str, budget: Option<usize>, store: &Path) -> anyhow::Result<serde_json::Value> {
    let st = crate::store::Store::open(store)?;
    crate::run::shrink(&st, counterexample_id, budget.unwrap_or(400))
}

/// `mukoz replay <counterexample-id> [--artifact <file>] --store <store>`: re-run a stored counterexample,
/// optionally against a replacement artifact.
pub fn replay(counterexample_id: &str, artifact: Option<&Path>, store: &Path) -> anyhow::Result<serde_json::Value> {
    let st = crate::store::Store::open(store)?;
    crate::run::replay(&st, counterexample_id, artifact)
}

/// `mukoz inspect <file>`: static format examination and load plan without execution.
pub fn inspect(path: &Path) -> anyhow::Result<serde_json::Value> {
    let bytes = std::fs::read(path)?;
    Ok(crate::cli::inspect(path, &bytes))
}

/// Options for [`inspect_with_options`], matching the CLI `inspect` flags.
#[derive(Clone, Debug, Default)]
pub struct InspectOptions<'a> {
    /// Function symbol to inspect in an ELF64 relocatable object (`--symbol`).
    pub symbol: Option<&'a str>,
    /// Target ISA (`"x86_64"` or `"aarch64"`) for raw disassembly or ELF validation (`--isa`).
    pub isa: Option<&'a str>,
    /// Include sequential diagnostic disassembly (`--disasm`).
    pub disasm: bool,
}

/// `mukoz inspect <file> [--symbol <fn>] [--isa <x86_64|aarch64>] [--disasm]`.
pub fn inspect_with_options(path: &Path, options: &InspectOptions<'_>) -> anyhow::Result<serde_json::Value> {
    let bytes = std::fs::read(path)?;
    crate::cli::inspect_with(path, &bytes, options.symbol, options.isa, options.disasm)
}

/// `mukoz regressions list <suite> --store <store>`: list stored regression cases for the suite's contract
/// and target.
pub fn regressions_list(suite: &Path, store: &Path) -> anyhow::Result<serde_json::Value> {
    let st = crate::store::Store::open(store)?;
    crate::run::regressions_list(&st, suite)
}

/// `mukoz regressions prune <suite> --case <id> --store <store>`: remove a regression case and log the removal.
pub fn regressions_prune(suite: &Path, case_id: &str, store: &Path) -> anyhow::Result<serde_json::Value> {
    let st = crate::store::Store::open(store)?;
    crate::run::regressions_prune(&st, suite, case_id)
}

/// `mukoz platform probe --store <store>`: probe host capabilities and store the record.
pub fn platform_probe(store: &Path) -> anyhow::Result<serde_json::Value> {
    let st = crate::store::Store::open(store)?;
    let probe = crate::host::probe();
    st.put_host("probe", &probe)?;
    Ok(probe)
}

/// `mukoz platform qualify --isa <x86_64|aarch64> --store <store>`: run known-answer engine qualification
/// and store the record. Check `data["passed"] == true` to inspect whether all vectors passed.
pub fn platform_qualify(isa: &str, store: &Path) -> anyhow::Result<serde_json::Value> {
    let isa = crate::qualify::parse_isa(isa)?;
    let st = crate::store::Store::open(store)?;
    crate::qualify::qualify_and_store(isa, &st)
}

/// `mukoz platform show --store <store>`: return host metadata, stored probe, and qualification records.
pub fn platform_show(store: &Path) -> anyhow::Result<serde_json::Value> {
    let st = crate::store::Store::open(store)?;
    Ok(crate::run::platform_show(&st))
}

/// `mukoz sfi check <file> [--profile <name>]`: check an AArch64 routine file against an SFI profile
/// (default `aarch64-leaf-v1`). Check `data["allowed"] == true` for admission.
pub fn sfi_check(path: &Path, profile: Option<&str>) -> anyhow::Result<serde_json::Value> {
    crate::sfi::check_file(path, profile.unwrap_or(crate::sfi::DEFAULT_PROFILE))
}

/// Check in-memory AArch64 machine-code bytes against an SFI profile (default `aarch64-leaf-v1`), returning
/// the same JSON shape as [`sfi_check`] with `"path": null`.
pub fn sfi_check_bytes(code: &[u8], profile: Option<&str>) -> anyhow::Result<serde_json::Value> {
    crate::sfi::check_bytes_report(None, code, profile.unwrap_or(crate::sfi::DEFAULT_PROFILE))
}

/// `mukoz sfi export [--profile <name>]`: return the SFI allowlist table and its canonical SHA-256 digest.
pub fn sfi_export(profile: Option<&str>) -> anyhow::Result<serde_json::Value> {
    crate::sfi::export(profile.unwrap_or(crate::sfi::DEFAULT_PROFILE))
}

/// `mukoz optimize <suite> --artifact <seed> [--budget <checks>] [--out <file>] --store <store>`:
/// deletion-only greedy search for a smaller accepted routine (default budget 200 checks).
pub fn optimize(
    suite: &Path,
    seed: &Path,
    budget: Option<usize>,
    out: Option<&Path>,
    store: &Path,
) -> anyhow::Result<serde_json::Value> {
    let st = crate::store::Store::open(store)?;
    crate::optimize::optimize(suite, seed, budget.unwrap_or(200), out, &st)
}

/// `mukoz probe-silicon [--spec <probe.toml>] [--policy <policy.toml>] --store <store>`:
/// run policy-gated native instruction probes on macOS AArch64 and store the classification.
pub fn probe_silicon(
    spec: Option<&Path>,
    policy: Option<&Path>,
    store: &Path,
) -> anyhow::Result<serde_json::Value> {
    let st = crate::store::Store::open(store)?;
    crate::silicon_probe::probe(spec, policy, &st)
}
