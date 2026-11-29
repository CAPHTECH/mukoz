//! ⑤ Narrow library API for in-process callers (docs/13-design-review.md D3). Owned by WS3.
//!
//! The emulator still runs as a separate process (one per calling process, kept warm between calls). It is
//! located as for the CLI: `$MUKOZ_EMU`, else `mukoz-emu-icicle` next to the running executable, else on
//! `PATH`. A program that is not installed next to `mukoz-emu-icicle` (an integration test, for instance)
//! sets `MUKOZ_EMU`.

use std::path::Path;

/// `mukoz check <suite> [--artifact <artifact>] --store <store>`: the `data` object the CLI prints (the
/// admission is `data.assessment.admission`). Errors carry the CLI's error-code prefix.
pub fn check(suite: &Path, artifact: Option<&Path>, store: &Path) -> anyhow::Result<serde_json::Value> {
    let st = crate::store::Store::open(store)?;
    let o = crate::run::CheckOpts { policy: None, suite, artifact, modules: &[], fail_fast: false, store: &st };
    Ok(crate::run::check(&o)?.0)
}
