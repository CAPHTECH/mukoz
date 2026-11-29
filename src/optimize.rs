//! ⑧ Deletion-only greedy search in binary space with `run::check` as the oracle. Owned by WS3.

use crate::store::Store;
use anyhow::{Result, bail};
use std::path::Path;

/// `mukoz optimize`: the smallest artifact found that still gets ACCEPT_WITHIN_SCOPE.
pub fn optimize(_suite: &Path, _seed: &Path, _budget: usize, _out: Option<&Path>, _store: &Store) -> Result<serde_json::Value> {
    bail!("UNSUPPORTED_FEATURE: optimize is not implemented")
}
