//! ④ Black-box probing of instruction words on the host CPU in the isolated native child. Owned by WS1.

use crate::store::Store;
use anyhow::{Result, bail};
use std::path::Path;

/// `mukoz probe-silicon`: classifies each probe and stores the table as `host/silicon-probe.json`.
pub fn probe(_spec: Option<&Path>, _policy: Option<&Path>, _store: &Store) -> Result<serde_json::Value> {
    bail!("UNSUPPORTED_FEATURE: probe-silicon is not implemented")
}
