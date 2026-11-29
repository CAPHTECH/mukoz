//! ⑨ AArch64 instruction-subset / closed-control-flow policy (docs/13-design-review.md B4). Owned by WS3.
//! It gives no memory isolation.

use anyhow::{Result, bail};
use std::path::Path;

/// The profile used when `--profile` is not given.
pub const DEFAULT_PROFILE: &str = "aarch64-leaf-v1";

/// Fails with `SFI_VIOLATION: ...` unless every word of `code` is admitted by `profile`. Also used by the
/// Suite `[artifact] sfi_profile` load-time check (②).
pub fn check_bytes(_code: &[u8], _profile: &str) -> Result<()> {
    bail!("UNSUPPORTED_FEATURE: sfi is not implemented")
}

/// `mukoz sfi check`: `data.allowed` is true when every word of the file is admitted by `profile`.
pub fn check_file(path: &Path, profile: &str) -> Result<serde_json::Value> {
    check_bytes(&std::fs::read(path)?, profile)?;
    bail!("UNSUPPORTED_FEATURE: sfi check is not implemented")
}

/// `mukoz sfi export`: the profile's allowlist table as canonical JSON, with its sha256.
pub fn export(_profile: &str) -> Result<serde_json::Value> {
    bail!("UNSUPPORTED_FEATURE: sfi export is not implemented")
}
