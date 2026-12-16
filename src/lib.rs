//! Mukoz library. The CLI (`cli::main`) is the main consumer; `api` is the narrow surface for other Rust
//! programs (docs/13-design-review.md D3). Every other module is private to the crate.

#[cfg(feature = "enterprise")]
#[path = "../enterprise/mod.rs"]
mod enterprise;

pub mod api;
mod bitblast;
pub mod cli;
mod compare;
mod consistency;
mod emu;
mod expr;
mod host;
mod image;
mod judge;
mod native;
mod nproc;
mod optimize;
mod patch;
mod plan;
mod policy;
mod qualify;
mod qualify_vectors;
mod run;
mod security;
mod sfi;
mod show;
mod silicon_probe;
mod spec;
mod store;

#[cfg(feature = "enterprise")]
pub const EDITION: &str = "enterprise";
#[cfg(not(feature = "enterprise"))]
pub const EDITION: &str = "community";
