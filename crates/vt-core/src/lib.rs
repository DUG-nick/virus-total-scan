//! Platform-independent core of `vt-scan`.
//!
//! This crate holds everything that does not depend on the operating system
//! or the network: the data model, hashing and the scan workflow.

#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

pub mod collect;
pub mod hash;
pub mod model;
pub mod scan;
pub mod time;

pub use hash::{ParseDigestError, Sha256};
