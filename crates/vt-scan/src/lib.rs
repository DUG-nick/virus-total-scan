//! `vt-scan`: check files with `VirusTotal` from the context menu of the file
//! manager.

#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

pub mod app;
pub mod cli;
pub mod console;
pub mod output;
