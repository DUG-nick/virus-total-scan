//! Operating-system integration of `vt-scan`: the credential store for the
//! API key, and later the context menus and single-instance IPC.

#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

pub mod credentials;
