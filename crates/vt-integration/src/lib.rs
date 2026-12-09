//! Operating-system integration of `vt-scan`: the credential store for the
//! API key, the context menus of the file managers, and the hand-over of
//! paths to an instance that is already running.

#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

pub mod credentials;
pub mod instance;
pub mod menu;
