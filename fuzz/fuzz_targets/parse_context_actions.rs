//! Reading the configuration of COSMIC Files must never panic, and what
//! `vt-scan` writes back must read the same.
#![no_main]

use libfuzzer_sys::fuzz_target;
use vt_integration::menu::desktop::{parse, render};

fuzz_target!(|text: &str| {
    if let Ok(actions) = parse(text) {
        assert_eq!(parse(&render(&actions)), Ok(actions));
    }
});
