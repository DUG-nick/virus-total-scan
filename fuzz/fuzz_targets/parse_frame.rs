//! Frames from other processes must never make the first instance panic,
//! and every accepted frame is the one `encode` writes for its paths.
#![no_main]

use libfuzzer_sys::fuzz_target;
use vt_integration::instance::{encode, parse};

fuzz_target!(|frame: &[u8]| {
    if let Some(paths) = parse(frame) {
        assert_eq!(encode(&paths), frame);
    }
});
