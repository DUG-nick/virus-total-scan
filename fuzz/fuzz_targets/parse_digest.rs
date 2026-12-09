//! Parsing arbitrary text as a digest must never panic, and every accepted
//! input must round-trip to its lowercase form.
#![no_main]

use libfuzzer_sys::fuzz_target;
use vt_core::Sha256;

fuzz_target!(|input: &str| {
    if let Ok(digest) = input.parse::<Sha256>() {
        assert_eq!(digest.to_string(), input.to_ascii_lowercase());
        assert_eq!(digest.to_string().parse::<Sha256>(), Ok(digest));
    }
});
