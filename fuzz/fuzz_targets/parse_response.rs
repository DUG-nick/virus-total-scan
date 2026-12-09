//! Responses from the network are untrusted: no parser may panic, and error
//! messages built from raw bodies stay short.
#![no_main]

use libfuzzer_sys::fuzz_target;
use vt_core::scan::ApiError;

fuzz_target!(|input: (u16, &[u8])| {
    let (status, body) = input;
    let _ = vt_api::wire::file_report(body);
    let _ = vt_api::wire::upload_url(body);
    let _ = vt_api::wire::analysis_id(body);
    let _ = vt_api::wire::analysis(body);
    if let ApiError::Service { message, .. } = vt_api::wire::error(status, body) {
        assert!(message.chars().count() <= body.len().max(200));
    }
});
