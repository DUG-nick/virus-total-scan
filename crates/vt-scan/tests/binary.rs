//! Runs the built program as a separate process. Only commands that need no
//! credential store or network are used here.

#![expect(
    clippy::unwrap_used,
    reason = "test helper; a failure should abort the test"
)]

use std::process::Command;

fn vt_scan(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_vt-scan"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn version() {
    let output = vt_scan(&["--version"]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        format!("vt-scan {}\n", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn usage_error() {
    let output = vt_scan(&["upload"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .contains("Usage: vt-scan upload")
    );
}
