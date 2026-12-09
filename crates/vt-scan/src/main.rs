//! Entry point of `vt-scan`.

use std::process::ExitCode;

use vt_scan::app::{System, run};
use vt_scan::console::Console;

fn main() -> ExitCode {
    let mut console = Console::stdio();
    let exit = run(
        std::env::args_os().collect(),
        &System::default(),
        &mut console,
    );
    ExitCode::from(exit.code())
}
