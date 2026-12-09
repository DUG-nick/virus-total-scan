//! Entry point of `vt-scan`.

use std::process::ExitCode;
use std::sync::Arc;

use vt_scan::app::{Environment, System, run};
use vt_scan::console::Console;

fn main() -> ExitCode {
    let mut console = Console::stdio();
    let env: Arc<dyn Environment> = Arc::new(System::default());
    let exit = run(std::env::args_os().collect(), &env, &mut console);
    ExitCode::from(exit.code())
}
