//! Entry point of `vt-scan-gui`, which the context menu starts: the same
//! program, but Windows opens no console window for it.

#![cfg_attr(windows, windows_subsystem = "windows")]

fn main() -> std::process::ExitCode {
    vt_scan::app::gui_main()
}
