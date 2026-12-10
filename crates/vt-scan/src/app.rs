//! The commands.

use std::ffi::OsString;
use std::io;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use vt_api::{ApiKey, Client};
use vt_core::collect::{FileEntry, FileSystem, StdFileSystem, collect};
use vt_core::scan::{FileResult, Outcome, Report, Scanner, StopReason, UploadConsent, VirusTotal};
use vt_core::time::{CancelToken, Clock, RateLimiter, SystemClock};
use vt_integration::credentials::{CredentialError, KeyStore};
use vt_integration::instance::{Instances, Joined, LocalSockets};
use vt_integration::menu::{self, Labels, Menu, MenuError, Menus};

use crate::cli::{Cli, Command, KeyAction, ScanArgs};
use crate::console::{Captured, Console, say};
use crate::gui::flow::Mode;
use crate::gui::{App, Start, native_options};
use crate::i18n::{Lang, Texts};
use crate::output::{Exit, write_collection_notes, write_progress, write_report};

/// Everything the commands need from the outside world. Shared with the
/// background threads of the window.
pub trait Environment: Send + Sync {
    /// The store holding the API key.
    ///
    /// # Errors
    ///
    /// Returns an error if there is no credential store.
    fn key_store(&self) -> Result<KeyStore, CredentialError>;

    /// A `VirusTotal` client using `key`.
    fn api(&self, key: ApiKey) -> Box<dyn VirusTotal>;

    /// The clock for rate limiting.
    fn clock(&self) -> &dyn Clock;

    /// The file system to read the selection from.
    fn file_system(&self) -> &dyn FileSystem;

    /// Shows the window and returns when the user closed it.
    ///
    /// # Errors
    ///
    /// Returns a message if the window cannot be opened.
    fn show_window(&self, start: Start) -> Result<(), String>;

    /// The context menu of the file manager.
    ///
    /// # Errors
    ///
    /// Returns an error if the system has none that `vt-scan` supports.
    fn menus(&self) -> Result<Box<dyn Menus>, MenuError>;

    /// Finds the instance that collects the paths of a selection.
    fn instances(&self) -> Box<dyn Instances>;

    /// The path of the running program.
    ///
    /// # Errors
    ///
    /// Returns an error if the system cannot tell.
    fn current_exe(&self) -> io::Result<PathBuf>;

    /// The file recording that the user decided about the menu; `None` if
    /// there is no place for it.
    fn menu_marker(&self) -> Option<PathBuf>;
}

impl std::fmt::Debug for dyn Environment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Environment")
    }
}

/// The real environment.
#[derive(Debug, Default)]
pub struct System {
    clock: SystemClock,
    file_system: StdFileSystem,
}

impl Environment for System {
    fn key_store(&self) -> Result<KeyStore, CredentialError> {
        KeyStore::system()
    }

    fn api(&self, key: ApiKey) -> Box<dyn VirusTotal> {
        Box::new(Client::new(key))
    }

    fn clock(&self) -> &dyn Clock {
        &self.clock
    }

    fn file_system(&self) -> &dyn FileSystem {
        &self.file_system
    }

    // Opens a real window; tested through `App` and `native_options`.
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn show_window(&self, start: Start) -> Result<(), String> {
        eframe::run_native(
            "vt-scan",
            native_options(),
            Box::new(|cc| Ok(Box::new(App::new(start, &cc.egui_ctx)))),
        )
        .map_err(|error| error.to_string())
    }

    fn menus(&self) -> Result<Box<dyn Menus>, MenuError> {
        menu::system()
    }

    fn instances(&self) -> Box<dyn Instances> {
        LocalSockets::system()
    }

    fn current_exe(&self) -> io::Result<PathBuf> {
        std::env::current_exe()
    }

    fn menu_marker(&self) -> Option<PathBuf> {
        menu::system_marker()
    }
}

/// The program: runs the command line of this process in the real
/// environment.
pub fn main() -> ExitCode {
    let mut console = Console::stdio();
    let env: Arc<dyn Environment> = Arc::new(System::default());
    let exit = run(std::env::args_os().collect(), &env, &mut console);
    ExitCode::from(exit.code())
}

/// The program as the context menu starts it, as `vt-scan-gui`. Windows
/// gives that program no console, so if it fails, its errors are shown in a
/// dialog.
pub fn gui_main() -> ExitCode {
    let errors = Captured::default();
    let mut console = Console::stdio().with_err(Box::new(errors.clone()));
    let env: Arc<dyn Environment> = Arc::new(System::default());
    let exit = run(std::env::args_os().collect(), &env, &mut console);
    report(&errors.text(), exit == Exit::Error);
    ExitCode::from(exit.code())
}

/// Passes the errors of [`gui_main`] on to stderr and, if the program
/// failed and has no console, to a dialog.
///
/// Not measured for coverage: the dialog needs a person to close it.
#[cfg_attr(coverage_nightly, coverage(off))]
fn report(errors: &str, failed: bool) {
    let _ = io::Write::write_all(&mut io::stderr(), errors.as_bytes());
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle as _;
        if failed && !errors.is_empty() && io::stderr().as_raw_handle().is_null() {
            rfd::MessageDialog::new()
                .set_level(rfd::MessageLevel::Error)
                .set_title("vt-scan")
                .set_description(errors)
                .set_buttons(rfd::MessageButtons::Ok)
                .show();
        }
    }
    #[cfg(not(windows))]
    let _ = failed;
}

/// Runs the program with the given arguments, including the program name.
pub fn run(args: Vec<OsString>, env: &Arc<dyn Environment>, console: &mut Console) -> Exit {
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(error) => {
            // Help and version go to stdout; usage errors to stderr.
            let (stream, exit) = if error.use_stderr() {
                (&mut console.err, Exit::Error)
            } else {
                (&mut console.out, Exit::Clean)
            };
            let _ = write!(stream, "{error}");
            return exit;
        }
    };
    match cli.command {
        Command::Key { action } => key(action, env.as_ref(), console),
        Command::Install { once, .. } if once && env.menu_marker().is_some_and(|m| m.exists()) => {
            Exit::Clean
        }
        Command::Install { lang, .. } => {
            let exit = install(lang.unwrap_or_else(Lang::detect), env.as_ref(), console);
            remember(exit, env.as_ref(), console)
        }
        Command::Uninstall => {
            let exit = changed(env.menus().and_then(|menus| menus.uninstall()), console);
            remember(exit, env.as_ref(), console)
        }
        Command::Hash(scan) if scan.gui => window(Mode::Hash, scan, env, console),
        Command::Upload { scan, .. } if scan.gui => window(Mode::Upload, scan, env, console),
        Command::Hash(scan) => scan_files(&scan, None, env.as_ref(), console),
        Command::Upload {
            scan,
            yes,
            always_upload,
        } => scan_files(
            &scan,
            Some(UploadMode { yes, always_upload }),
            env.as_ref(),
            console,
        ),
    }
}

fn install(lang: Lang, env: &dyn Environment, console: &mut Console) -> Exit {
    let exe = match env.current_exe() {
        Ok(exe) => exe,
        Err(error) => {
            say!(console.err, "error: cannot find the program: {error}");
            return Exit::Error;
        }
    };
    let texts = Texts::new(lang);
    let menu = Menu {
        exe: menu::program(&exe),
        labels: Labels {
            hash: texts.tr("menu-hash"),
            upload: texts.tr("menu-upload"),
        },
    };
    changed(env.menus().and_then(|menus| menus.install(&menu)), console)
}

/// Records that the user decided about the menu, after a successful change.
fn remember(exit: Exit, env: &dyn Environment, console: &mut Console) -> Exit {
    let Some(marker) = env.menu_marker().filter(|_| exit == Exit::Clean) else {
        return exit;
    };
    let written = marker
        .parent()
        .map_or(Ok(()), std::fs::create_dir_all)
        .and_then(|()| std::fs::write(&marker, ""));
    if let Err(error) = written {
        say!(
            console.err,
            "warning: cannot write {}: {error}",
            marker.display()
        );
    }
    exit
}

/// Reports the changes of the context menu.
fn changed(result: Result<Vec<String>, MenuError>, console: &mut Console) -> Exit {
    match result {
        Ok(changes) if changes.is_empty() => {
            say!(console.out, "nothing to change");
            Exit::Clean
        }
        Ok(changes) => {
            for change in changes {
                say!(console.out, "{change}");
            }
            Exit::Clean
        }
        Err(error) => {
            say!(console.err, "error: {error}");
            Exit::Error
        }
    }
}

/// Opens the window, unless an instance started a moment earlier takes the
/// paths: Windows Explorer starts one instance per selected item.
fn window(mode: Mode, scan: ScanArgs, env: &Arc<dyn Environment>, console: &mut Console) -> Exit {
    let channel = match mode {
        Mode::Hash => "hash",
        Mode::Upload => "upload",
    };
    let options = scan.collect_options();
    // Another instance may run in another working directory.
    let paths = scan
        .paths
        .into_iter()
        .map(|path| std::path::absolute(&path).unwrap_or(path))
        .collect();
    let selection = match env.instances().join(channel, paths) {
        Joined::Forwarded => return Exit::Clean,
        Joined::First(paths) => paths,
    };
    let start = Start {
        env: Arc::clone(env),
        mode,
        options,
        selection,
        rate: scan.rate,
        lang: scan.lang.unwrap_or_else(Lang::detect),
    };
    match env.show_window(start) {
        Ok(()) => Exit::Clean,
        Err(error) => {
            say!(console.err, "error: {error}");
            Exit::Error
        }
    }
}

fn key(action: KeyAction, env: &dyn Environment, console: &mut Console) -> Exit {
    let store = match env.key_store() {
        Ok(store) => store,
        Err(error) => {
            say!(console.err, "error: {error}");
            return Exit::Error;
        }
    };
    let result = match action {
        KeyAction::Set => set_key(&store, console),
        KeyAction::Delete => store.delete().map_err(|e| e.to_string()).map(|removed| {
            if removed {
                (Exit::Clean, "The API key was removed.")
            } else {
                (Exit::Clean, "No API key was stored.")
            }
        }),
        KeyAction::Status => store.load().map_err(|e| e.to_string()).map(|key| {
            if key.is_some() {
                (Exit::Clean, "An API key is stored.")
            } else {
                (Exit::Error, "No API key is stored.")
            }
        }),
    };
    match result {
        Ok((exit, message)) => {
            say!(console.out, "{message}");
            exit
        }
        Err(message) => {
            say!(console.err, "error: {message}");
            Exit::Error
        }
    }
}

fn set_key(store: &KeyStore, console: &mut Console) -> Result<(Exit, &'static str), String> {
    let input = console
        .read_secret("VirusTotal API key: ")
        .map_err(|e| format!("cannot read the key: {e}"))?
        .ok_or_else(|| "no key entered".to_owned())?;
    let key = ApiKey::new(&input).map_err(|e| e.to_string())?;
    store.save(&key).map_err(|e| e.to_string())?;
    Ok((Exit::Clean, "The API key was saved."))
}

fn load_key(env: &dyn Environment) -> Result<ApiKey, String> {
    match env.key_store().and_then(|store| store.load()) {
        Ok(Some(key)) => Ok(key),
        Ok(None) => Err("no API key is stored; run `vt-scan key set` first".to_owned()),
        Err(error) => Err(error.to_string()),
    }
}

/// Options of the upload command.
#[derive(Debug, Clone, Copy)]
struct UploadMode {
    yes: bool,
    always_upload: bool,
}

fn scan_files(
    scan: &ScanArgs,
    upload: Option<UploadMode>,
    env: &dyn Environment,
    console: &mut Console,
) -> Exit {
    let key = match load_key(env) {
        Ok(key) => key,
        Err(message) => {
            say!(console.err, "error: {message}");
            return Exit::Error;
        }
    };
    let collection = collect(env.file_system(), &scan.paths, &scan.collect_options());
    write_collection_notes(&mut console.err, &collection, scan.max_files);

    let api = env.api(key);
    let mut scanner = Scanner::new(
        api.as_ref(),
        env.clock(),
        RateLimiter::per_minute(scan.rate),
        CancelToken::new(),
    );
    let report = match upload {
        None => scanner.lookup(&collection.files, &mut |event| {
            write_progress(&mut console.err, event);
        }),
        Some(mode) => upload_files(&mut scanner, &collection.files, mode, console),
    };
    write_report(&mut console.out, &report);
    Exit::of(&report, &collection)
}

fn upload_files(
    scanner: &mut Scanner<'_>,
    files: &[FileEntry],
    mode: UploadMode,
    console: &mut Console,
) -> Report {
    let (mut base, candidates) = if mode.always_upload {
        let base = Report {
            results: files.iter().map(not_checked).collect(),
            stopped: None,
        };
        (base, files.to_vec())
    } else {
        let lookup = scanner.lookup(files, &mut |event| {
            write_progress(&mut console.err, event);
        });
        let candidates = lookup.unknown_files();
        (lookup, candidates)
    };
    if base.stopped.is_some() || candidates.is_empty() {
        return base;
    }
    if !confirm_upload(&candidates, mode.yes, console) {
        say!(console.err, "The upload was cancelled.");
        base.stopped = Some(StopReason::Cancelled);
        return base;
    }
    let uploaded = scanner.upload(&candidates, &UploadConsent::given_by_user(), &mut |event| {
        write_progress(&mut console.err, event);
    });
    base.merge(uploaded)
}

fn not_checked(file: &FileEntry) -> FileResult {
    FileResult {
        path: file.path.clone(),
        size: file.size,
        sha256: None,
        outcome: Outcome::NotChecked,
    }
}

/// Shows the privacy warning and asks, unless `--yes` was given.
fn confirm_upload(files: &[FileEntry], yes: bool, console: &mut Console) -> bool {
    say!(
        console.err,
        "{} file(s) will be uploaded to VirusTotal, including their names:",
        files.len()
    );
    for file in files {
        say!(console.err, "  {}", file.path.display());
    }
    say!(
        console.err,
        "Uploaded files can be viewed by VirusTotal customers. \
         Do not upload confidential files."
    );
    if yes {
        return true;
    }
    say!(console.err, "Upload? Type \"yes\" to continue:");
    console
        .read_line()
        .ok()
        .flatten()
        .is_some_and(|answer| matches!(answer.trim().to_lowercase().as_str(), "y" | "yes"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::console::tests::Buffer;
    use crate::testenv::{BAD, CLEAN, Fake, KEY};
    use std::path::Path;
    use vt_core::scan::ApiError;

    #[test]
    fn help_version_and_usage_errors() {
        let fake = Fake::new();
        let (exit, out, err) = fake.run(&["--help"], "");
        assert_eq!(exit, Exit::Clean);
        assert!(out.contains("Usage: vt-scan"), "{out}");
        assert!(out.contains("Exit codes: 0 nothing detected"), "{out}");
        assert_eq!(err, "");

        let (exit, out, _) = fake.run(&["--version"], "");
        assert_eq!(exit, Exit::Clean);
        assert_eq!(out, format!("vt-scan {}\n", env!("CARGO_PKG_VERSION")));

        let (exit, out, err) = fake.run(&["hash"], "");
        assert_eq!(exit, Exit::Error);
        assert_eq!(out, "");
        assert!(
            err.contains("required arguments were not provided"),
            "{err}"
        );
    }

    #[test]
    fn key_lifecycle() {
        let fake = Fake::new();
        assert_eq!(
            fake.run(&["key", "status"], ""),
            (Exit::Error, "No API key is stored.\n".into(), String::new())
        );
        assert_eq!(
            fake.run(&["key", "set"], &format!(" {KEY} \n")),
            (
                Exit::Clean,
                "The API key was saved.\n".into(),
                String::new()
            )
        );
        assert_eq!(
            fake.run(&["key", "status"], ""),
            (Exit::Clean, "An API key is stored.\n".into(), String::new())
        );
        assert_eq!(
            fake.run(&["key", "delete"], ""),
            (
                Exit::Clean,
                "The API key was removed.\n".into(),
                String::new()
            )
        );
        assert_eq!(
            fake.run(&["key", "delete"], ""),
            (
                Exit::Clean,
                "No API key was stored.\n".into(),
                String::new()
            )
        );
    }

    #[test]
    fn key_errors() {
        let fake = Fake::new();
        assert_eq!(
            fake.run(&["key", "set"], ""),
            (Exit::Error, String::new(), "error: no key entered\n".into())
        );
        let (exit, _, err) = fake.run(&["key", "set"], "two words\n");
        assert_eq!(exit, Exit::Error);
        assert!(err.contains("64 hexadecimal"), "{err}");

        for action in ["set", "status", "delete"] {
            fake.fail_next_store_operation();
            let (exit, out, err) = fake.run(&["key", action], &format!("{KEY}\n"));
            assert_eq!(exit, Exit::Error, "{action}");
            assert_eq!(out, "");
            assert!(
                err.starts_with("error: the credential store is not available"),
                "{err}"
            );
        }

        let no_store = Fake::without_store();
        assert_eq!(
            no_store.run(&["key", "status"], ""),
            (
                Exit::Error,
                String::new(),
                "error: the credential store is not available: no secret service\n".into()
            )
        );
    }

    #[test]
    fn key_input_errors() {
        let fake = Fake::new();
        let mut console = Console::new(
            Box::new(std::io::BufReader::new(crate::console::tests::Failing)),
            Box::new(Buffer::default()),
            Box::new(std::io::sink()),
        );
        let store = fake.key_store().unwrap();
        assert_eq!(
            set_key(&store, &mut console),
            Err("cannot read the key: gone".into())
        );
    }

    #[test]
    fn scanning_needs_a_key() {
        let fake = Fake::new();
        let (exit, out, err) = fake.run(&["hash", "x"], "");
        assert_eq!(exit, Exit::Error);
        assert_eq!(out, "");
        assert_eq!(
            err,
            "error: no API key is stored; run `vt-scan key set` first\n"
        );

        let no_store = Fake::without_store();
        let (exit, _, err) = no_store.run(&["upload", "x"], "");
        assert_eq!(exit, Exit::Error);
        assert!(err.contains("no secret service"), "{err}");
    }

    #[test]
    fn hash_reports_and_exit_codes() {
        let fake = Fake::with_key();
        fake.report("evil", Ok(Some(BAD)));
        fake.report("fine", Ok(Some(CLEAN)));
        let bad = fake.file("a.exe", "evil");
        let good = fake.file("b.txt", "fine");
        let new = fake.file("c.bin", "new");

        let (exit, out, err) = fake.run(&["hash", &bad, &good, &new], "");
        assert_eq!(exit, Exit::Detected);
        assert!(
            out.contains(&format!("malicious    4 / 74      {bad}")),
            "{out}"
        );
        assert!(
            out.contains(&format!("clean        0 / 70      {good}")),
            "{out}"
        );
        assert!(
            out.contains(&format!("unknown      -           {new}")),
            "{out}"
        );
        assert!(
            out.ends_with("3 files: 1 malicious, 1 clean, 1 unknown\n"),
            "{out}"
        );
        assert!(err.contains(&format!("[1/3] hashing {bad}")), "{err}");
        assert!(err.contains(&format!("[3/3] looking up {new}")), "{err}");
        assert_eq!(fake.calls(), ["report"; 3]);

        // Unknown files were not checked by anyone.
        let (exit, _, _) = fake.run(&["hash", &good, &new], "");
        assert_eq!(exit, Exit::Incomplete);
        let (exit, _, _) = fake.run(&["hash", &good], "");
        assert_eq!(exit, Exit::Clean);
    }

    #[test]
    fn hash_directory_with_limits() {
        let fake = Fake::with_key();
        for name in ["a", "b", "c"] {
            fake.file(name, name);
        }
        fake.file("big", "0123456789");
        let dir = fake.dir.path().to_str().unwrap();
        let (exit, out, err) = fake.run(
            &[
                "hash",
                "--max-size",
                "5",
                "--max-files",
                "2",
                "--rate",
                "1",
                dir,
            ],
            "",
        );
        assert_eq!(exit, Exit::Incomplete);
        assert!(err.contains("larger than --max-size (10 bytes)"), "{err}");
        assert!(err.contains("stopped after 2 files (--max-files)"), "{err}");
        assert!(err.contains("waiting 60 s for the API rate limit"), "{err}");
        assert!(out.ends_with("2 files: 2 unknown\n"), "{out}");
    }

    #[test]
    fn hash_stops_on_quota() {
        let fake = Fake::with_key();
        fake.report("1", Err(ApiError::QuotaExceeded));
        let first = fake.file("1", "1");
        let second = fake.file("2", "2");
        let (exit, out, _) = fake.run(&["hash", &first, &second], "");
        assert_eq!(exit, Exit::Incomplete);
        assert!(out.ends_with("2 files: 2 not checked\n"), "{out}");
    }

    #[test]
    fn upload_after_confirmation() {
        let fake = Fake::with_key();
        fake.report("fine", Ok(Some(CLEAN)));
        let known = fake.file("known.txt", "fine");
        let new = fake.file("bad-new.exe", "new");

        let (exit, out, err) = fake.run(&["upload", &known, &new], "yes\n");
        assert_eq!(exit, Exit::Detected);
        assert!(
            err.contains("1 file(s) will be uploaded to VirusTotal"),
            "{err}"
        );
        assert!(err.contains(&format!("  {new}\n")), "{err}");
        assert!(!err.contains(&format!("  {known}\n")), "{err}");
        assert!(err.contains("Do not upload confidential files."), "{err}");
        assert!(err.contains("Type \"yes\" to continue"), "{err}");
        assert!(err.contains(&format!("[1/1] uploading {new}")), "{err}");
        assert!(
            out.contains(&format!("clean        0 / 70      {known}")),
            "{out}"
        );
        assert!(
            out.contains(&format!("malicious    4 / 74      {new}")),
            "{out}"
        );
        assert_eq!(fake.calls(), ["report", "report", "upload bad-new.exe"]);
    }

    #[test]
    fn upload_answers() {
        for (answer, uploads) in [
            ("y\n", true),
            (" YES \n", true),
            ("no\n", false),
            ("", false),
        ] {
            let fake = Fake::with_key();
            let file = fake.file("f", "content");
            let (exit, out, err) = fake.run(&["upload", &file], answer);
            assert_eq!(
                fake.calls().contains(&"upload f".to_owned()),
                uploads,
                "{answer:?}"
            );
            if uploads {
                assert_eq!(exit, Exit::Clean, "{answer:?}");
            } else {
                assert_eq!(exit, Exit::Incomplete, "{answer:?}");
                assert!(err.ends_with("The upload was cancelled.\n"), "{err}");
                assert!(out.contains("unknown"), "{out}");
            }
        }
    }

    #[test]
    fn upload_with_yes_and_always_upload() {
        let fake = Fake::with_key();
        fake.report("fine", Ok(Some(CLEAN)));
        let known = fake.file("known.txt", "fine");
        let (exit, _, err) = fake.run(&["upload", "--yes", "--always-upload", &known], "");
        assert_eq!(exit, Exit::Clean);
        assert!(!err.contains("Type \"yes\""), "{err}");
        assert_eq!(fake.calls(), ["upload known.txt"]);
    }

    #[test]
    fn always_upload_declined() {
        let fake = Fake::with_key();
        let file = fake.file("f", "x");
        let (exit, out, _) = fake.run(&["upload", "--always-upload", &file], "no\n");
        assert_eq!(exit, Exit::Incomplete);
        assert!(
            out.contains(&format!("not checked  -           {file}")),
            "{out}"
        );
        assert_eq!(fake.calls(), Vec::<String>::new());
    }

    #[test]
    fn upload_skips_confirmation_when_nothing_is_new() {
        let fake = Fake::with_key();
        fake.report("fine", Ok(Some(CLEAN)));
        let known = fake.file("known.txt", "fine");
        let (exit, _, err) = fake.run(&["upload", &known], "");
        assert_eq!(exit, Exit::Clean);
        assert!(!err.contains("will be uploaded"), "{err}");
    }

    #[test]
    fn upload_stops_when_the_lookup_stopped() {
        let fake = Fake::with_key();
        fake.report("x", Err(ApiError::Unauthorized));
        let file = fake.file("f", "x");
        let (exit, _, err) = fake.run(&["upload", &file], "yes\n");
        assert_eq!(exit, Exit::Incomplete);
        assert!(!err.contains("will be uploaded"), "{err}");
    }

    #[test]
    fn gui_opens_a_window() {
        let fake = Fake::new();
        assert_eq!(
            fake.run(&["hash", "--gui", "--lang", "de", "--rate", "9", "a"], ""),
            (Exit::Clean, String::new(), String::new())
        );
        assert_eq!(
            fake.run(&["upload", "--gui", "--no-recursive", "b", "c"], ""),
            (Exit::Clean, String::new(), String::new())
        );
        let windows = fake.windows.lock().unwrap();
        assert_eq!(windows[0].mode, Mode::Hash);
        assert_eq!(windows[0].lang, Lang::De);
        assert_eq!(windows[0].rate.get(), 9);
        assert_eq!(
            windows[0].selection,
            [
                std::env::current_dir().unwrap().join("a"),
                PathBuf::from("from another instance")
            ]
        );
        assert_eq!(windows[1].mode, Mode::Upload);
        assert_eq!(windows[1].lang, Lang::detect());
        assert!(!windows[1].options.recursive);
        assert_eq!(windows[1].selection.len(), 3);
        assert_eq!(windows.len(), 2);
        assert_eq!(fake.channels(), ["hash", "upload"]);
        // Nothing was looked up on the command line.
        assert_eq!(fake.calls(), Vec::<String>::new());
    }

    #[test]
    fn later_instances_open_no_window() {
        let fake = Fake::new();
        fake.forward();
        assert_eq!(
            fake.run(&["upload", "--gui", "a"], ""),
            (Exit::Clean, String::new(), String::new())
        );
        assert_eq!(fake.windows.lock().unwrap().len(), 0);
    }

    #[test]
    fn install_once() {
        let mut fake = Fake::unshared();
        let marker = fake.dir.path().join("state/vt-scan/menu-decided");
        fake.marker = Some(marker.clone());
        let fake = Arc::new(fake);
        // The first time it installs and remembers it.
        assert_eq!(fake.run(&["install", "--once"], "").0, Exit::Clean);
        assert!(marker.exists());
        // Then it does nothing, unless asked without --once.
        assert_eq!(
            fake.run(&["install", "--once"], ""),
            (Exit::Clean, String::new(), String::new())
        );
        assert_eq!(fake.menu_log().len(), 1);
        assert_eq!(fake.run(&["install"], "").0, Exit::Clean);
        assert_eq!(fake.menu_log().len(), 2);
        // Uninstalling is a decision as well.
        std::fs::remove_file(&marker).unwrap();
        assert_eq!(fake.run(&["uninstall"], "").0, Exit::Clean);
        assert!(marker.exists());
        assert_eq!(fake.run(&["install", "--once"], "").1, "");
        // Without a place for the marker, --once always installs.
        let fake = Fake::new();
        assert_eq!(fake.run(&["install", "--once"], "").0, Exit::Clean);
        assert_eq!(fake.run(&["install", "--once"], "").0, Exit::Clean);
        assert_eq!(fake.menu_log().len(), 2);
    }

    #[test]
    fn marker_problems() {
        // A failed change is not remembered.
        let mut fake = Fake::unshared();
        let marker = fake.dir.path().join("menu-decided");
        fake.marker = Some(marker.clone());
        fake.menus = None;
        let fake = Arc::new(fake);
        assert_eq!(fake.run(&["install", "--once"], "").0, Exit::Error);
        assert!(!marker.exists());
        // A marker that cannot be written is only a warning.
        let mut fake = Fake::unshared();
        let blocker = fake.dir.path().join("file");
        std::fs::write(&blocker, "").unwrap();
        fake.marker = Some(blocker.join("menu-decided"));
        let fake = Arc::new(fake);
        let (exit, out, err) = fake.run(&["uninstall"], "");
        assert_eq!((exit, out.as_str()), (Exit::Clean, "removed a\n"));
        assert!(err.starts_with("warning: cannot write "), "{err}");
        // A marker without a directory.
        let mut fake = Fake::unshared();
        fake.marker = Some(PathBuf::new());
        let fake = Arc::new(fake);
        let (exit, _, err) = fake.run(&["uninstall"], "");
        assert_eq!(exit, Exit::Clean);
        assert!(err.starts_with("warning: cannot write "), "{err}");
    }

    #[test]
    fn install_and_uninstall_the_menu() {
        let fake = Fake::new();
        assert_eq!(
            fake.run(&["install", "--lang", "de"], ""),
            (Exit::Clean, "created a\ncreated b\n".into(), String::new())
        );
        assert_eq!(
            fake.run(&["install", "--lang", "en"], ""),
            (Exit::Clean, "created a\ncreated b\n".into(), String::new())
        );
        assert_eq!(
            fake.run(&["uninstall"], ""),
            (Exit::Clean, "removed a\n".into(), String::new())
        );
        assert_eq!(
            fake.run(&["uninstall"], ""),
            (Exit::Clean, "nothing to change\n".into(), String::new())
        );
        assert_eq!(
            fake.menu_log(),
            [
                "install /opt/vt-scan/vt-scan | Mit VirusTotal prüfen (Hash) | Zu VirusTotal hochladen",
                "install /opt/vt-scan/vt-scan | Check with VirusTotal (hash) | Upload to VirusTotal",
                "uninstall",
                "uninstall",
            ]
        );
        // The language of the system by default.
        assert_eq!(fake.run(&["install"], "").0, Exit::Clean);
    }

    #[test]
    fn menu_errors() {
        let mut fake = Fake::unshared();
        fake.menus = None;
        let fake = Arc::new(fake);
        let error = "error: no supported file manager found (Nautilus or COSMIC Files)\n";
        assert_eq!(
            fake.run(&["install"], ""),
            (Exit::Error, String::new(), error.into())
        );
        assert_eq!(
            fake.run(&["uninstall"], ""),
            (Exit::Error, String::new(), error.into())
        );
        let mut fake = Fake::unshared();
        fake.exe = None;
        let fake = Arc::new(fake);
        assert_eq!(
            fake.run(&["install"], ""),
            (
                Exit::Error,
                String::new(),
                "error: cannot find the program: no /proc\n".into()
            )
        );
    }

    #[test]
    fn gui_reports_window_errors() {
        let mut fake = Fake::unshared();
        fake.window_error = Some("no display".into());
        let fake = Arc::new(fake);
        assert_eq!(
            fake.run(&["hash", "--gui", "a"], ""),
            (Exit::Error, String::new(), "error: no display\n".into())
        );
    }

    #[test]
    fn system_environment() {
        let system = System::default();
        drop(system.key_store());
        let before = system.clock().now();
        assert!(system.clock().now() >= before);
        assert!(system.file_system().metadata(Path::new(".")).is_ok());
        drop(system.api(ApiKey::new(KEY).unwrap()));
        drop(system.menus());
        drop(system.instances());
        assert!(system.current_exe().unwrap().is_absolute());
        assert_eq!(system.menu_marker(), menu::system_marker());
    }
}
