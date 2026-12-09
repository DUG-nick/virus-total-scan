//! The commands.

use std::collections::HashMap;
use std::ffi::OsString;

use clap::Parser;
use vt_api::{ApiKey, Client};
use vt_core::collect::{FileEntry, FileSystem, StdFileSystem, collect};
use vt_core::scan::{FileResult, Outcome, Report, Scanner, StopReason, UploadConsent, VirusTotal};
use vt_core::time::{CancelToken, Clock, RateLimiter, SystemClock};
use vt_integration::credentials::{CredentialError, KeyStore};

use crate::cli::{Cli, Command, KeyAction, ScanArgs};
use crate::console::{Console, say};
use crate::output::{Exit, write_collection_notes, write_progress, write_report};

/// Everything the commands need from the outside world.
pub trait Environment {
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
}

/// Runs the program with the given arguments, including the program name.
pub fn run(args: Vec<OsString>, env: &dyn Environment, console: &mut Console) -> Exit {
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
        Command::Key { action } => key(action, env, console),
        Command::Hash(scan) => scan_files(&scan, None, env, console),
        Command::Upload {
            scan,
            yes,
            always_upload,
        } => scan_files(&scan, Some(UploadMode { yes, always_upload }), env, console),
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
    merge(base, uploaded)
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

/// Replaces the results in `base` with those of the upload.
fn merge(mut base: Report, uploaded: Report) -> Report {
    let mut by_path: HashMap<_, _> = uploaded
        .results
        .into_iter()
        .map(|result| (result.path.clone(), result))
        .collect();
    for slot in &mut base.results {
        if let Some(result) = by_path.remove(&slot.path) {
            *slot = result;
        }
    }
    // `base` is never stopped here: a stopped lookup returns early.
    base.stopped = uploaded.stopped;
    base
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::console::tests::{Buffer, console};
    use keyring_core::{Entry, mock};
    use std::cell::{Cell, RefCell};
    use std::fs;
    use std::path::Path;
    use std::rc::Rc;
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use vt_core::Sha256;
    use vt_core::model::{AnalysisId, AnalysisStatus, Stats};
    use vt_core::scan::ApiError;
    use vt_core::time::Cancelled;
    use vt_integration::credentials::{ACCOUNT, SERVICE};

    const CLEAN: Stats = Stats {
        malicious: 0,
        suspicious: 0,
        undetected: 60,
        harmless: 10,
    };
    const BAD: Stats = Stats {
        malicious: 4,
        ..CLEAN
    };

    /// Scripted API: answers by file content.
    #[derive(Default)]
    struct FakeApi {
        reports: HashMap<Sha256, Result<Option<Stats>, ApiError>>,
        calls: RefCell<Vec<String>>,
    }

    struct Shared(Rc<FakeApi>);

    impl VirusTotal for Shared {
        fn file_report(&self, sha256: &Sha256) -> Result<Option<Stats>, ApiError> {
            self.0.calls.borrow_mut().push("report".into());
            self.0.reports.get(sha256).cloned().unwrap_or(Ok(None))
        }

        fn upload(&self, path: &Path) -> Result<AnalysisId, ApiError> {
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            self.0.calls.borrow_mut().push(format!("upload {name}"));
            Ok(AnalysisId(name))
        }

        fn analysis(&self, id: &AnalysisId) -> Result<AnalysisStatus, ApiError> {
            let stats = if id.0.starts_with("bad") { BAD } else { CLEAN };
            Ok(AnalysisStatus::Completed(stats))
        }
    }

    /// A clock that jumps instead of sleeping.
    struct Jumping(Cell<Instant>);

    impl Clock for Jumping {
        fn now(&self) -> Instant {
            self.0.get()
        }

        fn sleep(&self, duration: Duration, _: &CancelToken) -> Result<(), Cancelled> {
            self.0.set(self.0.get() + duration);
            Ok(())
        }
    }

    struct Fake {
        store: Option<Arc<mock::Store>>,
        api: Rc<FakeApi>,
        clock: Jumping,
        file_system: StdFileSystem,
        dir: tempfile::TempDir,
    }

    impl Fake {
        fn new() -> Self {
            Self {
                store: Some(mock::Store::new().unwrap()),
                api: Rc::new(FakeApi::default()),
                clock: Jumping(Cell::new(Instant::now())),
                file_system: StdFileSystem,
                dir: tempfile::tempdir().unwrap(),
            }
        }

        /// With an API key stored.
        fn with_key() -> Self {
            let fake = Self::new();
            fake.key_store()
                .unwrap()
                .save(&ApiKey::new("key").unwrap())
                .unwrap();
            fake
        }

        fn file(&self, name: &str, content: &str) -> String {
            let path = self.dir.path().join(name);
            fs::write(&path, content).unwrap();
            path.to_str().unwrap().to_owned()
        }

        fn report(&mut self, content: &str, report: Result<Option<Stats>, ApiError>) {
            Rc::get_mut(&mut self.api)
                .unwrap()
                .reports
                .insert(Sha256::of_bytes(content.as_bytes()), report);
        }

        fn calls(&self) -> Vec<String> {
            self.api.calls.borrow().clone()
        }

        /// Makes the next operation on the stored key fail.
        fn fail_next_store_operation(&self) {
            let store: Arc<keyring_core::CredentialStore> = self.store.clone().unwrap();
            let entry = Entry::new_in_store(&store, SERVICE, ACCOUNT).unwrap();
            let cred: &mock::Cred = entry.as_any().downcast_ref().unwrap();
            cred.set_error(keyring_core::Error::NoStorageAccess(Box::new(
                std::io::Error::other("locked"),
            )));
        }

        fn run(&self, args: &[&str], input: &str) -> (Exit, String, String) {
            let (mut console, out, err) = console(input);
            let args = std::iter::once("vt-scan")
                .chain(args.iter().copied())
                .map(OsString::from)
                .collect();
            let exit = run(args, self, &mut console);
            (exit, out.text(), err.text())
        }
    }

    impl Environment for Fake {
        fn key_store(&self) -> Result<KeyStore, CredentialError> {
            self.store
                .clone()
                .map(|store| KeyStore::with_store(store))
                .ok_or_else(|| CredentialError::Unavailable("no secret service".into()))
        }

        fn api(&self, key: ApiKey) -> Box<dyn VirusTotal> {
            assert_eq!(key.expose(), "key");
            Box::new(Shared(self.api.clone()))
        }

        fn clock(&self) -> &dyn Clock {
            &self.clock
        }

        fn file_system(&self) -> &dyn FileSystem {
            &self.file_system
        }
    }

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
            fake.run(&["key", "set"], " key \n"),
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
        assert!(err.contains("visible ASCII"), "{err}");

        for action in ["set", "status", "delete"] {
            fake.fail_next_store_operation();
            let (exit, out, err) = fake.run(&["key", action], "key\n");
            assert_eq!(exit, Exit::Error, "{action}");
            assert_eq!(out, "");
            assert!(
                err.starts_with("error: the credential store is not available"),
                "{err}"
            );
        }

        let no_store = Fake {
            store: None,
            ..Fake::new()
        };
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

        let no_store = Fake {
            store: None,
            ..Fake::new()
        };
        let (exit, _, err) = no_store.run(&["upload", "x"], "");
        assert_eq!(exit, Exit::Error);
        assert!(err.contains("no secret service"), "{err}");
    }

    #[test]
    fn hash_reports_and_exit_codes() {
        let mut fake = Fake::with_key();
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

        let (exit, _, _) = fake.run(&["hash", &good, &new], "");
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
        let mut fake = Fake::with_key();
        fake.report("1", Err(ApiError::QuotaExceeded));
        let first = fake.file("1", "1");
        let second = fake.file("2", "2");
        let (exit, out, _) = fake.run(&["hash", &first, &second], "");
        assert_eq!(exit, Exit::Incomplete);
        assert!(out.ends_with("2 files: 2 not checked\n"), "{out}");
    }

    #[test]
    fn upload_after_confirmation() {
        let mut fake = Fake::with_key();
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
        let mut fake = Fake::with_key();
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
        let mut fake = Fake::with_key();
        fake.report("fine", Ok(Some(CLEAN)));
        let known = fake.file("known.txt", "fine");
        let (exit, _, err) = fake.run(&["upload", &known], "");
        assert_eq!(exit, Exit::Clean);
        assert!(!err.contains("will be uploaded"), "{err}");
    }

    #[test]
    fn upload_stops_when_the_lookup_stopped() {
        let mut fake = Fake::with_key();
        fake.report("x", Err(ApiError::Unauthorized));
        let file = fake.file("f", "x");
        let (exit, _, err) = fake.run(&["upload", &file], "yes\n");
        assert_eq!(exit, Exit::Incomplete);
        assert!(!err.contains("will be uploaded"), "{err}");
    }

    #[test]
    fn merge_keeps_order_and_untouched_results() {
        let result = |path: &str, outcome| FileResult {
            path: path.into(),
            size: 0,
            sha256: None,
            outcome,
        };
        let base = Report {
            results: vec![
                result("a", Outcome::Found(CLEAN)),
                result("b", Outcome::Unknown),
            ],
            stopped: None,
        };
        let uploaded = Report {
            results: vec![result("b", Outcome::Found(BAD))],
            stopped: Some(StopReason::Cancelled),
        };
        assert_eq!(
            merge(base, uploaded),
            Report {
                results: vec![
                    result("a", Outcome::Found(CLEAN)),
                    result("b", Outcome::Found(BAD))
                ],
                stopped: Some(StopReason::Cancelled),
            }
        );
    }

    #[test]
    fn system_environment() {
        let system = System::default();
        drop(system.key_store());
        let before = system.clock().now();
        assert!(system.clock().now() >= before);
        assert!(system.file_system().metadata(Path::new(".")).is_ok());
        drop(system.api(ApiKey::new("key").unwrap()));
    }
}
