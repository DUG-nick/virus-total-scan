//! The scan workflow: hash lookup and upload.
//!
//! [`Scanner`] works through a list of files one by one, keeps to the rate
//! limit, reports progress through a callback and can be cancelled at any
//! time. Results of files that were not reached are kept as
//! [`Outcome::NotChecked`], so the user interface can always show the full
//! list.

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::Sha256;
use crate::collect::FileEntry;
use crate::model::{AnalysisId, AnalysisStatus, MAX_DIRECT_UPLOAD_SIZE, MAX_UPLOAD_SIZE, Stats};
use crate::time::{CancelToken, Cancelled, Clock, RateLimiter};

/// Error of a `VirusTotal` API call.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ApiError {
    /// The API key is missing or was rejected.
    #[error("the API key was rejected")]
    Unauthorized,
    /// The request quota of the API key is used up.
    #[error("the API quota is used up")]
    QuotaExceeded,
    /// Any other error reported by the service.
    #[error("VirusTotal reported {code} (HTTP {status}): {message}")]
    Service {
        /// HTTP status code.
        status: u16,
        /// Error code, e.g. `BadRequestError`.
        code: String,
        /// Error message.
        message: String,
    },
    /// The service could not be reached.
    #[error("network error: {0}")]
    Network(String),
    /// The service answered with something unexpected.
    #[error("unexpected response: {0}")]
    InvalidResponse(String),
    /// A local file could not be read.
    #[error("cannot read file: {0}")]
    Io(String),
}

impl ApiError {
    /// Whether the error affects every following request, so the scan
    /// should stop instead of trying the next file.
    #[must_use]
    pub const fn is_fatal(&self) -> bool {
        matches!(self, Self::Unauthorized | Self::QuotaExceeded)
    }
}

/// The `VirusTotal` operations the workflow needs.
pub trait VirusTotal {
    /// Looks up the report of a file. `Ok(None)` means the file is unknown.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] if the request fails.
    fn file_report(&self, sha256: &Sha256) -> Result<Option<Stats>, ApiError>;

    /// Uploads the file at `path` and returns the id of the analysis.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] if the file cannot be read or the request fails.
    fn upload(&self, path: &Path) -> Result<AnalysisId, ApiError>;

    /// Returns the state of an analysis.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] if the request fails.
    fn analysis(&self, id: &AnalysisId) -> Result<AnalysisStatus, ApiError>;
}

/// Result for one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// `VirusTotal` has a report.
    Found(Stats),
    /// `VirusTotal` does not know the file.
    Unknown,
    /// The upload finished, but the analysis did not complete in time.
    Pending(AnalysisId),
    /// Too large for upload; contains the size in bytes.
    TooLarge(u64),
    /// Checking this file failed; contains the reason.
    Failed(String),
    /// The scan stopped before this file was checked.
    NotChecked,
}

/// One file and its outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileResult {
    /// Path of the file.
    pub path: PathBuf,
    /// Size of the file in bytes.
    pub size: u64,
    /// SHA-256 of the file, if it could be computed.
    pub sha256: Option<Sha256>,
    /// What came out.
    pub outcome: Outcome,
}

/// Why a scan stopped before the end of the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StopReason {
    /// The user cancelled.
    Cancelled,
    /// An error that affects every request, see [`ApiError::is_fatal`].
    Failed(ApiError),
}

impl From<Cancelled> for StopReason {
    fn from(_: Cancelled) -> Self {
        Self::Cancelled
    }
}

/// Result of a scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// One result per input file, in input order.
    pub results: Vec<FileResult>,
    /// Set if the scan stopped early.
    pub stopped: Option<StopReason>,
}

impl Report {
    /// Files `VirusTotal` does not know: the candidates for an upload.
    #[must_use]
    pub fn unknown_files(&self) -> Vec<FileEntry> {
        self.results
            .iter()
            .filter(|result| result.outcome == Outcome::Unknown)
            .map(|result| FileEntry {
                path: result.path.clone(),
                size: result.size,
            })
            .collect()
    }

    /// Replaces results with those of `uploaded`, matched by path, and takes
    /// over its stop reason.
    #[must_use]
    pub fn merge(mut self, uploaded: Self) -> Self {
        let mut by_path: HashMap<_, _> = uploaded
            .results
            .into_iter()
            .map(|result| (result.path.clone(), result))
            .collect();
        for slot in &mut self.results {
            if let Some(result) = by_path.remove(&slot.path) {
                *slot = result;
            }
        }
        self.stopped = uploaded.stopped;
        self
    }
}

/// What the scanner is doing with a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Computing the SHA-256.
    Hashing,
    /// Looking up the report.
    Querying,
    /// Uploading the file.
    Uploading,
    /// Waiting for the analysis of an upload.
    Analysing,
}

/// Progress notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event<'a> {
    /// Work on file `index` (of `total`) entered `step`.
    Step {
        /// Position of the file in the input.
        index: usize,
        /// Number of files in the input.
        total: usize,
        /// Path of the file.
        path: &'a Path,
        /// The step.
        step: Step,
    },
    /// Waiting this long for the rate limit.
    RateLimited(Duration),
    /// File `index` (of `total`) is done.
    Finished {
        /// Position of the file in the input.
        index: usize,
        /// Number of files in the input.
        total: usize,
        /// Its result.
        result: &'a FileResult,
    },
}

/// Proof that the user agreed to upload files.
///
/// Create it only after the user confirmed the upload dialog, which warns
/// that uploaded files are visible to `VirusTotal` customers.
#[derive(Debug)]
pub struct UploadConsent(());

impl UploadConsent {
    /// Records that the user confirmed the upload.
    #[must_use]
    pub const fn given_by_user() -> Self {
        Self(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Lookup,
    Upload,
}

/// Position of the current file, for progress events.
#[derive(Debug, Clone, Copy)]
struct Position<'a> {
    index: usize,
    total: usize,
    path: &'a Path,
}

impl<'a> Position<'a> {
    const fn step(self, step: Step) -> Event<'a> {
        Event::Step {
            index: self.index,
            total: self.total,
            path: self.path,
            step,
        }
    }
}

type Sink<'s> = dyn FnMut(Event<'_>) + 's;

/// Runs scans against a [`VirusTotal`] implementation.
pub struct Scanner<'a> {
    api: &'a dyn VirusTotal,
    clock: &'a dyn Clock,
    cancel: CancelToken,
    limiter: RateLimiter,
    poll_interval: Duration,
    max_polls: u32,
    known: HashMap<Sha256, Option<Stats>>,
}

impl<'a> Scanner<'a> {
    /// Default wait between two polls of an analysis.
    pub const POLL_INTERVAL: Duration = Duration::from_secs(30);

    /// Default number of polls before an analysis is reported as pending.
    pub const MAX_POLLS: u32 = 40;

    /// Creates a scanner.
    #[must_use]
    pub fn new(
        api: &'a dyn VirusTotal,
        clock: &'a dyn Clock,
        limiter: RateLimiter,
        cancel: CancelToken,
    ) -> Self {
        Self {
            api,
            clock,
            cancel,
            limiter,
            poll_interval: Self::POLL_INTERVAL,
            max_polls: Self::MAX_POLLS,
            known: HashMap::new(),
        }
    }

    /// Sets how often and how many times an analysis is polled.
    #[must_use]
    pub const fn with_polling(mut self, interval: Duration, max_polls: u32) -> Self {
        self.poll_interval = interval;
        self.max_polls = max_polls;
        self
    }

    /// Ends the scanner and returns its rate limiter, which remembers the
    /// recent requests, for the next scanner.
    #[must_use]
    pub fn into_limiter(self) -> RateLimiter {
        self.limiter
    }

    /// Looks up the reports of `files` by hash. Nothing is uploaded.
    pub fn lookup(&mut self, files: &[FileEntry], on_event: &mut Sink<'_>) -> Report {
        self.run(files, Mode::Lookup, on_event)
    }

    /// Uploads `files` and waits for their analyses.
    pub fn upload(
        &mut self,
        files: &[FileEntry],
        _consent: &UploadConsent,
        on_event: &mut Sink<'_>,
    ) -> Report {
        self.run(files, Mode::Upload, on_event)
    }

    fn run(&mut self, files: &[FileEntry], mode: Mode, on_event: &mut Sink<'_>) -> Report {
        let total = files.len();
        let mut results = Vec::with_capacity(total);
        let mut stopped = None;
        for (index, file) in files.iter().enumerate() {
            let mut result = FileResult {
                path: file.path.clone(),
                size: file.size,
                sha256: None,
                outcome: Outcome::NotChecked,
            };
            if stopped.is_none() {
                let position = Position {
                    index,
                    total,
                    path: &file.path,
                };
                if let Err(reason) = self.check(position, mode, &mut result, on_event) {
                    stopped = Some(reason);
                }
            }
            on_event(Event::Finished {
                index,
                total,
                result: &result,
            });
            results.push(result);
        }
        Report { results, stopped }
    }

    /// Checks one file. Sets the outcome on success; leaves it at
    /// `NotChecked` if the scan has to stop.
    fn check(
        &mut self,
        position: Position<'_>,
        mode: Mode,
        result: &mut FileResult,
        on_event: &mut Sink<'_>,
    ) -> Result<(), StopReason> {
        self.cancel.check()?;
        on_event(position.step(Step::Hashing));
        let sha256 = match File::open(position.path).and_then(|file| {
            Sha256::of_reader(Cancellable {
                inner: file,
                cancel: &self.cancel,
            })
        }) {
            Ok(sha256) => sha256,
            Err(error) => {
                // A cancel during hashing shows up as a read error.
                self.cancel.check()?;
                result.outcome = Outcome::Failed(ApiError::Io(error.to_string()).to_string());
                return Ok(());
            }
        };
        result.sha256 = Some(sha256);
        result.outcome = match mode {
            Mode::Lookup => self.query(position, sha256, on_event)?,
            Mode::Upload => self.submit(position, result.size, on_event)?,
        };
        Ok(())
    }

    fn query(
        &mut self,
        position: Position<'_>,
        sha256: Sha256,
        on_event: &mut Sink<'_>,
    ) -> Result<Outcome, StopReason> {
        if let Some(&known) = self.known.get(&sha256) {
            return Ok(found_or_unknown(known));
        }
        on_event(position.step(Step::Querying));
        self.throttle(on_event)?;
        match self.api.file_report(&sha256) {
            Ok(report) => {
                self.known.insert(sha256, report);
                Ok(found_or_unknown(report))
            }
            Err(error) => failed(error),
        }
    }

    fn submit(
        &mut self,
        position: Position<'_>,
        size: u64,
        on_event: &mut Sink<'_>,
    ) -> Result<Outcome, StopReason> {
        if size > MAX_UPLOAD_SIZE {
            return Ok(Outcome::TooLarge(size));
        }
        on_event(position.step(Step::Uploading));
        self.throttle(on_event)?;
        if size > MAX_DIRECT_UPLOAD_SIZE {
            // Large files need a second request for the upload URL.
            self.throttle(on_event)?;
        }
        let id = match self.api.upload(position.path) {
            Ok(id) => id,
            Err(error) => return failed(error),
        };
        on_event(position.step(Step::Analysing));
        for _ in 0..self.max_polls {
            self.clock.sleep(self.poll_interval, &self.cancel)?;
            self.throttle(on_event)?;
            match self.api.analysis(&id) {
                // Not added to `known`: the file may have changed between
                // hashing and upload, so the result may belong to another hash.
                Ok(AnalysisStatus::Completed(stats)) => return Ok(Outcome::Found(stats)),
                Ok(AnalysisStatus::Queued | AnalysisStatus::InProgress) => {}
                Err(error) => return failed(error),
            }
        }
        Ok(Outcome::Pending(id))
    }

    /// Waits until the rate limit allows the next request.
    fn throttle(&mut self, on_event: &mut Sink<'_>) -> Result<(), Cancelled> {
        loop {
            match self.limiter.try_acquire(self.clock.now()) {
                Ok(()) => return Ok(()),
                Err(wait) => {
                    on_event(Event::RateLimited(wait));
                    self.clock.sleep(wait, &self.cancel)?;
                }
            }
        }
    }
}

/// A reader that fails once the scan is cancelled, so hashing a large file
/// stops promptly.
struct Cancellable<'t, R> {
    inner: R,
    cancel: &'t CancelToken,
}

impl<R: Read> Read for Cancellable<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.cancel
            .check()
            .map_err(io::Error::other)
            .and_then(|()| self.inner.read(buf))
    }
}

const fn found_or_unknown(report: Option<Stats>) -> Outcome {
    match report {
        Some(stats) => Outcome::Found(stats),
        None => Outcome::Unknown,
    }
}

/// Turns an API error into the outcome of the current file, or into a stop
/// if it affects all further requests.
fn failed(error: ApiError) -> Result<Outcome, StopReason> {
    if error.is_fatal() {
        Err(StopReason::Failed(error))
    } else {
        Ok(Outcome::Failed(error.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::time::tests::FakeClock;
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::fs;
    use std::num::NonZeroUsize;

    const CLEAN: Stats = Stats {
        malicious: 0,
        suspicious: 0,
        undetected: 60,
        harmless: 10,
    };
    const BAD: Stats = Stats {
        malicious: 5,
        suspicious: 0,
        undetected: 55,
        harmless: 10,
    };

    /// Scripted API. Every call is recorded.
    #[derive(Default)]
    struct FakeApi {
        reports: HashMap<Sha256, Result<Option<Stats>, ApiError>>,
        uploads: RefCell<VecDeque<Result<AnalysisId, ApiError>>>,
        analyses: RefCell<VecDeque<Result<AnalysisStatus, ApiError>>>,
        calls: RefCell<Vec<String>>,
        cancel_on_call: Option<CancelToken>,
    }

    impl FakeApi {
        fn record(&self, call: String) {
            self.calls.borrow_mut().push(call);
            if let Some(token) = &self.cancel_on_call {
                token.cancel();
            }
        }
    }

    impl VirusTotal for FakeApi {
        fn file_report(&self, sha256: &Sha256) -> Result<Option<Stats>, ApiError> {
            self.record(format!("report {}", &sha256.to_hex()[..8]));
            self.reports.get(sha256).cloned().unwrap_or(Ok(None))
        }

        fn upload(&self, path: &Path) -> Result<AnalysisId, ApiError> {
            self.record(format!(
                "upload {}",
                path.file_name().unwrap().to_string_lossy()
            ));
            self.uploads.borrow_mut().pop_front().unwrap()
        }

        fn analysis(&self, id: &AnalysisId) -> Result<AnalysisStatus, ApiError> {
            self.record(format!("analysis {id}"));
            self.analyses.borrow_mut().pop_front().unwrap()
        }
    }

    struct Fixture {
        dir: tempfile::TempDir,
        clock: FakeClock,
    }

    impl Fixture {
        fn new() -> Self {
            Self {
                dir: tempfile::tempdir().unwrap(),
                clock: FakeClock::new(),
            }
        }

        fn file(&self, name: &str, content: &str) -> FileEntry {
            let path = self.dir.path().join(name);
            fs::write(&path, content).unwrap();
            FileEntry {
                path,
                size: content.len() as u64,
            }
        }

        fn missing(&self, name: &str) -> FileEntry {
            FileEntry {
                path: self.dir.path().join(name),
                size: 0,
            }
        }

        fn scanner<'a>(&'a self, api: &'a FakeApi, per_minute: usize) -> Scanner<'a> {
            Scanner::new(
                api,
                &self.clock,
                RateLimiter::per_minute(NonZeroUsize::new(per_minute).unwrap()),
                CancelToken::new(),
            )
            .with_polling(Duration::from_secs(10), 3)
        }
    }

    fn digest(content: &str) -> Sha256 {
        Sha256::of_bytes(content.as_bytes())
    }

    fn outcomes(report: &Report) -> Vec<Outcome> {
        report.results.iter().map(|r| r.outcome.clone()).collect()
    }

    /// Records events in a compact textual form.
    fn recorder(log: &mut Vec<String>) -> impl FnMut(Event<'_>) + '_ {
        |event| {
            log.push(match event {
                Event::Step {
                    index,
                    total,
                    path,
                    step,
                } => format!(
                    "{index}/{total} {step:?} {}",
                    path.file_name().unwrap().to_string_lossy()
                ),
                Event::RateLimited(wait) => format!("wait {}s", wait.as_secs()),
                Event::Finished {
                    index,
                    total,
                    result,
                } => format!("{index}/{total} done {:?}", result.outcome),
            });
        }
    }

    #[test]
    fn lookup_reports_found_unknown_and_failures() {
        let fx = Fixture::new();
        let mut api = FakeApi::default();
        api.reports.insert(digest("bad"), Ok(Some(BAD)));
        api.reports
            .insert(digest("err"), Err(ApiError::Network("timeout".into())));
        let files = [
            fx.file("a", "bad"),
            fx.file("b", "new"),
            fx.missing("c"),
            fx.file("d", "err"),
        ];
        let mut log = Vec::new();
        let report = fx.scanner(&api, 10).lookup(&files, &mut recorder(&mut log));

        assert_eq!(report.stopped, None);
        assert_eq!(report.results[0].sha256, Some(digest("bad")));
        assert_eq!(report.results[0].size, 3);
        assert_eq!(report.results[2].sha256, None);
        let io_error =
            ApiError::Io(fs::File::open(&files[2].path).unwrap_err().to_string()).to_string();
        assert_eq!(
            outcomes(&report),
            [
                Outcome::Found(BAD),
                Outcome::Unknown,
                Outcome::Failed(io_error.clone()),
                Outcome::Failed("network error: timeout".into()),
            ]
        );
        assert_eq!(report.unknown_files(), [files[1].clone()]);
        assert_eq!(
            log,
            [
                "0/4 Hashing a",
                "0/4 Querying a",
                "0/4 done Found(Stats { malicious: 5, suspicious: 0, undetected: 55, harmless: 10 })",
                "1/4 Hashing b",
                "1/4 Querying b",
                "1/4 done Unknown",
                "2/4 Hashing c",
                &format!("2/4 done Failed({io_error:?})"),
                "3/4 Hashing d",
                "3/4 Querying d",
                "3/4 done Failed(\"network error: timeout\")",
            ]
        );
    }

    #[test]
    fn identical_content_is_queried_once() {
        let fx = Fixture::new();
        let mut api = FakeApi::default();
        api.reports.insert(digest("same"), Ok(Some(CLEAN)));
        let files = [
            fx.file("a", "same"),
            fx.file("b", "same"),
            fx.file("c", "other"),
            fx.file("d", "other"),
        ];
        let report = fx.scanner(&api, 10).lookup(&files, &mut |_| {});
        assert_eq!(
            outcomes(&report),
            [
                Outcome::Found(CLEAN),
                Outcome::Found(CLEAN),
                Outcome::Unknown,
                Outcome::Unknown,
            ]
        );
        assert_eq!(api.calls.borrow().len(), 2);
    }

    #[test]
    fn rate_limit_waits_between_requests() {
        let fx = Fixture::new();
        let api = FakeApi::default();
        let files = [fx.file("a", "1"), fx.file("b", "2"), fx.file("c", "3")];
        let mut log = Vec::new();
        let report = fx.scanner(&api, 2).lookup(&files, &mut recorder(&mut log));
        assert_eq!(report.stopped, None);
        assert_eq!(*fx.clock.sleeps.borrow(), [Duration::from_secs(60)]);
        assert!(log.contains(&"wait 60s".to_owned()));
        assert_eq!(api.calls.borrow().len(), 3);
    }

    #[test]
    fn the_limiter_carries_over_to_the_next_scanner() {
        let fx = Fixture::new();
        let api = FakeApi::default();
        let mut scanner = fx.scanner(&api, 2);
        let _ = scanner.lookup(&[fx.file("a", "1"), fx.file("b", "2")], &mut |_| {});
        let mut limiter = scanner.into_limiter();
        assert!(limiter.try_acquire(fx.clock.now()).is_err());
    }

    #[test]
    fn fatal_errors_stop_the_scan() {
        let fx = Fixture::new();
        let mut api = FakeApi::default();
        api.reports
            .insert(digest("2"), Err(ApiError::QuotaExceeded));
        let files = [fx.file("a", "1"), fx.file("b", "2"), fx.file("c", "3")];
        let mut log = Vec::new();
        let report = fx.scanner(&api, 10).lookup(&files, &mut recorder(&mut log));
        assert_eq!(
            report.stopped,
            Some(StopReason::Failed(ApiError::QuotaExceeded))
        );
        assert_eq!(
            outcomes(&report),
            [Outcome::Unknown, Outcome::NotChecked, Outcome::NotChecked]
        );
        // The file that hit the error was hashed; the next one was not touched.
        assert_eq!(report.results[1].sha256, Some(digest("2")));
        assert_eq!(report.results[2].sha256, None);
        assert_eq!(log.last().unwrap(), "2/3 done NotChecked");
        assert_eq!(api.calls.borrow().len(), 2);
    }

    #[test]
    fn cancel_before_start_checks_nothing() {
        let fx = Fixture::new();
        let api = FakeApi::default();
        let files = [fx.file("a", "1")];
        let cancel = CancelToken::new();
        cancel.cancel();
        let mut scanner = Scanner::new(
            &api,
            &fx.clock,
            RateLimiter::per_minute(RateLimiter::PUBLIC_API_PER_MINUTE),
            cancel,
        );
        let report = scanner.lookup(&files, &mut |_| {});
        assert_eq!(report.stopped, Some(StopReason::Cancelled));
        assert_eq!(outcomes(&report), [Outcome::NotChecked]);
        assert!(api.calls.borrow().is_empty());
    }

    #[test]
    fn cancel_between_files() {
        let fx = Fixture::new();
        let cancel = CancelToken::new();
        let api = FakeApi {
            cancel_on_call: Some(cancel.clone()),
            ..FakeApi::default()
        };
        let files = [fx.file("a", "1"), fx.file("b", "2")];
        // The first call cancels; the second file is not started.
        let mut scanner = Scanner::new(
            &api,
            &fx.clock,
            RateLimiter::per_minute(NonZeroUsize::MIN),
            cancel,
        );
        let report = scanner.lookup(&files, &mut |_| {});
        assert_eq!(report.stopped, Some(StopReason::Cancelled));
        assert_eq!(outcomes(&report), [Outcome::Unknown, Outcome::NotChecked]);
    }

    #[test]
    fn cancel_while_throttled() {
        let fx = Fixture::new();
        let api = FakeApi::default();
        let files = [fx.file("a", "1"), fx.file("b", "2")];
        let cancel = CancelToken::new();
        let mut scanner = Scanner::new(
            &api,
            &fx.clock,
            RateLimiter::per_minute(NonZeroUsize::MIN),
            cancel.clone(),
        );
        let report = scanner.lookup(&files, &mut |event| {
            if matches!(event, Event::RateLimited(_)) {
                cancel.cancel();
            }
        });
        assert_eq!(report.stopped, Some(StopReason::Cancelled));
        assert_eq!(outcomes(&report), [Outcome::Unknown, Outcome::NotChecked]);
        assert_eq!(report.results[1].sha256, Some(digest("2")));
    }

    #[test]
    fn upload_polls_until_complete() {
        let fx = Fixture::new();
        let api = FakeApi::default();
        api.uploads
            .borrow_mut()
            .push_back(Ok(AnalysisId("id1".into())));
        api.analyses.borrow_mut().extend([
            Ok(AnalysisStatus::Queued),
            Ok(AnalysisStatus::InProgress),
            Ok(AnalysisStatus::Completed(BAD)),
        ]);
        let files = [fx.file("a", "x"), fx.file("b", "x")];
        let mut log = Vec::new();
        let mut scanner = fx.scanner(&api, 10);
        let report = scanner.upload(
            &files[..1],
            &UploadConsent::given_by_user(),
            &mut recorder(&mut log),
        );
        assert_eq!(outcomes(&report), [Outcome::Found(BAD)]);
        assert_eq!(report.results[0].sha256, Some(digest("x")));
        assert_eq!(
            *api.calls.borrow(),
            ["upload a", "analysis id1", "analysis id1", "analysis id1"]
        );
        assert_eq!(*fx.clock.sleeps.borrow(), [Duration::from_secs(10); 3]);
        assert_eq!(
            log[..3],
            ["0/1 Hashing a", "0/1 Uploading a", "0/1 Analysing a"]
        );
        // The upload result is not reused: the file may have changed after
        // hashing. A later lookup asks again.
        let report = scanner.lookup(&files[1..], &mut |_| {});
        assert_eq!(outcomes(&report), [Outcome::Unknown]);
        assert_eq!(api.calls.borrow().len(), 5);
    }

    #[test]
    fn upload_gives_up_waiting() {
        let fx = Fixture::new();
        let api = FakeApi::default();
        api.uploads
            .borrow_mut()
            .push_back(Ok(AnalysisId("id1".into())));
        api.analyses.borrow_mut().extend([
            Ok(AnalysisStatus::Queued),
            Ok(AnalysisStatus::Queued),
            Ok(AnalysisStatus::Queued),
        ]);
        let files = [fx.file("a", "x")];
        let report =
            fx.scanner(&api, 10)
                .upload(&files, &UploadConsent::given_by_user(), &mut |_| {});
        assert_eq!(
            outcomes(&report),
            [Outcome::Pending(AnalysisId("id1".into()))]
        );
        assert_eq!(api.calls.borrow().len(), 4);
    }

    #[test]
    fn upload_errors() {
        let fx = Fixture::new();
        let api = FakeApi::default();
        api.uploads.borrow_mut().extend([
            Err(ApiError::Io("gone".into())),
            Ok(AnalysisId("id2".into())),
            Ok(AnalysisId("id3".into())),
        ]);
        api.analyses.borrow_mut().extend([
            Err(ApiError::InvalidResponse("garbage".into())),
            Err(ApiError::Unauthorized),
        ]);
        let files = [
            fx.file("a", "1"),
            fx.file("b", "2"),
            fx.file("c", "3"),
            fx.file("d", "4"),
        ];
        let report =
            fx.scanner(&api, 10)
                .upload(&files, &UploadConsent::given_by_user(), &mut |_| {});
        assert_eq!(
            outcomes(&report),
            [
                Outcome::Failed("cannot read file: gone".into()),
                Outcome::Failed("unexpected response: garbage".into()),
                Outcome::NotChecked,
                Outcome::NotChecked,
            ]
        );
        assert_eq!(
            report.stopped,
            Some(StopReason::Failed(ApiError::Unauthorized))
        );
    }

    #[test]
    fn upload_skips_files_over_the_limit() {
        let fx = Fixture::new();
        let api = FakeApi::default();
        let mut big = fx.file("big", "content");
        big.size = MAX_UPLOAD_SIZE + 1;
        let mut limit = fx.file("limit", "content");
        limit.size = MAX_UPLOAD_SIZE;
        api.uploads
            .borrow_mut()
            .push_back(Ok(AnalysisId("id".into())));
        api.analyses
            .borrow_mut()
            .push_back(Ok(AnalysisStatus::Completed(CLEAN)));
        let report = fx.scanner(&api, 10).upload(
            &[big, limit],
            &UploadConsent::given_by_user(),
            &mut |_| {},
        );
        assert_eq!(
            outcomes(&report),
            [
                Outcome::TooLarge(MAX_UPLOAD_SIZE + 1),
                Outcome::Found(CLEAN)
            ]
        );
    }

    #[test]
    fn large_uploads_count_two_requests() {
        // Above the direct upload limit, the client also asks for an upload
        // URL, so the upload takes two slots of the rate limit.
        for (size, waits) in [
            (MAX_DIRECT_UPLOAD_SIZE, Vec::<String>::new()),
            (MAX_DIRECT_UPLOAD_SIZE + 1, vec!["wait 50s".to_owned()]),
        ] {
            let fx = Fixture::new();
            let api = FakeApi::default();
            api.uploads
                .borrow_mut()
                .push_back(Ok(AnalysisId("id".into())));
            api.analyses
                .borrow_mut()
                .push_back(Ok(AnalysisStatus::Completed(CLEAN)));
            let mut file = fx.file("f", "x");
            file.size = size;
            let mut log = Vec::new();
            let report = fx.scanner(&api, 2).upload(
                &[file],
                &UploadConsent::given_by_user(),
                &mut recorder(&mut log),
            );
            assert_eq!(outcomes(&report), [Outcome::Found(CLEAN)]);
            let found: Vec<_> = log.into_iter().filter(|l| l.starts_with("wait")).collect();
            assert_eq!(found, waits, "{size}");
        }
    }

    #[test]
    fn cancel_while_hashing() {
        let fx = Fixture::new();
        let api = FakeApi::default();
        let files = [fx.file("a", "x"), fx.file("b", "y")];
        let cancel = CancelToken::new();
        let mut scanner = Scanner::new(
            &api,
            &fx.clock,
            RateLimiter::per_minute(NonZeroUsize::MIN),
            cancel.clone(),
        );
        let report = scanner.lookup(&files, &mut |event| {
            if matches!(
                event,
                Event::Step {
                    step: Step::Hashing,
                    ..
                }
            ) {
                cancel.cancel();
            }
        });
        assert_eq!(
            outcomes(&report),
            [Outcome::NotChecked, Outcome::NotChecked]
        );
        assert_eq!(report.results[0].sha256, None);
        assert_eq!(report.stopped, Some(StopReason::Cancelled));
        assert!(api.calls.borrow().is_empty());
    }

    #[test]
    fn cancellable_reader_passes_data_through() {
        let cancel = CancelToken::new();
        let mut reader = Cancellable {
            inner: &b"abc"[..],
            cancel: &cancel,
        };
        let mut buf = [0; 8];
        assert_eq!(reader.read(&mut buf).unwrap(), 3);
        cancel.cancel();
        let error = reader.read(&mut buf).unwrap_err();
        assert_eq!(error.to_string(), "cancelled");
    }

    #[test]
    fn upload_cancelled_while_waiting_for_analysis() {
        let fx = Fixture::new();
        let cancel = CancelToken::new();
        let api = FakeApi {
            cancel_on_call: Some(cancel.clone()),
            ..FakeApi::default()
        };
        api.uploads
            .borrow_mut()
            .push_back(Ok(AnalysisId("id".into())));
        let files = [fx.file("a", "1")];
        let mut scanner = Scanner::new(
            &api,
            &fx.clock,
            RateLimiter::per_minute(NonZeroUsize::MIN),
            cancel,
        );
        let report = scanner.upload(&files, &UploadConsent::given_by_user(), &mut |_| {});
        assert_eq!(report.stopped, Some(StopReason::Cancelled));
        assert_eq!(outcomes(&report), [Outcome::NotChecked]);
        assert_eq!(*api.calls.borrow(), ["upload a"]);
    }

    /// A scanner whose rate limit is used up, and which cancels as soon as
    /// it has to wait.
    fn exhausted<'a>(fx: &'a Fixture, api: &'a FakeApi, cancel: &CancelToken) -> Scanner<'a> {
        let mut limiter = RateLimiter::per_minute(NonZeroUsize::MIN);
        limiter.try_acquire(fx.clock.now()).unwrap();
        Scanner::new(api, &fx.clock, limiter, cancel.clone())
    }

    #[test]
    fn upload_cancelled_while_throttled_before_upload() {
        let fx = Fixture::new();
        let api = FakeApi::default();
        let cancel = CancelToken::new();
        let files = [fx.file("a", "1")];
        let report = exhausted(&fx, &api, &cancel).upload(
            &files,
            &UploadConsent::given_by_user(),
            &mut |event| {
                if matches!(event, Event::RateLimited(_)) {
                    cancel.cancel();
                }
            },
        );
        assert_eq!(report.stopped, Some(StopReason::Cancelled));
        assert!(api.calls.borrow().is_empty());
    }

    #[test]
    fn upload_cancelled_while_throttled_for_the_upload_url() {
        let fx = Fixture::new();
        let api = FakeApi::default();
        let cancel = CancelToken::new();
        let mut file = fx.file("a", "1");
        file.size = MAX_DIRECT_UPLOAD_SIZE + 1;
        let mut scanner = Scanner::new(
            &api,
            &fx.clock,
            RateLimiter::per_minute(NonZeroUsize::MIN),
            cancel.clone(),
        );
        let report = scanner.upload(&[file], &UploadConsent::given_by_user(), &mut |event| {
            if matches!(event, Event::RateLimited(_)) {
                cancel.cancel();
            }
        });
        assert_eq!(report.stopped, Some(StopReason::Cancelled));
        assert!(api.calls.borrow().is_empty());
    }

    #[test]
    fn upload_cancelled_while_throttled_before_poll() {
        let fx = Fixture::new();
        let api = FakeApi::default();
        api.uploads
            .borrow_mut()
            .push_back(Ok(AnalysisId("id".into())));
        let cancel = CancelToken::new();
        let files = [fx.file("a", "1")];
        let mut scanner = Scanner::new(
            &api,
            &fx.clock,
            RateLimiter::per_minute(NonZeroUsize::MIN),
            cancel.clone(),
        )
        .with_polling(Duration::from_secs(10), 3);
        let report = scanner.upload(&files, &UploadConsent::given_by_user(), &mut |event| {
            if matches!(event, Event::RateLimited(_)) {
                cancel.cancel();
            }
        });
        assert_eq!(report.stopped, Some(StopReason::Cancelled));
        assert_eq!(*api.calls.borrow(), ["upload a"]);
        assert_eq!(*fx.clock.sleeps.borrow(), [Duration::from_secs(10)]);
    }

    #[test]
    fn default_polling() {
        assert_eq!(Scanner::POLL_INTERVAL, Duration::from_secs(30));
        assert_eq!(Scanner::MAX_POLLS, 40);
        let api = FakeApi::default();
        let clock = FakeClock::new();
        let scanner = Scanner::new(
            &api,
            &clock,
            RateLimiter::per_minute(NonZeroUsize::MIN),
            CancelToken::new(),
        );
        assert_eq!(scanner.poll_interval, Scanner::POLL_INTERVAL);
        assert_eq!(scanner.max_polls, Scanner::MAX_POLLS);
    }

    #[test]
    fn fatal_classification_and_messages() {
        let service = ApiError::Service {
            status: 400,
            code: "BadRequestError".into(),
            message: "nope".into(),
        };
        for (error, fatal, message) in [
            (ApiError::Unauthorized, true, "the API key was rejected"),
            (ApiError::QuotaExceeded, true, "the API quota is used up"),
            (
                service,
                false,
                "VirusTotal reported BadRequestError (HTTP 400): nope",
            ),
            (ApiError::Network("x".into()), false, "network error: x"),
            (
                ApiError::InvalidResponse("x".into()),
                false,
                "unexpected response: x",
            ),
            (ApiError::Io("x".into()), false, "cannot read file: x"),
        ] {
            assert_eq!(error.is_fatal(), fatal, "{error:?}");
            assert_eq!(error.to_string(), message);
        }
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
            base.merge(uploaded),
            Report {
                results: vec![
                    result("a", Outcome::Found(CLEAN)),
                    result("b", Outcome::Found(BAD))
                ],
                stopped: Some(StopReason::Cancelled),
            }
        );
    }
}
