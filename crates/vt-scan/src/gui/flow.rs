//! The steps of a scan in the window, without drawing them.
//!
//! The view turns clicks into [`Action`]s, the flow answers with
//! [`Request`]s for the worker, and the worker reports back with [`Msg`]s.

use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::time::Duration;

use vt_api::ApiKey;
use vt_core::collect::{CollectOptions, Collection, FileEntry};
use vt_core::scan::{ApiError, Report, Step, StopReason};

use crate::gui::worker::Msg;

/// Which context menu command started the window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Look up files by hash; offer an upload of unknown files afterwards.
    Hash,
    /// Look up files by hash, then go straight to choosing uploads.
    Upload,
}

/// Progress of a running lookup or upload.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Progress {
    /// Files done.
    pub done: usize,
    /// Files in total.
    pub total: usize,
    /// The file being worked on and what is done with it.
    pub current: Option<(PathBuf, Step)>,
    /// Waiting this long for the rate limit.
    pub waiting: Option<Duration>,
    /// The user cancelled; the worker is stopping.
    pub cancelling: bool,
}

impl Progress {
    fn new(total: usize) -> Self {
        Self {
            total,
            ..Self::default()
        }
    }

    /// Share of the files done, from 0 to 1.
    #[must_use]
    pub fn fraction(&self) -> f32 {
        // Precision loss is irrelevant for a progress bar.
        #[expect(clippy::cast_precision_loss, reason = "display only")]
        let fraction = self.done as f32 / self.total.max(1) as f32;
        fraction
    }
}

/// What the window shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Page {
    /// Options for folders: subfolders, hidden files, limits.
    Scope,
    /// Listing files.
    Collecting,
    /// Number of files and the expected duration, before starting.
    Overview,
    /// Looking up hashes.
    Checking(Progress),
    /// Choosing which unknown files to upload, one flag per candidate.
    Choose(Vec<bool>),
    /// Uploading.
    Uploading(Progress),
    /// The results.
    Results {
        /// Show only files that engines flagged.
        only_flagged: bool,
    },
}

/// What the user did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Accept the folder options and list the files.
    Collect,
    /// Back from the overview to the folder options.
    Back,
    /// Start the lookup.
    Start,
    /// Stop the running lookup or upload.
    Cancel,
    /// Offer the unknown files for upload.
    OfferUpload,
    /// Upload the chosen files; the user saw the privacy warning.
    Upload,
    /// Do not upload; show the results.
    SkipUpload,
    /// Enter a new API key.
    ChangeKey,
    /// Close the window.
    Close,
}

/// What the flow needs done.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// List the files of the selection.
    Collect(Vec<PathBuf>, CollectOptions),
    /// Look up files.
    Lookup(ApiKey, Vec<FileEntry>),
    /// Upload files. The user confirmed the upload.
    Upload(ApiKey, Vec<FileEntry>),
    /// Stop the running job.
    Cancel,
    /// Ask for a new API key.
    ChangeKey,
    /// Close the window.
    Close,
}

/// What the user selected and how to scan it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setup {
    /// The command.
    pub mode: Mode,
    /// Files and folders from the file manager.
    pub selection: Vec<PathBuf>,
    /// Whether the selection contains folders.
    pub has_folders: bool,
    /// How to list files.
    pub options: CollectOptions,
    /// Requests per minute.
    pub rate: NonZeroUsize,
}

/// The public API allows this many requests per day.
pub const DAILY_QUOTA: usize = 500;

/// State of one scan.
#[derive(Debug, Clone)]
pub struct Flow {
    key: ApiKey,
    /// What to scan.
    pub setup: Setup,
    /// Upper limit of the file size in MB, 0 for none; edited on the scope page.
    pub max_size_mb: u64,
    /// The listed files.
    pub collection: Collection,
    /// Results so far.
    pub report: Report,
    /// Files offered for upload.
    pub candidates: Vec<FileEntry>,
    /// What the window shows.
    pub page: Page,
}

impl Flow {
    /// Starts a scan; returns the flow and its first request.
    #[must_use]
    pub fn start(key: ApiKey, setup: Setup) -> (Self, Option<Request>) {
        let max_size_mb = setup.options.max_file_size.unwrap_or(0) / 1_000_000;
        let mut flow = Self {
            key,
            setup,
            max_size_mb,
            collection: Collection::default(),
            report: Report {
                results: Vec::new(),
                stopped: None,
            },
            candidates: Vec::new(),
            page: Page::Scope,
        };
        let request = if flow.setup.has_folders {
            None
        } else {
            Some(flow.collect())
        };
        (flow, request)
    }

    fn collect(&mut self) -> Request {
        self.setup.options.max_file_size =
            (self.max_size_mb > 0).then_some(self.max_size_mb.saturating_mul(1_000_000));
        self.page = Page::Collecting;
        Request::Collect(self.setup.selection.clone(), self.setup.options)
    }

    fn lookup(&mut self) -> Request {
        self.page = Page::Checking(Progress::new(self.collection.files.len()));
        Request::Lookup(self.key.clone(), self.collection.files.clone())
    }

    fn results(&mut self) -> Option<Request> {
        self.page = Page::Results {
            only_flagged: false,
        };
        None
    }

    fn offer_upload(&mut self) -> Option<Request> {
        self.candidates = self.report.unknown_files();
        self.page = Page::Choose(vec![false; self.candidates.len()]);
        None
    }

    /// `path` relative to the folder holding the selected item it belongs to,
    /// e.g. `Downloads/setup.exe`; the full path for anything else.
    #[must_use]
    pub fn display_path(&self, path: &Path) -> String {
        self.setup
            .selection
            .iter()
            .filter(|item| path.starts_with(item))
            .find_map(|item| item.parent().and_then(|base| path.strip_prefix(base).ok()))
            .unwrap_or(path)
            .display()
            .to_string()
    }

    /// Minutes the lookup needs at the rate limit, at least one.
    #[must_use]
    pub fn estimated_minutes(&self) -> usize {
        self.collection
            .files
            .len()
            .div_ceil(self.setup.rate.get())
            .max(1)
    }

    /// Whether the lookup needs more requests than the public API allows per day.
    #[must_use]
    pub fn exceeds_daily_quota(&self) -> bool {
        self.collection.files.len() > DAILY_QUOTA
    }

    /// Whether unknown files can be offered for upload now.
    #[must_use]
    pub fn can_offer_upload(&self) -> bool {
        !matches!(self.report.stopped, Some(StopReason::Failed(_)))
            && !self.report.unknown_files().is_empty()
    }

    /// Whether the scan stopped because the API key was rejected.
    #[must_use]
    pub fn key_rejected(&self) -> bool {
        self.report.stopped == Some(StopReason::Failed(ApiError::Unauthorized))
    }

    /// Handles a click.
    pub fn handle(&mut self, action: Action) -> Option<Request> {
        match action {
            Action::Collect => Some(self.collect()),
            Action::Back => {
                self.page = Page::Scope;
                None
            }
            Action::Start => Some(self.lookup()),
            Action::Cancel => match &mut self.page {
                Page::Checking(progress) | Page::Uploading(progress) => {
                    progress.cancelling = true;
                    Some(Request::Cancel)
                }
                _ => None,
            },
            Action::OfferUpload => self.offer_upload(),
            Action::Upload => {
                let files = self.chosen();
                self.page = Page::Uploading(Progress::new(files.len()));
                Some(Request::Upload(self.key.clone(), files))
            }
            Action::SkipUpload => self.results(),
            Action::ChangeKey => Some(Request::ChangeKey),
            Action::Close => Some(Request::Close),
        }
    }

    /// The candidates the user ticked.
    #[must_use]
    pub fn chosen(&self) -> Vec<FileEntry> {
        let Page::Choose(flags) = &self.page else {
            return Vec::new();
        };
        self.candidates
            .iter()
            .zip(flags)
            .filter(|(_, chosen)| **chosen)
            .map(|(file, _)| file.clone())
            .collect()
    }

    /// Handles a message of the worker.
    pub fn receive(&mut self, msg: Msg) -> Option<Request> {
        match (&mut self.page, msg) {
            (Page::Collecting, Msg::Collected(collection)) => {
                self.collection = collection;
                if self.setup.has_folders {
                    self.page = Page::Overview;
                    None
                } else if self.collection.files.is_empty() {
                    self.results()
                } else {
                    Some(self.lookup())
                }
            }
            (
                Page::Checking(progress) | Page::Uploading(progress),
                Msg::Step {
                    index,
                    total,
                    path,
                    step,
                },
            ) => {
                progress.done = index;
                progress.total = total;
                progress.current = Some((path, step));
                progress.waiting = None;
                None
            }
            (Page::Checking(progress) | Page::Uploading(progress), Msg::Waiting(wait)) => {
                progress.waiting = Some(wait);
                None
            }
            (Page::Checking(progress) | Page::Uploading(progress), Msg::Finished { index }) => {
                progress.done = index + 1;
                progress.current = None;
                None
            }
            (Page::Checking(_), Msg::Report(report)) => {
                self.report = report;
                if self.setup.mode == Mode::Upload
                    && self.can_offer_upload()
                    && self.report.stopped.is_none()
                {
                    self.offer_upload()
                } else {
                    self.results()
                }
            }
            (Page::Uploading(_), Msg::Report(uploaded)) => {
                let base = std::mem::replace(
                    &mut self.report,
                    Report {
                        results: Vec::new(),
                        stopped: None,
                    },
                );
                self.report = base.merge(uploaded);
                self.results()
            }
            _ => None,
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::testenv::{BAD, CLEAN};
    use vt_core::collect::{SkipReason, Skipped};
    use vt_core::scan::{FileResult, Outcome};

    pub fn key() -> ApiKey {
        ApiKey::new(crate::testenv::KEY).unwrap()
    }

    pub fn setup(mode: Mode, has_folders: bool) -> Setup {
        Setup {
            mode,
            selection: vec!["sel".into()],
            has_folders,
            options: CollectOptions::default(),
            rate: NonZeroUsize::new(4).unwrap(),
        }
    }

    pub fn file(name: &str) -> FileEntry {
        FileEntry {
            path: name.into(),
            size: 10,
        }
    }

    pub fn result(name: &str, outcome: Outcome) -> FileResult {
        FileResult {
            path: name.into(),
            size: 10,
            sha256: None,
            outcome,
        }
    }

    pub fn collection(names: &[&str]) -> Collection {
        Collection {
            files: names.iter().map(|name| file(name)).collect(),
            ..Collection::default()
        }
    }

    pub fn report(results: Vec<FileResult>, stopped: Option<StopReason>) -> Report {
        Report { results, stopped }
    }

    /// A flow on the results page with a lookup report.
    pub fn with_results(results: Vec<FileResult>, stopped: Option<StopReason>) -> Flow {
        let (mut flow, _) = Flow::start(key(), setup(Mode::Hash, false));
        flow.collection = collection(&[]);
        flow.report = report(results, stopped);
        flow.page = Page::Results {
            only_flagged: false,
        };
        flow
    }

    #[test]
    fn files_start_listing_right_away() {
        let (flow, request) = Flow::start(key(), setup(Mode::Hash, false));
        assert_eq!(flow.page, Page::Collecting);
        assert_eq!(
            request,
            Some(Request::Collect(
                vec!["sel".into()],
                CollectOptions::default()
            ))
        );
    }

    #[test]
    fn folders_ask_for_options_first() {
        let mut setup = setup(Mode::Hash, true);
        setup.options.max_file_size = Some(5_500_000);
        let (mut flow, request) = Flow::start(key(), setup);
        assert_eq!(request, None);
        assert_eq!(flow.page, Page::Scope);
        assert_eq!(flow.max_size_mb, 5);

        flow.setup.options.recursive = false;
        flow.max_size_mb = 0;
        let request = flow.handle(Action::Collect);
        let expected = CollectOptions {
            recursive: false,
            max_file_size: None,
            ..CollectOptions::default()
        };
        assert_eq!(
            request,
            Some(Request::Collect(vec!["sel".into()], expected))
        );
        assert_eq!(flow.page, Page::Collecting);

        flow.max_size_mb = 2;
        let _ = flow.handle(Action::Collect);
        assert_eq!(flow.setup.options.max_file_size, Some(2_000_000));

        assert_eq!(flow.receive(Msg::Collected(collection(&["a", "b"]))), None);
        assert_eq!(flow.page, Page::Overview);
        assert_eq!(flow.handle(Action::Back), None);
        assert_eq!(flow.page, Page::Scope);

        flow.page = Page::Overview;
        assert_eq!(
            flow.handle(Action::Start),
            Some(Request::Lookup(key(), vec![file("a"), file("b")]))
        );
        assert_eq!(flow.page, Page::Checking(Progress::new(2)));
    }

    #[test]
    fn listed_files_are_looked_up() {
        let (mut flow, _) = Flow::start(key(), setup(Mode::Hash, false));
        assert_eq!(
            flow.receive(Msg::Collected(collection(&["a"]))),
            Some(Request::Lookup(key(), vec![file("a")]))
        );
        assert_eq!(flow.page, Page::Checking(Progress::new(1)));
    }

    #[test]
    fn nothing_to_look_up() {
        let (mut flow, _) = Flow::start(key(), setup(Mode::Hash, false));
        let skipped = Collection {
            skipped: vec![Skipped {
                path: "x".into(),
                reason: SkipReason::NotAFile,
            }],
            ..Collection::default()
        };
        assert_eq!(flow.receive(Msg::Collected(skipped)), None);
        assert_eq!(
            flow.page,
            Page::Results {
                only_flagged: false
            }
        );
        assert_eq!(flow.collection.skipped.len(), 1);
    }

    #[test]
    fn progress_messages() {
        let (mut flow, _) = Flow::start(key(), setup(Mode::Hash, false));
        let _ = flow.receive(Msg::Collected(collection(&["a", "b"])));
        let step = Msg::Step {
            index: 1,
            total: 2,
            path: "b".into(),
            step: Step::Querying,
        };
        assert_eq!(flow.receive(Msg::Waiting(Duration::from_secs(9))), None);
        assert_eq!(flow.receive(step.clone()), None);
        assert_eq!(
            flow.page,
            Page::Checking(Progress {
                done: 1,
                total: 2,
                current: Some(("b".into(), Step::Querying)),
                waiting: None,
                cancelling: false,
            })
        );
        assert_eq!(flow.receive(Msg::Waiting(Duration::from_secs(9))), None);
        assert_eq!(flow.receive(Msg::Finished { index: 1 }), None);
        assert_eq!(flow.handle(Action::Cancel), Some(Request::Cancel));
        assert_eq!(
            flow.page,
            Page::Checking(Progress {
                done: 2,
                total: 2,
                current: None,
                waiting: Some(Duration::from_secs(9)),
                cancelling: true,
            })
        );

        flow.page = Page::Uploading(Progress::new(1));
        assert_eq!(flow.receive(step), None);
        assert_eq!(flow.receive(Msg::Waiting(Duration::from_secs(1))), None);
        assert_eq!(flow.receive(Msg::Finished { index: 0 }), None);
        assert_eq!(flow.handle(Action::Cancel), Some(Request::Cancel));
        assert_eq!(
            flow.page,
            Page::Uploading(Progress {
                done: 1,
                total: 2,
                current: None,
                waiting: Some(Duration::from_secs(1)),
                cancelling: true,
            })
        );
    }

    #[test]
    fn stray_messages_and_clicks_are_ignored() {
        let (mut flow, _) = Flow::start(key(), setup(Mode::Hash, true));
        let before = flow.clone();
        for msg in [
            Msg::Collected(Collection::default()),
            Msg::Waiting(Duration::ZERO),
            Msg::Finished { index: 0 },
            Msg::Report(report(Vec::new(), None)),
        ] {
            assert_eq!(flow.receive(msg), None);
        }
        assert_eq!(flow.handle(Action::Cancel), None);
        assert_eq!(flow.page, before.page);
        assert_eq!(flow.report, before.report);
        assert_eq!(flow.chosen(), []);
    }

    #[test]
    fn hash_mode_shows_results() {
        let (mut flow, _) = Flow::start(key(), setup(Mode::Hash, false));
        let _ = flow.receive(Msg::Collected(collection(&["a"])));
        let lookup = report(vec![result("a", Outcome::Unknown)], None);
        assert_eq!(flow.receive(Msg::Report(lookup.clone())), None);
        assert_eq!(flow.report, lookup);
        assert_eq!(
            flow.page,
            Page::Results {
                only_flagged: false
            }
        );
        assert!(flow.can_offer_upload());
        assert_eq!(flow.handle(Action::OfferUpload), None);
        assert_eq!(flow.page, Page::Choose(vec![false]));
        assert_eq!(flow.candidates, [file("a")]);
        assert_eq!(flow.handle(Action::SkipUpload), None);
        assert!(matches!(flow.page, Page::Results { .. }));
    }

    fn upload_flow(results: Vec<FileResult>, stopped: Option<StopReason>) -> Flow {
        let (mut flow, _) = Flow::start(key(), setup(Mode::Upload, false));
        let _ = flow.receive(Msg::Collected(collection(&["a", "b", "c"])));
        let _ = flow.receive(Msg::Report(report(results, stopped)));
        flow
    }

    #[test]
    fn upload_mode_offers_unknown_files() {
        let mut flow = upload_flow(
            vec![
                result("a", Outcome::Unknown),
                result("b", Outcome::Found(CLEAN)),
                result("c", Outcome::Unknown),
            ],
            None,
        );
        // Nothing is chosen until the user ticks it.
        assert_eq!(flow.page, Page::Choose(vec![false, false]));
        assert_eq!(flow.chosen(), []);
        flow.page = Page::Choose(vec![false, true]);
        assert_eq!(flow.chosen(), [file("c")]);
        assert_eq!(
            flow.handle(Action::Upload),
            Some(Request::Upload(key(), vec![file("c")]))
        );
        assert_eq!(flow.page, Page::Uploading(Progress::new(1)));
        let uploaded = report(
            vec![result("c", Outcome::Found(BAD))],
            Some(StopReason::Cancelled),
        );
        assert_eq!(flow.receive(Msg::Report(uploaded)), None);
        assert_eq!(
            flow.report,
            report(
                vec![
                    result("a", Outcome::Unknown),
                    result("b", Outcome::Found(CLEAN)),
                    result("c", Outcome::Found(BAD)),
                ],
                Some(StopReason::Cancelled)
            )
        );
        assert!(matches!(flow.page, Page::Results { .. }));
    }

    #[test]
    fn upload_mode_without_candidates_or_after_a_stop() {
        let known = upload_flow(vec![result("a", Outcome::Found(CLEAN))], None);
        assert!(matches!(known.page, Page::Results { .. }));
        assert!(!known.can_offer_upload());

        let cancelled = upload_flow(
            vec![result("a", Outcome::Unknown)],
            Some(StopReason::Cancelled),
        );
        assert!(matches!(cancelled.page, Page::Results { .. }));
        assert!(cancelled.can_offer_upload());

        let failed = upload_flow(
            vec![result("a", Outcome::Unknown)],
            Some(StopReason::Failed(ApiError::QuotaExceeded)),
        );
        assert!(matches!(failed.page, Page::Results { .. }));
        assert!(!failed.can_offer_upload());
        assert!(!failed.key_rejected());

        let rejected = with_results(Vec::new(), Some(StopReason::Failed(ApiError::Unauthorized)));
        assert!(rejected.key_rejected());
    }

    #[test]
    fn other_actions() {
        let mut flow = with_results(Vec::new(), None);
        assert_eq!(flow.handle(Action::ChangeKey), Some(Request::ChangeKey));
        assert_eq!(flow.handle(Action::Close), Some(Request::Close));
    }

    #[test]
    fn paths_relative_to_the_selection() {
        let (mut flow, _) = Flow::start(key(), setup(Mode::Hash, true));
        let root = Path::new("/");
        let home = root.join("home");
        flow.setup.selection = vec![home.join("Downloads"), home.join("a.exe"), root.to_owned()];
        let shown = |path: &Path| flow.display_path(path);
        assert_eq!(
            shown(&home.join("Downloads").join("x").join("y.zip")),
            Path::new("Downloads")
                .join("x")
                .join("y.zip")
                .display()
                .to_string()
        );
        assert_eq!(shown(&home.join("a.exe")), "a.exe");
        // The root has no parent; and paths outside the selection stay as they are.
        let elsewhere = root.join("tmp").join("b");
        assert_eq!(shown(&elsewhere), elsewhere.display().to_string());
    }

    #[test]
    fn progress_fraction() {
        let progress = |done, total| Progress {
            done,
            total,
            ..Progress::default()
        };
        assert!((progress(1, 4).fraction() - 0.25).abs() < f32::EPSILON);
        assert!((progress(3, 4).fraction() - 0.75).abs() < f32::EPSILON);
        assert!(progress(0, 0).fraction().abs() < f32::EPSILON);
    }

    #[test]
    fn estimates() {
        let (mut flow, _) = Flow::start(key(), setup(Mode::Hash, true));
        assert_eq!(flow.estimated_minutes(), 1);
        flow.collection = collection(&["a"; 9]);
        assert_eq!(flow.estimated_minutes(), 3);
        assert!(!flow.exceeds_daily_quota());
        flow.collection = collection(&["a"; DAILY_QUOTA]);
        assert!(!flow.exceeds_daily_quota());
        flow.collection = collection(&["a"; DAILY_QUOTA + 1]);
        assert!(flow.exceeds_daily_quota());
    }
}
