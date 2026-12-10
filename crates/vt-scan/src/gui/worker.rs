//! Runs listing, lookup and upload in background threads, so the window
//! stays responsive.

use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use vt_api::ApiKey;
use vt_core::collect::{CollectOptions, Collection, FileEntry, collect};
use vt_core::scan::{Event, Report, Scanner, Step, UploadConsent};
use vt_core::time::{CancelToken, RateLimiter};

use crate::app::Environment;

/// Message from a background thread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Msg {
    /// The files of the selection were listed.
    Collected(Collection),
    /// Work on file `index` of `total` entered `step`.
    Step {
        /// Position of the file.
        index: usize,
        /// Number of files.
        total: usize,
        /// The file.
        path: PathBuf,
        /// What is done with it.
        step: Step,
    },
    /// Waiting this long for the rate limit.
    Waiting(Duration),
    /// File `index` is done.
    Finished {
        /// Position of the file.
        index: usize,
    },
    /// The lookup or upload ended.
    Report(Report),
}

impl Msg {
    fn of(event: Event<'_>) -> Self {
        match event {
            Event::Step {
                index,
                total,
                path,
                step,
            } => Self::Step {
                index,
                total,
                path: path.to_owned(),
                step,
            },
            Event::RateLimited(wait) => Self::Waiting(wait),
            Event::Finished { index, .. } => Self::Finished { index },
        }
    }
}

/// Called after each message, to wake up the window.
pub type Notify = Arc<dyn Fn() + Send + Sync>;

/// Starts jobs in background threads and collects their messages.
pub struct Worker {
    env: Arc<dyn Environment>,
    notify: Notify,
    sender: Sender<Msg>,
    receiver: Receiver<Msg>,
    cancel: CancelToken,
    rate: NonZeroUsize,
    /// Shared by all jobs, so an upload respects the requests of the lookup
    /// before it.
    limiter: Arc<Mutex<RateLimiter>>,
}

impl std::fmt::Debug for Worker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Worker")
            .field("rate", &self.rate)
            .finish_non_exhaustive()
    }
}

impl Worker {
    /// A worker allowing `rate` requests per minute.
    #[must_use]
    pub fn new(env: Arc<dyn Environment>, rate: NonZeroUsize, notify: Notify) -> Self {
        let (sender, receiver) = channel();
        Self {
            env,
            notify,
            sender,
            receiver,
            cancel: CancelToken::new(),
            rate,
            limiter: Arc::new(Mutex::new(RateLimiter::per_minute(rate))),
        }
    }

    fn sink(&self) -> impl Fn(Msg) + Send + 'static {
        let sender = self.sender.clone();
        let notify = Arc::clone(&self.notify);
        move |msg| {
            // The window is gone if sending fails; nobody is left to tell.
            let _ = sender.send(msg);
            notify();
        }
    }

    /// Lists the files of `selection`.
    pub fn collect(&self, selection: Vec<PathBuf>, options: CollectOptions) {
        let env = Arc::clone(&self.env);
        let send = self.sink();
        thread::spawn(move || {
            send(Msg::Collected(collect(
                env.file_system(),
                &selection,
                &options,
            )));
        });
    }

    /// Looks up `files`.
    pub fn lookup(&mut self, key: ApiKey, files: Vec<FileEntry>) {
        self.scan(key, files, None);
    }

    /// Uploads `files`. Call only after the user confirmed the upload.
    pub fn upload(&mut self, key: ApiKey, files: Vec<FileEntry>) {
        self.scan(key, files, Some(UploadConsent::given_by_user()));
    }

    fn scan(&mut self, key: ApiKey, files: Vec<FileEntry>, consent: Option<UploadConsent>) {
        self.cancel = CancelToken::new();
        let cancel = self.cancel.clone();
        let env = Arc::clone(&self.env);
        let limiter = Arc::clone(&self.limiter);
        let rate = self.rate;
        let send = self.sink();
        thread::spawn(move || {
            let api = env.api(key);
            let mut shared = limiter.lock().unwrap_or_else(PoisonError::into_inner);
            let current = std::mem::replace(&mut *shared, RateLimiter::per_minute(rate));
            let mut scanner = Scanner::new(api.as_ref(), env.clock(), current, cancel);
            let mut on_event = |event: Event<'_>| send(Msg::of(event));
            let report = match &consent {
                None => scanner.lookup(&files, &mut on_event),
                Some(consent) => scanner.upload(&files, consent, &mut on_event),
            };
            *shared = scanner.into_limiter();
            drop(shared);
            send(Msg::Report(report));
        });
    }

    /// Stops the running lookup or upload.
    pub fn cancel(&self) {
        self.cancel.cancel();
    }

    /// Messages received since the last call.
    #[must_use]
    pub fn poll(&self) -> Vec<Msg> {
        self.receiver.try_iter().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testenv::{BAD, Fake};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;
    use vt_core::scan::{FileResult, Outcome, StopReason};

    struct Setup {
        fake: Arc<Fake>,
        worker: Worker,
        notified: Arc<AtomicUsize>,
    }

    fn setup(rate: usize) -> Setup {
        let fake = Fake::with_key();
        let notified = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&notified);
        let worker = Worker::new(
            Arc::clone(&fake) as Arc<dyn Environment>,
            NonZeroUsize::new(rate).unwrap(),
            Arc::new(move || {
                counter.fetch_add(1, Ordering::SeqCst);
            }),
        );
        Setup {
            fake,
            worker,
            notified,
        }
    }

    /// Messages until a report or a listing arrives.
    fn wait(worker: &Worker) -> Vec<Msg> {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut messages = Vec::new();
        loop {
            messages.extend(worker.poll());
            if matches!(messages.last(), Some(Msg::Report(_) | Msg::Collected(_))) {
                return messages;
            }
            assert!(Instant::now() < deadline, "no result: {messages:?}");
            thread::sleep(Duration::from_millis(2));
        }
    }

    fn entry(path: &str) -> FileEntry {
        FileEntry {
            path: path.into(),
            size: 1,
        }
    }

    fn key() -> ApiKey {
        ApiKey::new(crate::testenv::KEY).unwrap()
    }

    #[test]
    fn waits_for_late_messages() {
        // Covers the waiting path of `wait` independent of machine speed.
        let s = setup(4);
        let send = s.worker.sink();
        let late = thread::spawn(move || {
            thread::sleep(Duration::from_millis(50));
            send(Msg::Collected(Collection::default()));
        });
        assert_eq!(wait(&s.worker), [Msg::Collected(Collection::default())]);
        late.join().unwrap();
    }

    #[test]
    fn collects_in_the_background() {
        let s = setup(4);
        let path = s.fake.file("a", "1");
        s.worker
            .collect(vec![path.clone().into()], CollectOptions::default());
        let collection = Collection {
            files: vec![entry(&path)],
            ..Collection::default()
        };
        assert_eq!(wait(&s.worker), [Msg::Collected(collection)]);
        assert_eq!(s.notified.load(Ordering::SeqCst), 1);
        assert!(format!("{:?}", s.worker).starts_with("Worker { rate: 4"));
    }

    #[test]
    fn looks_up_and_reports_progress() {
        let mut s = setup(4);
        let path = s.fake.file("a", "1");
        s.fake.report("1", Ok(Some(BAD)));
        s.worker.lookup(key(), vec![entry(&path)]);
        let messages = wait(&s.worker);
        let sha = vt_core::Sha256::of_bytes(b"1");
        assert_eq!(
            messages,
            [
                Msg::Step {
                    index: 0,
                    total: 1,
                    path: path.clone().into(),
                    step: Step::Hashing
                },
                Msg::Step {
                    index: 0,
                    total: 1,
                    path: path.clone().into(),
                    step: Step::Querying
                },
                Msg::Finished { index: 0 },
                Msg::Report(Report {
                    results: vec![FileResult {
                        path: path.into(),
                        size: 1,
                        sha256: Some(sha),
                        outcome: Outcome::Found(BAD),
                    }],
                    stopped: None,
                }),
            ]
        );
        assert_eq!(s.notified.load(Ordering::SeqCst), 4);
    }

    #[test]
    fn upload_shares_the_rate_limit_with_the_lookup() {
        let mut s = setup(1);
        let path = s.fake.file("bad", "1");
        s.worker.lookup(key(), vec![entry(&path)]);
        let _ = wait(&s.worker);
        s.worker.upload(key(), vec![entry(&path)]);
        let messages = wait(&s.worker);
        assert!(
            messages.contains(&Msg::Waiting(Duration::from_secs(60))),
            "{messages:?}"
        );
        let uploaded = Report {
            results: vec![FileResult {
                path: path.into(),
                size: 1,
                sha256: Some(vt_core::Sha256::of_bytes(b"1")),
                outcome: Outcome::Found(BAD),
            }],
            stopped: None,
        };
        assert_eq!(messages.last(), Some(&Msg::Report(uploaded)));
        assert_eq!(s.fake.calls(), ["report", "upload bad"]);
    }

    #[test]
    fn cancel_stops_a_waiting_job() {
        let mut s = setup(1);
        s.fake.clock.blocking.store(true, Ordering::SeqCst);
        let a = s.fake.file("a", "1");
        let b = s.fake.file("b", "2");
        s.worker.lookup(key(), vec![entry(&a), entry(&b)]);
        // Wait until the job sleeps for the rate limit, then cancel.
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut messages = Vec::new();
        while !messages.iter().any(|msg| matches!(msg, Msg::Waiting(_))) {
            assert!(Instant::now() < deadline, "{messages:?}");
            messages.extend(s.worker.poll());
            thread::sleep(Duration::from_millis(2));
        }
        s.worker.cancel();
        let cancelled = Report {
            results: vec![
                FileResult {
                    path: a.into(),
                    size: 1,
                    sha256: Some(vt_core::Sha256::of_bytes(b"1")),
                    outcome: Outcome::Unknown,
                },
                FileResult {
                    path: b.into(),
                    size: 1,
                    sha256: Some(vt_core::Sha256::of_bytes(b"2")),
                    outcome: Outcome::NotChecked,
                },
            ],
            stopped: Some(StopReason::Cancelled),
        };
        assert_eq!(wait(&s.worker).last(), Some(&Msg::Report(cancelled)));
    }
}
