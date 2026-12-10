//! Text output of results and the exit status.

use std::io::Write;
use std::time::Duration;

use vt_core::collect::{Collection, SkipReason};
use vt_core::model::{Verdict, permalink};
use vt_core::scan::{Event, FileResult, Outcome, Report, Step};

use crate::console::say;

/// Exit status of the program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    /// Nothing was detected.
    Clean,
    /// At least one file was flagged.
    Detected,
    /// The command could not run.
    Error,
    /// Some files could not be checked or are unknown to `VirusTotal`.
    Incomplete,
}

impl Exit {
    /// The process exit code.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Clean => 0,
            Self::Detected => 1,
            Self::Error => 2,
            Self::Incomplete => 3,
        }
    }

    /// Detections take precedence; then anything left unchecked.
    #[must_use]
    pub fn of(report: &Report, collection: &Collection) -> Self {
        let flagged = report
            .results
            .iter()
            .any(|result| matches!(&result.outcome, Outcome::Found(stats) if stats.verdict() != Verdict::Clean));
        let unchecked = report
            .results
            .iter()
            .any(|result| !matches!(result.outcome, Outcome::Found(_)));
        let incomplete = unchecked
            || report.stopped.is_some()
            || !collection.skipped.is_empty()
            || collection.truncated;
        if flagged {
            Self::Detected
        } else if incomplete {
            Self::Incomplete
        } else {
            Self::Clean
        }
    }
}

/// Short name of an outcome.
#[must_use]
pub fn label(outcome: &Outcome) -> &'static str {
    match outcome {
        Outcome::Found(stats) => match stats.verdict() {
            Verdict::Clean => "clean",
            Verdict::Suspicious => "suspicious",
            Verdict::Malicious => "malicious",
        },
        Outcome::Unknown => "unknown",
        Outcome::Pending(_) => "pending",
        Outcome::TooLarge(_) => "too large",
        Outcome::Failed(_) => "error",
        Outcome::NotChecked => "not checked",
    }
}

/// Additional information shown after the path.
fn note(outcome: &Outcome) -> Option<String> {
    match outcome {
        Outcome::Pending(id) => Some(format!("analysis {id} still running")),
        Outcome::TooLarge(size) => Some(format!("{size} bytes, more than VirusTotal accepts")),
        Outcome::Failed(message) => Some(message.clone()),
        Outcome::Found(_) | Outcome::Unknown | Outcome::NotChecked => None,
    }
}

/// Writes one line per file, then links for flagged files and a summary.
pub fn write_report(writer: &mut dyn Write, report: &Report) {
    say!(writer, "{:<12} {:<11} FILE", "STATUS", "DETECTIONS");
    for result in &report.results {
        write_row(writer, result);
    }
    for result in &report.results {
        if let (Outcome::Found(stats), Some(sha256)) = (&result.outcome, &result.sha256)
            && stats.verdict() != Verdict::Clean
        {
            say!(writer, "{}: {}", result.path.display(), permalink(sha256));
        }
    }
    say!(writer, "{}", summary(&report.results));
}

fn write_row(writer: &mut dyn Write, result: &FileResult) {
    let detections = match &result.outcome {
        Outcome::Found(stats) => stats.to_string(),
        _ => "-".to_owned(),
    };
    let path = result.path.display();
    match note(&result.outcome) {
        Some(note) => say!(
            writer,
            "{:<12} {detections:<11} {path} ({note})",
            label(&result.outcome)
        ),
        None => say!(
            writer,
            "{:<12} {detections:<11} {path}",
            label(&result.outcome)
        ),
    }
}

/// E.g. `3 files: 1 malicious, 2 clean`.
fn summary(results: &[FileResult]) -> String {
    const ORDER: [&str; 8] = [
        "malicious",
        "suspicious",
        "clean",
        "unknown",
        "pending",
        "too large",
        "error",
        "not checked",
    ];
    let counts: Vec<String> = ORDER
        .iter()
        .filter_map(|&name| {
            let count = results.iter().filter(|r| label(&r.outcome) == name).count();
            (count > 0).then(|| format!("{count} {name}"))
        })
        .collect();
    let files = if results.len() == 1 { "file" } else { "files" };
    if counts.is_empty() {
        format!("{} {files}", results.len())
    } else {
        format!("{} {files}: {}", results.len(), counts.join(", "))
    }
}

/// Reports paths the collection left out.
pub fn write_collection_notes(writer: &mut dyn Write, collection: &Collection, max_files: usize) {
    for skipped in &collection.skipped {
        let reason = match &skipped.reason {
            SkipReason::TooLarge(size) => format!("larger than --max-size ({size} bytes)"),
            SkipReason::NotAFile => "not a regular file".to_owned(),
            SkipReason::Unreadable(message) => message.clone(),
        };
        say!(writer, "skipped {}: {reason}", skipped.path.display());
    }
    if collection.truncated {
        say!(writer, "stopped after {max_files} files (--max-files)");
    }
}

/// Writes a progress line for an event.
pub fn write_progress(writer: &mut dyn Write, event: Event<'_>) {
    match event {
        Event::Step {
            index,
            total,
            path,
            step,
        } => {
            let action = match step {
                Step::Hashing => "hashing",
                Step::Querying => "looking up",
                Step::Uploading => "uploading",
                Step::Analysing => "waiting for the analysis of",
            };
            say!(
                writer,
                "[{}/{total}] {action} {}",
                index + 1,
                path.display()
            );
        }
        Event::RateLimited(wait) => {
            say!(
                writer,
                "waiting {} s for the API rate limit",
                whole_seconds(wait)
            );
        }
        Event::Finished { .. } => {}
    }
}

/// Seconds, rounded up.
fn whole_seconds(duration: Duration) -> u128 {
    duration.as_millis().div_ceil(1000)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::console::tests::Buffer;
    use std::path::{Path, PathBuf};
    use vt_core::Sha256;
    use vt_core::collect::Skipped;
    use vt_core::model::{AnalysisId, Stats};
    use vt_core::scan::StopReason;

    const CLEAN: Stats = Stats {
        malicious: 0,
        suspicious: 0,
        undetected: 60,
        harmless: 10,
    };

    fn stats(malicious: u32, suspicious: u32) -> Stats {
        Stats {
            malicious,
            suspicious,
            ..CLEAN
        }
    }

    fn result(path: &str, outcome: Outcome) -> FileResult {
        FileResult {
            path: PathBuf::from(path),
            size: 1,
            sha256: Some(Sha256::of_bytes(path.as_bytes())),
            outcome,
        }
    }

    fn report(outcomes: Vec<Outcome>) -> Report {
        Report {
            results: outcomes
                .into_iter()
                .enumerate()
                .map(|(i, outcome)| result(&format!("f{i}"), outcome))
                .collect(),
            stopped: None,
        }
    }

    #[test]
    fn exit_codes() {
        assert_eq!(
            [Exit::Clean, Exit::Detected, Exit::Error, Exit::Incomplete].map(Exit::code),
            [0, 1, 2, 3]
        );
    }

    #[test]
    fn exit_status() {
        let none = Collection::default();
        let found = |s| Outcome::Found(s);
        assert_eq!(Exit::of(&report(vec![]), &none), Exit::Clean);
        assert_eq!(Exit::of(&report(vec![found(CLEAN)]), &none), Exit::Clean);
        assert_eq!(
            Exit::of(&report(vec![found(CLEAN), Outcome::Unknown]), &none),
            Exit::Incomplete
        );
        assert_eq!(
            Exit::of(&report(vec![found(stats(0, 1))]), &none),
            Exit::Detected
        );
        assert_eq!(
            Exit::of(&report(vec![found(stats(1, 0))]), &none),
            Exit::Detected
        );
        assert_eq!(
            Exit::of(
                &report(vec![found(stats(1, 0)), Outcome::NotChecked]),
                &none
            ),
            Exit::Detected
        );
        for outcome in [
            Outcome::NotChecked,
            Outcome::Failed("x".into()),
            Outcome::TooLarge(1),
            Outcome::Pending(AnalysisId("i".into())),
        ] {
            assert_eq!(Exit::of(&report(vec![outcome]), &none), Exit::Incomplete);
        }
        let mut stopped = report(vec![]);
        stopped.stopped = Some(StopReason::Cancelled);
        assert_eq!(Exit::of(&stopped, &none), Exit::Incomplete);
        let skipped = Collection {
            skipped: vec![Skipped {
                path: "s".into(),
                reason: SkipReason::NotAFile,
            }],
            ..Collection::default()
        };
        assert_eq!(Exit::of(&report(vec![]), &skipped), Exit::Incomplete);
        let truncated = Collection {
            truncated: true,
            ..Collection::default()
        };
        assert_eq!(Exit::of(&report(vec![]), &truncated), Exit::Incomplete);
    }

    #[test]
    fn report_table() {
        let mut flagged = result("bad.exe", Outcome::Found(stats(5, 1)));
        flagged.sha256 = Some(Sha256::of_bytes(b"abc"));
        let mut no_hash = result("odd", Outcome::Found(stats(1, 0)));
        no_hash.sha256 = None;
        let report = Report {
            results: vec![
                flagged,
                result("ok.txt", Outcome::Found(CLEAN)),
                result("sus", Outcome::Found(stats(0, 2))),
                result("new.bin", Outcome::Unknown),
                result("up", Outcome::Pending(AnalysisId("id1".into()))),
                result("huge", Outcome::TooLarge(700)),
                result("err", Outcome::Failed("cannot read file: gone".into())),
                result("later", Outcome::NotChecked),
                no_hash,
            ],
            stopped: None,
        };
        let mut out = Buffer::default();
        write_report(&mut out, &report);
        let sus_link = permalink(&Sha256::of_bytes(b"sus"));
        let expected = format!(
            "STATUS       DETECTIONS  FILE
malicious    6 / 76      bad.exe
clean        0 / 70      ok.txt
suspicious   2 / 72      sus
unknown      -           new.bin
pending      -           up (analysis id1 still running)
too large    -           huge (700 bytes, more than VirusTotal accepts)
error        -           err (cannot read file: gone)
not checked  -           later
malicious    1 / 71      odd
bad.exe: {}
sus: {sus_link}
9 files: 2 malicious, 1 suspicious, 1 clean, 1 unknown, 1 pending, 1 too large, 1 error, 1 not checked
",
            permalink(&Sha256::of_bytes(b"abc"))
        );
        assert_eq!(out.text(), expected);
    }

    #[test]
    fn summaries() {
        assert_eq!(summary(&[]), "0 files");
        assert_eq!(
            summary(&[result("a", Outcome::Unknown)]),
            "1 file: 1 unknown"
        );
        assert_eq!(
            summary(&[result("a", Outcome::Unknown), result("b", Outcome::Unknown)]),
            "2 files: 2 unknown"
        );
    }

    #[test]
    fn collection_notes() {
        let collection = Collection {
            files: vec![],
            skipped: vec![
                Skipped {
                    path: "big".into(),
                    reason: SkipReason::TooLarge(9),
                },
                Skipped {
                    path: "pipe".into(),
                    reason: SkipReason::NotAFile,
                },
                Skipped {
                    path: "locked".into(),
                    reason: SkipReason::Unreadable("permission denied".into()),
                },
            ],
            truncated: true,
        };
        let mut out = Buffer::default();
        write_collection_notes(&mut out, &collection, 7);
        assert_eq!(
            out.text(),
            "skipped big: larger than --max-size (9 bytes)
skipped pipe: not a regular file
skipped locked: permission denied
stopped after 7 files (--max-files)
"
        );
        let mut out = Buffer::default();
        write_collection_notes(&mut out, &Collection::default(), 7);
        assert_eq!(out.text(), "");
    }

    #[test]
    fn progress_lines() {
        let mut out = Buffer::default();
        let path = Path::new("dir/a.exe");
        for step in [
            Step::Hashing,
            Step::Querying,
            Step::Uploading,
            Step::Analysing,
        ] {
            write_progress(
                &mut out,
                Event::Step {
                    index: 1,
                    total: 3,
                    path,
                    step,
                },
            );
        }
        write_progress(&mut out, Event::RateLimited(Duration::from_millis(14_001)));
        write_progress(&mut out, Event::RateLimited(Duration::from_secs(15)));
        let done = result("x", Outcome::Unknown);
        write_progress(
            &mut out,
            Event::Finished {
                index: 0,
                total: 1,
                result: &done,
            },
        );
        let p = path.display();
        assert_eq!(
            out.text(),
            format!(
                "[2/3] hashing {p}
[2/3] looking up {p}
[2/3] uploading {p}
[2/3] waiting for the analysis of {p}
waiting 15 s for the API rate limit
waiting 15 s for the API rate limit
"
            )
        );
    }
}
