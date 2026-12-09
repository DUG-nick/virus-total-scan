//! Drawing of the pages. Each function returns what the user clicked.

use eframe::egui::{self, Color32, RichText, Ui};
use vt_core::scan::{ApiError, FileResult, Outcome, Step, StopReason};

use crate::export;
use crate::gui::KeyForm;
use crate::gui::flow::{Action, DAILY_QUOTA, Flow, Page, Progress};
use crate::i18n::Texts;
use crate::status::Status;

/// Where users get their API key.
pub const KEY_URL: &str = "https://www.virustotal.com/gui/my-apikey";

/// What the user did on the key form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyAction {
    /// Save the entered key.
    Save(String),
    /// Close the window.
    Close,
}

/// The API key form.
pub fn key(ui: &mut Ui, form: &mut KeyForm, t: &Texts) -> Option<KeyAction> {
    let mut action = None;
    ui.heading(t.tr("key-title"));
    ui.label(t.tr("key-explain"));
    ui.hyperlink_to(t.tr("key-link"), KEY_URL);
    ui.add_space(8.0);
    let label = ui.label(t.tr("key-label"));
    ui.add(
        egui::TextEdit::singleline(&mut form.input)
            .password(true)
            .desired_width(f32::INFINITY),
    )
    .labelled_by(label.id);
    if let Some(error) = &form.error {
        ui.colored_label(ui.visuals().error_fg_color, error);
    }
    ui.add_space(8.0);
    ui.horizontal(|ui| {
        let ready = !form.input.trim().is_empty();
        if ui
            .add_enabled(ready, egui::Button::new(t.tr("key-save")))
            .clicked()
        {
            action = Some(KeyAction::Save(form.input.clone()));
        }
        if ui.button(t.tr("close")).clicked() {
            action = Some(KeyAction::Close);
        }
    });
    action
}

/// The page of the scan.
pub fn scan(ui: &mut Ui, flow: &mut Flow, t: &Texts) -> Option<Action> {
    let mut action = None;
    let mut click = |clicked: bool, what: Action| {
        if clicked {
            action = Some(what);
        }
    };
    // One line per upload candidate, computed before the page is borrowed.
    let labels: Vec<String> = flow
        .candidates
        .iter()
        .map(|file| format!("{} ({})", flow.display_path(&file.path), t.size(file.size)))
        .collect();
    match &mut flow.page {
        Page::Scope => scope(ui, flow, t, &mut click),
        Page::Collecting => collecting(ui, t, &mut click),
        Page::Overview => overview(ui, flow, t, &mut click),
        Page::Checking(progress) => running(ui, progress, t, "checking-title", &mut click),
        Page::Uploading(progress) => running(ui, progress, t, "uploading-title", &mut click),
        Page::Choose(flags) => choose(ui, flags, &labels, t, &mut click),
        Page::Results { .. } => results(ui, flow, t, &mut click),
    }
    action
}

type Click<'a> = dyn FnMut(bool, Action) + 'a;

fn scope(ui: &mut Ui, flow: &mut Flow, t: &Texts, click: &mut Click<'_>) {
    ui.heading(t.tr("scope-title"));
    ui.label(t.tr_with(
        "scope-selection",
        &[("count", flow.setup.selection.len().into())],
    ));
    ui.add_space(8.0);
    let options = &mut flow.setup.options;
    ui.checkbox(&mut options.recursive, t.tr("scope-recursive"));
    ui.checkbox(&mut options.include_hidden, t.tr("scope-hidden"));
    ui.checkbox(&mut options.follow_symlinks, t.tr("scope-symlinks"));
    egui::Grid::new("limits").num_columns(2).show(ui, |ui| {
        let label = ui.label(t.tr("scope-max-files"));
        ui.add(egui::DragValue::new(&mut options.max_files).range(1..=100_000))
            .labelled_by(label.id);
        ui.end_row();
        let label = ui.label(t.tr("scope-max-size"));
        ui.add(
            egui::DragValue::new(&mut flow.max_size_mb)
                .range(0..=100_000)
                .suffix(" MB"),
        )
        .labelled_by(label.id);
        ui.end_row();
    });
    ui.small(t.tr("scope-max-size-hint"));
    ui.add_space(8.0);
    ui.horizontal(|ui| {
        click(ui.button(t.tr("next")).clicked(), Action::Collect);
        click(ui.button(t.tr("close")).clicked(), Action::Close);
    });
}

fn collecting(ui: &mut Ui, t: &Texts, click: &mut Click<'_>) {
    ui.horizontal(|ui| {
        ui.spinner();
        ui.label(t.tr("collecting"));
    });
    click(ui.button(t.tr("close")).clicked(), Action::Close);
}

fn overview(ui: &mut Ui, flow: &Flow, t: &Texts, click: &mut Click<'_>) {
    let collection = &flow.collection;
    ui.heading(t.tr("overview-title"));
    ui.label(t.tr_with(
        "overview-files",
        &[
            ("count", collection.files.len().into()),
            ("size", t.size(collection.total_size()).into()),
        ],
    ));
    notes(ui, flow, t);
    ui.label(t.tr_with(
        "overview-estimate",
        &[("minutes", flow.estimated_minutes().into())],
    ));
    if flow.exceeds_daily_quota() {
        ui.colored_label(
            ui.visuals().warn_fg_color,
            t.tr_with("overview-quota", &[("max", DAILY_QUOTA.into())]),
        );
    }
    ui.add_space(8.0);
    ui.horizontal(|ui| {
        click(ui.button(t.tr("back")).clicked(), Action::Back);
        let ready = !collection.files.is_empty();
        click(
            ui.add_enabled(ready, egui::Button::new(t.tr("start")))
                .clicked(),
            Action::Start,
        );
    });
}

/// Files the collection left out.
fn notes(ui: &mut Ui, flow: &Flow, t: &Texts) {
    let collection = &flow.collection;
    if !collection.skipped.is_empty() {
        ui.label(t.tr_with(
            "skipped-files",
            &[("count", collection.skipped.len().into())],
        ));
    }
    if collection.truncated {
        ui.colored_label(
            ui.visuals().warn_fg_color,
            t.tr_with("truncated", &[("max", flow.setup.options.max_files.into())]),
        );
    }
}

fn running(ui: &mut Ui, progress: &Progress, t: &Texts, title: &str, click: &mut Click<'_>) {
    ui.heading(t.tr(title));
    let fraction = progress.fraction();
    ui.add(egui::ProgressBar::new(fraction).text(t.tr_with(
        "progress",
        &[
            ("done", progress.done.into()),
            ("total", progress.total.into()),
        ],
    )));
    if let Some((path, step)) = &progress.current {
        let id = match step {
            Step::Hashing => "step-hashing",
            Step::Querying => "step-querying",
            Step::Uploading => "step-uploading",
            Step::Analysing => "step-analysing",
        };
        // The file name is enough here; the results show where it is.
        let name = path
            .file_name()
            .unwrap_or(path.as_os_str())
            .to_string_lossy();
        ui.label(t.tr_with(id, &[("name", name.into_owned().into())]));
    }
    if let Some(wait) = progress.waiting {
        ui.label(t.tr_with("waiting", &[("seconds", wait.as_secs().into())]));
    }
    ui.add_space(8.0);
    if progress.cancelling {
        ui.add_enabled(false, egui::Button::new(t.tr("cancelling")));
    } else {
        click(ui.button(t.tr("cancel")).clicked(), Action::Cancel);
    }
}

fn choose(ui: &mut Ui, flags: &mut [bool], labels: &[String], t: &Texts, click: &mut Click<'_>) {
    ui.heading(t.tr("choose-title"));
    ui.label(t.tr_with("choose-explain", &[("count", labels.len().into())]));
    ui.colored_label(ui.visuals().warn_fg_color, t.tr("upload-warning"));
    ui.horizontal(|ui| {
        if ui.button(t.tr("select-all")).clicked() {
            flags.fill(true);
        }
        if ui.button(t.tr("select-none")).clicked() {
            flags.fill(false);
        }
    });
    egui::ScrollArea::vertical()
        .max_height(240.0)
        .show(ui, |ui| {
            for (label, chosen) in labels.iter().zip(flags.iter_mut()) {
                ui.checkbox(chosen, label);
            }
        });
    let count = flags.iter().filter(|chosen| **chosen).count();
    ui.add_space(8.0);
    ui.horizontal(|ui| {
        click(
            ui.add_enabled(
                count > 0,
                egui::Button::new(t.tr_with("upload", &[("count", count.into())])),
            )
            .clicked(),
            Action::Upload,
        );
        click(ui.button(t.tr("skip-upload")).clicked(), Action::SkipUpload);
    });
}

fn results(ui: &mut Ui, flow: &mut Flow, t: &Texts, click: &mut Click<'_>) {
    ui.heading(t.tr("results-title"));
    ui.label(summary(flow, t));
    if let Some(stopped) = &flow.report.stopped {
        ui.colored_label(ui.visuals().warn_fg_color, stop_reason(stopped, t));
    }
    notes(ui, flow, t);
    let mut only_flagged = flow.page == (Page::Results { only_flagged: true });
    ui.checkbox(&mut only_flagged, t.tr("only-flagged"));
    flow.page = Page::Results { only_flagged };
    // The buttons stay at the bottom; the table takes the space above.
    egui::Panel::bottom("result-actions").show(ui, |ui| {
        ui.horizontal(|ui| {
            if flow.can_offer_upload() {
                click(
                    ui.button(t.tr("offer-upload")).clicked(),
                    Action::OfferUpload,
                );
            }
            if flow.key_rejected() {
                click(ui.button(t.tr("change-key")).clicked(), Action::ChangeKey);
            }
            if ui.button(t.tr("copy-csv")).clicked() {
                ui.ctx().copy_text(export::csv(&flow.report));
            }
            if ui.button(t.tr("copy-json")).clicked() {
                ui.ctx().copy_text(export::json(&flow.report));
            }
            click(ui.button(t.tr("close")).clicked(), Action::Close);
        });
    });
    egui::ScrollArea::both().show(ui, |ui| {
        egui::Grid::new("results")
            .striped(true)
            .num_columns(4)
            .show(ui, |ui| {
                ui.strong(t.tr("column-status"));
                ui.strong(t.tr("column-file"));
                ui.strong(t.tr("column-detections"));
                ui.strong(t.tr("column-report"));
                ui.end_row();
                let mut rows: Vec<&FileResult> = flow
                    .report
                    .results
                    .iter()
                    .filter(|result| !only_flagged || Status::of(&result.outcome).is_flagged())
                    .collect();
                // Most alarming first; the sort is stable, so paths keep
                // their order.
                rows.sort_by_key(|result| Status::of(&result.outcome));
                for result in rows {
                    row(ui, result, &flow.display_path(&result.path), t);
                }
            });
    });
}

/// E.g. `3 files: ✖ 1 malicious · ✔ 2 clean`.
fn summary(flow: &Flow, t: &Texts) -> String {
    let results = &flow.report.results;
    let parts: Vec<String> = Status::ALL
        .iter()
        .filter_map(|&status| {
            let count = results
                .iter()
                .filter(|result| Status::of(&result.outcome) == status)
                .count();
            (count > 0).then(|| format!("{} {count} {}", status.symbol(), status_text(status, t)))
        })
        .collect();
    let files = t.tr_with("files", &[("count", results.len().into())]);
    if parts.is_empty() {
        files
    } else {
        format!("{files}: {}", parts.join(" · "))
    }
}

fn status_text(status: Status, t: &Texts) -> String {
    t.tr(&format!("status-{}", status.key()))
}

fn status_color(status: Status, ui: &Ui) -> Color32 {
    match status {
        Status::Malicious | Status::Error => ui.visuals().error_fg_color,
        Status::Suspicious => ui.visuals().warn_fg_color,
        Status::Clean => Color32::from_rgb(40, 160, 70),
        Status::Unknown | Status::Pending | Status::TooLarge | Status::NotChecked => {
            ui.visuals().text_color()
        }
    }
}

fn stop_reason(stopped: &StopReason, t: &Texts) -> String {
    match stopped {
        StopReason::Cancelled => t.tr("stopped-cancelled"),
        StopReason::Failed(ApiError::Unauthorized) => t.tr("stopped-unauthorized"),
        StopReason::Failed(ApiError::QuotaExceeded) => t.tr("stopped-quota"),
        StopReason::Failed(error) => {
            t.tr_with("stopped-error", &[("error", error.to_string().into())])
        }
    }
}

fn row(ui: &mut Ui, result: &FileResult, path: &str, t: &Texts) {
    let status = Status::of(&result.outcome);
    let text = format!("{} {}", status.symbol(), status_text(status, t));
    let label = ui.label(RichText::new(text).color(status_color(status, ui)));
    match &result.outcome {
        Outcome::Failed(message) => {
            label.on_hover_text(message);
        }
        Outcome::TooLarge(size) => {
            label.on_hover_text(t.tr_with("too-large-hint", &[("size", t.size(*size).into())]));
        }
        _ => {}
    }
    ui.label(path)
        .on_hover_text(result.path.display().to_string());
    match &result.outcome {
        Outcome::Found(found) => ui.label(found.to_string()),
        _ => ui.label("–"),
    };
    match export::link(result) {
        Some(url) => ui.hyperlink_to(t.tr("open-report"), url),
        None => ui.label(""),
    };
    ui.end_row();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gui::flow::tests::{collection, result, with_results};
    use crate::i18n::Lang;
    use crate::testenv::{BAD, CLEAN};
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;
    use std::path::PathBuf;
    use std::time::Duration;
    use vt_core::Sha256;
    use vt_core::collect::{FileEntry, SkipReason, Skipped};
    use vt_core::model::{AnalysisId, Stats};

    type State = (Flow, Option<Action>);

    fn harness(flow: Flow) -> Harness<'static, State> {
        let texts = Texts::new(Lang::En);
        let mut harness = Harness::builder()
            .with_size(egui::vec2(800.0, 600.0))
            .build_ui_state(
                move |ui, (flow, action): &mut State| {
                    if let Some(clicked) = scan(ui, flow, &texts) {
                        *action = Some(clicked);
                    }
                },
                (flow, None),
            );
        harness.step();
        harness
    }

    fn click(harness: &mut Harness<'_, State>, label: &str) -> Option<Action> {
        harness.get_by_label(label).click();
        harness.step();
        harness.state_mut().1.take()
    }

    fn overview(files: usize) -> Flow {
        let mut flow = with_results(Vec::new(), None);
        flow.page = Page::Overview;
        flow.collection = collection(&vec!["f"; files]);
        flow
    }

    #[test]
    fn scope_page() {
        let mut flow = overview(0);
        flow.page = Page::Scope;
        let mut harness = harness(flow);
        harness.get_by_label("One item selected.");
        harness.get_by_label("Include subfolders").click();
        harness.get_by_label("Include hidden files").click();
        harness.get_by_label("Follow symbolic links").click();
        harness.step();
        let options = harness.state().0.setup.options;
        assert!(!options.recursive);
        assert!(options.include_hidden);
        assert!(options.follow_symlinks);
        assert_eq!(click(&mut harness, "Next"), Some(Action::Collect));
        assert_eq!(click(&mut harness, "Close"), Some(Action::Close));
    }

    #[test]
    fn collecting_page() {
        let mut flow = overview(0);
        flow.page = Page::Collecting;
        let mut harness = harness(flow);
        harness.get_by_label("Listing files…");
        assert_eq!(click(&mut harness, "Close"), Some(Action::Close));
    }

    #[test]
    fn overview_page() {
        let mut flow = overview(DAILY_QUOTA + 1);
        flow.collection.truncated = true;
        flow.collection.skipped = vec![Skipped {
            path: "x".into(),
            reason: SkipReason::NotAFile,
        }];
        let mut harness = harness(flow);
        harness.get_by_label("501 files, 5.0 KB in total.");
        harness.get_by_label("One file is skipped.");
        harness.get_by_label("Only the first 10000 files are checked.");
        harness.get_by_label("The lookup takes about 126 minutes.");
        harness.get_by_label_contains("allows 500 lookups per day");
        assert_eq!(click(&mut harness, "Start"), Some(Action::Start));
        assert_eq!(click(&mut harness, "Back"), Some(Action::Back));
    }

    #[test]
    fn overview_without_files() {
        let mut harness = harness(overview(0));
        assert!(harness.query_by_label_contains("lookups per day").is_none());
        assert!(harness.query_by_label_contains("skipped").is_none());
        assert_eq!(click(&mut harness, "Start"), None);
    }

    fn running(page: Page) -> Harness<'static, State> {
        let mut flow = overview(0);
        flow.page = page;
        harness(flow)
    }

    fn progress(step: Option<Step>, cancelling: bool) -> Progress {
        Progress {
            done: 1,
            total: 3,
            current: step.map(|step| (PathBuf::from("dir").join("f.exe"), step)),
            waiting: Some(Duration::from_secs(42)),
            cancelling,
        }
    }

    #[test]
    fn progress_pages() {
        for (step, text) in [
            (Step::Hashing, "Computing the hash of f.exe"),
            (Step::Querying, "Looking up f.exe"),
            (Step::Uploading, "Uploading f.exe"),
            (Step::Analysing, "Waiting for the analysis of f.exe"),
        ] {
            let mut harness = running(Page::Checking(progress(Some(step), false)));
            harness.get_by_label("Checking files");
            harness.get_by_label(text);
            harness.get_by_label("Waiting 42 s for the request limit of the API.");
            assert_eq!(click(&mut harness, "Cancel"), Some(Action::Cancel));
        }
        let mut harness = running(Page::Uploading(Progress::default()));
        harness.get_by_label("Uploading files");
        assert!(harness.query_by_label_contains("Waiting").is_none());
        assert_eq!(click(&mut harness, "Cancel"), Some(Action::Cancel));
    }

    #[test]
    fn cancelling_disables_the_button() {
        let mut harness = running(Page::Uploading(progress(None, true)));
        assert!(harness.query_by_label("Cancel").is_none());
        assert_eq!(click(&mut harness, "Cancelling…"), None);
    }

    #[test]
    fn choose_page() {
        let mut flow = overview(0);
        flow.candidates = vec![
            FileEntry {
                path: "a".into(),
                size: 1500,
            },
            FileEntry {
                path: "b".into(),
                size: 1,
            },
        ];
        flow.page = Page::Choose(vec![true, false]);
        let mut harness = harness(flow);
        harness.get_by_label("VirusTotal does not know 2 files. Choose which to upload.");
        harness.get_by_label("a (1.5 KB)").click();
        harness.step();
        assert_eq!(click(&mut harness, "Upload 0 files"), None);
        assert_eq!(harness.state().0.page, Page::Choose(vec![false, false]));
        assert_eq!(click(&mut harness, "b (1 B)"), None);
        assert_eq!(click(&mut harness, "Upload one file"), Some(Action::Upload));
        assert_eq!(click(&mut harness, "Select all"), None);
        assert_eq!(click(&mut harness, "Upload 2 files"), Some(Action::Upload));
        assert_eq!(
            click(&mut harness, "Do not upload"),
            Some(Action::SkipUpload)
        );
    }

    fn found(name: &str, stats: Stats) -> FileResult {
        FileResult {
            sha256: Some(Sha256::of_bytes(name.as_bytes())),
            ..result(name, Outcome::Found(stats))
        }
    }

    #[test]
    fn every_status_in_the_results() {
        let suspicious = Stats {
            suspicious: 1,
            ..CLEAN
        };
        let mut pending = result("pending", Outcome::Pending(AnalysisId("id".into())));
        pending.sha256 = Some(Sha256::of_bytes(b"p"));
        let flow = with_results(
            vec![
                found("bad", BAD),
                found("odd", suspicious),
                found("good", CLEAN),
                result("new", Outcome::Unknown),
                pending,
                result("big", Outcome::TooLarge(700_000_000)),
                result("broken", Outcome::Failed("disk error".into())),
                result("later", Outcome::NotChecked),
            ],
            None,
        );
        let mut harness = harness(flow);
        harness.get_by_label(
            "8 files: ✖ 1 malicious · ⚠ 1 suspicious · ⚡ 1 error · ? 1 unknown · \
             ⏳ 1 analysis pending · ⛔ 1 too large · – 1 not checked · ✔ 1 clean",
        );
        for status in Status::ALL {
            harness.get_by_label(&format!(
                "{} {}",
                status.symbol(),
                status_text(status, &Texts::new(Lang::En))
            ));
        }
        assert_eq!(harness.get_all_by_label("Open report").count(), 4);
        harness.get_by_label("4 / 74");
        harness.get_by_label("1 / 71");
        assert!(harness.query_by_label("Change API key").is_none());
        assert_eq!(
            click(&mut harness, "Upload unknown files…"),
            Some(Action::OfferUpload)
        );
        assert_eq!(click(&mut harness, "Copy as CSV"), None);
        assert_eq!(click(&mut harness, "Copy as JSON"), None);

        assert_eq!(click(&mut harness, "Show only flagged files"), None);
        harness.step();
        assert_eq!(harness.get_all_by_label("Open report").count(), 2);
        assert!(harness.query_by_label("✔ clean").is_none());
        assert_eq!(click(&mut harness, "Close"), Some(Action::Close));
    }

    #[test]
    fn hover_explains_errors_and_sizes() {
        let flow = with_results(
            vec![
                result("big", Outcome::TooLarge(700_000_000)),
                result("broken", Outcome::Failed("disk error".into())),
            ],
            None,
        );
        let mut harness = harness(flow);
        for (label, tooltip) in [
            ("⚡ error", "disk error"),
            ("⛔ too large", "700.0 MB is more than VirusTotal accepts."),
        ] {
            harness.get_by_label(label).hover();
            harness.run_steps(60);
            harness.get_by_label(tooltip);
        }
    }

    #[test]
    fn status_colors() {
        let mut harness = Harness::new_ui(|ui| {
            let visuals = ui.visuals().clone();
            for status in [Status::Malicious, Status::Error] {
                assert_eq!(status_color(status, ui), visuals.error_fg_color);
            }
            assert_eq!(status_color(Status::Suspicious, ui), visuals.warn_fg_color);
            assert_eq!(
                status_color(Status::Clean, ui),
                Color32::from_rgb(40, 160, 70)
            );
            for status in [
                Status::Unknown,
                Status::Pending,
                Status::TooLarge,
                Status::NotChecked,
            ] {
                assert_eq!(status_color(status, ui), visuals.text_color());
            }
            assert_ne!(visuals.text_color(), Color32::default());
        });
        harness.run();
    }

    #[test]
    fn stop_reasons() {
        for (stopped, text) in [
            (StopReason::Cancelled, "The scan was cancelled."),
            (
                StopReason::Failed(ApiError::QuotaExceeded),
                "The request quota of the API key is used up. Try again later.",
            ),
            (
                StopReason::Failed(ApiError::Network("offline".into())),
                "The scan stopped: network error: offline",
            ),
        ] {
            let harness = harness(with_results(
                vec![result("a", Outcome::NotChecked)],
                Some(stopped),
            ));
            harness.get_by_label(text);
            assert!(harness.query_by_label("Change API key").is_none());
        }
        let mut harness = harness(with_results(
            Vec::new(),
            Some(StopReason::Failed(ApiError::Unauthorized)),
        ));
        harness.get_by_label("VirusTotal rejected the API key.");
        harness.get_by_label("0 files");
        assert!(harness.query_by_label("Upload unknown files…").is_none());
        assert_eq!(
            click(&mut harness, "Change API key"),
            Some(Action::ChangeKey)
        );
    }

    #[test]
    fn results_mention_skipped_files() {
        let mut flow = with_results(Vec::new(), None);
        flow.collection.skipped = vec![
            Skipped {
                path: "x".into(),
                reason: SkipReason::NotAFile,
            };
            2
        ];
        let harness = harness(flow);
        harness.get_by_label("2 files are skipped.");
    }
}
