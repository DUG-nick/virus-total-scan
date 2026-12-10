//! The window: folder options, progress, upload choice and results.

pub mod flow;
pub mod view;
pub mod worker;

use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::Arc;

use eframe::egui;
use vt_api::ApiKey;
use vt_core::collect::{CollectOptions, EntryKind};

use crate::app::Environment;
use crate::gui::flow::{Flow, Mode, Request, Setup};
use crate::gui::view::KeyAction;
use crate::gui::worker::Worker;
use crate::i18n::{Lang, Texts};

/// Everything needed to open the window.
pub struct Start {
    /// The outside world.
    pub env: Arc<dyn Environment>,
    /// The command.
    pub mode: Mode,
    /// Files and folders from the file manager.
    pub selection: Vec<PathBuf>,
    /// How to list files.
    pub options: CollectOptions,
    /// Requests per minute.
    pub rate: NonZeroUsize,
    /// Language of the texts.
    pub lang: Lang,
}

impl std::fmt::Debug for Start {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Start")
            .field("mode", &self.mode)
            .field("selection", &self.selection)
            .field("options", &self.options)
            .field("rate", &self.rate)
            .field("lang", &self.lang)
            .finish_non_exhaustive()
    }
}

/// Window size and title.
#[must_use]
pub fn native_options() -> eframe::NativeOptions {
    eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("vt-scan")
            .with_inner_size([760.0, 540.0])
            .with_min_inner_size([480.0, 320.0]),
        ..eframe::NativeOptions::default()
    }
}

/// The API key form.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyForm {
    /// What the user typed.
    pub input: String,
    /// Why the last attempt failed.
    pub error: Option<String>,
}

/// What the window is busy with.
#[derive(Debug)]
pub enum Stage {
    /// Asking for the API key.
    Key(KeyForm),
    /// Scanning.
    Scan(Box<Flow>),
}

/// The application.
#[derive(Debug)]
pub struct App {
    env: Arc<dyn Environment>,
    ctx: egui::Context,
    setup: Setup,
    texts: Texts,
    worker: Worker,
    /// What the window shows.
    pub stage: Stage,
}

impl App {
    /// Creates the application; starts scanning if an API key is stored.
    #[must_use]
    pub fn new(start: Start, ctx: &egui::Context) -> Self {
        let Start {
            env,
            mode,
            selection,
            options,
            rate,
            lang,
        } = start;
        let has_folders = selection.iter().any(|path| {
            env.file_system()
                .metadata(path)
                .is_ok_and(|info| info.kind == EntryKind::Directory)
        });
        let repaint = ctx.clone();
        let worker = Worker::new(
            Arc::clone(&env),
            rate,
            Arc::new(move || repaint.request_repaint()),
        );
        let loaded = env.key_store().and_then(|store| store.load());
        let texts = Texts::new(lang);
        let mut app = Self {
            env,
            ctx: ctx.clone(),
            setup: Setup {
                mode,
                selection,
                has_folders,
                options,
                rate,
            },
            texts,
            worker,
            stage: Stage::Key(KeyForm::default()),
        };
        match loaded {
            Ok(Some(key)) => app.begin(key),
            Ok(None) => {}
            Err(error) => {
                app.stage = Stage::Key(KeyForm {
                    input: String::new(),
                    error: Some(app.store_error(&error)),
                });
            }
        }
        app
    }

    fn store_error(&self, error: &dyn std::fmt::Display) -> String {
        self.texts
            .tr_with("key-store-error", &[("error", error.to_string().into())])
    }

    fn begin(&mut self, key: ApiKey) {
        let (flow, request) = Flow::start(key, self.setup.clone());
        self.stage = Stage::Scan(Box::new(flow));
        self.perform(request);
    }

    fn perform(&mut self, request: Option<Request>) {
        match request {
            None => {}
            Some(Request::Collect(selection, options)) => self.worker.collect(selection, options),
            Some(Request::Lookup(key, files)) => self.worker.lookup(key, files),
            Some(Request::Upload(key, files)) => self.worker.upload(key, files),
            Some(Request::Cancel) => self.worker.cancel(),
            Some(Request::ChangeKey) => self.stage = Stage::Key(KeyForm::default()),
            Some(Request::Close) => self.ctx.send_viewport_cmd(egui::ViewportCommand::Close),
        }
    }

    fn save_key(&mut self, input: String) {
        let saved = ApiKey::new(input.trim())
            .map_err(|_| self.texts.tr("key-invalid"))
            .and_then(|key| {
                self.env
                    .key_store()
                    .and_then(|store| store.save(&key))
                    .map(|()| key)
                    .map_err(|error| self.store_error(&error))
            });
        match saved {
            Ok(key) => self.begin(key),
            Err(error) => {
                self.stage = Stage::Key(KeyForm {
                    input,
                    error: Some(error),
                });
            }
        }
    }

    /// Draws the window and handles what happened since the last frame.
    pub fn show(&mut self, ui: &mut egui::Ui) {
        let messages = self.worker.poll();
        let mut requests = Vec::new();
        let mut key_action = None;
        egui::CentralPanel::default().show(ui, |ui| match &mut self.stage {
            Stage::Key(form) => key_action = view::key(ui, form, &self.texts),
            Stage::Scan(flow) => {
                for msg in messages {
                    requests.push(flow.receive(msg));
                }
                let action = view::scan(ui, flow, &self.texts);
                requests.push(action.and_then(|action| flow.handle(action)));
            }
        });
        for request in requests {
            self.perform(request);
        }
        match key_action {
            None => {}
            Some(KeyAction::Save(input)) => self.save_key(input),
            Some(KeyAction::Close) => self.perform(Some(Request::Close)),
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.show(ui);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::gui::flow::Page;
    use crate::testenv::{CLEAN, Fake, KEY};
    use egui_kittest::Harness;
    use egui_kittest::kittest::{NodeT, Queryable};
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};
    use vt_core::scan::ApiError;

    pub fn start(fake: &Arc<Fake>, mode: Mode, selection: &[&str], lang: Lang) -> Start {
        Start {
            env: Arc::clone(fake) as Arc<dyn Environment>,
            mode,
            selection: selection.iter().map(PathBuf::from).collect(),
            options: CollectOptions::default(),
            rate: NonZeroUsize::new(4).unwrap(),
            lang,
        }
    }

    fn harness(start: Start) -> Harness<'static, App> {
        Harness::builder()
            .with_size(egui::vec2(800.0, 600.0))
            .build_eframe(|cc| App::new(start, &cc.egui_ctx))
    }

    fn page(app: &App) -> Option<&Page> {
        match &app.stage {
            Stage::Scan(flow) => Some(&flow.page),
            Stage::Key(_) => None,
        }
    }

    /// Runs frames until `done` holds.
    fn settle(harness: &mut Harness<'_, App>, done: &dyn Fn(&App) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            harness.step();
            if done(harness.state()) {
                harness.step();
                return;
            }
            assert!(
                Instant::now() < deadline,
                "stuck at {:?}",
                harness.state().stage
            );
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    fn results(app: &App) -> bool {
        matches!(page(app), Some(Page::Results { .. }))
    }

    /// Clicks and runs one frame, which handles the click.
    fn press(harness: &mut Harness<'_, App>, label: &str) {
        harness.get_by_label(label).click();
        harness.step();
    }

    /// Clicks and runs frames until the result is drawn.
    fn click(harness: &mut Harness<'_, App>, label: &str) {
        press(harness, label);
        harness.step();
    }

    fn type_into(harness: &mut Harness<'_, App>, label: &str, text: &str) {
        harness.get_by_label(label).focus();
        harness.step();
        harness.get_by_label(label).type_text(text);
        harness.step();
    }

    fn closed(harness: &Harness<'_, App>) -> bool {
        harness
            .output()
            .viewport_output
            .get(&egui::ViewportId::ROOT)
            .is_some_and(|viewport| viewport.commands.contains(&egui::ViewportCommand::Close))
    }

    fn disabled(harness: &Harness<'_, App>, label: &str) -> bool {
        harness.get_by_label(label).accesskit_node().is_disabled()
    }

    fn commands(harness: &Harness<'_, App>) -> String {
        format!("{:?}", harness.output().platform_output.commands)
    }

    #[test]
    fn asks_for_the_key_then_scans() {
        let fake = Fake::new();
        let file = fake.file("a.txt", "1");
        fake.report("1", Ok(Some(CLEAN)));
        let mut harness = harness(start(&fake, Mode::Hash, &[&file], Lang::En));
        harness.step();
        assert!(disabled(&harness, "Save and continue"));
        type_into(&mut harness, "API key", &format!(" {KEY} "));
        assert!(!disabled(&harness, "Save and continue"));
        click(&mut harness, "Save and continue");
        assert_eq!(fake.stored_key().as_deref(), Some(KEY));
        settle(&mut harness, &results);
        harness.get_by_label("1 file: ✔ 1 clean");
        harness.get_by_label("Open report");
    }

    #[test]
    fn rejects_invalid_keys() {
        let fake = Fake::new();
        let mut harness = harness(start(&fake, Mode::Hash, &["x"], Lang::En));
        harness.step();
        type_into(&mut harness, "API key", "bad key");
        click(&mut harness, "Save and continue");
        harness.step();
        harness.get_by_label("An API key consists of exactly 64 characters 0–9 and a–f.");
        assert_eq!(fake.stored_key(), None);
        assert!(page(harness.state()).is_none());
    }

    #[test]
    fn reports_a_missing_credential_store() {
        let fake = Fake::without_store();
        let mut harness = harness(start(&fake, Mode::Hash, &["x"], Lang::De));
        harness.step();
        let message = "Der Anmeldeinformationsspeicher ist nicht verfügbar: the credential store is not \
             available: no secret service";
        harness.get_by_label(message);
        type_into(&mut harness, "API-Key", KEY);
        click(&mut harness, "Speichern und weiter");
        harness.step();
        harness.get_by_label(message);
    }

    #[test]
    fn closes_from_the_key_form() {
        let fake = Fake::new();
        let mut harness = harness(start(&fake, Mode::Hash, &["x"], Lang::En));
        harness.step();
        press(&mut harness, "Close");
        assert!(closed(&harness));
    }

    #[test]
    fn folder_wizard_with_upload_offer() {
        let fake = Fake::with_key();
        fake.file("dir/known.txt", "1");
        fake.file("dir/sub/new.txt", "2");
        fake.report("1", Ok(Some(CLEAN)));
        let dir = fake.dir.path().join("dir");
        let mut harness = harness(start(&fake, Mode::Hash, &[dir.to_str().unwrap()], Lang::De));
        harness.step();
        assert_eq!(page(harness.state()), Some(&Page::Scope));
        click(&mut harness, "Weiter");
        settle(&mut harness, &|app| page(app) == Some(&Page::Overview));
        harness.get_by_label("2 Dateien, zusammen 2 B.");
        click(&mut harness, "Zurück");
        assert_eq!(page(harness.state()), Some(&Page::Scope));
        click(&mut harness, "Weiter");
        settle(&mut harness, &|app| page(app) == Some(&Page::Overview));
        click(&mut harness, "Starten");
        settle(&mut harness, &results);
        harness.get_by_label("2 Dateien: ? 1 unbekannt · ✔ 1 sauber");

        press(&mut harness, "Als CSV kopieren");
        let copied = commands(&harness);
        assert!(
            copied.starts_with(r#"[CopyText("\"path\",\"status\""#),
            "{copied}"
        );
        press(&mut harness, "Als JSON kopieren");
        let copied = commands(&harness);
        assert!(copied.starts_with(r#"[CopyText("[{"#), "{copied}");

        click(&mut harness, "Unbekannte Dateien hochladen…");
        assert_eq!(page(harness.state()), Some(&Page::Choose(vec![false])));
        assert!(disabled(&harness, "0 Dateien hochladen"));
        click(&mut harness, "Alle auswählen");
        click(&mut harness, "Keine auswählen");
        assert!(disabled(&harness, "0 Dateien hochladen"));
        click(&mut harness, "Alle auswählen");
        click(&mut harness, "Eine Datei hochladen");
        settle(&mut harness, &results);
        assert_eq!(fake.calls(), ["report", "report", "upload new.txt"]);
        harness.get_by_label("2 Dateien: ✔ 2 sauber");
        press(&mut harness, "Schließen");
        assert!(closed(&harness));
    }

    #[test]
    fn upload_mode_goes_to_the_choice() {
        let fake = Fake::with_key();
        let file = fake.file("bad.exe", "1");
        let mut harness = harness(start(&fake, Mode::Upload, &[&file], Lang::En));
        settle(&mut harness, &|app| {
            matches!(page(app), Some(Page::Choose(_)))
        });
        harness.get_by_label_contains("Do not upload confidential");
        click(&mut harness, "Do not upload");
        assert!(results(harness.state()));
        click(&mut harness, "Upload unknown files…");
        click(&mut harness, "Select all");
        click(&mut harness, "Upload one file");
        settle(&mut harness, &results);
        harness.get_by_label("1 file: ✖ 1 malicious");
        harness.get_by_label("4 / 74");
        click(&mut harness, "Show only flagged files");
        assert_eq!(
            page(harness.state()),
            Some(&Page::Results { only_flagged: true })
        );
        harness.get_by_label("4 / 74");
    }

    #[test]
    fn cancel_a_running_lookup() {
        let fake = Fake::with_key();
        fake.clock.blocking.store(true, Ordering::SeqCst);
        let names: Vec<String> = (0..5)
            .map(|i| fake.file(&format!("{i}"), &i.to_string()))
            .collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let mut harness = harness(start(&fake, Mode::Upload, &names, Lang::En));
        // A pattern instead of a guard: a guard is a branch whose outcome
        // would depend on when the messages arrive.
        settle(&mut harness, &|app| {
            matches!(
                page(app),
                Some(Page::Checking(flow::Progress {
                    waiting: Some(_),
                    ..
                }))
            )
        });
        harness.get_by_label_contains("for the request limit of the API");
        click(&mut harness, "Cancel");
        settle(&mut harness, &results);
        harness.get_by_label("The scan was cancelled.");
        harness.get_by_label("Upload unknown files…");
    }

    #[test]
    fn change_a_rejected_key() {
        let fake = Fake::with_key();
        let file = fake.file("a", "1");
        fake.report("1", Err(ApiError::Unauthorized));
        let mut harness = harness(start(&fake, Mode::Hash, &[&file], Lang::En));
        settle(&mut harness, &results);
        harness.get_by_label("VirusTotal rejected the API key.");
        click(&mut harness, "Change API key");
        assert!(page(harness.state()).is_none());
        type_into(&mut harness, "API key", KEY);
        click(&mut harness, "Save and continue");
        settle(&mut harness, &results);
    }

    #[test]
    fn settle_runs_frames_until_done() {
        // Covers the waiting path of `settle` independent of machine speed.
        let fake = Fake::new();
        let mut harness = harness(start(&fake, Mode::Hash, &["x"], Lang::En));
        let frames = std::cell::Cell::new(0);
        settle(&mut harness, &|_| {
            frames.set(frames.get() + 1);
            frames.get() > 2
        });
        assert_eq!(frames.get(), 3);
    }

    #[test]
    fn window_options() {
        let options = native_options();
        assert_eq!(options.viewport.title.as_deref(), Some("vt-scan"));
        assert_eq!(options.viewport.inner_size, Some(egui::vec2(760.0, 540.0)));
        assert_eq!(
            options.viewport.min_inner_size,
            Some(egui::vec2(480.0, 320.0))
        );
    }

    #[test]
    fn debug_output() {
        let fake = Fake::with_key();
        let start = start(&fake, Mode::Hash, &["x"], Lang::En);
        let text = format!("{start:?}");
        assert!(
            text.starts_with("Start { mode: Hash, selection: [\"x\"]"),
            "{text}"
        );
        assert!(text.ends_with("lang: En, .. }"), "{text}");
        let app = App::new(start, &egui::Context::default());
        assert!(format!("{app:?}").starts_with("App { env: Environment, ctx: "));
    }
}
