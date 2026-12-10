//! A scripted [`Environment`] for tests.

use std::collections::HashMap;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// A well-formed API key for tests.
pub const KEY: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

use keyring_core::{Entry, mock};
use vt_api::ApiKey;
use vt_core::Sha256;
use vt_core::collect::{FileSystem, StdFileSystem};
use vt_core::model::{AnalysisId, AnalysisStatus, Stats};
use vt_core::scan::{ApiError, VirusTotal};
use vt_core::time::{CancelToken, Cancelled, Clock};
use vt_integration::credentials::{ACCOUNT, CredentialError, KeyStore, SERVICE};
use vt_integration::instance::{Instances, Joined};
use vt_integration::menu::{Menu, MenuError, Menus};

use crate::app::{Environment, run};
use crate::console::tests::console;
use crate::gui::Start;
use crate::output::Exit;

pub const CLEAN: Stats = Stats {
    malicious: 0,
    suspicious: 0,
    undetected: 60,
    harmless: 10,
};

pub const BAD: Stats = Stats {
    malicious: 4,
    ..CLEAN
};

/// Scripted API: answers by file content; uploads of files named `bad…`
/// are found malicious.
#[derive(Default)]
pub struct FakeApi {
    reports: Mutex<HashMap<Sha256, Result<Option<Stats>, ApiError>>>,
    calls: Mutex<Vec<String>>,
}

struct Shared(Arc<FakeApi>);

impl VirusTotal for Shared {
    fn file_report(&self, sha256: &Sha256) -> Result<Option<Stats>, ApiError> {
        self.0.calls.lock().unwrap().push("report".into());
        self.0
            .reports
            .lock()
            .unwrap()
            .get(sha256)
            .cloned()
            .unwrap_or(Ok(None))
    }

    fn upload(&self, path: &Path) -> Result<AnalysisId, ApiError> {
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        self.0.calls.lock().unwrap().push(format!("upload {name}"));
        Ok(AnalysisId(name))
    }

    fn analysis(&self, id: &AnalysisId) -> Result<AnalysisStatus, ApiError> {
        let stats = if id.0.starts_with("bad") { BAD } else { CLEAN };
        Ok(AnalysisStatus::Completed(stats))
    }
}

/// A clock that jumps instead of sleeping, unless told to block.
#[derive(Debug)]
pub struct Jumping {
    now: Mutex<Instant>,
    /// Sleep until cancelled instead of jumping.
    pub blocking: AtomicBool,
}

impl Clock for Jumping {
    fn now(&self) -> Instant {
        *self.now.lock().unwrap()
    }

    fn sleep(&self, duration: Duration, cancel: &CancelToken) -> Result<(), Cancelled> {
        if self.blocking.load(Ordering::SeqCst) {
            return cancel.sleep(Duration::from_secs(60));
        }
        *self.now.lock().unwrap() += duration;
        Ok(())
    }
}

/// Records the changes of the context menu.
#[derive(Clone, Default)]
pub struct FakeMenus {
    log: Arc<Mutex<Vec<String>>>,
}

impl Menus for FakeMenus {
    fn install(&self, menu: &Menu) -> Result<Vec<String>, MenuError> {
        self.log.lock().unwrap().push(format!(
            "install {} | {} | {}",
            menu.exe.display(),
            menu.labels.hash,
            menu.labels.upload
        ));
        Ok(vec!["created a".into(), "created b".into()])
    }

    fn uninstall(&self) -> Result<Vec<String>, MenuError> {
        let mut log = self.log.lock().unwrap();
        // Something to remove the first time only.
        let first = !log.contains(&"uninstall".to_owned());
        log.push("uninstall".into());
        Ok(first.then(|| "removed a".to_owned()).into_iter().collect())
    }
}

/// Hands the paths over if told to, and records the channels.
#[derive(Clone, Default)]
pub struct FakeInstances {
    forward: Arc<AtomicBool>,
    channels: Arc<Mutex<Vec<String>>>,
}

impl Instances for FakeInstances {
    fn join(&self, channel: &str, mut paths: Vec<PathBuf>) -> Joined {
        self.channels.lock().unwrap().push(channel.to_owned());
        if self.forward.load(Ordering::SeqCst) {
            return Joined::Forwarded;
        }
        paths.push("from another instance".into());
        Joined::First(paths)
    }
}

/// Records the windows that would have been shown.
pub struct Fake {
    store: Option<Arc<mock::Store>>,
    api: Arc<FakeApi>,
    pub clock: Jumping,
    file_system: StdFileSystem,
    pub dir: tempfile::TempDir,
    /// Windows shown.
    pub windows: Mutex<Vec<Start>>,
    /// Error returned when showing a window.
    pub window_error: Option<String>,
    /// The context menu; `None` if there is none.
    pub menus: Option<FakeMenus>,
    pub instances: FakeInstances,
    /// The program; `None` if it cannot be found.
    pub exe: Option<PathBuf>,
    /// The file recording the decision about the menu.
    pub marker: Option<PathBuf>,
}

impl Fake {
    pub fn unshared() -> Self {
        Self {
            store: Some(mock::Store::new().unwrap()),
            api: Arc::new(FakeApi::default()),
            clock: Jumping {
                now: Mutex::new(Instant::now()),
                blocking: AtomicBool::new(false),
            },
            file_system: StdFileSystem,
            dir: tempfile::tempdir().unwrap(),
            windows: Mutex::new(Vec::new()),
            window_error: None,
            menus: Some(FakeMenus::default()),
            instances: FakeInstances::default(),
            exe: Some(PathBuf::from("/opt/vt-scan/vt-scan")),
            marker: None,
        }
    }

    pub fn new() -> Arc<Self> {
        Arc::new(Self::unshared())
    }

    /// Without a credential store.
    pub fn without_store() -> Arc<Self> {
        Arc::new(Self {
            store: None,
            ..Self::unshared()
        })
    }

    /// With an API key stored.
    pub fn with_key() -> Arc<Self> {
        let fake = Self::new();
        fake.save_key(KEY);
        fake
    }

    pub fn save_key(&self, key: &str) {
        self.key_store()
            .unwrap()
            .save(&ApiKey::new(key).unwrap())
            .unwrap();
    }

    pub fn stored_key(&self) -> Option<String> {
        self.key_store()
            .unwrap()
            .load()
            .unwrap()
            .map(|key| key.expose().to_owned())
    }

    /// Writes a file and returns its path.
    pub fn file(&self, name: &str, content: &str) -> String {
        let path = self.dir.path().join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, content).unwrap();
        path.to_str().unwrap().to_owned()
    }

    pub fn report(&self, content: &str, report: Result<Option<Stats>, ApiError>) {
        self.api
            .reports
            .lock()
            .unwrap()
            .insert(Sha256::of_bytes(content.as_bytes()), report);
    }

    /// What happened to the context menu.
    pub fn menu_log(&self) -> Vec<String> {
        self.menus.as_ref().unwrap().log.lock().unwrap().clone()
    }

    /// The channels joined.
    pub fn channels(&self) -> Vec<String> {
        self.instances.channels.lock().unwrap().clone()
    }

    /// Makes the next instances hand their paths over.
    pub fn forward(&self) {
        self.instances.forward.store(true, Ordering::SeqCst);
    }

    pub fn calls(&self) -> Vec<String> {
        self.api.calls.lock().unwrap().clone()
    }

    /// Makes the next operation on the stored key fail.
    pub fn fail_next_store_operation(&self) {
        let store: Arc<keyring_core::CredentialStore> = self.store.clone().unwrap();
        let entry = Entry::new_in_store(&store, SERVICE, ACCOUNT).unwrap();
        let cred: &mock::Cred = entry.as_any().downcast_ref().unwrap();
        cred.set_error(keyring_core::Error::NoStorageAccess(Box::new(
            std::io::Error::other("locked"),
        )));
    }

    /// Runs the command line.
    pub fn run(self: &Arc<Self>, args: &[&str], input: &str) -> (Exit, String, String) {
        let (mut console, out, err) = console(input);
        let args = std::iter::once("vt-scan")
            .chain(args.iter().copied())
            .map(OsString::from)
            .collect();
        let env: Arc<dyn Environment> = Arc::clone(self) as Arc<dyn Environment>;
        let exit = run(args, &env, &mut console);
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
        assert_eq!(key.expose(), KEY);
        Box::new(Shared(Arc::clone(&self.api)))
    }

    fn clock(&self) -> &dyn Clock {
        &self.clock
    }

    fn file_system(&self) -> &dyn FileSystem {
        &self.file_system
    }

    fn show_window(&self, start: Start) -> Result<(), String> {
        self.windows.lock().unwrap().push(start);
        self.window_error.clone().map_or(Ok(()), Err)
    }

    fn menus(&self) -> Result<Box<dyn Menus>, MenuError> {
        self.menus
            .clone()
            .map(|menus| Box::new(menus) as Box<dyn Menus>)
            .ok_or(MenuError::NoFileManager)
    }

    fn instances(&self) -> Box<dyn Instances> {
        Box::new(self.instances.clone())
    }

    fn current_exe(&self) -> io::Result<PathBuf> {
        self.exe.clone().ok_or_else(|| io::Error::other("no /proc"))
    }

    fn menu_marker(&self) -> Option<PathBuf> {
        self.marker.clone()
    }
}
