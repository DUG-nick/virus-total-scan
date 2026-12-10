//! Context menus of the Linux file managers.
//!
//! - Nautilus (GNOME Files; Ubuntu, Pop!_OS 22.04): a nautilus-python
//!   extension if `python3-nautilus` is installed, so that the entries are
//!   at the top level of the menu; otherwise one script per entry in the
//!   "Scripts" submenu.
//! - COSMIC Files (Pop!_OS 24.04): two context actions in its configuration.
//!
//! Every file `vt-scan` writes carries [`MARKER`], so that uninstalling
//! removes only its own files.

use std::ffi::OsString;
use std::fs;
use std::io::{self, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use super::{Menu, MenuError, Menus, Verb, absolute};

/// Marks files written by `vt-scan`.
pub const MARKER: &str = "Installed by vt-scan; removed by \"vt-scan uninstall\".";

/// Name of the nautilus-python extension.
const EXTENSION: &str = "vt_scan.py";

/// Nautilus extension API versions that nautilus-python serves.
const EXTENSION_APIS: [&str; 2] = ["extensions-4", "extensions-3.0"];

/// The desktop of the current user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Desktop {
    data_home: PathBuf,
    config_home: PathBuf,
    search_path: Vec<PathBuf>,
    library_dirs: Vec<PathBuf>,
}

impl Desktop {
    /// The desktop described by the environment variables `HOME`,
    /// `XDG_DATA_HOME`, `XDG_CONFIG_HOME` and `PATH`.
    ///
    /// # Errors
    ///
    /// Returns [`MenuError::NoHome`] if `HOME` is not an absolute path.
    pub fn from_env(var: &dyn Fn(&str) -> Option<OsString>) -> Result<Self, MenuError> {
        let home = absolute(var("HOME")).ok_or(MenuError::NoHome)?;
        let data_home = absolute(var("XDG_DATA_HOME")).unwrap_or_else(|| home.join(".local/share"));
        let config_home = absolute(var("XDG_CONFIG_HOME")).unwrap_or_else(|| home.join(".config"));
        let search_path = var("PATH")
            .map(|path| std::env::split_paths(&path).collect())
            .unwrap_or_default();
        Ok(Self {
            data_home,
            config_home,
            search_path,
            library_dirs: vec!["/usr/lib".into(), "/usr/lib64".into()],
        })
    }

    /// The desktop of this process.
    ///
    /// # Errors
    ///
    /// Returns [`MenuError::NoHome`] if `HOME` is not an absolute path.
    pub fn system() -> Result<Self, MenuError> {
        Self::from_env(&|name| std::env::var_os(name))
    }

    /// Uses other directories for the libraries of Nautilus.
    #[must_use]
    pub fn with_library_dirs(mut self, dirs: Vec<PathBuf>) -> Self {
        self.library_dirs = dirs;
        self
    }

    fn has_program(&self, name: &str) -> bool {
        self.search_path.iter().any(|dir| dir.join(name).is_file())
    }

    /// Whether nautilus-python is installed.
    fn has_python_extension(&self) -> bool {
        let mut dirs = self.library_dirs.clone();
        for root in &self.library_dirs {
            // Debian and Ubuntu put the libraries into a directory per
            // architecture, e.g. /usr/lib/x86_64-linux-gnu.
            dirs.extend(
                fs::read_dir(root)
                    .into_iter()
                    .flatten()
                    .flatten()
                    .map(|entry| entry.path()),
            );
        }
        dirs.iter().any(|dir| {
            EXTENSION_APIS.iter().any(|api| {
                dir.join("nautilus")
                    .join(api)
                    .join("libnautilus-python.so")
                    .is_file()
            })
        })
    }

    fn scripts(&self) -> PathBuf {
        self.data_home.join("nautilus/scripts")
    }

    fn extension(&self) -> PathBuf {
        self.data_home
            .join("nautilus-python/extensions")
            .join(EXTENSION)
    }

    fn context_actions(&self) -> PathBuf {
        self.config_home
            .join("cosmic/com.system76.CosmicFiles/v1/context_actions")
    }

    /// Removes the Nautilus scripts and the extension of `vt-scan`.
    fn remove_nautilus(&self) -> Result<Vec<String>, MenuError> {
        let mut candidates = entries(&self.scripts())?;
        candidates.push(self.extension());
        candidates
            .into_iter()
            .filter(|path| is_ours(path))
            .map(|path| {
                fs::remove_file(&path)
                    .map(|()| format!("removed {}", path.display()))
                    .map_err(MenuError::io(&path))
            })
            .collect()
    }

    fn install_nautilus(&self, exe: &str, menu: &Menu) -> Result<Vec<String>, MenuError> {
        if self.has_python_extension() {
            let path = self.extension();
            return create(&path, &extension(exe, menu), 0o644).map(|()| {
                vec![
                    format!("created {}", path.display()),
                    "Nautilus loads the extension when it starts again (nautilus -q)".to_owned(),
                ]
            });
        }
        Verb::ALL
            .iter()
            .map(|&verb| {
                let path = self.scripts().join(menu.labels.of(verb).replace('/', "-"));
                create(&path, &script(exe, verb), 0o755)
                    .map(|()| format!("created {}", path.display()))
            })
            .collect()
    }

    /// Replaces the context actions of `vt-scan` in COSMIC Files by `added`.
    fn update_cosmic(&self, added: Vec<Action>) -> Result<Vec<String>, MenuError> {
        let path = self.context_actions();
        let existing = load(&path)?;
        let verb = if existing.is_some() {
            "updated"
        } else {
            "created"
        };
        let mut actions = existing.unwrap_or_default();
        let before = actions.len();
        actions.retain(|action| !action.is_ours());
        if actions.len() == before && added.is_empty() {
            return Ok(Vec::new());
        }
        actions.extend(added);
        save(&path, &render(&actions)).map(|()| vec![format!("{verb} {}", path.display())])
    }
}

impl Menus for Desktop {
    fn install(&self, menu: &Menu) -> Result<Vec<String>, MenuError> {
        let exe = menu.exe_text()?;
        let nautilus = self.has_program("nautilus");
        let cosmic = self.has_program("cosmic-files");
        if !(nautilus || cosmic) {
            return Err(MenuError::NoFileManager);
        }
        let mut changes = self.remove_nautilus()?;
        if nautilus {
            changes.extend(self.install_nautilus(exe, menu)?);
        }
        let added = if cosmic {
            actions(exe, menu)
        } else {
            Vec::new()
        };
        changes.extend(self.update_cosmic(added)?);
        Ok(changes)
    }

    fn uninstall(&self) -> Result<Vec<String>, MenuError> {
        let mut changes = self.remove_nautilus()?;
        changes.extend(self.update_cosmic(Vec::new())?);
        Ok(changes)
    }
}

/// The menus of this system.
///
/// # Errors
///
/// Returns [`MenuError::NoHome`] if `HOME` is not an absolute path.
pub fn system() -> Result<Box<dyn Menus>, MenuError> {
    Desktop::system().map(|desktop| Box::new(desktop) as Box<dyn Menus>)
}

/// The files in a directory; none if it does not exist.
fn entries(dir: &Path) -> Result<Vec<PathBuf>, MenuError> {
    match fs::read_dir(dir) {
        Ok(entries) => Ok(entries.flatten().map(|entry| entry.path()).collect()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(MenuError::io(dir)(error)),
    }
}

/// Whether a file was written by `vt-scan`.
fn is_ours(path: &Path) -> bool {
    fs::read_to_string(path).is_ok_and(|text| text.contains(MARKER))
}

/// Creates the directory of a file.
fn make_parent(path: &Path) -> Result<(), MenuError> {
    let parent = path.parent().unwrap_or(path);
    fs::create_dir_all(parent).map_err(MenuError::io(parent))
}

/// Creates a new file; an existing file is not overwritten.
fn create(path: &Path, content: &str, mode: u32) -> Result<(), MenuError> {
    make_parent(path).and_then(|()| {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(path)
            .and_then(|mut file| file.write_all(content.as_bytes()))
            .map_err(MenuError::io(path))
    })
}

/// Replaces a file atomically.
fn save(path: &Path, content: &str) -> Result<(), MenuError> {
    // Write through a symbolic link, as in a dotfiles repository, instead of
    // replacing the link. A missing file is created where it is.
    let resolved = fs::canonicalize(path);
    let path = resolved.as_deref().unwrap_or(path);
    let temporary = path.with_extension("vt-scan-new");
    make_parent(path).and_then(|()| {
        fs::write(&temporary, content)
            .and_then(|()| fs::rename(&temporary, path))
            .map_err(MenuError::io(path))
    })
}

/// A string as a single word for the POSIX shell.
#[must_use]
pub fn shell_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

/// A Nautilus script: Nautilus passes the selected files as arguments.
#[must_use]
pub fn script(exe: &str, verb: Verb) -> String {
    format!(
        "#!/bin/sh\n# {MARKER}\nexec {} {} --gui -- \"$@\"\n",
        shell_quote(exe),
        verb.arg()
    )
}

/// A string literal for Python, in ASCII.
#[must_use]
pub fn python_str(text: &str) -> String {
    let escaped: String = text
        .chars()
        .map(|c| match c {
            '\\' | '"' => format!("\\{c}"),
            ' '..='~' => c.to_string(),
            _ => format!("\\U{:08x}", u32::from(c)),
        })
        .collect();
    format!("\"{escaped}\"")
}

/// The nautilus-python extension. It works with the extension API 3.0
/// (Nautilus 42 and older) and 4.0 (Nautilus 43 and newer).
#[must_use]
pub fn extension(exe: &str, menu: &Menu) -> String {
    let entries: Vec<String> = Verb::ALL
        .iter()
        .map(|&verb| {
            format!(
                "    ({}, {}),\n",
                python_str(verb.arg()),
                python_str(menu.labels.of(verb))
            )
        })
        .collect();
    format!(
        r#"# {MARKER}
import subprocess

import gi

try:
    gi.require_version("Nautilus", "4.0")
except ValueError:
    gi.require_version("Nautilus", "3.0")
from gi.repository import GObject, Nautilus

PROGRAM = {program}
ENTRIES = (
{entries})


class VtScanMenu(GObject.GObject, Nautilus.MenuProvider):
    def _run(self, _item, verb, files):
        paths = [f.get_location().get_path() for f in files]
        paths = [path for path in paths if path]
        if paths:
            subprocess.Popen([PROGRAM, verb, "--gui", "--", *paths], start_new_session=True)

    def get_file_items(self, *args):
        # API 3.0 passes (window, files), API 4.0 passes (files).
        files = args[-1]
        items = []
        for verb, label in ENTRIES:
            item = Nautilus.MenuItem(name="VtScan::" + verb, label=label)
            item.connect("activate", self._run, verb, files)
            items.append(item)
        return items
"#,
        program = python_str(exe),
        entries = entries.concat(),
    )
}

/// Which items a COSMIC context action applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum Selection {
    /// Files and folders.
    #[serde(alias = "any")]
    Any,
    /// Only files.
    #[serde(alias = "files")]
    Files,
    /// Only folders.
    #[serde(alias = "folders")]
    Folders,
}

/// A context action of COSMIC Files (`ContextActionPreset` in
/// cosmic-files). Unknown fields are refused, so that nothing of a newer
/// configuration gets lost.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Action {
    /// The text in the menu.
    #[serde(default)]
    pub name: String,
    /// Whether COSMIC asks before running it.
    #[serde(default)]
    pub confirm: bool,
    /// Which items it applies to.
    #[serde(default = "any")]
    pub selection: Selection,
    /// The commands; `%F` stands for all selected paths.
    #[serde(default)]
    pub steps: Vec<String>,
}

const fn any() -> Selection {
    Selection::Any
}

impl Action {
    /// Whether the action was added by `vt-scan`.
    #[must_use]
    pub fn is_ours(&self) -> bool {
        self.steps
            .iter()
            .any(|step| step.contains("vt-scan") && step.contains(" --gui %F"))
    }
}

/// The context actions of `vt-scan`.
#[must_use]
pub fn actions(exe: &str, menu: &Menu) -> Vec<Action> {
    Verb::ALL
        .iter()
        .map(|&verb| Action {
            name: menu.labels.of(verb).to_owned(),
            confirm: false,
            selection: Selection::Any,
            steps: vec![format!("{} {} --gui %F", shell_quote(exe), verb.arg())],
        })
        .collect()
}

/// Parses the context actions of COSMIC Files.
///
/// # Errors
///
/// Returns the message of the parser.
pub fn parse(text: &str) -> Result<Vec<Action>, String> {
    ron::from_str(text).map_err(|error| error.to_string())
}

/// Reads the context actions; `None` if there is no configuration.
fn load(path: &Path) -> Result<Option<Vec<Action>>, MenuError> {
    match fs::read_to_string(path) {
        Ok(text) => parse(&text).map(Some).map_err(|message| MenuError::Config {
            path: path.to_path_buf(),
            message,
        }),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(MenuError::io(path)(error)),
    }
}

/// A RON raw string, which needs no escapes.
fn raw(text: &str) -> String {
    let mut hashes = String::from("#");
    while text.contains(&format!("\"{hashes}")) {
        hashes.push('#');
    }
    format!("r{hashes}\"{text}\"{hashes}")
}

/// Writes the context actions as RON.
#[must_use]
pub fn render(actions: &[Action]) -> String {
    let items: Vec<String> = actions
        .iter()
        .map(|action| {
            let steps: Vec<String> = action.steps.iter().map(|step| raw(step)).collect();
            format!(
                "    (\n        name: {},\n        confirm: {},\n        selection: {:?},\n        steps: [{}],\n    ),\n",
                raw(&action.name),
                action.confirm,
                action.selection,
                steps.join(", ")
            )
        })
        .collect();
    format!("[\n{}]\n", items.concat())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;
    use std::process::Command;

    use super::*;
    use crate::menu::Labels;

    const EXE: &str = "/opt/vt scan/it's \"here\"/vt-scan";

    fn menu() -> Menu {
        Menu {
            exe: EXE.into(),
            labels: Labels {
                hash: "Mit VirusTotal prüfen (Hash)".into(),
                upload: "Zu VirusTotal hochladen".into(),
            },
        }
    }

    struct Home {
        dir: tempfile::TempDir,
        desktop: Desktop,
    }

    /// A home directory with the given programs in PATH.
    fn new_home(programs: &[&str]) -> Home {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bin");
        fs::create_dir(&bin).unwrap();
        for program in programs {
            fs::write(bin.join(program), "").unwrap();
        }
        let root = dir.path().to_path_buf();
        let desktop = Desktop::from_env(&|name| match name {
            "HOME" => Some(root.clone().into()),
            "PATH" => Some(bin.clone().into()),
            _ => None,
        })
        .unwrap()
        .with_library_dirs(vec![root.join("lib")]);
        Home { dir, desktop }
    }

    impl Home {
        fn path(&self, relative: &str) -> PathBuf {
            self.dir.path().join(relative)
        }

        fn read(&self, relative: &str) -> String {
            fs::read_to_string(self.path(relative)).unwrap()
        }

        fn python_extension(&self, api: &str) {
            let dir = self.path("lib/x86_64-linux-gnu/nautilus").join(api);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("libnautilus-python.so"), "").unwrap();
        }
    }

    const SCRIPTS: &str = ".local/share/nautilus/scripts";
    const EXTENSION_FILE: &str = ".local/share/nautilus-python/extensions/vt_scan.py";
    const ACTIONS: &str = ".config/cosmic/com.system76.CosmicFiles/v1/context_actions";

    #[test]
    fn reads_the_environment() {
        let env = |name: &str| match name {
            "HOME" => Some("/home/u".into()),
            "XDG_DATA_HOME" => Some("/data".into()),
            "PATH" => Some("/a:/b".into()),
            // XDG_CONFIG_HOME
            _ => Some("relative".into()),
        };
        let desktop = Desktop::from_env(&env).unwrap();
        assert_eq!(
            desktop,
            Desktop {
                data_home: "/data".into(),
                config_home: "/home/u/.config".into(),
                search_path: vec!["/a".into(), "/b".into()],
                library_dirs: vec!["/usr/lib".into(), "/usr/lib64".into()],
            }
        );
        assert!(matches!(
            Desktop::from_env(&|_| None),
            Err(MenuError::NoHome)
        ));
        assert!(matches!(
            Desktop::from_env(&|_| Some("relative".into())),
            Err(MenuError::NoHome)
        ));
        let without_path =
            Desktop::from_env(&|name| (name == "HOME").then(|| "/h".into())).unwrap();
        assert_eq!(without_path.search_path, Vec::<PathBuf>::new());
        assert!(Desktop::system().is_ok());
    }

    #[test]
    fn needs_a_file_manager() {
        let home = new_home(&[]);
        assert!(matches!(
            home.desktop.install(&menu()),
            Err(MenuError::NoFileManager)
        ));
    }

    #[test]
    fn needs_a_unicode_program_path() {
        use std::os::unix::ffi::OsStringExt as _;
        let home = new_home(&["nautilus"]);
        let mut menu = menu();
        menu.exe = OsString::from_vec(vec![0xff]).into();
        assert!(matches!(
            home.desktop.install(&menu),
            Err(MenuError::UnsupportedPath(_))
        ));
    }

    #[test]
    fn nautilus_scripts() {
        let home = new_home(&["nautilus"]);
        fs::create_dir_all(home.path(SCRIPTS)).unwrap();
        fs::write(home.path(SCRIPTS).join("mine"), "#!/bin/sh\n").unwrap();
        let changes = home.desktop.install(&menu()).unwrap();
        let hash = home.path(SCRIPTS).join("Mit VirusTotal prüfen (Hash)");
        let upload = home.path(SCRIPTS).join("Zu VirusTotal hochladen");
        assert_eq!(
            changes,
            [
                format!("created {}", hash.display()),
                format!("created {}", upload.display())
            ]
        );
        assert_eq!(fs::read_to_string(&hash).unwrap(), script(EXE, Verb::Hash));
        assert_eq!(
            fs::metadata(&hash).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert!(!home.path(ACTIONS).exists());

        // Installing again replaces the scripts.
        let changes = home.desktop.install(&menu()).unwrap();
        assert_eq!(changes.len(), 4);

        let changes = home.desktop.uninstall().unwrap();
        assert_eq!(changes.len(), 2);
        assert!(!hash.exists());
        assert!(!upload.exists());
        assert!(home.path(SCRIPTS).join("mine").exists());
        assert_eq!(home.desktop.uninstall().unwrap(), Vec::<String>::new());
    }

    #[test]
    fn scripts_pass_the_selection() {
        let dir = tempfile::tempdir().unwrap();
        let program = dir.path().join("it's \"vt-scan\"");
        fs::write(&program, "#!/bin/sh\nprintf '%s|' \"$@\"\n").unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
        let wrapper = dir.path().join("script");
        fs::write(&wrapper, script(program.to_str().unwrap(), Verb::Upload)).unwrap();
        let output = Command::new("sh")
            .arg(&wrapper)
            .args(["a b", "-c"])
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            "upload|--gui|--|a b|-c|"
        );
    }

    #[test]
    fn nautilus_python_extension() {
        for api in EXTENSION_APIS {
            let home = new_home(&["nautilus"]);
            home.python_extension(api);
            let changes = home.desktop.install(&menu()).unwrap();
            assert_eq!(changes.len(), 2);
            assert_eq!(home.read(EXTENSION_FILE), extension(EXE, &menu()));
            assert!(!home.path(SCRIPTS).exists());
            assert_eq!(home.desktop.uninstall().unwrap().len(), 1);
            assert!(!home.path(EXTENSION_FILE).exists());
        }
        // The library directory itself, as on Fedora.
        let home = new_home(&["nautilus"]);
        let dir = home.path("lib/nautilus/extensions-4");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("libnautilus-python.so"), "").unwrap();
        home.desktop.install(&menu()).unwrap();
        assert!(home.path(EXTENSION_FILE).exists());
    }

    #[test]
    fn python_strings() {
        assert_eq!(python_str("a\"\\ü\n"), r#""a\"\\\U000000fc\U0000000a""#);
        let has_python = Command::new("python3").arg("-c").arg("0").output().is_ok();
        assert!(has_python, "the tests need python3");
        let text = "it's \"quoted\" \\ ü € 😀\t";
        let output = Command::new("python3")
            .args([
                "-c",
                &format!("import sys; sys.stdout.write({})", python_str(text)),
            ])
            .output()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&output.stdout), text);
    }

    #[test]
    fn the_extension_is_valid_python() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("vt_scan.py");
        fs::write(&file, extension(EXE, &menu())).unwrap();
        let status = Command::new("python3")
            .args(["-m", "py_compile"])
            .arg(&file)
            .status()
            .unwrap();
        assert!(status.success());
    }

    #[test]
    fn cosmic_actions() {
        let home = new_home(&["cosmic-files"]);
        let changes = home.desktop.install(&menu()).unwrap();
        assert_eq!(
            changes,
            [format!("created {}", home.path(ACTIONS).display())]
        );
        assert_eq!(parse(&home.read(ACTIONS)).unwrap(), actions(EXE, &menu()));

        // Keeps the actions of others, replaces its own.
        let other = r#"[(name: "Edit", steps: ["code %F"]), (steps: ["vt-scan-like %F"])]"#;
        fs::write(home.path(ACTIONS), other).unwrap();
        home.desktop.install(&menu()).unwrap();
        home.desktop.install(&menu()).unwrap();
        let mut expected = parse(other).unwrap();
        expected.extend(actions(EXE, &menu()));
        assert_eq!(parse(&home.read(ACTIONS)).unwrap(), expected);

        let changes = home.desktop.uninstall().unwrap();
        assert_eq!(
            changes,
            [format!("updated {}", home.path(ACTIONS).display())]
        );
        assert_eq!(parse(&home.read(ACTIONS)).unwrap(), parse(other).unwrap());
        assert_eq!(home.desktop.uninstall().unwrap(), Vec::<String>::new());
        assert!(!home.path(&format!("{ACTIONS}.vt-scan-new")).exists());
    }

    #[test]
    fn cosmic_configuration_behind_a_link() {
        let home = new_home(&["cosmic-files"]);
        let dotfiles = home.path("dotfiles/context_actions");
        fs::create_dir_all(dotfiles.parent().unwrap()).unwrap();
        fs::write(&dotfiles, "[]").unwrap();
        fs::create_dir_all(home.path(ACTIONS).parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&dotfiles, home.path(ACTIONS)).unwrap();
        home.desktop.install(&menu()).unwrap();
        assert!(home.path(ACTIONS).is_symlink());
        assert_eq!(
            parse(&fs::read_to_string(&dotfiles).unwrap()).unwrap(),
            actions(EXE, &menu())
        );
        home.desktop.uninstall().unwrap();
        assert!(home.path(ACTIONS).is_symlink());
        assert_eq!(parse(&fs::read_to_string(&dotfiles).unwrap()).unwrap(), []);
    }

    #[test]
    fn cosmic_steps_split_into_the_arguments() {
        let actions = actions(EXE, &menu());
        let words = shlex::split(&actions[1].steps[0]).unwrap();
        assert_eq!(words, [EXE, "upload", "--gui", "%F"]);
    }

    #[test]
    fn both_file_managers() {
        let home = new_home(&["nautilus", "cosmic-files"]);
        assert_eq!(home.desktop.install(&menu()).unwrap().len(), 3);
        assert_eq!(home.desktop.uninstall().unwrap().len(), 3);
    }

    #[test]
    fn leaves_a_foreign_configuration_alone() {
        let home = new_home(&["cosmic-files"]);
        fs::create_dir_all(home.path(ACTIONS).parent().unwrap()).unwrap();
        let foreign = r#"[(name: "x", future_field: 1)]"#;
        fs::write(home.path(ACTIONS), foreign).unwrap();
        let error = home.desktop.install(&menu()).unwrap_err();
        assert!(matches!(error, MenuError::Config { .. }));
        assert!(error.to_string().contains("future_field"));
        assert_eq!(home.read(ACTIONS), foreign);
    }

    #[test]
    fn reports_file_errors() {
        // The configuration is a directory.
        let home = new_home(&["cosmic-files"]);
        fs::create_dir_all(home.path(ACTIONS)).unwrap();
        assert!(matches!(
            home.desktop.uninstall(),
            Err(MenuError::Io { .. })
        ));

        // The scripts directory is a file.
        let home = new_home(&["nautilus"]);
        fs::create_dir_all(home.path(SCRIPTS).parent().unwrap()).unwrap();
        fs::write(home.path(SCRIPTS), "").unwrap();
        assert!(matches!(
            home.desktop.install(&menu()),
            Err(MenuError::Io { .. })
        ));
        // The same for uninstalling.
        assert!(matches!(
            home.desktop.uninstall(),
            Err(MenuError::Io { .. })
        ));

        // A file of someone else has the name of a script.
        let home = new_home(&["nautilus"]);
        fs::create_dir_all(home.path(SCRIPTS)).unwrap();
        fs::write(home.path(SCRIPTS).join("Zu VirusTotal hochladen"), "mine").unwrap();
        assert!(matches!(
            home.desktop.install(&menu()),
            Err(MenuError::Io { .. })
        ));
        assert_eq!(
            home.read(&format!("{SCRIPTS}/Zu VirusTotal hochladen")),
            "mine"
        );

        // The directory of the extension cannot be created.
        let home = new_home(&["nautilus"]);
        home.python_extension("extensions-4");
        fs::create_dir_all(home.path(".local/share")).unwrap();
        fs::write(home.path(".local/share/nautilus-python"), "").unwrap();
        assert!(matches!(
            home.desktop.install(&menu()),
            Err(MenuError::Io { .. })
        ));

        // The configuration directory cannot be created.
        let home = new_home(&["cosmic-files"]);
        fs::write(home.path(".config"), "").unwrap();
        assert!(matches!(
            home.desktop.install(&menu()),
            Err(MenuError::Io { .. })
        ));
    }

    #[test]
    fn raw_strings_survive_hashes() {
        let actions = vec![Action {
            name: "a\"#b\"##c".into(),
            confirm: true,
            selection: Selection::Folders,
            steps: vec!["x".into(), String::new()],
        }];
        assert_eq!(parse(&render(&actions)).unwrap(), actions);
        assert_eq!(parse("[]").unwrap(), Vec::new());
        assert_eq!(
            parse("[(selection: files), (selection: folders), (selection: any)]")
                .unwrap()
                .iter()
                .map(|action| action.selection)
                .collect::<Vec<_>>(),
            [Selection::Files, Selection::Folders, Selection::Any]
        );
    }
}
