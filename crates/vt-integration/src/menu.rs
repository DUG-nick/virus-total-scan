//! Entries in the context menu of the file manager.
//!
//! - Linux: Nautilus (GNOME, Ubuntu, Pop!_OS 22.04) through scripts or a
//!   nautilus-python extension, and COSMIC Files (Pop!_OS 24.04) through its
//!   context actions.
//! - Windows: Explorer through verbs in `HKEY_CURRENT_USER\Software\Classes`.

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};

#[cfg(all(unix, not(target_os = "macos")))]
pub mod desktop;
#[cfg(windows)]
pub mod registry;
#[cfg(not(any(windows, all(unix, not(target_os = "macos")))))]
mod unsupported;

#[cfg(all(unix, not(target_os = "macos")))]
pub use desktop::system;
#[cfg(windows)]
pub use registry::system;
#[cfg(not(any(windows, all(unix, not(target_os = "macos")))))]
pub use unsupported::system;

/// The two commands in the menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verb {
    /// Look up by hash.
    Hash,
    /// Upload.
    Upload,
}

impl Verb {
    /// Both verbs, in menu order.
    pub const ALL: [Self; 2] = [Self::Hash, Self::Upload];

    /// The subcommand of `vt-scan`.
    #[must_use]
    pub const fn arg(self) -> &'static str {
        match self {
            Self::Hash => "hash",
            Self::Upload => "upload",
        }
    }
}

/// The texts of the entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Labels {
    /// Text of the hash lookup.
    pub hash: String,
    /// Text of the upload.
    pub upload: String,
}

impl Labels {
    /// The text of a verb.
    #[must_use]
    pub fn of(&self, verb: Verb) -> &str {
        match verb {
            Verb::Hash => &self.hash,
            Verb::Upload => &self.upload,
        }
    }
}

/// What to put into the menu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Menu {
    /// The program the entries start.
    pub exe: PathBuf,
    /// The texts of the entries.
    pub labels: Labels,
}

impl Menu {
    /// The program path as text for a menu entry.
    ///
    /// # Errors
    ///
    /// Returns [`MenuError::UnsupportedPath`] if the path is not valid
    /// Unicode or contains `%`, which file managers would read as the start
    /// of a placeholder such as `%F` or `%1`.
    pub fn exe_text(&self) -> Result<&str, MenuError> {
        self.exe
            .to_str()
            .filter(|exe| !exe.contains('%'))
            .ok_or_else(|| MenuError::UnsupportedPath(self.exe.clone()))
    }
}

/// Error while changing the menu.
#[derive(Debug, thiserror::Error)]
pub enum MenuError {
    /// No supported file manager was found.
    #[error("no supported file manager found (Nautilus or COSMIC Files)")]
    NoFileManager,
    /// The home directory is unknown.
    #[error("the home directory is unknown (HOME is not set)")]
    NoHome,
    /// The program path cannot be written into the menu.
    #[error(
        "the program path cannot be used in a menu (not valid Unicode, or contains %): {}",
        .0.display()
    )]
    UnsupportedPath(PathBuf),
    /// Reading or writing a file failed.
    #[error("{}: {source}", path.display())]
    Io {
        /// The file.
        path: PathBuf,
        /// The cause.
        source: io::Error,
    },
    /// A configuration file of the file manager cannot be read; it is left
    /// as it is.
    #[error("{}: not a valid configuration, left unchanged: {message}", path.display())]
    Config {
        /// The file.
        path: PathBuf,
        /// What is wrong.
        message: String,
    },
    /// The Windows registry refused a change.
    #[error("registry: {0}")]
    Registry(String),
    /// The operating system is not supported yet.
    #[error("context menus are not supported on this operating system yet")]
    Unsupported,
}

impl MenuError {
    /// An I/O error at a path.
    pub fn io(path: &Path) -> impl FnOnce(io::Error) -> Self {
        move |source| Self::Io {
            path: path.to_path_buf(),
            source,
        }
    }
}

/// Changes the context menu.
pub trait Menus: Send + Sync {
    /// Adds the entries, replacing earlier ones of `vt-scan`.
    ///
    /// Returns what was changed, one line per change.
    ///
    /// # Errors
    ///
    /// Returns a [`MenuError`] if a change failed.
    fn install(&self, menu: &Menu) -> Result<Vec<String>, MenuError>;

    /// Removes the entries of `vt-scan`.
    ///
    /// Returns what was changed, one line per change.
    ///
    /// # Errors
    ///
    /// Returns a [`MenuError`] if a change failed.
    fn uninstall(&self) -> Result<Vec<String>, MenuError>;
}

/// An absolute path from an environment variable.
pub(crate) fn absolute(value: Option<OsString>) -> Option<PathBuf> {
    value.map(PathBuf::from).filter(|path| path.is_absolute())
}

/// The file that records that the user has decided about the menu, by
/// installing or uninstalling it; `vt-scan install --once` then does nothing.
/// It is in `XDG_STATE_HOME`, `~/.local/state` or `%LOCALAPPDATA%`.
#[must_use]
pub fn marker(var: &dyn Fn(&str) -> Option<OsString>) -> Option<PathBuf> {
    absolute(var("XDG_STATE_HOME"))
        .or_else(|| absolute(var("HOME")).map(|home| home.join(".local/state")))
        .or_else(|| absolute(var("LOCALAPPDATA")))
        .map(|base| base.join("vt-scan").join("menu-decided"))
}

/// [`marker`] of this process.
#[must_use]
pub fn system_marker() -> Option<PathBuf> {
    marker(&|name| std::env::var_os(name))
}

/// Name of the program without console window, next to `vt-scan`.
pub const GUI_PROGRAM: &str = "vt-scan-gui";

/// The program the menu starts: `vt-scan-gui` next to `exe` if it exists, so
/// that Windows opens no console window, otherwise `exe` itself.
#[must_use]
pub fn program(exe: &Path) -> PathBuf {
    let gui = exe.with_file_name(format!("{GUI_PROGRAM}{}", std::env::consts::EXE_SUFFIX));
    if gui.is_file() {
        gui
    } else {
        exe.to_path_buf()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verbs_and_labels() {
        let labels = Labels {
            hash: "H".into(),
            upload: "U".into(),
        };
        let texts: Vec<_> = Verb::ALL
            .iter()
            .map(|&verb| (verb.arg(), labels.of(verb)))
            .collect();
        assert_eq!(texts, [("hash", "H"), ("upload", "U")]);
    }

    #[test]
    fn errors_name_the_path() {
        let error = MenuError::io(Path::new("/x/y"))(io::Error::other("boom"));
        assert_eq!(
            error.to_string(),
            format!("{}: boom", Path::new("/x/y").display())
        );
        let error = MenuError::Config {
            path: "c".into(),
            message: "bad".into(),
        };
        assert_eq!(
            error.to_string(),
            "c: not a valid configuration, left unchanged: bad"
        );
        assert_eq!(
            MenuError::UnsupportedPath("p".into()).to_string(),
            "the program path cannot be used in a menu (not valid Unicode, or contains %): p"
        );
        assert_eq!(MenuError::Registry("r".into()).to_string(), "registry: r");
        assert!(MenuError::Unsupported.to_string().contains("not supported"));
        assert!(MenuError::NoHome.to_string().contains("HOME"));
        assert!(MenuError::NoFileManager.to_string().contains("Nautilus"));
    }

    #[test]
    fn program_paths_for_menus() {
        let menu = |exe: &str| Menu {
            exe: exe.into(),
            labels: Labels {
                hash: "h".into(),
                upload: "u".into(),
            },
        };
        assert_eq!(
            menu("/opt/vt scan/vt-scan").exe_text().unwrap(),
            "/opt/vt scan/vt-scan"
        );
        for bad in ["/opt/100%/vt-scan", "/opt/%F/vt-scan"] {
            assert_eq!(
                menu(bad).exe_text().unwrap_err().to_string(),
                MenuError::UnsupportedPath(bad.into()).to_string()
            );
        }
    }

    #[test]
    fn prefers_the_program_without_console() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir
            .path()
            .join(format!("vt-scan{}", std::env::consts::EXE_SUFFIX));
        assert_eq!(program(&exe), exe);
        let gui = dir
            .path()
            .join(format!("{GUI_PROGRAM}{}", std::env::consts::EXE_SUFFIX));
        std::fs::write(&gui, b"").unwrap();
        assert_eq!(program(&exe), gui);
    }

    #[test]
    fn markers() {
        // Absolute on every system.
        let root = std::env::temp_dir();
        let only = |wanted: &'static str| {
            let root = root.clone();
            move |name: &str| (name == wanted).then(|| root.clone().into_os_string())
        };
        let expected = |base: PathBuf| Some(base.join("vt-scan").join("menu-decided"));
        assert_eq!(marker(&only("XDG_STATE_HOME")), expected(root.clone()));
        assert_eq!(marker(&only("HOME")), expected(root.join(".local/state")));
        assert_eq!(marker(&only("LOCALAPPDATA")), expected(root.clone()));
        assert_eq!(marker(&|_| Some("relative".into())), None);
        assert_eq!(system_marker().is_some(), system_marker().is_some());
    }

    #[test]
    fn the_system_has_menus() {
        assert!(system().is_ok());
    }
}
