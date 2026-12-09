//! Context menu of the Windows Explorer: verbs for all files (`*`) and
//! folders (`Directory`) in `HKEY_CURRENT_USER\Software\Classes`, so that no
//! administrator rights are needed.
//!
//! Windows 11 shows them under "Show more options"; the new menu needs a
//! signed package.

use std::fmt::Display;

use windows_registry::CURRENT_USER;

use super::{Menu, MenuError, Menus, Verb};

/// The classes the verbs are added to.
const CLASSES: [&str; 2] = ["*", "Directory"];

/// The Explorer menu in a part of `HKEY_CURRENT_USER`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registry {
    base: String,
}

fn refused(error: impl Display) -> MenuError {
    MenuError::Registry(error.to_string())
}

impl Registry {
    /// The classes of the current user.
    #[must_use]
    pub fn system() -> Self {
        Self::under(r"Software\Classes")
    }

    /// Another key below `HKEY_CURRENT_USER`, for tests.
    #[must_use]
    pub fn under(base: &str) -> Self {
        Self {
            base: base.to_owned(),
        }
    }

    /// The key of a verb for a class.
    #[must_use]
    pub fn key(&self, class: &str, verb: Verb) -> String {
        let name = match verb {
            Verb::Hash => "VtScan.Hash",
            Verb::Upload => "VtScan.Upload",
        };
        format!(r"{}\{class}\shell\{name}", self.base)
    }
}

/// The menus of this system.
///
/// # Errors
///
/// Never fails on Windows.
pub fn system() -> Result<Box<dyn Menus>, MenuError> {
    Ok(Box::new(Registry::system()))
}

impl Registry {
    /// The keys of all verbs.
    fn keys(&self) -> Vec<(String, Verb)> {
        CLASSES
            .iter()
            .flat_map(|class| Verb::ALL.map(|verb| (self.key(class, verb), verb)))
            .collect()
    }
}

/// The command line of a verb. Explorer starts it once per selected item.
#[must_use]
pub fn command(exe: &str, verb: Verb) -> String {
    format!("\"{exe}\" {} --gui -- \"%1\"", verb.arg())
}

impl Menus for Registry {
    fn install(&self, menu: &Menu) -> Result<Vec<String>, MenuError> {
        let exe = menu
            .exe
            .to_str()
            .ok_or_else(|| MenuError::UnsupportedPath(menu.exe.clone()))?;
        self.keys()
            .into_iter()
            .map(|(path, verb)| {
                CURRENT_USER
                    .create(&path)
                    .and_then(|key| {
                        key.set_string("MUIVerb", menu.labels.of(verb))
                            .and_then(|()| key.set_string("Icon", exe))
                            // One process per item, without the limit of 15 items.
                            .and_then(|()| key.set_string("MultiSelectModel", "Player"))
                            .and_then(|()| key.create("command"))
                    })
                    .and_then(|command_key| command_key.set_string("", command(exe, verb)))
                    .map(|()| format!(r"wrote HKEY_CURRENT_USER\{path}"))
                    .map_err(refused)
            })
            .collect()
    }

    fn uninstall(&self) -> Result<Vec<String>, MenuError> {
        self.keys()
            .into_iter()
            .filter(|(path, _)| CURRENT_USER.open(path).is_ok())
            .map(|(path, _)| {
                CURRENT_USER
                    .remove_tree(&path)
                    .map(|()| format!(r"removed HKEY_CURRENT_USER\{path}"))
                    .map_err(refused)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt as _;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;
    use crate::menu::Labels;

    fn menu() -> Menu {
        Menu {
            exe: r"C:\Program Files\vt-scan\vt-scan-gui.exe".into(),
            labels: Labels {
                hash: "Mit VirusTotal prüfen (Hash)".into(),
                upload: "Zu VirusTotal hochladen".into(),
            },
        }
    }

    fn test_base() -> String {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        format!(r"Software\vt-scan-test-{nanos}")
    }

    #[test]
    fn keys_and_commands() {
        let registry = Registry::system();
        assert_eq!(
            registry.key("*", Verb::Hash),
            r"Software\Classes\*\shell\VtScan.Hash"
        );
        assert_eq!(
            registry.key("Directory", Verb::Upload),
            r"Software\Classes\Directory\shell\VtScan.Upload"
        );
        assert_eq!(
            command(r"C:\vt-scan-gui.exe", Verb::Upload),
            r#""C:\vt-scan-gui.exe" upload --gui -- "%1""#
        );
    }

    #[test]
    fn real_registry_roundtrip() {
        let base = test_base();
        let registry = Registry::under(&base);
        let changes = registry.install(&menu()).unwrap();
        assert_eq!(changes.len(), 4);
        // Installing again overwrites.
        registry.install(&menu()).unwrap();
        let key = CURRENT_USER
            .open(registry.key("Directory", Verb::Hash))
            .unwrap();
        assert_eq!(
            key.get_string("MUIVerb").unwrap(),
            "Mit VirusTotal prüfen (Hash)"
        );
        assert_eq!(key.get_string("MultiSelectModel").unwrap(), "Player");
        let command_key = key.open("command").unwrap();
        assert_eq!(
            command_key.get_string("").unwrap(),
            command(r"C:\Program Files\vt-scan\vt-scan-gui.exe", Verb::Hash)
        );
        assert_eq!(registry.uninstall().unwrap().len(), 4);
        assert!(CURRENT_USER.open(registry.key("*", Verb::Upload)).is_err());
        assert_eq!(registry.uninstall().unwrap(), Vec::<String>::new());
        CURRENT_USER.remove_tree(&base).unwrap();
    }

    #[test]
    fn refused_changes() {
        // Key names are limited to 255 characters.
        let registry = Registry::under(&format!(r"Software\{}", "x".repeat(300)));
        assert!(matches!(
            registry.install(&menu()),
            Err(MenuError::Registry(_))
        ));
    }

    #[test]
    fn needs_a_unicode_program_path() {
        let mut menu = menu();
        menu.exe = OsString::from_wide(&[0xd800]).into();
        assert!(matches!(
            Registry::under(&test_base()).install(&menu),
            Err(MenuError::UnsupportedPath(_))
        ));
    }
}
