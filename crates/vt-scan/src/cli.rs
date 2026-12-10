//! Command-line arguments.

use std::num::NonZeroUsize;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};
use vt_core::collect::CollectOptions;

use crate::i18n::Lang;

/// Check files with `VirusTotal`.
///
/// Exit codes: 0 nothing detected, 1 detections found, 2 error,
/// 3 some files could not be checked or are unknown to `VirusTotal`.
#[derive(Debug, Parser)]
#[command(
    name = "vt-scan",
    bin_name = "vt-scan",
    version,
    about = "Check files with VirusTotal.",
    long_about = "Check files with VirusTotal.\n\nExit codes: 0 nothing detected, \
                  1 detections found, 2 error, 3 some files could not be checked or are \
                  unknown to VirusTotal."
)]
pub struct Cli {
    /// What to do.
    #[command(subcommand)]
    pub command: Command,
}

/// The commands.
#[derive(Debug, PartialEq, Eq, Subcommand)]
pub enum Command {
    /// Look up files by SHA-256. Nothing is uploaded.
    Hash(ScanArgs),
    /// Upload files after confirmation.
    #[command(
        about = "Upload files after confirmation. Files VirusTotal already knows \
                       are only looked up, unless --always-upload is given."
    )]
    Upload {
        /// Files and directories, and how to expand them.
        #[command(flatten)]
        scan: ScanArgs,
        /// Confirm the upload on the command line instead of interactively.
        #[arg(long)]
        yes: bool,
        /// Upload files even if there is a report already.
        #[arg(long, help = "Upload files even if VirusTotal already has a report")]
        always_upload: bool,
    },
    /// Add the two commands to the context menu of the file manager
    /// (Explorer, Nautilus, COSMIC Files).
    Install {
        /// Language of the entries; the language of the system by default.
        #[arg(long, value_enum)]
        lang: Option<Lang>,
        /// Do nothing if the entries were installed or uninstalled before;
        /// for the automatic setup at login.
        #[arg(long)]
        once: bool,
    },
    /// Remove the entries from the context menu.
    Uninstall,
    /// Manage the API key in the credential store of the operating system.
    Key {
        /// What to do with the key.
        #[command(subcommand)]
        action: KeyAction,
    },
}

/// What to do with the API key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Subcommand)]
pub enum KeyAction {
    /// Store a key, read from the terminal without echo or from stdin.
    Set,
    /// Remove the stored key.
    Delete,
    /// Tell whether a key is stored.
    Status,
}

/// Paths and how to expand directories.
#[derive(Debug, PartialEq, Eq, Args)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent command-line flags"
)]
pub struct ScanArgs {
    /// Files and directories to check.
    #[arg(required = true)]
    pub paths: Vec<PathBuf>,
    /// Do not descend into subdirectories.
    #[arg(long)]
    pub no_recursive: bool,
    /// Include hidden files and directories.
    #[arg(long)]
    pub hidden: bool,
    /// Follow symbolic links inside directories.
    #[arg(long)]
    pub follow_symlinks: bool,
    /// Stop after this many files.
    #[arg(long, default_value_t = 10_000)]
    pub max_files: usize,
    /// Skip files larger than this many bytes.
    #[arg(long)]
    pub max_size: Option<u64>,
    /// Requests per minute the API key allows (4 for the public API).
    #[arg(long, default_value = "4")]
    pub rate: NonZeroUsize,
    /// Show a window instead of writing to the terminal.
    #[arg(long)]
    pub gui: bool,
    /// Language of the window; the language of the system by default.
    #[arg(long, value_enum)]
    pub lang: Option<Lang>,
}

impl Command {
    /// The scan arguments of `hash` and `upload`.
    #[must_use]
    pub const fn scan_args(&self) -> Option<&ScanArgs> {
        match self {
            Self::Hash(scan) | Self::Upload { scan, .. } => Some(scan),
            Self::Key { .. } | Self::Install { .. } | Self::Uninstall => None,
        }
    }
}

impl ScanArgs {
    /// The collection options these arguments describe.
    #[must_use]
    pub const fn collect_options(&self) -> CollectOptions {
        CollectOptions {
            recursive: !self.no_recursive,
            include_hidden: self.hidden,
            follow_symlinks: self.follow_symlinks,
            max_files: self.max_files,
            max_file_size: self.max_size,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("vt-scan").chain(args.iter().copied()))
    }

    #[test]
    fn definition_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn hash_defaults() {
        let command = parse(&["hash", "a", "b"]).unwrap().command;
        assert!(matches!(command, Command::Hash(_)));
        let scan = command.scan_args().unwrap();
        assert_eq!(scan.paths, [PathBuf::from("a"), PathBuf::from("b")]);
        assert_eq!(scan.rate.get(), 4);
        assert_eq!(scan.collect_options(), CollectOptions::default());
        assert!(!scan.gui);
        assert_eq!(scan.lang, None);
    }

    #[test]
    fn window_options() {
        let cli = parse(&["upload", "--gui", "--lang", "de", "f"]).unwrap();
        let scan = cli.command.scan_args().unwrap();
        assert!(scan.gui);
        assert_eq!(scan.lang, Some(Lang::De));
        assert!(parse(&["hash", "--lang", "fr", "f"]).is_err());
    }

    #[test]
    fn hash_options() {
        let cli = parse(&[
            "hash",
            "--no-recursive",
            "--hidden",
            "--follow-symlinks",
            "--max-files",
            "5",
            "--max-size",
            "100",
            "--rate",
            "500",
            "x",
        ])
        .unwrap();
        let scan = cli.command.scan_args().unwrap();
        assert_eq!(
            scan.collect_options(),
            CollectOptions {
                recursive: false,
                include_hidden: true,
                follow_symlinks: true,
                max_files: 5,
                max_file_size: Some(100),
            }
        );
        assert_eq!(scan.rate.get(), 500);
    }

    #[test]
    fn upload_flags() {
        let cli = parse(&["upload", "--yes", "--always-upload", "f"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Upload {
                yes: true,
                always_upload: true,
                ..
            }
        ));
        let cli = parse(&["upload", "f"]).unwrap();
        assert_eq!(cli.command.scan_args().unwrap().paths, [PathBuf::from("f")]);
        assert!(matches!(
            cli.command,
            Command::Upload {
                yes: false,
                always_upload: false,
                ..
            }
        ));
    }

    #[test]
    fn key_actions() {
        for (word, action) in [
            ("set", KeyAction::Set),
            ("delete", KeyAction::Delete),
            ("status", KeyAction::Status),
        ] {
            let command = parse(&["key", word]).unwrap().command;
            assert_eq!(command.scan_args(), None);
            assert_eq!(command, Command::Key { action });
        }
    }

    #[test]
    fn menu_commands() {
        let command = parse(&["install", "--lang", "de"]).unwrap().command;
        assert_eq!(command.scan_args(), None);
        assert_eq!(
            command,
            Command::Install {
                lang: Some(Lang::De),
                once: false
            }
        );
        let command = parse(&["install", "--once"]).unwrap().command;
        assert_eq!(
            command,
            Command::Install {
                lang: None,
                once: true
            }
        );
        let command = parse(&["uninstall"]).unwrap().command;
        assert_eq!(command.scan_args(), None);
        assert_eq!(command, Command::Uninstall);
    }

    #[test]
    fn rejects_bad_input() {
        assert!(parse(&["hash"]).is_err());
        assert!(parse(&["hash", "--rate", "0", "x"]).is_err());
        assert!(parse(&["scan", "x"]).is_err());
        assert!(parse(&[]).is_err());
    }
}
