//! Turning the selection of the file manager into a list of files.

use std::collections::{BTreeMap, HashSet};
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// What a directory entry is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    /// A regular file.
    File,
    /// A directory.
    Directory,
    /// A symbolic link (only reported when links are not followed).
    Symlink,
    /// Anything else: sockets, pipes, devices.
    Other,
}

impl EntryKind {
    /// Classifies a file type from its predicates.
    #[must_use]
    pub const fn classify(is_file: bool, is_dir: bool, is_symlink: bool) -> Self {
        if is_file {
            Self::File
        } else if is_dir {
            Self::Directory
        } else if is_symlink {
            Self::Symlink
        } else {
            Self::Other
        }
    }
}

/// Metadata the collector needs about one entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryInfo {
    /// Kind of the entry.
    pub kind: EntryKind,
    /// Size in bytes.
    pub len: u64,
    /// Whether the entry is hidden.
    pub hidden: bool,
}

/// File system access, replaceable in tests.
pub trait FileSystem {
    /// Metadata of `path`, following symbolic links.
    ///
    /// # Errors
    ///
    /// Returns the error of the operating system.
    fn metadata(&self, path: &Path) -> io::Result<EntryInfo>;

    /// Metadata of `path` itself, without following symbolic links.
    ///
    /// # Errors
    ///
    /// Returns the error of the operating system.
    fn symlink_metadata(&self, path: &Path) -> io::Result<EntryInfo>;

    /// Entries of the directory `path`, in any order.
    ///
    /// # Errors
    ///
    /// Returns the error of the operating system.
    fn read_dir(&self, path: &Path) -> io::Result<Vec<PathBuf>>;

    /// Canonical form of `path`, used to detect symbolic link loops.
    ///
    /// # Errors
    ///
    /// Returns the error of the operating system.
    fn canonicalize(&self, path: &Path) -> io::Result<PathBuf>;
}

/// The real file system.
#[derive(Debug, Clone, Copy, Default)]
pub struct StdFileSystem;

impl StdFileSystem {
    fn info(path: &Path, metadata: &fs::Metadata) -> EntryInfo {
        let file_type = metadata.file_type();
        EntryInfo {
            kind: EntryKind::classify(
                file_type.is_file(),
                file_type.is_dir(),
                file_type.is_symlink(),
            ),
            len: metadata.len(),
            hidden: is_hidden(path.file_name(), attributes(metadata)),
        }
    }
}

impl FileSystem for StdFileSystem {
    fn metadata(&self, path: &Path) -> io::Result<EntryInfo> {
        fs::metadata(path).map(|metadata| Self::info(path, &metadata))
    }

    fn symlink_metadata(&self, path: &Path) -> io::Result<EntryInfo> {
        fs::symlink_metadata(path).map(|metadata| Self::info(path, &metadata))
    }

    fn read_dir(&self, path: &Path) -> io::Result<Vec<PathBuf>> {
        fs::read_dir(path)?
            .map(|entry| entry.map(|entry| entry.path()))
            .collect()
    }

    fn canonicalize(&self, path: &Path) -> io::Result<PathBuf> {
        fs::canonicalize(path)
    }
}

/// `FILE_ATTRIBUTE_HIDDEN` of the Windows API.
const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;

/// Windows file attributes of `metadata`.
#[cfg(windows)]
fn attributes(metadata: &fs::Metadata) -> u32 {
    std::os::windows::fs::MetadataExt::file_attributes(metadata)
}

/// Windows file attributes; always empty on other systems.
#[cfg(not(windows))]
const fn attributes(_: &fs::Metadata) -> u32 {
    0
}

/// An entry is hidden if its name starts with a dot or, on Windows, it has
/// the hidden attribute.
fn is_hidden(name: Option<&OsStr>, attributes: u32) -> bool {
    let dot_file = name.is_some_and(|name| name.as_encoded_bytes().starts_with(b"."));
    dot_file || attributes & FILE_ATTRIBUTE_HIDDEN != 0
}

/// How a selection is expanded. Matches the first step of the folder wizard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CollectOptions {
    /// Descend into subdirectories of selected directories.
    pub recursive: bool,
    /// Include hidden files and directories found inside selected directories.
    /// Hidden entries the user selected directly are always included.
    pub include_hidden: bool,
    /// Follow symbolic links found inside selected directories. Selected
    /// links are always followed.
    pub follow_symlinks: bool,
    /// Stop after this many files.
    pub max_files: usize,
    /// Skip files larger than this many bytes.
    pub max_file_size: Option<u64>,
}

impl Default for CollectOptions {
    fn default() -> Self {
        Self {
            recursive: true,
            include_hidden: false,
            follow_symlinks: false,
            max_files: 10_000,
            max_file_size: None,
        }
    }
}

/// A file to be checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    /// Path as found.
    pub path: PathBuf,
    /// Size in bytes.
    pub size: u64,
}

/// Why a path was not included. Entries excluded by an option the user
/// chose (hidden, subdirectories, links) are left out silently.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SkipReason {
    /// Larger than [`CollectOptions::max_file_size`].
    TooLarge(u64),
    /// Neither a file nor a directory.
    NotAFile,
    /// Could not be read; contains the error message.
    Unreadable(String),
}

/// A path that was not included, with the reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    /// The path.
    pub path: PathBuf,
    /// The reason.
    pub reason: SkipReason,
}

/// Result of [`collect`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Collection {
    /// Files to check, sorted by path, without duplicates.
    pub files: Vec<FileEntry>,
    /// Paths that were left out, in the order they were found.
    pub skipped: Vec<Skipped>,
    /// Whether [`CollectOptions::max_files`] stopped the collection early.
    pub truncated: bool,
}

impl Collection {
    /// Total size of all files in bytes.
    #[must_use]
    pub fn total_size(&self) -> u64 {
        self.files
            .iter()
            .map(|file| file.size)
            .fold(0, u64::saturating_add)
    }
}

/// Expands `selection` (files and directories) into a list of files.
///
/// Directory entries are visited in sorted order, so the result does not
/// depend on the order the file system returns them in.
pub fn collect(fs: &dyn FileSystem, selection: &[PathBuf], options: &CollectOptions) -> Collection {
    let mut files = BTreeMap::new();
    let mut skipped = Vec::new();
    let mut visited = HashSet::new();
    // Depth-first; `true` marks entries the user selected.
    let mut stack: Vec<(PathBuf, bool)> = selection
        .iter()
        .rev()
        .map(|path| (path.clone(), true))
        .collect();

    while let Some((path, selected)) = stack.pop() {
        let info = if selected || options.follow_symlinks {
            fs.metadata(&path)
        } else {
            fs.symlink_metadata(&path)
        };
        let info = match info {
            Ok(info) => info,
            Err(error) => {
                skipped.push(Skipped {
                    path,
                    reason: SkipReason::Unreadable(error.to_string()),
                });
                continue;
            }
        };
        if !selected && info.hidden && !options.include_hidden {
            continue;
        }
        match info.kind {
            EntryKind::File => {
                if options.max_file_size.is_some_and(|max| info.len > max) {
                    skipped.push(Skipped {
                        path,
                        reason: SkipReason::TooLarge(info.len),
                    });
                } else if files.len() < options.max_files || files.contains_key(&path) {
                    files.insert(path, info.len);
                } else {
                    return finish(files, skipped, true);
                }
            }
            EntryKind::Directory => {
                if !selected && !options.recursive {
                    continue;
                }
                let children = fs.canonicalize(&path).and_then(|canonical| {
                    // An already visited directory is reached again through a link.
                    if visited.insert(canonical) {
                        fs.read_dir(&path)
                    } else {
                        Ok(Vec::new())
                    }
                });
                match children {
                    Ok(mut children) => {
                        children.sort_unstable_by(|a, b| b.cmp(a));
                        stack.extend(children.into_iter().map(|child| (child, false)));
                    }
                    Err(error) => {
                        skipped.push(Skipped {
                            path,
                            reason: SkipReason::Unreadable(error.to_string()),
                        });
                    }
                }
            }
            EntryKind::Symlink => {}
            EntryKind::Other => skipped.push(Skipped {
                path,
                reason: SkipReason::NotAFile,
            }),
        }
    }
    finish(files, skipped, false)
}

fn finish(files: BTreeMap<PathBuf, u64>, skipped: Vec<Skipped>, truncated: bool) -> Collection {
    Collection {
        files: files
            .into_iter()
            .map(|(path, size)| FileEntry { path, size })
            .collect(),
        skipped,
        truncated,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    /// In-memory file system. Paths are plain strings; links are resolved
    /// by `metadata` and `canonicalize`.
    #[derive(Default)]
    struct MemFs {
        entries: HashMap<PathBuf, Node>,
    }

    #[derive(Clone)]
    enum Node {
        File(u64),
        Dir,
        Link(PathBuf),
        Other,
        Broken,
    }

    impl MemFs {
        fn with(mut self, path: &str, node: Node) -> Self {
            self.entries.insert(PathBuf::from(path), node);
            self
        }

        fn node(&self, path: &Path) -> io::Result<&Node> {
            self.entries
                .get(path)
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
        }

        fn resolve(&self, path: &Path) -> io::Result<(PathBuf, &Node)> {
            let node = self.node(path)?;
            match node {
                Node::Link(target) => self.resolve(target),
                _ => Ok((path.to_owned(), node)),
            }
        }

        fn info(path: &Path, node: &Node) -> io::Result<EntryInfo> {
            let (kind, len) = match node {
                Node::File(len) => (EntryKind::File, *len),
                Node::Dir => (EntryKind::Directory, 0),
                Node::Link(_) => (EntryKind::Symlink, 0),
                Node::Other => (EntryKind::Other, 0),
                Node::Broken => return Err(io::Error::other("broken")),
            };
            Ok(EntryInfo {
                kind,
                len,
                hidden: is_hidden(path.file_name(), 0),
            })
        }
    }

    impl FileSystem for MemFs {
        fn metadata(&self, path: &Path) -> io::Result<EntryInfo> {
            self.resolve(path)
                .and_then(|(_, node)| Self::info(path, node))
        }

        fn symlink_metadata(&self, path: &Path) -> io::Result<EntryInfo> {
            self.node(path).and_then(|node| Self::info(path, node))
        }

        fn read_dir(&self, path: &Path) -> io::Result<Vec<PathBuf>> {
            if path.ends_with("locked") {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            // Unsorted on purpose: iteration order of a hash map.
            self.resolve(path).map(|(target, _)| {
                self.entries
                    .keys()
                    .filter(|p| p.parent() == Some(target.as_path()))
                    .map(|p| path.join(p.file_name().unwrap()))
                    .collect()
            })
        }

        fn canonicalize(&self, path: &Path) -> io::Result<PathBuf> {
            if path.ends_with("uncanonical") {
                return Err(io::Error::other("no canonical form"));
            }
            self.resolve(path).map(|(target, _)| target)
        }
    }

    fn tree() -> MemFs {
        MemFs::default()
            .with("/d", Node::Dir)
            .with("/d/b.txt", Node::File(2))
            .with("/d/a.txt", Node::File(1))
            .with("/d/.hidden", Node::File(3))
            .with("/d/.git", Node::Dir)
            .with("/d/.git/config", Node::File(4))
            .with("/d/sub", Node::Dir)
            .with("/d/sub/c.txt", Node::File(5))
            .with("/d/link", Node::Link("/other/e.txt".into()))
            .with("/d/fifo", Node::Other)
            .with("/other", Node::Dir)
            .with("/other/e.txt", Node::File(6))
    }

    /// Paths with `/` as separator, also on Windows, where `join` uses `\\`.
    fn paths(collection: &Collection) -> Vec<String> {
        collection
            .files
            .iter()
            .map(|f| f.path.to_str().unwrap().replace('\\', "/"))
            .collect()
    }

    fn p(path: &str) -> PathBuf {
        PathBuf::from(path)
    }

    #[test]
    fn defaults() {
        let options = CollectOptions::default();
        assert!(options.recursive);
        assert!(!options.include_hidden);
        assert!(!options.follow_symlinks);
        assert_eq!(options.max_files, 10_000);
        assert_eq!(options.max_file_size, None);
    }

    #[test]
    fn classify_all_kinds() {
        assert_eq!(EntryKind::classify(true, false, false), EntryKind::File);
        assert_eq!(
            EntryKind::classify(false, true, false),
            EntryKind::Directory
        );
        assert_eq!(EntryKind::classify(false, false, true), EntryKind::Symlink);
        assert_eq!(EntryKind::classify(false, false, false), EntryKind::Other);
    }

    #[test]
    fn hidden_detection() {
        assert!(is_hidden(Some(OsStr::new(".git")), 0));
        assert!(!is_hidden(Some(OsStr::new("a.txt")), 0));
        assert!(!is_hidden(Some(OsStr::new("a.")), 0));
        assert!(is_hidden(Some(OsStr::new("a.txt")), FILE_ATTRIBUTE_HIDDEN));
        assert!(!is_hidden(Some(OsStr::new("a.txt")), 0x1 | 0x4 | 0x20));
        assert!(!is_hidden(None, 0));
    }

    #[test]
    fn default_walk() {
        let result = collect(&tree(), &[p("/d")], &CollectOptions::default());
        assert_eq!(paths(&result), ["/d/a.txt", "/d/b.txt", "/d/sub/c.txt"]);
        assert_eq!(
            result.skipped,
            [Skipped {
                path: p("/d/fifo"),
                reason: SkipReason::NotAFile
            }]
        );
        assert!(!result.truncated);
        assert_eq!(result.total_size(), 8);
    }

    #[test]
    fn hidden_and_links_on_request() {
        let options = CollectOptions {
            include_hidden: true,
            follow_symlinks: true,
            ..CollectOptions::default()
        };
        let result = collect(&tree(), &[p("/d")], &options);
        assert_eq!(
            paths(&result),
            [
                "/d/.git/config",
                "/d/.hidden",
                "/d/a.txt",
                "/d/b.txt",
                "/d/link",
                "/d/sub/c.txt"
            ]
        );
    }

    #[test]
    fn not_recursive() {
        let options = CollectOptions {
            recursive: false,
            ..CollectOptions::default()
        };
        let result = collect(&tree(), &[p("/d")], &options);
        assert_eq!(paths(&result), ["/d/a.txt", "/d/b.txt"]);
    }

    #[test]
    fn selected_entries_bypass_filters() {
        let options = CollectOptions {
            recursive: false,
            ..CollectOptions::default()
        };
        let result = collect(
            &tree(),
            &[p("/d/.hidden"), p("/d/link"), p("/d/.git")],
            &options,
        );
        assert_eq!(paths(&result), ["/d/.git/config", "/d/.hidden", "/d/link"]);
    }

    #[test]
    fn duplicates_are_removed() {
        let result = collect(
            &tree(),
            &[p("/d/a.txt"), p("/d"), p("/d/a.txt")],
            &CollectOptions::default(),
        );
        assert_eq!(paths(&result), ["/d/a.txt", "/d/b.txt", "/d/sub/c.txt"]);
    }

    #[test]
    fn size_limit() {
        let options = CollectOptions {
            max_file_size: Some(1),
            ..CollectOptions::default()
        };
        let result = collect(&tree(), &[p("/d")], &options);
        assert_eq!(paths(&result), ["/d/a.txt"]);
        assert_eq!(
            result.skipped,
            [
                Skipped {
                    path: p("/d/b.txt"),
                    reason: SkipReason::TooLarge(2)
                },
                Skipped {
                    path: p("/d/fifo"),
                    reason: SkipReason::NotAFile
                },
                Skipped {
                    path: p("/d/sub/c.txt"),
                    reason: SkipReason::TooLarge(5)
                },
            ]
        );
    }

    #[test]
    fn file_limit() {
        let options = CollectOptions {
            max_files: 2,
            ..CollectOptions::default()
        };
        // Files already collected are accepted even when the limit is reached.
        let selection = [p("/d/a.txt"), p("/d/b.txt"), p("/d/a.txt"), p("/d")];
        let result = collect(&tree(), &selection, &options);
        assert_eq!(paths(&result), ["/d/a.txt", "/d/b.txt"]);
        assert!(result.truncated);

        let options = CollectOptions {
            max_files: 3,
            ..CollectOptions::default()
        };
        let result = collect(&tree(), &[p("/d")], &options);
        assert_eq!(result.files.len(), 3);
        assert!(!result.truncated);
    }

    #[test]
    fn link_loops_terminate() {
        let fs = MemFs::default()
            .with("/l", Node::Dir)
            .with("/l/f", Node::File(1))
            .with("/l/self", Node::Link("/l".into()));
        let options = CollectOptions {
            follow_symlinks: true,
            ..CollectOptions::default()
        };
        let result = collect(&fs, &[p("/l")], &options);
        assert_eq!(paths(&result), ["/l/f"]);
    }

    #[test]
    fn errors_are_reported() {
        let fs = MemFs::default()
            .with("/e", Node::Dir)
            .with("/e/broken", Node::Broken)
            .with("/e/locked", Node::Dir)
            .with("/e/uncanonical", Node::Dir);
        let result = collect(&fs, &[p("/e"), p("/missing")], &CollectOptions::default());
        assert_eq!(result.files, []);
        let unreadable = |path: &str, error: io::Error| Skipped {
            path: p(path),
            reason: SkipReason::Unreadable(error.to_string()),
        };
        assert_eq!(
            result.skipped,
            [
                unreadable("/e/broken", io::Error::other("broken")),
                unreadable("/e/locked", io::ErrorKind::PermissionDenied.into()),
                unreadable("/e/uncanonical", io::Error::other("no canonical form")),
                unreadable("/missing", io::ErrorKind::NotFound.into()),
            ]
        );
    }

    #[test]
    fn total_size_saturates() {
        let collection = Collection {
            files: vec![
                FileEntry {
                    path: p("a"),
                    size: u64::MAX,
                },
                FileEntry {
                    path: p("b"),
                    size: 1,
                },
            ],
            ..Collection::default()
        };
        assert_eq!(collection.total_size(), u64::MAX);
    }

    #[test]
    fn real_file_system() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::write(root.join("a.txt"), b"abc").unwrap();
        fs::write(root.join(".hidden"), b"x").unwrap();
        fs::create_dir(root.join("sub")).unwrap();
        fs::write(root.join("sub").join("b.txt"), b"hello").unwrap();

        let fs = StdFileSystem;
        let info = fs.metadata(&root.join("a.txt")).unwrap();
        assert_eq!(
            info,
            EntryInfo {
                kind: EntryKind::File,
                len: 3,
                hidden: false
            }
        );
        assert!(fs.symlink_metadata(&root.join(".hidden")).unwrap().hidden);
        assert_eq!(fs.metadata(root).unwrap().kind, EntryKind::Directory);
        assert!(fs.read_dir(&root.join("missing")).is_err());

        let result = collect(&fs, &[root.to_owned()], &CollectOptions::default());
        assert_eq!(
            result.files,
            [
                FileEntry {
                    path: root.join("a.txt"),
                    size: 3
                },
                FileEntry {
                    path: root.join("sub").join("b.txt"),
                    size: 5
                },
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn real_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::write(root.join("a.txt"), b"abc").unwrap();
        std::os::unix::fs::symlink(root.join("a.txt"), root.join("link")).unwrap();
        std::os::unix::fs::symlink(root, root.join("loop")).unwrap();

        let fs = StdFileSystem;
        assert_eq!(
            fs.symlink_metadata(&root.join("link")).unwrap().kind,
            EntryKind::Symlink
        );
        assert_eq!(
            fs.canonicalize(&root.join("link")).unwrap(),
            fs.canonicalize(&root.join("a.txt")).unwrap()
        );

        let options = CollectOptions {
            follow_symlinks: true,
            ..CollectOptions::default()
        };
        let result = collect(&fs, &[root.to_owned()], &options);
        assert_eq!(paths(&result).len(), 2);
    }

    #[cfg(windows)]
    #[test]
    fn real_hidden_attribute() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("secret.txt");
        fs::write(&file, b"x").unwrap();
        assert!(!StdFileSystem.metadata(&file).unwrap().hidden);
        let status = std::process::Command::new("attrib")
            .arg("+h")
            .arg(&file)
            .status()
            .unwrap();
        assert!(status.success());
        assert!(StdFileSystem.metadata(&file).unwrap().hidden);
    }
}
