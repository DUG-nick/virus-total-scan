//! Hand-over of paths to an instance that is already running.
//!
//! Windows Explorer starts the program once per selected item. The first
//! process listens on a local socket (a named pipe on Windows) for a moment
//! and collects the paths of the others, which then exit; so a selection
//! opens one window.
//!
//! A frame is `VTS1`, the length of the body as u32 (little endian), and the
//! body: the number of paths as u32, then per path its length in bytes as
//! u32 and the bytes. On Windows the bytes are the UTF-16 code units of the
//! path in little endian, elsewhere the bytes of the path.

use std::ffi::OsString;
use std::io::{self, Read as _, Write as _};
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use interprocess::local_socket::prelude::*;
use interprocess::local_socket::{ListenerNonblockingMode, ListenerOptions, Name};

/// Start of every frame.
pub const MAGIC: [u8; 4] = *b"VTS1";

/// Largest body accepted.
pub const MAX_BODY: usize = 16 * 1024 * 1024;

/// Answer of the first instance after it took the paths.
const ACK: [u8; 1] = *b"K";

/// How often an instance tries to find or become the first one.
const ATTEMPTS: usize = 3;

/// Pause between checks for new connections.
const POLL: Duration = Duration::from_millis(10);

/// Result of joining.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Joined {
    /// The paths went to the first instance; this one can exit.
    Forwarded,
    /// This is the first instance; these are its paths and those of the
    /// others.
    First(Vec<PathBuf>),
}

/// Finds the first instance of a channel.
pub trait Instances: Send + Sync {
    /// Hands `paths` to the first instance of `channel`, or becomes it.
    /// Errors make this instance a first one: a second window is better
    /// than lost paths.
    fn join(&self, channel: &str, paths: Vec<PathBuf>) -> Joined;
}

/// No hand-over: every instance is the first.
#[derive(Debug, Clone, Copy, Default)]
pub struct Alone;

impl Instances for Alone {
    fn join(&self, _channel: &str, paths: Vec<PathBuf>) -> Joined {
        Joined::First(paths)
    }
}

/// Hand-over through local sockets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalSockets {
    scope: OsString,
    quiet: Duration,
    limit: Duration,
    patience: Duration,
}

impl LocalSockets {
    /// Sockets in `scope`: a private directory on Unix, a user name on
    /// Windows.
    ///
    /// The first instance collects paths until none came for `quiet`, at
    /// most for `limit`; a connection may take `patience` per step.
    #[must_use]
    pub const fn new(
        scope: OsString,
        quiet: Duration,
        limit: Duration,
        patience: Duration,
    ) -> Self {
        Self {
            scope,
            quiet,
            limit,
            patience,
        }
    }

    /// The hand-over of the current user, if there is a private place for
    /// it.
    #[must_use]
    pub fn system() -> Box<dyn Instances> {
        from_scope(scope(&|name| std::env::var_os(name)))
    }

    fn name(&self, channel: &str) -> io::Result<Name<'static>> {
        socket_name(&self.scope, channel)
    }

    fn try_join(&self, channel: &str, paths: &[PathBuf]) -> io::Result<Option<Vec<PathBuf>>> {
        let name = self.name(channel)?;
        let frame = encode(paths);
        let mut error = io::Error::other("no attempt");
        for _ in 0..ATTEMPTS {
            let refused = match self.send(name.borrow(), &frame) {
                Ok(()) => return Ok(None),
                Err(sent) => sent.kind() == io::ErrorKind::ConnectionRefused,
            };
            // A refused connection means a socket file without listener,
            // left behind by a crash: replace it.
            match ListenerOptions::new()
                .name(name.borrow())
                .nonblocking(ListenerNonblockingMode::Accept)
                .try_overwrite(refused)
                .create_sync()
            {
                Ok(listener) => return Ok(Some(self.gather(&listener))),
                Err(bound) => error = bound,
            }
        }
        Err(error)
    }

    fn send(&self, name: Name<'_>, frame: &[u8]) -> io::Result<()> {
        let mut stream = LocalSocketStream::connect(name)?;
        self.limit_waiting(&stream);
        let mut ack = [0; 1];
        stream
            .write_all(frame)
            .and_then(|()| stream.flush())
            .and_then(|()| stream.read_exact(&mut ack))
    }

    fn gather(&self, listener: &LocalSocketListener) -> Vec<PathBuf> {
        let start = Instant::now();
        let mut last = start;
        let mut paths = Vec::new();
        loop {
            if let Ok(stream) = listener.accept() {
                paths.extend(self.receive(stream).unwrap_or_default());
                last = Instant::now();
            } else if Instant::now() >= (last + self.quiet).min(start + self.limit) {
                return paths;
            } else {
                thread::sleep(POLL);
            }
        }
    }

    /// Limits how long a stream waits for the other side. Windows named
    /// pipes have no timeouts; there both sides are instances of `vt-scan`,
    /// which write at once.
    fn limit_waiting(&self, stream: &LocalSocketStream) {
        let _unsupported = stream.set_recv_timeout(Some(self.patience));
        let _unsupported = stream.set_send_timeout(Some(self.patience));
    }

    fn receive(&self, mut stream: LocalSocketStream) -> io::Result<Vec<PathBuf>> {
        self.limit_waiting(&stream);
        let mut header = [0; 8];
        stream.read_exact(&mut header)?;
        let mut body = vec![0; body_length(&header).ok_or_else(invalid)?];
        stream.read_exact(&mut body)?;
        let paths = decode(&body).ok_or_else(invalid)?;
        stream
            .write_all(&ACK)
            .and_then(|()| stream.flush())
            .map(|()| paths)
    }
}

fn invalid() -> io::Error {
    io::Error::from(io::ErrorKind::InvalidData)
}

impl Instances for LocalSockets {
    fn join(&self, channel: &str, mut paths: Vec<PathBuf>) -> Joined {
        match self.try_join(channel, &paths) {
            Ok(None) => Joined::Forwarded,
            Ok(Some(others)) => {
                paths.extend(others);
                Joined::First(paths)
            }
            Err(_) => Joined::First(paths),
        }
    }
}

/// The hand-over for a scope; none without one.
#[must_use]
pub fn from_scope(scope: Option<OsString>) -> Box<dyn Instances> {
    match scope {
        Some(scope) => Box::new(LocalSockets::new(
            scope,
            Duration::from_millis(300),
            Duration::from_secs(5),
            Duration::from_secs(2),
        )),
        None => Box::new(Alone),
    }
}

/// The private directory of the user's session, `XDG_RUNTIME_DIR`.
#[cfg(unix)]
#[must_use]
pub fn scope(var: &dyn Fn(&str) -> Option<OsString>) -> Option<OsString> {
    var("XDG_RUNTIME_DIR").filter(|dir| std::path::Path::new(dir).is_absolute())
}

/// The user, as `DOMAIN-USER`. Named pipes are visible to all users; the
/// name only keeps the users apart.
#[cfg(windows)]
#[must_use]
pub fn scope(var: &dyn Fn(&str) -> Option<OsString>) -> Option<OsString> {
    let user = var("USERNAME")?;
    let mut scope = var("USERDOMAIN").unwrap_or_default();
    scope.push("-");
    scope.push(user);
    Some(scope)
}

#[cfg(unix)]
fn socket_name(scope: &std::ffi::OsStr, channel: &str) -> io::Result<Name<'static>> {
    use interprocess::local_socket::GenericFilePath;
    std::path::Path::new(scope)
        .join(format!("vt-scan-{channel}.sock"))
        .to_fs_name::<GenericFilePath>()
        .map(Name::into_owned)
}

#[cfg(windows)]
fn socket_name(scope: &std::ffi::OsStr, channel: &str) -> io::Result<Name<'static>> {
    use interprocess::local_socket::GenericNamespaced;
    format!("vt-scan-{}-{channel}", scope.to_string_lossy())
        .to_ns_name::<GenericNamespaced>()
        .map(Name::into_owned)
}

#[cfg(unix)]
fn path_bytes(path: &std::path::Path) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt as _;
    path.as_os_str().as_bytes().to_vec()
}

#[cfg(unix)]
#[expect(
    clippy::unnecessary_wraps,
    reason = "same signature as on Windows, where it can fail"
)]
fn path_from(bytes: &[u8]) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt as _;
    Some(std::ffi::OsStr::from_bytes(bytes).into())
}

#[cfg(windows)]
fn path_bytes(path: &std::path::Path) -> Vec<u8> {
    use std::os::windows::ffi::OsStrExt as _;
    path.as_os_str()
        .encode_wide()
        .flat_map(u16::to_le_bytes)
        .collect()
}

#[cfg(windows)]
fn path_from(bytes: &[u8]) -> Option<PathBuf> {
    use std::os::windows::ffi::OsStringExt as _;
    let (units, rest) = bytes.as_chunks::<2>();
    let units: Vec<u16> = units.iter().map(|unit| u16::from_le_bytes(*unit)).collect();
    rest.is_empty().then(|| OsString::from_wide(&units).into())
}

fn put_u32(frame: &mut Vec<u8>, value: usize) {
    frame.extend(u32::try_from(value).unwrap_or(u32::MAX).to_le_bytes());
}

/// The frame for some paths.
#[must_use]
pub fn encode(paths: &[PathBuf]) -> Vec<u8> {
    let mut body = Vec::new();
    put_u32(&mut body, paths.len());
    for path in paths {
        let bytes = path_bytes(path);
        put_u32(&mut body, bytes.len());
        body.extend(bytes);
    }
    let mut frame = MAGIC.to_vec();
    put_u32(&mut frame, body.len());
    frame.extend(body);
    frame
}

/// The length of the body from the header of a frame; `None` if it is not a
/// frame or too long.
#[must_use]
pub fn body_length(header: &[u8; 8]) -> Option<usize> {
    let [m0, m1, m2, m3, l0, l1, l2, l3] = *header;
    usize::try_from(u32::from_le_bytes([l0, l1, l2, l3]))
        .ok()
        .filter(|&length| [m0, m1, m2, m3] == MAGIC && length <= MAX_BODY)
}

fn take_u32(rest: &mut &[u8]) -> Option<usize> {
    let (value, tail) = rest.split_first_chunk::<4>()?;
    *rest = tail;
    usize::try_from(u32::from_le_bytes(*value)).ok()
}

/// The paths in the body of a frame; `None` if it is malformed.
#[must_use]
pub fn decode(body: &[u8]) -> Option<Vec<PathBuf>> {
    let mut rest = body;
    let count = take_u32(&mut rest)?;
    let mut paths = Vec::new();
    for _ in 0..count {
        let length = take_u32(&mut rest)?;
        let (bytes, tail) = rest.split_at_checked(length)?;
        paths.push(path_from(bytes));
        rest = tail;
    }
    rest.is_empty()
        .then_some(paths)
        .and_then(|paths| paths.into_iter().collect())
}

/// Parses a whole frame, for fuzzing.
#[must_use]
pub fn parse(frame: &[u8]) -> Option<Vec<PathBuf>> {
    let (header, body) = frame.split_first_chunk::<8>()?;
    (body_length(header)? == body.len()).then(|| decode(body))?
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    fn paths(names: &[&str]) -> Vec<PathBuf> {
        names.iter().map(PathBuf::from).collect()
    }

    #[test]
    fn frames_roundtrip() {
        let paths = paths(&["a", "", "dir/ü file", "C:\\x"]);
        let frame = encode(&paths);
        assert_eq!(parse(&frame), Some(paths));
        assert_eq!(parse(&encode(&[])), Some(Vec::new()));
    }

    #[test]
    fn malformed_frames() {
        let frame = encode(&paths(&["abc"]));
        assert_eq!(parse(&frame[..7]), None);
        assert_eq!(parse(&frame[..frame.len() - 1]), None);
        let mut wrong_magic = frame.clone();
        wrong_magic[0] = b'X';
        assert_eq!(parse(&wrong_magic), None);
        let mut too_long = MAGIC.to_vec();
        too_long.extend(u32::try_from(MAX_BODY + 1).unwrap().to_le_bytes());
        assert_eq!(body_length(&too_long.try_into().unwrap()), None);
        // Body: count 1, then a length beyond the end.
        assert_eq!(decode(&[1, 0, 0, 0, 9, 0, 0, 0, 1]), None);
        // Count 1, but no length.
        assert_eq!(decode(&[1, 0, 0, 0]), None);
        // No count.
        assert_eq!(decode(&[]), None);
        // Bytes after the last path.
        assert_eq!(decode(&[0, 0, 0, 0, 7]), None);
    }

    #[cfg(windows)]
    #[test]
    fn odd_utf16_lengths_are_malformed() {
        assert_eq!(decode(&[1, 0, 0, 0, 1, 0, 0, 0, b'a']), None);
    }

    #[test]
    fn alone_is_always_first() {
        assert_eq!(
            Alone.join("hash", paths(&["a"])),
            Joined::First(paths(&["a"]))
        );
        assert_eq!(
            from_scope(None).join("hash", paths(&["b"])),
            Joined::First(paths(&["b"]))
        );
    }

    struct Place {
        // Keeps the directory of the sockets.
        _dir: tempfile::TempDir,
        scope: OsString,
    }

    fn place() -> Place {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        let scope = dir.path().as_os_str().to_owned();
        #[cfg(windows)]
        let scope = OsString::from(dir.path().file_name().unwrap());
        Place { _dir: dir, scope }
    }

    fn sockets(place: &Place, quiet: u64, limit: u64) -> Arc<LocalSockets> {
        Arc::new(LocalSockets::new(
            place.scope.clone(),
            Duration::from_millis(quiet),
            Duration::from_millis(limit),
            Duration::from_millis(500),
        ))
    }

    #[test]
    fn later_instances_hand_over_their_paths() {
        let place = place();
        let first = sockets(&place, 1500, 10_000);
        let others = sockets(&place, 1500, 10_000);
        let leader = {
            let first = Arc::clone(&first);
            thread::spawn(move || first.join("hash", paths(&["1"])))
        };
        // Wait until the first one listens.
        let name = first.name("hash").unwrap();
        while LocalSocketStream::connect(name.borrow()).is_err() {
            thread::sleep(POLL);
        }
        assert_eq!(others.join("hash", paths(&["2"])), Joined::Forwarded);
        assert_eq!(others.join("hash", paths(&["3", "4"])), Joined::Forwarded);
        // Another channel has its own first instance.
        let upload = sockets(&place, 10, 10);
        assert_eq!(
            upload.join("upload", paths(&["5"])),
            Joined::First(paths(&["5"]))
        );
        assert_eq!(
            leader.join().unwrap(),
            Joined::First(paths(&["1", "2", "3", "4"]))
        );
    }

    #[test]
    fn the_system_waits_briefly() {
        let place = place();
        assert_eq!(
            from_scope(Some(place.scope.clone())).join("hash", paths(&["a"])),
            Joined::First(paths(&["a"]))
        );
    }

    #[test]
    fn gathering_ends_at_the_limit() {
        let place = place();
        let first = sockets(&place, 60_000, 300);
        let started = Instant::now();
        assert_eq!(
            first.join("hash", paths(&["a"])),
            Joined::First(paths(&["a"]))
        );
        assert!(started.elapsed() < Duration::from_secs(30));
    }

    #[test]
    fn ignores_malformed_messages() {
        let place = place();
        let first = sockets(&place, 1500, 10_000);
        let leader = {
            let first = Arc::clone(&first);
            thread::spawn(move || first.join("hash", paths(&["1"])))
        };
        let name = first.name("hash").unwrap();
        let mut stream = loop {
            if let Ok(stream) = LocalSocketStream::connect(name.borrow()) {
                break stream;
            }
            thread::sleep(POLL);
        };
        // The probe connection above sent nothing; this one sends a frame
        // that is not one, the next one a frame with a broken body.
        stream.write_all(b"garbage!").unwrap();
        let mut answer = [0; 1];
        assert!(!matches!(stream.read(&mut answer), Ok(1)));
        let mut stream = LocalSocketStream::connect(name.borrow()).unwrap();
        let mut frame = MAGIC.to_vec();
        frame.extend([1, 0, 0, 0, 9]);
        stream.write_all(&frame).unwrap();
        assert!(!matches!(stream.read(&mut answer), Ok(1)));
        // A frame that ends early.
        let mut stream = LocalSocketStream::connect(name.borrow()).unwrap();
        let mut frame = MAGIC.to_vec();
        frame.extend([9, 0, 0, 0, 1]);
        stream.write_all(&frame).unwrap();
        drop(stream);
        assert_eq!(leader.join().unwrap(), Joined::First(paths(&["1"])));
    }

    #[test]
    fn an_unresponsive_instance_is_given_up() {
        let place = place();
        let sockets = sockets(&place, 10, 10);
        let name = sockets.name("hash").unwrap();
        // Listens but never answers.
        let _listener = ListenerOptions::new().name(name).create_sync().unwrap();
        assert_eq!(
            sockets.join("hash", paths(&["a"])),
            Joined::First(paths(&["a"]))
        );
    }

    #[cfg(unix)]
    #[test]
    fn replaces_a_socket_left_behind() {
        let place = place();
        let path = std::path::Path::new(&place.scope).join("vt-scan-hash.sock");
        drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
        assert!(path.exists());
        let sockets = sockets(&place, 10, 10);
        assert_eq!(
            sockets.join("hash", paths(&["a"])),
            Joined::First(paths(&["a"]))
        );
    }

    #[cfg(unix)]
    #[test]
    fn unix_scope() {
        assert_eq!(
            scope(&|_| Some("/run/user/1000".into())),
            Some("/run/user/1000".into())
        );
        assert_eq!(scope(&|_| Some("relative".into())), None);
        assert_eq!(scope(&|_| None), None);
        // A scope that cannot be a socket name.
        let bad = LocalSockets::new(
            "/nonexistent\0".into(),
            Duration::ZERO,
            Duration::ZERO,
            Duration::ZERO,
        );
        assert_eq!(
            bad.join("hash", paths(&["a"])),
            Joined::First(paths(&["a"]))
        );
        let _ = LocalSockets::system();
    }

    #[cfg(windows)]
    #[test]
    fn windows_scope() {
        let env = |name: &str| match name {
            "USERNAME" => Some("nick".into()),
            "USERDOMAIN" => Some("HOME".into()),
            _ => None,
        };
        assert_eq!(scope(&env), Some("HOME-nick".into()));
        assert_eq!(
            scope(&|name| (name == "USERNAME").then(|| "nick".into())),
            Some("-nick".into())
        );
        assert_eq!(scope(&|_| None), None);
        let bad = LocalSockets::new(
            "a\0b".into(),
            Duration::ZERO,
            Duration::ZERO,
            Duration::ZERO,
        );
        assert_eq!(
            bad.join("hash", paths(&["a"])),
            Joined::First(paths(&["a"]))
        );
        let _ = LocalSockets::system();
    }
}
