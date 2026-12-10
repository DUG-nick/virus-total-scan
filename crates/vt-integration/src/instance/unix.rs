//! The Unix side of the hand-over: sockets in `XDG_RUNTIME_DIR`, paths as
//! bytes.

use std::ffi::OsString;
use std::io;
use std::path::PathBuf;

use interprocess::local_socket::Name;
use interprocess::local_socket::prelude::*;

/// The private directory of the user's session, `XDG_RUNTIME_DIR`.
#[must_use]
pub fn scope(var: &dyn Fn(&str) -> Option<OsString>) -> Option<OsString> {
    var("XDG_RUNTIME_DIR").filter(|dir| std::path::Path::new(dir).is_absolute())
}

/// Connects to the first instance. Its socket is in a directory only the
/// user can open, so it belongs to the user.
pub(super) fn connect(name: Name<'_>) -> io::Result<LocalSocketStream> {
    LocalSocketStream::connect(name)
}

pub(super) fn socket_name(scope: &std::ffi::OsStr, channel: &str) -> io::Result<Name<'static>> {
    use interprocess::local_socket::GenericFilePath;
    std::path::Path::new(scope)
        .join(format!("vt-scan-{channel}.sock"))
        .to_fs_name::<GenericFilePath>()
        .map(Name::into_owned)
}

pub(super) fn path_bytes(path: &std::path::Path) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt as _;
    path.as_os_str().as_bytes().to_vec()
}

#[expect(
    clippy::unnecessary_wraps,
    reason = "same signature as on Windows, where it can fail"
)]
pub(super) fn path_from(bytes: &[u8]) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt as _;
    Some(std::ffi::OsStr::from_bytes(bytes).into())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::instance::{Instances as _, Joined, LocalSockets};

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
            bad.join("hash", vec!["a".into()]),
            Joined::First(vec!["a".into()])
        );
        let _ = LocalSockets::system();
    }
}
