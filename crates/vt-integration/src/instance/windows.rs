//! The Windows side of the hand-over: named pipes per user, paths as
//! UTF-16.
//!
//! Compiled and tested on Windows only; mutation testing, which runs on
//! Linux, skips this file.

use std::ffi::OsString;
use std::io;
use std::path::PathBuf;

use interprocess::local_socket::Name;
use interprocess::local_socket::prelude::*;

/// The user, as `DOMAIN-USER`. Named pipes are visible to all users; the
/// name only keeps the users apart.
#[must_use]
pub fn scope(var: &dyn Fn(&str) -> Option<OsString>) -> Option<OsString> {
    let user = var("USERNAME")?;
    let mut scope = var("USERDOMAIN").unwrap_or_default();
    scope.push("-");
    scope.push(user);
    Some(scope)
}

pub(super) fn socket_name(scope: &std::ffi::OsStr, channel: &str) -> io::Result<Name<'static>> {
    use interprocess::local_socket::GenericNamespaced;
    format!("vt-scan-{}-{channel}", scope.to_string_lossy())
        .to_ns_name::<GenericNamespaced>()
        .map(Name::into_owned)
}

pub(super) fn path_bytes(path: &std::path::Path) -> Vec<u8> {
    use std::os::windows::ffi::OsStrExt as _;
    path.as_os_str()
        .encode_wide()
        .flat_map(u16::to_le_bytes)
        .collect()
}

pub(super) fn path_from(bytes: &[u8]) -> Option<PathBuf> {
    use std::os::windows::ffi::OsStringExt as _;
    let (units, rest) = bytes.as_chunks::<2>();
    let units: Vec<u16> = units.iter().map(|unit| u16::from_le_bytes(*unit)).collect();
    rest.is_empty().then(|| OsString::from_wide(&units).into())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::instance::{Instances as _, Joined, LocalSockets, decode};

    #[test]
    fn odd_utf16_lengths_are_malformed() {
        assert_eq!(decode(&[1, 0, 0, 0, 1, 0, 0, 0, b'a']), None);
    }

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
            bad.join("hash", vec!["a".into()]),
            Joined::First(vec!["a".into()])
        );
        let _ = LocalSockets::system();
    }
}
