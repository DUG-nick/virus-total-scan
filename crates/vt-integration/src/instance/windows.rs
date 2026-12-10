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
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, Uid, UpdateKind};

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

/// Connects to the first instance and checks that it runs as the same
/// user. Any user can create a pipe with a given name first; without this
/// check a process of another user could receive the paths.
pub(super) fn connect(name: Name<'_>) -> io::Result<LocalSocketStream> {
    LocalSocketStream::connect(name).and_then(|stream| {
        let server = stream.peer_creds().ok().and_then(|creds| creds.pid());
        same_owner(
            server.and_then(owner).as_ref(),
            owner(std::process::id()).as_ref(),
        )
        .map(|()| stream)
    })
}

/// The user a process runs as, if it can be found out.
fn owner(pid: u32) -> Option<Uid> {
    let pid = Pid::from_u32(pid);
    System::new().ok().and_then(|mut system| {
        system.refresh_processes_specifics(
            ProcessesToUpdate::Some(&[pid]),
            false,
            ProcessRefreshKind::nothing().with_user(UpdateKind::Always),
        );
        system
            .process(pid)
            .and_then(|process| process.user_id().cloned())
    })
}

/// Succeeds if both owners are known and the same.
fn same_owner(server: Option<&Uid>, me: Option<&Uid>) -> io::Result<()> {
    if server.is_some() && server == me {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the other instance runs as another user",
        ))
    }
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
    fn only_the_same_user_gets_the_paths() {
        let me = owner(std::process::id());
        assert!(me.is_some());
        assert_eq!(owner(u32::MAX), None);
        assert!(same_owner(me.as_ref(), me.as_ref()).is_ok());
        for (server, mine) in [(None, me.as_ref()), (me.as_ref(), None), (None, None)] {
            let error = same_owner(server, mine).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            assert_eq!(error.to_string(), "the other instance runs as another user");
        }
    }

    #[test]
    fn odd_utf16_lengths_are_malformed() {
        assert_eq!(decode(&[1, 0, 0, 0, 1, 0, 0, 0, b'a']), None);
    }

    #[test]
    fn windows_scope() {
        let env = |name: &str| match name {
            "USERNAME" => Some("nick".into()),
            // USERDOMAIN
            _ => Some("HOME".into()),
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
