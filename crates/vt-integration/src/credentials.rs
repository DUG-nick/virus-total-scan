//! Storage of the API key in the credential store of the operating system:
//! Windows Credential Manager, or the Secret Service (GNOME Keyring, `KWallet`)
//! on Linux.

use std::fmt;
use std::sync::Arc;

use keyring_core::{CredentialStore, Entry, Error};
use vt_api::ApiKey;

/// Service name under which the key is stored.
pub const SERVICE: &str = "vt-scan";

/// Account name under which the key is stored.
pub const ACCOUNT: &str = "virustotal-api-key";

/// Error of the credential store.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CredentialError {
    /// The store could not be reached or refused the operation.
    #[error("the credential store is not available: {0}")]
    Unavailable(String),
    /// The stored value is not a valid API key.
    #[error("the stored API key is not valid")]
    Invalid,
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "used with map_err, which passes the error by value"
)]
fn unavailable(error: Error) -> CredentialError {
    CredentialError::Unavailable(error.to_string())
}

/// The API key in a credential store.
pub struct KeyStore {
    store: Arc<CredentialStore>,
}

impl fmt::Debug for KeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyStore")
            .field("vendor", &self.store.vendor())
            .finish()
    }
}

impl KeyStore {
    /// Opens the credential store of the operating system.
    ///
    /// # Errors
    ///
    /// Returns [`CredentialError::Unavailable`] if there is none, e.g. no
    /// Secret Service on a Linux system without a desktop session.
    pub fn system() -> Result<Self, CredentialError> {
        platform_store().map(Self::with_store).map_err(unavailable)
    }

    /// Uses the given store.
    #[must_use]
    pub fn with_store(store: Arc<CredentialStore>) -> Self {
        Self { store }
    }

    fn entry(&self) -> Result<Entry, CredentialError> {
        Entry::new_in_store(&self.store, SERVICE, ACCOUNT).map_err(unavailable)
    }

    /// Reads the key. `Ok(None)` means none is stored.
    ///
    /// # Errors
    ///
    /// Returns an error if the store fails or holds an invalid value.
    pub fn load(&self) -> Result<Option<ApiKey>, CredentialError> {
        match self.entry()?.get_password() {
            Ok(value) => ApiKey::new(&value)
                .map(Some)
                .map_err(|_| CredentialError::Invalid),
            Err(Error::NoEntry) => Ok(None),
            Err(error) => Err(unavailable(error)),
        }
    }

    /// Stores the key, replacing any previous one.
    ///
    /// # Errors
    ///
    /// Returns an error if the store fails.
    pub fn save(&self, key: &ApiKey) -> Result<(), CredentialError> {
        self.entry()?
            .set_password(key.expose())
            .map_err(unavailable)
    }

    /// Removes the key. Returns whether there was one.
    ///
    /// # Errors
    ///
    /// Returns an error if the store fails.
    pub fn delete(&self) -> Result<bool, CredentialError> {
        match self.entry()?.delete_credential() {
            Ok(()) => Ok(true),
            Err(Error::NoEntry) => Ok(false),
            Err(error) => Err(unavailable(error)),
        }
    }
}

/// The credential store of the operating system.
///
/// Not measured for coverage: which branch runs depends on the machine
/// (on Linux, whether a Secret Service is running). It is exercised by
/// `system_store_roundtrip`, which runs on the Windows CI runner and on
/// developer desktops.
#[cfg(windows)]
#[cfg_attr(coverage_nightly, coverage(off))]
fn platform_store() -> keyring_core::Result<Arc<CredentialStore>> {
    let store: Arc<CredentialStore> = windows_native_keyring_store::Store::new()?;
    Ok(store)
}

/// The credential store of the operating system. See the Windows variant.
#[cfg(all(unix, not(target_os = "macos")))]
#[cfg_attr(coverage_nightly, coverage(off))]
fn platform_store() -> keyring_core::Result<Arc<CredentialStore>> {
    let store: Arc<CredentialStore> = zbus_secret_service_keyring_store::Store::new()?;
    Ok(store)
}

#[cfg(test)]
mod tests {
    use super::*;
    use keyring_core::api::CredentialStoreApi;
    use keyring_core::mock;

    fn mock_store() -> (KeyStore, Arc<mock::Store>) {
        let store = mock::Store::new().unwrap();
        (KeyStore::with_store(store.clone()), store)
    }

    /// Makes the next operation on the stored credential fail.
    fn fail_next(keys: &KeyStore, error: Error) {
        let entry = keys.entry().unwrap();
        let cred: &mock::Cred = entry.as_any().downcast_ref().unwrap();
        cred.set_error(error);
    }

    /// A well-formed key derived from a short name.
    fn key(name: &str) -> ApiKey {
        let hex = name.bytes().fold(String::new(), |mut hex, b| {
            use std::fmt::Write as _;
            write!(hex, "{b:02x}").unwrap();
            hex
        });
        ApiKey::new(&format!("{hex:0>64}")).unwrap()
    }

    #[test]
    fn save_load_delete() {
        let (keys, _) = mock_store();
        assert_eq!(keys.load(), Ok(None));
        keys.save(&key("first")).unwrap();
        keys.save(&key("second")).unwrap();
        assert_eq!(keys.load(), Ok(Some(key("second"))));
        assert_eq!(keys.delete(), Ok(true));
        assert_eq!(keys.load(), Ok(None));
        assert_eq!(keys.delete(), Ok(false));
    }

    #[test]
    fn invalid_stored_value() {
        let (keys, store) = mock_store();
        Entry::new_in_store(&(store as Arc<CredentialStore>), SERVICE, ACCOUNT)
            .unwrap()
            .set_password("not a key")
            .unwrap();
        assert_eq!(keys.load(), Err(CredentialError::Invalid));
    }

    #[test]
    fn store_failures() {
        let (keys, _) = mock_store();
        let failure = || Error::NoStorageAccess(Box::new(std::io::Error::other("locked")));

        fail_next(&keys, failure());
        assert!(matches!(keys.load(), Err(CredentialError::Unavailable(_))));
        fail_next(&keys, failure());
        assert!(matches!(
            keys.save(&key("k")),
            Err(CredentialError::Unavailable(_))
        ));
        fail_next(&keys, failure());
        assert!(matches!(
            keys.delete(),
            Err(CredentialError::Unavailable(_))
        ));
    }

    /// A store that cannot create entries.
    #[derive(Debug)]
    struct Broken;

    impl CredentialStoreApi for Broken {
        fn vendor(&self) -> String {
            "broken".into()
        }

        fn id(&self) -> String {
            "broken-1".into()
        }

        fn build(
            &self,
            _: &str,
            _: &str,
            _: Option<&std::collections::HashMap<&str, &str>>,
        ) -> keyring_core::Result<Entry> {
            Err(Error::NoStorageAccess(Box::new(std::io::Error::other(
                "no bus",
            ))))
        }

        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
    }

    #[test]
    fn unreachable_store() {
        let broken = Arc::new(Broken);
        assert_eq!(broken.id(), "broken-1");
        assert!(broken.as_any().is::<Broken>());
        let keys = KeyStore::with_store(broken);
        assert_eq!(format!("{keys:?}"), "KeyStore { vendor: \"broken\" }");
        assert!(matches!(keys.load(), Err(CredentialError::Unavailable(_))));
        assert!(matches!(
            keys.save(&key("k")),
            Err(CredentialError::Unavailable(_))
        ));
        assert!(matches!(
            keys.delete(),
            Err(CredentialError::Unavailable(_))
        ));
    }

    #[test]
    fn messages_and_debug() {
        assert_eq!(
            unavailable(Error::NoEntry).to_string(),
            format!("the credential store is not available: {}", Error::NoEntry)
        );
        assert_eq!(
            CredentialError::Invalid.to_string(),
            "the stored API key is not valid"
        );
        let (keys, _) = mock_store();
        assert!(format!("{keys:?}").starts_with("KeyStore { vendor: \"Mock store"));
    }

    #[test]
    fn system_store_opens_or_reports_unavailable() {
        // Without a credential store this is an error, never a panic or a hang.
        drop(KeyStore::system());
    }

    #[test]
    #[ignore = "writes to the real credential store"]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn system_store_roundtrip() {
        let keys = KeyStore::system().unwrap();
        let previous = keys.load().unwrap();
        keys.save(&key("vt-scan-test-key")).unwrap();
        assert_eq!(keys.load(), Ok(Some(key("vt-scan-test-key"))));
        match previous {
            Some(previous) => keys.save(&previous).unwrap(),
            None => assert_eq!(keys.delete(), Ok(true)),
        }
    }
}
