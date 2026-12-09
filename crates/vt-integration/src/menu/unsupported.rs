//! Systems without context menu support yet, such as macOS.

use super::{MenuError, Menus};

/// The menus of this system.
///
/// # Errors
///
/// Always [`MenuError::Unsupported`].
pub fn system() -> Result<Box<dyn Menus>, MenuError> {
    Err(MenuError::Unsupported)
}
