//! Non-blocking exclusive file lock (`SESSION_MAINT_LOCK`).

use std::fs::{File, OpenOptions, TryLockError};
use std::path::Path;

/// Held exclusive lock on the maintenance lock file. Released on drop.
#[derive(Debug)]
pub struct LockGuard {
    _file: File,
}

/// Another maintenance process holds the lock, or the lock file could not be opened.
#[derive(Debug)]
pub enum LockError {
    Held,
    Io(std::io::Error),
}

impl LockGuard {
    /// Open `path` (creating if needed) and acquire an exclusive non-blocking `flock`.
    pub fn try_acquire(path: impl AsRef<Path>) -> Result<Self, LockError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(LockError::Io)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(path)
            .map_err(LockError::Io)?;
        match file.try_lock() {
            Ok(()) => Ok(Self { _file: file }),
            Err(TryLockError::WouldBlock) => Err(LockError::Held),
            Err(TryLockError::Error(e)) => Err(LockError::Io(e)),
        }
    }
}
