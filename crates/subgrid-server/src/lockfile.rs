//! Advisory exclusive lock file guarding a SQLite database against concurrent
//! live `subgrid-server` instances and offline `--rotate-master-key` runs.
//!
//! The lock lives at `<database>.lock` next to the SQLite database and is taken with
//! `std::fs::File::try_lock` (stable since Rust 1.89), so no extra crate and no `unsafe`
//! code are needed. The operating system releases the lock automatically when the
//! holding process exits or crashes, so a stale lock file left on disk never blocks
//! the next start. The lock file itself is intentionally never deleted.

use std::fs::{File, OpenOptions, TryLockError};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// Holds the exclusive advisory lock for as long as it is alive.
#[derive(Debug)]
pub struct DatabaseLock {
    file: File,
    path: PathBuf,
}

#[derive(Debug)]
pub enum LockError {
    /// Another process (normally a running `subgrid-server`) holds the lock.
    Held(PathBuf),
    Io(String),
}

impl std::fmt::Display for LockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Held(path) => write!(
                f,
                "database lock {} is held by another process (normally a running subgrid-server)",
                path.display()
            ),
            Self::Io(msg) => f.write_str(msg),
        }
    }
}

/// Returns `<database>.lock`, or `None` for in-memory databases (nothing to guard).
pub fn lock_path_for_database(database: &str) -> Option<PathBuf> {
    let db = database.trim();
    if db.is_empty() || db == ":memory:" || db.starts_with("file::memory:") {
        return None;
    }
    Some(PathBuf::from(format!("{db}.lock")))
}

impl DatabaseLock {
    /// Tries to take the exclusive lock for `database` without blocking.
    /// Returns `Ok(None)` when the database is in-memory.
    pub fn try_acquire(database: &str, owner: &str) -> Result<Option<Self>, LockError> {
        let Some(path) = lock_path_for_database(database) else {
            return Ok(None);
        };
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            let _ = std::fs::create_dir_all(parent);
        }
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&path).map_err(|e| {
            LockError::Io(format!(
                "failed to open database lock file {}: {e}",
                path.display()
            ))
        })?;
        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(LockError::Held(path)),
            Err(TryLockError::Error(e)) => {
                return Err(LockError::Io(format!(
                    "failed to lock database lock file {}: {e}",
                    path.display()
                )));
            }
        }
        // Informational only; never parsed for correctness.
        let _ = file.set_len(0);
        let _ = file.seek(SeekFrom::Start(0));
        let _ = writeln!(file, "pid={} owner={owner}", std::process::id());
        let _ = file.flush();
        Ok(Some(Self { file, path }))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for DatabaseLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_path_rules_and_exclusive_acquisition() {
        assert_eq!(lock_path_for_database(":memory:"), None);
        assert_eq!(
            lock_path_for_database("data/subgrid.db"),
            Some(PathBuf::from("data/subgrid.db.lock"))
        );
        let dir = std::env::temp_dir().join(format!(
            "subgrid-lockfile-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let db = dir.join("x.db");
        let db_str = db.to_string_lossy().into_owned();
        let first = DatabaseLock::try_acquire(&db_str, "test-a")
            .expect("first lock")
            .expect("file-backed");
        assert!(first.path().ends_with("x.db.lock"));
        assert!(matches!(
            DatabaseLock::try_acquire(&db_str, "test-b"),
            Err(LockError::Held(_))
        ));
        drop(first);
        let again = DatabaseLock::try_acquire(&db_str, "test-c");
        assert!(matches!(again, Ok(Some(_))));
        drop(again);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
