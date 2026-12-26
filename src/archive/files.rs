//! Private SQLite database file creation, lock-safe permission tightening, and symlink/FIFO
//! refusal for [`crate::archive`] (`CS-34`, `CS-49`, `R13`).

use std::{
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
    sync::{Mutex, PoisonError},
    thread,
    time::Duration,
};

use oms_platform_user::private;
use rusqlite::{Connection, ErrorCode};

use crate::{error::SessionOpsError, importers::reject_symlink_ancestors};

const SQLITE_SIDECAR_SUFFIXES: [&str; 3] = ["-wal", "-shm", "-journal"];
const MAX_WAL_ENABLE_ATTEMPTS: usize = 200;
const WAL_ENABLE_RETRY_DELAY: Duration = Duration::from_millis(5);

/// Serializes private file creation so closing a newly created handle can never overlap with
/// another in-process SQLite connection's POSIX `fcntl` locks.
static DB_CREATE_LOCK: Mutex<()> = Mutex::new(());

/// Validate ancestor directories, refuse symlinked/non-regular database or sidecar paths, and
/// atomically create a missing `db_path` with owner-only permissions without ever opening an
/// existing database file descriptor.
pub(super) fn prepare_private_sqlite_db(db_path: &Path) -> Result<(), SessionOpsError> {
    if db_path.as_os_str().is_empty() || db_path.file_name().is_none() {
        return Err(SessionOpsError::InvalidInput(
            "archive database path must include a file name".to_owned(),
        ));
    }

    if let Some(parent) = db_path.parent() {
        if !parent.as_os_str().is_empty() {
            reject_symlink_ancestors(parent, true, "open transcript archive")?;
            private::create_trusted_dir(parent)?;
            reject_symlink_ancestors(parent, false, "open transcript archive")?;
        }
    }

    reject_unsafe_sqlite_file(db_path, "SQLite database")?;
    refuse_unsafe_sqlite_sidecars(db_path)?;

    {
        let _guard = DB_CREATE_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match private::create_new_file(db_path) {
            Ok(file) => {
                // Drop while still holding `DB_CREATE_LOCK` before SQLite opens the path.
                drop(file);
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {
                // Re-check via `symlink_metadata` without opening a descriptor so existing
                // in-process SQLite POSIX `fcntl` locks are never released.
                reject_unsafe_sqlite_file(db_path, "SQLite database")?;
            }
            Err(err) => return Err(SessionOpsError::from(err)),
        }
    }

    restrict_private_sqlite_file(db_path, "SQLite database", false)?;
    restrict_sqlite_sidecars(db_path)?;
    Ok(())
}

/// Refuse any symlink or non-regular file at `db_path`'s `-wal`, `-shm`, or `-journal` sidecars
/// before SQLite opens or transitions the database to WAL mode.
pub(super) fn refuse_unsafe_sqlite_sidecars(db_path: &Path) -> Result<(), SessionOpsError> {
    for suffix in SQLITE_SIDECAR_SUFFIXES {
        let sidecar_path = sidecar_path_for(db_path, suffix);
        let label = format!("SQLite `{suffix}` sidecar");
        reject_unsafe_sqlite_file(&sidecar_path, &label)?;
    }
    Ok(())
}

/// Inspect SQLite sidecar files (`-wal`, `-shm`, `-journal`) without following symlinks and
/// restrict every existing regular sidecar to owner-only permissions.
///
/// Only `ErrorKind::NotFound` (a transient sidecar removed concurrently by SQLite) is tolerated;
/// symlinks, special files, foreign ownership, and permission errors fail closed (`CS-34`).
pub(super) fn restrict_sqlite_sidecars(db_path: &Path) -> Result<(), SessionOpsError> {
    for suffix in SQLITE_SIDECAR_SUFFIXES {
        let sidecar_path = sidecar_path_for(db_path, suffix);
        let label = format!("SQLite `{suffix}` sidecar");
        match fs::symlink_metadata(&sidecar_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(SessionOpsError::SecurityPolicy(format!(
                        "refusing to open archive with symlinked {label}"
                    )));
                }
                if !meta.file_type().is_file() {
                    return Err(SessionOpsError::SecurityPolicy(format!(
                        "refusing to open archive with non-regular {label}"
                    )));
                }
                restrict_private_sqlite_file(&sidecar_path, &label, true)?;
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(SessionOpsError::from(err)),
        }
    }
    Ok(())
}

/// Enable WAL journal mode with bounded retries for concurrent in-process opens (`CS-37`).
pub(super) fn enable_wal_bounded(conn: &Connection) -> Result<(), SessionOpsError> {
    for attempt in 0..MAX_WAL_ENABLE_ATTEMPTS {
        match conn.query_row("PRAGMA journal_mode = WAL;", [], |row| {
            row.get::<_, String>(0)
        }) {
            Ok(_) => return Ok(()),
            Err(err)
                if matches!(
                    err.sqlite_error_code(),
                    Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
                ) && attempt.saturating_add(1) < MAX_WAL_ENABLE_ATTEMPTS =>
            {
                thread::sleep(WAL_ENABLE_RETRY_DELAY);
            }
            Err(err) => return Err(SessionOpsError::from(err)),
        }
    }
    Err(SessionOpsError::Sqlite(
        "timed out waiting to enable WAL journal mode".to_owned(),
    ))
}

fn sidecar_path_for(db_path: &Path, suffix: &str) -> PathBuf {
    let mut sidecar = db_path.as_os_str().to_os_string();
    sidecar.push(suffix);
    PathBuf::from(sidecar)
}

fn reject_unsafe_sqlite_file(path: &Path, label: &str) -> Result<(), SessionOpsError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(SessionOpsError::SecurityPolicy(format!(
                    "refusing to open archive with symlinked {label}"
                )));
            }
            if !meta.file_type().is_file() {
                return Err(SessionOpsError::SecurityPolicy(format!(
                    "refusing to open archive with non-regular {label}"
                )));
            }
            Ok(())
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(SessionOpsError::from(err)),
    }
}

fn restrict_private_sqlite_file(
    path: &Path,
    label: &str,
    allow_not_found: bool,
) -> Result<(), SessionOpsError> {
    match private::restrict_existing(path) {
        Ok(()) => Ok(()),
        Err(err) if allow_not_found && err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => {
            if fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink())
                || err.to_string().contains("is a symlink")
            {
                Err(SessionOpsError::SecurityPolicy(format!(
                    "refusing to restrict symlinked {label}"
                )))
            } else {
                Err(SessionOpsError::from(err))
            }
        }
    }
}
