//! [`SqliteStore::open_read_only`]: a store that changes no file.

use std::path::{Path, PathBuf};

use rusqlite::config::DbConfig;
use rusqlite::{Connection, OpenFlags};
use san_mateo::Result;

use super::{SqliteStore, db};

/// Returns the path of a file that SQLite keeps next to the database at
/// `path`, for example `sm.db-wal` for the suffix `-wal`.
fn side_file(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// Returns the SQLite URI that opens the file at the absolute `path` as
/// immutable. `None` when the path is not UTF-8.
fn immutable_uri(path: &Path) -> Option<String> {
    let path = path.to_str()?;
    // A canonical Windows path starts with this prefix.
    let path = path.strip_prefix(r"\\?\").unwrap_or(path);
    let path = if cfg!(windows) {
        format!("/{}", path.replace('\\', "/"))
    } else {
        path.to_owned()
    };
    // These characters have a meaning in a URI. `%` is first, so that it
    // does not change the other escapes.
    let path = path
        .replace('%', "%25")
        .replace('?', "%3f")
        .replace('#', "%23");
    Some(format!("file://{path}?immutable=1"))
}

impl SqliteStore {
    /// Opens the database file at `path` for reads only. It makes no
    /// database file, sets no journal mode and runs no checkpoint. Each
    /// write gives an error.
    ///
    /// When no other process has the file open, the store reads it as
    /// immutable: SQLite makes no `-wal` or `-shm` file, so a read-only
    /// directory is sufficient. Then the store does not see a write that
    /// starts later. Use it for a short read, not for a store that stays
    /// open.
    ///
    /// When a `-wal` or `-journal` file is there, another process has the
    /// database open, or had it open at a crash. The store then uses the
    /// locks of SQLite and sees each committed write. SQLite can make the
    /// `-shm` file again when it is missing.
    ///
    /// # Errors
    ///
    /// [`san_mateo::Error::Store`] when the file does not exist or SQLite
    /// cannot open it.
    pub fn open_read_only(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        // SQLite puts the `-wal` file next to the target of a symlink.
        let path = path
            .canonicalize()
            .map_err(|e| db(format!("cannot open {}: {e}", path.display())))?;
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let in_use = ["-wal", "-journal"]
            .iter()
            .any(|suffix| side_file(&path, suffix).exists());
        let conn = match immutable_uri(&path).filter(|_| !in_use) {
            Some(uri) => {
                Connection::open_with_flags(uri, flags | OpenFlags::SQLITE_OPEN_URI).map_err(db)?
            }
            None => Connection::open_with_flags(&path, flags).map_err(db)?,
        };
        conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)
            .map_err(db)?;
        Self::setup(conn, false)
    }
}
