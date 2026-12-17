//! At-rest encryption with SQLCipher (cargo feature `sqlcipher`).
//!
//! * [`Store::open_encrypted`] opens (or creates) a database encrypted with a raw
//!   256-bit key. SQLCipher encrypts every page (AES-256-CBC + HMAC-SHA512 per page
//!   with its default settings), including the WAL.
//! * A plaintext SQLite database is never opened in encrypted mode (and an
//!   encrypted one cannot be opened by [`Store::open`]); there is no conversion.
//!
//! The key never touches the database; the caller keeps it in platform secure
//! storage (see `tacit-ffi`).

use std::path::Path;

use rusqlite::Connection;
use tacit_core::{CoreError, CoreResult};

use crate::store::Store;

fn err(what: &str, e: impl std::fmt::Display) -> CoreError {
    CoreError::Store(format!("{what}: {e}"))
}

fn key_literal(key: &[u8; 32]) -> String {
    // SQLCipher raw-key syntax; hex only, so no quoting issues.
    format!("\"x'{}'\"", hex::encode(key))
}

/// Apply the key to a freshly opened connection and prove it is correct.
pub(crate) fn apply_key(conn: &Connection, key: &[u8; 32]) -> CoreResult<()> {
    conn.execute_batch(&format!("PRAGMA key = {};", key_literal(key)))
        .map_err(|e| err("设置数据库密钥失败", e))?;
    // The key is only checked when the first page is read.
    conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| {
        r.get::<_, i64>(0)
    })
    .map_err(|e| err("无法解密数据库（密钥错误，或文件不是 Tacit 加密数据库）", e))?;
    Ok(())
}

/// Whether the SQLCipher build is linked (sanity check against a plain SQLite).
pub fn sqlcipher_version() -> CoreResult<String> {
    let conn = Connection::open_in_memory().map_err(|e| err("打开内存数据库失败", e))?;
    conn.query_row("PRAGMA cipher_version", [], |r| r.get::<_, String>(0))
        .map_err(|e| err("当前构建未链接 SQLCipher", e))
}

impl Store {
    /// Open (or create) a SQLCipher-encrypted database with a raw 256-bit key.
    ///
    /// A plaintext SQLite database at `path` is refused: encrypted and plaintext
    /// databases are separate configurations and nothing converts between them.
    pub fn open_encrypted(path: &str, key: &[u8; 32]) -> CoreResult<Self> {
        if crate::is_plaintext_sqlite(Path::new(path)).map_err(|e| err("读取数据库头失败", e))?
        {
            return Err(CoreError::Store(format!(
                "{path} 是明文 SQLite 数据库，不能以加密模式打开"
            )));
        }
        let conn = Connection::open(path).map_err(|e| err("打开数据库失败", e))?;
        apply_key(&conn, key)?;
        Self::init_connection(conn)
    }
}
