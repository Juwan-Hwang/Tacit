//! At-rest encryption with SQLCipher (cargo feature `sqlcipher`).
//!
//! * [`Store::open_encrypted`] opens (or creates) a database encrypted with a raw
//!   256-bit key. SQLCipher encrypts every page (AES-256-CBC + HMAC-SHA512 per page
//!   with its default settings), including the WAL.
//! * An existing **plaintext** database at the same path is migrated first:
//!   checkpoint → `sqlcipher_export` into a temporary file → verify (integrity
//!   check + identical row counts in every table) → atomic rename over the
//!   original. A crash at any point leaves either the untouched plaintext database
//!   or the complete encrypted one; a stale temporary file is discarded on the
//!   next attempt.
//!
//! The key never touches the database; the caller keeps it in platform secure
//! storage (see `tacit-ffi`). Freed flash blocks of the former plaintext file are
//! not wiped (that is not achievable from user space on SSD/flash).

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

/// Encrypt the plaintext database at `path` in place (see module docs).
pub fn encrypt_plaintext_database(path: &str, key: &[u8; 32]) -> CoreResult<()> {
    if !crate::is_plaintext_sqlite(Path::new(path)).map_err(|e| err("读取数据库头失败", e))?
    {
        return Err(CoreError::Store(format!("{path} 不是明文 SQLite 数据库")));
    }
    let tmp = format!("{path}.tacit-encrypting");
    let _ = std::fs::remove_file(&tmp);

    // Default flags include CREATE, which ATTACH needs to create the target file.
    let plain = Connection::open(path).map_err(|e| err("打开明文数据库失败", e))?;
    // Fold the WAL into the main file so the export sees everything.
    plain
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
        .map_err(|e| err("checkpoint 失败", e))?;
    let user_version: i64 = plain
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .map_err(|e| err("读取 user_version 失败", e))?;
    let tables = table_counts(&plain)?;

    let quoted = tmp.replace('\'', "''");
    plain
        .execute_batch(&format!(
            "ATTACH DATABASE '{quoted}' AS tacit_enc KEY {};
             SELECT sqlcipher_export('tacit_enc');
             PRAGMA tacit_enc.user_version = {user_version};
             DETACH DATABASE tacit_enc;",
            key_literal(key)
        ))
        .map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            err("导出加密副本失败", e)
        })?;
    drop(plain);

    // Verify the encrypted copy before it replaces anything.
    let verify = || -> CoreResult<()> {
        let enc = Connection::open(&tmp).map_err(|e| err("打开加密副本失败", e))?;
        apply_key(&enc, key)?;
        let ok: String = enc
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .map_err(|e| err("integrity_check 失败", e))?;
        if ok != "ok" {
            return Err(CoreError::Store(format!("加密副本校验失败: {ok}")));
        }
        if table_counts(&enc)? != tables {
            return Err(CoreError::Store("加密副本的行数与原库不一致".into()));
        }
        Ok(())
    };
    if let Err(e) = verify() {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    std::fs::rename(&tmp, path).map_err(|e| err("替换为加密数据库失败", e))?;
    // Plaintext WAL/SHM leftovers (empty after the TRUNCATE checkpoint).
    for suffix in ["-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{path}{suffix}"));
    }
    tracing::info!(path, "明文数据库已迁移为 SQLCipher 加密数据库");
    Ok(())
}

fn table_counts(conn: &Connection) -> CoreResult<Vec<(String, i64)>> {
    let names: Vec<String> = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
        .and_then(|mut s| {
            s.query_map([], |r| r.get::<_, String>(0))?
                .collect::<Result<_, _>>()
        })
        .map_err(|e| err("列出表失败", e))?;
    names
        .into_iter()
        .map(|n| {
            let c: i64 = conn
                .query_row(
                    &format!("SELECT count(*) FROM \"{}\"", n.replace('"', "\"\"")),
                    [],
                    |r| r.get(0),
                )
                .map_err(|e| err("统计行数失败", e))?;
            Ok((n, c))
        })
        .collect()
}

impl Store {
    /// Open (or create) a SQLCipher-encrypted database with a raw 256-bit key,
    /// migrating a plaintext database at `path` first.
    pub fn open_encrypted(path: &str, key: &[u8; 32]) -> CoreResult<Self> {
        if crate::is_plaintext_sqlite(Path::new(path)).map_err(|e| err("读取数据库头失败", e))?
        {
            encrypt_plaintext_database(path, key)?;
        }
        let conn = Connection::open(path).map_err(|e| err("打开数据库失败", e))?;
        apply_key(&conn, key)?;
        Self::init_connection(conn)
    }
}
