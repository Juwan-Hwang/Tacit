//! Database encryption key management (feature `sqlcipher`).
//!
//! The 256-bit SQLCipher key is generated on first use and stored in the host's
//! [`SecretStorage`] (OS keychain / iOS Keychain / Android Keystore) under a random
//! name. That name — not a secret — is kept in a sidecar file `<db>.keyid` next to
//! the database, because the database itself cannot be read before it is unlocked.
//!
//! Losing the secure-storage entry makes the database unreadable by design: there
//! is no recovery key. Other devices still hold the documents, so re-pairing a fresh
//! install restores them.

use std::path::Path;
use std::sync::Arc;

use tacit_core::{CoreError, CoreResult};
use tacit_crypto::SecretStorage;
use tacit_store::Store;
use zeroize::Zeroizing;

fn sidecar(path: &str) -> String {
    format!("{path}.keyid")
}

fn valid_key_id(id: &str) -> bool {
    id.strip_prefix("tacit.dbkey.")
        .is_some_and(|h| h.len() == 32 && h.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Open the database at `path` encrypted, creating the database and its key on
/// first use. An existing database without a key-id sidecar is refused (it is
/// either a plaintext database or an encrypted one whose key name was lost).
pub fn open_encrypted_store(path: &str, storage: &Arc<dyn SecretStorage>) -> CoreResult<Store> {
    let side = sidecar(path);
    let key_id = match std::fs::read_to_string(&side) {
        Ok(s) => {
            let id = s.trim().to_string();
            if !valid_key_id(&id) {
                return Err(CoreError::Config(format!("{side} 内容无效")));
            }
            id
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let non_empty = std::fs::metadata(path)
                .map(|m| m.len() > 0)
                .unwrap_or(false);
            if non_empty {
                let plaintext = tacit_store::is_plaintext_sqlite(Path::new(path))
                    .map_err(|e| CoreError::Store(format!("读取数据库头失败: {e}")))?;
                return Err(CoreError::Config(if plaintext {
                    format!("{path} 是明文数据库，不能以加密模式打开")
                } else {
                    format!("{path} 已加密，但缺少密钥标识文件 {side}；无法解锁")
                }));
            }
            create_key(storage, &side)?
        }
        Err(e) => return Err(CoreError::Store(format!("读取 {side} 失败: {e}"))),
    };
    let key = storage.load_secret(&key_id)?.ok_or_else(|| {
        CoreError::Config(format!(
            "数据库密钥 {key_id} 不在安全存储中；数据库无法解锁"
        ))
    })?;
    let key: Zeroizing<[u8; 32]> = Zeroizing::new(
        key.as_slice()
            .try_into()
            .map_err(|_| CoreError::Crypto("数据库密钥长度无效".into()))?,
    );
    Store::open_encrypted(path, &key)
}

fn create_key(storage: &Arc<dyn SecretStorage>, side: &str) -> CoreResult<String> {
    let id = format!("tacit.dbkey.{}", hex::encode(rand::random::<[u8; 16]>()));
    let key = Zeroizing::new(rand::random::<[u8; 32]>());
    storage.store_secret(&id, key.as_slice())?;
    // Read back before anything depends on it (same rule as device keys).
    match storage.load_secret(&id)? {
        Some(v) if v.as_slice() == key.as_slice() => {}
        _ => {
            let _ = storage.delete_secret(&id);
            return Err(CoreError::Crypto("安全存储未能保存数据库密钥".into()));
        }
    }
    // Sidecar written atomically: a torn file would lock the user out.
    let tmp = format!("{side}.tmp");
    std::fs::write(&tmp, format!("{id}\n"))
        .and_then(|_| std::fs::File::open(&tmp)?.sync_all())
        .and_then(|_| std::fs::rename(&tmp, side))
        .map_err(|e| CoreError::Store(format!("写入 {side} 失败: {e}")))?;
    Ok(id)
}
