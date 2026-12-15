//! 设备身份生命周期：加载 / 生成 / 迁移 / 重置，私钥默认放在平台安全存储。
//!
//! # 存储形态
//!
//! SQLite `device_identity` 表只保存公钥信息与私钥在安全存储中的引用名
//! （`secret_ref`，形如 `tacit/device-identity/<随机 128 位 hex>`）。每个数据库
//! 有自己的随机引用名，同一台机器上的多个 profile / 测试实例互不冲突。
//!
//! | 选择 | 私钥位置 | 适用 |
//! |------|----------|------|
//! | [`KeyStorage::Secure`] | 平台钥匙串 / 宿主注入的 Keystore | **默认、生产** |
//! | [`KeyStorage::InsecurePlaintextDatabase`] | SQLite 明文 | 只有宿主显式选择时 |
//!
//! # 迁移
//!
//! 0.1.x 的数据库把私钥明文存在 SQLite 中。选择安全存储打开这样的数据库时：
//! 1. 把私钥写入安全存储；
//! 2. 读回并逐字节校验；
//! 3. 在一条 `UPDATE` 中写入引用名并把两列私钥置 NULL（`secure_delete` + WAL 截断）。
//!
//! 任一步失败都不会删除明文副本，下次启动重试。崩溃最多留下一个孤立的钥匙串条目。
//!
//! # 安全默认
//!
//! - 安全存储读取失败（例如钥匙串被锁定）时**不会**回退到明文，而是返回错误。
//! - 数据库有身份记录但钥匙串里找不到私钥时返回错误，不会静默生成新身份
//!   （那会让所有已配对设备拒绝本机）。需要宿主显式调用 [`reset_identity`]。

use std::sync::Arc;
use std::time::SystemTime;

use rand::RngCore;
use tacit_core::{CoreError, CoreResult};
use tacit_crypto::{
    deserialize_identity, serialize_identity, DeviceIdentity, SecretStorage, StaticKeypair,
};
use tacit_store::{dao, Store};
use zeroize::Zeroizing;

/// 私钥存放位置。
#[derive(Clone)]
pub enum KeyStorage {
    /// 平台安全存储（桌面钥匙串、或宿主注入的 iOS Keychain / Android Keystore）。
    Secure(Arc<dyn SecretStorage>),
    /// **不安全**：私钥明文存放在 SQLite 数据库中。任何能读取数据库文件的人都能
    /// 冒充本设备。仅用于没有安全存储且宿主明确接受该风险的场景。
    InsecurePlaintextDatabase,
}

impl std::fmt::Debug for KeyStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Secure(_) => f.write_str("KeyStorage::Secure"),
            Self::InsecurePlaintextDatabase => f.write_str("KeyStorage::InsecurePlaintextDatabase"),
        }
    }
}

/// 平台默认安全存储。
///
/// - macOS / Windows / Linux 且启用 `keyring` feature（默认启用）：系统钥匙串
///   （Keychain / Credential Manager / Secret Service）。
/// - 其他平台（iOS、Android）：没有可用默认值，返回错误，宿主必须注入
///   `ForeignSecretStorage`，或显式选择不安全模式。
pub fn platform_secret_storage(service: &str) -> CoreResult<Arc<dyn SecretStorage>> {
    #[cfg(all(
        feature = "keyring",
        any(target_os = "macos", target_os = "windows", target_os = "linux")
    ))]
    {
        Ok(Arc::new(tacit_crypto::KeyringStorage::new(service)))
    }
    #[cfg(not(all(
        feature = "keyring",
        any(target_os = "macos", target_os = "windows", target_os = "linux")
    )))]
    {
        let _ = service;
        Err(CoreError::Config(
            "当前平台没有内置安全存储：请注入 ForeignSecretStorage（iOS Keychain / Android Keystore），\
             或显式选择 InsecurePlaintextDatabase"
                .into(),
        ))
    }
}

fn new_secret_ref() -> String {
    let mut r = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut r);
    format!("tacit/device-identity/{}", hex::encode(r))
}

fn identity_from_plaintext(rec: &dao::DeviceIdentityRecord) -> CoreResult<DeviceIdentity> {
    let keys = rec
        .plaintext
        .as_ref()
        .ok_or_else(|| CoreError::Crypto("身份记录不含明文私钥".into()))?;
    let public: [u8; 32] = rec
        .static_public
        .as_slice()
        .try_into()
        .map_err(|_| CoreError::Crypto("数据库中存储的静态公钥长度不正确".into()))?;
    let static_kp = StaticKeypair {
        private: *keys.static_private,
        public,
    };
    DeviceIdentity::from_keys(&*keys.signing_key, static_kp, &rec.binding_proof)
}

/// 把安全存储里取出的身份与数据库公钥信息交叉校验，防止钥匙串条目被替换/串号。
fn check_matches_record(id: &DeviceIdentity, rec: &dao::DeviceIdentityRecord) -> CoreResult<()> {
    let static_ok = id.static_keypair().public.as_slice() == rec.static_public.as_slice();
    let vk_ok = rec.verifying_key.is_none_or(|vk| vk == id.public_key());
    if static_ok && vk_ok {
        Ok(())
    } else {
        Err(CoreError::Crypto(
            "安全存储中的设备私钥与数据库记录的公钥不一致，拒绝加载".into(),
        ))
    }
}

/// 写入安全存储并读回校验。
fn store_and_verify(
    storage: &dyn SecretStorage,
    secret_ref: &str,
    id: &DeviceIdentity,
) -> CoreResult<()> {
    let bytes = serialize_identity(id);
    storage.store_secret(secret_ref, &bytes[..])?;
    let back = storage
        .load_secret(secret_ref)?
        .ok_or_else(|| CoreError::Crypto("安全存储写入后读回为空".into()))?;
    if back.as_slice() != &bytes[..] {
        let _ = storage.delete_secret(secret_ref);
        return Err(CoreError::Crypto("安全存储读回内容与写入不一致".into()));
    }
    Ok(())
}

/// 加载设备身份；不存在时生成并保存；0.1.x 明文身份按需迁移到安全存储。
pub fn load_or_create_identity(store: &Store, storage: &KeyStorage) -> CoreResult<DeviceIdentity> {
    let existing = {
        let conn = store.conn();
        dao::load_device_identity(&conn)?
    };
    match (existing, storage) {
        // ---- 已有身份 ----
        (Some(rec), KeyStorage::Secure(secure)) => match (&rec.secret_ref, &rec.plaintext) {
            (Some(secret_ref), None) => {
                let bytes = secure.load_secret(secret_ref)?.ok_or_else(|| {
                    CoreError::Crypto(format!(
                        "数据库记录的设备私钥 {secret_ref} 在安全存储中不存在。\
                         如果确认要以新身份重新加入（需要重新配对），请调用 reset_device_identity"
                    ))
                })?;
                let id = deserialize_identity(bytes)?;
                check_matches_record(&id, &rec)?;
                Ok(id)
            }
            (None, Some(_)) => {
                // 0.1.x 明文身份 → 迁移
                let id = identity_from_plaintext(&rec)?;
                let secret_ref = new_secret_ref();
                store_and_verify(secure.as_ref(), &secret_ref, &id)?;
                let conn = store.conn();
                dao::scrub_plaintext_identity(&conn, &secret_ref, &id.public_key())?;
                tracing::info!("设备私钥已从数据库明文迁移到平台安全存储");
                Ok(id)
            }
            _ => Err(CoreError::Store("device_identity 记录形态损坏".into())),
        },
        (Some(rec), KeyStorage::InsecurePlaintextDatabase) => {
            if rec.plaintext.is_none() {
                return Err(CoreError::Config(
                    "该数据库的设备私钥保存在安全存储中，不能以不安全模式打开".into(),
                ));
            }
            tracing::warn!("以 InsecurePlaintextDatabase 模式加载设备身份：私钥明文保存在数据库中");
            identity_from_plaintext(&rec)
        }
        // ---- 首次启动 ----
        (None, KeyStorage::Secure(secure)) => {
            let id = DeviceIdentity::generate()?;
            let secret_ref = new_secret_ref();
            store_and_verify(secure.as_ref(), &secret_ref, &id)?;
            let rec = dao::DeviceIdentityRecord {
                verifying_key: Some(id.public_key()),
                plaintext: None,
                secret_ref: Some(secret_ref.clone()),
                static_public: id.static_keypair().public.to_vec(),
                binding_proof: id.binding_proof().to_vec(),
                created_at: SystemTime::now(),
            };
            let conn = store.conn();
            if let Err(e) = dao::save_device_identity(&conn, &rec) {
                drop(conn);
                let _ = secure.delete_secret(&secret_ref);
                return Err(e);
            }
            Ok(id)
        }
        (None, KeyStorage::InsecurePlaintextDatabase) => {
            tracing::warn!(
                "以 InsecurePlaintextDatabase 模式生成设备身份：私钥将明文保存在数据库中"
            );
            let id = DeviceIdentity::generate()?;
            let rec = dao::DeviceIdentityRecord {
                verifying_key: Some(id.public_key()),
                plaintext: Some(dao::PlaintextIdentityKeys {
                    signing_key: Zeroizing::new(id.signing_key_bytes()),
                    static_private: Zeroizing::new(id.static_keypair().private),
                }),
                secret_ref: None,
                static_public: id.static_keypair().public.to_vec(),
                binding_proof: id.binding_proof().to_vec(),
                created_at: SystemTime::now(),
            };
            let conn = store.conn();
            dao::save_device_identity(&conn, &rec)?;
            Ok(id)
        }
    }
}

/// 删除本机设备身份（数据库记录 + 安全存储条目）。下次打开时生成新身份，
/// 所有已配对设备都需要重新配对。
pub fn reset_identity(store: &Store, storage: &KeyStorage) -> CoreResult<()> {
    let conn = store.conn();
    if let Some(rec) = dao::load_device_identity(&conn)? {
        if let (Some(secret_ref), KeyStorage::Secure(secure)) = (&rec.secret_ref, storage) {
            secure.delete_secret(secret_ref)?;
        }
    }
    dao::delete_device_identity(&conn)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tacit_crypto::InMemoryStorage;

    fn secure() -> (Arc<InMemoryStorage>, KeyStorage) {
        let mem = Arc::new(InMemoryStorage::new());
        (mem.clone(), KeyStorage::Secure(mem))
    }

    #[test]
    fn secure_default_never_writes_private_key_to_database() {
        let store = Store::open_memory().unwrap();
        let (_mem, ks) = secure();
        let id = load_or_create_identity(&store, &ks).unwrap();
        let conn = store.conn();
        let rec = dao::load_device_identity(&conn).unwrap().unwrap();
        assert!(rec.plaintext.is_none());
        assert!(rec
            .secret_ref
            .unwrap()
            .starts_with("tacit/device-identity/"));
        assert_eq!(rec.verifying_key, Some(id.public_key()));
        let raw: (Option<Vec<u8>>, Option<Vec<u8>>) = conn
            .query_row(
                "SELECT signing_key, static_private FROM device_identity",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(raw, (None, None));
    }

    #[test]
    fn identity_is_stable_across_reopen() {
        let store = Store::open_memory().unwrap();
        let (_mem, ks) = secure();
        let a = load_or_create_identity(&store, &ks).unwrap();
        let b = load_or_create_identity(&store, &ks).unwrap();
        assert_eq!(a.public_key(), b.public_key());
        assert_eq!(a.peer_id(), b.peer_id());
    }

    #[test]
    fn legacy_plaintext_identity_is_migrated_and_scrubbed() {
        let store = Store::open_memory().unwrap();
        let legacy =
            load_or_create_identity(&store, &KeyStorage::InsecurePlaintextDatabase).unwrap();
        let (mem, ks) = secure();
        let migrated = load_or_create_identity(&store, &ks).unwrap();
        assert_eq!(
            migrated.public_key(),
            legacy.public_key(),
            "迁移不能改变身份"
        );
        let rec = dao::load_device_identity(&store.conn()).unwrap().unwrap();
        assert!(rec.plaintext.is_none(), "迁移后数据库不得残留明文私钥");
        let stored = mem.load_secret(rec.secret_ref.as_deref().unwrap()).unwrap();
        assert!(stored.is_some());
        // 迁移后不能再以不安全模式打开
        assert!(load_or_create_identity(&store, &KeyStorage::InsecurePlaintextDatabase).is_err());
    }

    #[test]
    fn missing_secret_is_an_error_not_a_new_identity() {
        let store = Store::open_memory().unwrap();
        let (_mem, ks) = secure();
        let id = load_or_create_identity(&store, &ks).unwrap();
        let (_other_mem, other) = secure(); // 空的安全存储（例如钥匙串被清空）
        let err = load_or_create_identity(&store, &other).unwrap_err();
        assert!(err.to_string().contains("reset_device_identity"), "{err}");
        // 显式重置后才会生成新身份
        reset_identity(&store, &ks).unwrap();
        let new_id = load_or_create_identity(&store, &other).unwrap();
        assert_ne!(new_id.public_key(), id.public_key());
    }

    #[test]
    fn tampered_secret_is_rejected() {
        let store = Store::open_memory().unwrap();
        let (mem, ks) = secure();
        load_or_create_identity(&store, &ks).unwrap();
        let rec = dao::load_device_identity(&store.conn()).unwrap().unwrap();
        // 用另一个身份覆盖钥匙串条目
        let other = DeviceIdentity::generate().unwrap();
        mem.store_secret(
            rec.secret_ref.as_deref().unwrap(),
            &serialize_identity(&other)[..],
        )
        .unwrap();
        assert!(load_or_create_identity(&store, &ks).is_err());
    }

    struct FailingStorage;
    impl SecretStorage for FailingStorage {
        fn store_secret(&self, _: &str, _: &[u8]) -> CoreResult<()> {
            Err(CoreError::Crypto("keychain locked".into()))
        }
        fn load_secret(&self, _: &str) -> CoreResult<Option<Zeroizing<Vec<u8>>>> {
            Err(CoreError::Crypto("keychain locked".into()))
        }
        fn delete_secret(&self, _: &str) -> CoreResult<()> {
            Ok(())
        }
    }

    #[test]
    fn storage_failure_does_not_fall_back_to_plaintext() {
        let store = Store::open_memory().unwrap();
        let ks = KeyStorage::Secure(Arc::new(FailingStorage));
        assert!(load_or_create_identity(&store, &ks).is_err());
        assert!(dao::load_device_identity(&store.conn()).unwrap().is_none());
        // 迁移失败时明文副本必须保留，等待下次重试
        load_or_create_identity(&store, &KeyStorage::InsecurePlaintextDatabase).unwrap();
        assert!(load_or_create_identity(&store, &ks).is_err());
        let rec = dao::load_device_identity(&store.conn()).unwrap().unwrap();
        assert!(rec.plaintext.is_some());
    }
}
