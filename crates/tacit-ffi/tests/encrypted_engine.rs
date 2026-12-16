//! Engine-level at-rest encryption (only built with `--features sqlcipher`).
#![cfg(feature = "sqlcipher")]

use std::sync::Arc;

use tacit_crypto::{InMemoryStorage, SecretStorage};
use tacit_ffi::{KeyStorage, TacitEngine};

fn contains(path: &std::path::Path, needle: &[u8]) -> bool {
    let mut all = std::fs::read(path).unwrap();
    for s in ["-wal", "-shm"] {
        if let Ok(b) = std::fs::read(format!("{}{s}", path.display())) {
            all.extend(b);
        }
    }
    all.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn engine_database_is_encrypted_and_key_lives_in_secure_storage() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tacit.db");
    let p = path.to_str().unwrap();
    let keychain: Arc<dyn SecretStorage> = Arc::new(InMemoryStorage::new());
    let peer = {
        let e = TacitEngine::open_with_storage(p, KeyStorage::Secure(keychain.clone())).unwrap();
        e.create_document("secret-doc-name".into(), "note".into())
            .unwrap();
        e.create_block("secret-doc-name".into(), "b".into(), "text".into())
            .unwrap();
        e.apply_user_edit("secret-doc-name".into(), "b".into(), b"hello".to_vec())
            .unwrap();
        e.peer_id().clone()
    };
    assert!(!tacit_store::is_plaintext_sqlite(&path).unwrap());
    assert!(!contains(&path, b"secret-doc-name"));
    let keyid = std::fs::read_to_string(format!("{p}.keyid")).unwrap();
    assert!(keychain.load_secret(keyid.trim()).unwrap().is_some());

    // Same keychain: same identity and data.
    let e = TacitEngine::open_with_storage(p, KeyStorage::Secure(keychain.clone())).unwrap();
    assert_eq!(*e.peer_id(), peer);
    assert_eq!(
        e.get_block_content("secret-doc-name".into(), "b".into())
            .unwrap(),
        b"hello"
    );
    drop(e);

    // Another device's keychain cannot unlock it.
    let other: Arc<dyn SecretStorage> = Arc::new(InMemoryStorage::new());
    assert!(TacitEngine::open_with_storage(p, KeyStorage::Secure(other)).is_err());
    // Losing the sidecar does not silently create a new empty database.
    std::fs::remove_file(format!("{p}.keyid")).unwrap();
    assert!(TacitEngine::open_with_storage(p, KeyStorage::Secure(keychain)).is_err());
}

#[test]
fn existing_plaintext_database_is_migrated() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("old.db");
    let p = path.to_str().unwrap();
    {
        // A 0.2-style plaintext database with content.
        let e = TacitEngine::new(p, "77").unwrap();
        e.create_document("legacy-doc".into(), "note".into())
            .unwrap();
        e.create_block("legacy-doc".into(), "b".into(), "text".into())
            .unwrap();
        e.apply_user_edit("legacy-doc".into(), "b".into(), b"kept".to_vec())
            .unwrap();
        e.request_fast_resume().unwrap();
    }
    assert!(tacit_store::is_plaintext_sqlite(&path).unwrap());
    let keychain: Arc<dyn SecretStorage> = Arc::new(InMemoryStorage::new());
    let e = TacitEngine::open_with_storage(p, KeyStorage::Secure(keychain)).unwrap();
    assert!(!tacit_store::is_plaintext_sqlite(&path).unwrap());
    assert!(!contains(&path, b"legacy-doc"));
    assert_eq!(
        e.get_block_content("legacy-doc".into(), "b".into())
            .unwrap(),
        b"kept"
    );
}
