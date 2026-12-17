//! SQLCipher at-rest encryption (only built with `--features sqlcipher`).
#![cfg(feature = "sqlcipher")]

use std::time::SystemTime;

use tacit_core::{DocId, Frontier};
use tacit_store::{dao, encryption, is_plaintext_sqlite, Store};

const MARKER: &str = "very-secret-document-id-4b1d";

fn doc(id: &str) -> dao::DocRecord {
    dao::DocRecord {
        doc_id: DocId::new(id),
        kind: "note".into(),
        current_frontier: Frontier::new(),
        current_snapshot_id: None,
        updated_at: SystemTime::now(),
    }
}

fn has_marker(store: &Store) -> bool {
    dao::get_doc(&store.conn(), &DocId::new(MARKER))
        .unwrap()
        .is_some()
}

fn file_contains(path: &std::path::Path, needle: &str) -> bool {
    let mut all = std::fs::read(path).unwrap();
    for s in ["-wal", "-shm"] {
        if let Ok(b) = std::fs::read(format!("{}{s}", path.display())) {
            all.extend(b);
        }
    }
    all.windows(needle.len()).any(|w| w == needle.as_bytes())
}

#[test]
fn sqlcipher_is_linked() {
    let v = encryption::sqlcipher_version().unwrap();
    assert!(!v.is_empty());
}

#[test]
fn encrypted_database_roundtrip_and_wrong_key() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("enc.db");
    let p = path.to_str().unwrap();
    let key = [7u8; 32];
    {
        let s = Store::open_encrypted(p, &key).unwrap();
        dao::upsert_doc(&s.conn(), &doc(MARKER)).unwrap();
        // While open, the WAL holds the newest pages: it must be encrypted too.
        assert!(
            !file_contains(&path, MARKER),
            "plaintext leaked to disk (WAL)"
        );
    }
    assert!(!is_plaintext_sqlite(&path).unwrap());
    assert!(!file_contains(&path, MARKER), "plaintext leaked to disk");
    let s = Store::open_encrypted(p, &key).unwrap();
    assert!(has_marker(&s));
    drop(s);
    assert!(
        Store::open_encrypted(p, &[8u8; 32]).is_err(),
        "wrong key must not open the database"
    );
    assert!(Store::open(p).is_err(), "no key must not open the database");
}

#[test]
fn plaintext_and_encrypted_databases_do_not_open_each_other() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("plain.db");
    let p = path.to_str().unwrap();
    {
        let s = Store::open(p).unwrap();
        dao::upsert_doc(&s.conn(), &doc(MARKER)).unwrap();
    }
    assert!(is_plaintext_sqlite(&path).unwrap());
    assert!(Store::open_encrypted(p, &[42u8; 32]).is_err());
    // The refused database is left untouched.
    assert!(is_plaintext_sqlite(&path).unwrap());
    assert!(has_marker(&Store::open(p).unwrap()));
}
