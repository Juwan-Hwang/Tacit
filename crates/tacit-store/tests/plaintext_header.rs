use tacit_store::{is_plaintext_sqlite, Store};

#[test]
fn detects_plaintext_sqlite_header() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing.db");
    assert!(!is_plaintext_sqlite(&missing).unwrap());
    let empty = dir.path().join("empty.db");
    std::fs::write(&empty, b"").unwrap();
    assert!(!is_plaintext_sqlite(&empty).unwrap());
    let junk = dir.path().join("junk.db");
    std::fs::write(&junk, [0xAAu8; 4096]).unwrap();
    assert!(!is_plaintext_sqlite(&junk).unwrap());
    let real = dir.path().join("real.db");
    drop(Store::open(real.to_str().unwrap()).unwrap());
    assert!(is_plaintext_sqlite(&real).unwrap());
}
