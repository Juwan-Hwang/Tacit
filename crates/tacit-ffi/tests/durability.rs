//! Local edits survive dropping the engine (write-behind blocks are flushed).
use tacit_ffi::TacitEngine;

#[test]
fn edits_survive_engine_drop_without_network() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("d.db");
    let p = p.to_str().unwrap();
    {
        let e = TacitEngine::new(p, "5").unwrap();
        e.create_document("d".into(), "note".into()).unwrap();
        e.create_block("d".into(), "b".into(), "text".into())
            .unwrap();
        e.apply_user_edit("d".into(), "b".into(), b"persist me".to_vec())
            .unwrap();
        // no flush, no network: dropped right after the edit
    }
    let e = TacitEngine::new(p, "5").unwrap();
    assert_eq!(
        e.get_block_content("d".into(), "b".into()).unwrap(),
        b"persist me"
    );
}

#[test]
fn explicit_flush_persists_before_drop() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("f.db");
    let p = p.to_str().unwrap();
    let e = TacitEngine::new(p, "6").unwrap();
    e.create_document("d".into(), "note".into()).unwrap();
    e.create_block("d".into(), "b".into(), "text".into())
        .unwrap();
    e.apply_user_edit("d".into(), "b".into(), b"x".to_vec())
        .unwrap();
    assert_eq!(e.flush().unwrap(), 1);
    assert_eq!(e.flush().unwrap(), 0);
    // A second engine on the same file sees the flushed edit while the first lives.
    let other = TacitEngine::new(p, "6").unwrap();
    assert_eq!(
        other.get_block_content("d".into(), "b".into()).unwrap(),
        b"x"
    );
}
