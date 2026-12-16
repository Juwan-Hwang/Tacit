//! Version-vector semantics that the sync protocol relies on.

use tacit_core::{BlockId, BlockKind, Frontier, FrontierOps, PeerId};
use tacit_crdt::{snapshot_version_vector, BlockDoc};

fn block(peer: u64) -> BlockDoc {
    BlockDoc::new(
        BlockId::new("b"),
        BlockKind::Text,
        &PeerId::new(peer.to_string()),
    )
    .unwrap()
}

fn text(b: &BlockDoc) -> Vec<u8> {
    b.export_render_bytes().unwrap()
}

#[test]
fn version_vector_is_complete_while_frontier_is_heads_only() {
    let a = block(1);
    let b = block(2);
    a.apply_edit(b"hello ").unwrap();
    b.import(&a.export_snapshot().unwrap()).unwrap();
    b.apply_edit(b"world").unwrap();

    let vv_b = b.version_vector();
    assert!(vv_b.get(&PeerId::new("1")).is_some(), "vv includes peer 1");
    assert!(vv_b.get(&PeerId::new("2")).is_some(), "vv includes peer 2");
    // heads only contain the latest op (peer 2), not peer 1
    assert!(b.frontier().unwrap().get(&PeerId::new("1")).is_none());
    assert!(vv_b.covers(&a.version_vector()));
    assert!(!a.version_vector().covers(&vv_b));
}

#[test]
fn delta_since_peer_vv_is_exactly_what_is_missing() {
    let a = block(1);
    let b = block(2);
    a.apply_edit(b"0123456789".repeat(50).as_slice()).unwrap();
    b.import(&a.export_snapshot().unwrap()).unwrap();
    b.apply_edit(b"x").unwrap();

    let delta = b.export_delta_since(&a.version_vector()).unwrap();
    let full = b.export_delta_since(&Frontier::new()).unwrap();
    assert!(
        delta.len() * 4 < full.len(),
        "delta {} vs full {}",
        delta.len(),
        full.len()
    );
    let r = a.import(&delta).unwrap();
    assert!(r.changed && !r.missing_deps);
    assert_eq!(text(&a), text(&b));
    assert_eq!(a.version_vector(), b.version_vector());

    // Nothing missing -> importing the delta again changes nothing.
    let empty = b.export_delta_since(&a.version_vector()).unwrap();
    assert!(!a.import(&empty).unwrap().changed);
}

#[test]
fn delta_since_vv_with_unknown_peers_is_safe() {
    let a = block(1);
    a.apply_edit(b"abc").unwrap();
    let mut since = a.version_vector();
    since.set(PeerId::new("99"), 7); // a peer `a` has never seen
    let delta = a.export_delta_since(&since).unwrap();
    let c = block(3);
    let r = c.import(&delta).unwrap();
    assert!(
        !r.changed,
        "a already covered by `since` -> nothing exported"
    );
}

#[test]
fn snapshot_version_vector_matches_loaded_doc() {
    let a = block(1);
    let b = block(2);
    a.apply_edit(b"one").unwrap();
    b.import(&a.export_snapshot().unwrap()).unwrap();
    b.apply_edit(b"two").unwrap();
    let snap = b.export_snapshot().unwrap();
    assert_eq!(snapshot_version_vector(&snap).unwrap(), b.version_vector());
    // empty doc
    let e = block(5);
    assert!(snapshot_version_vector(&e.export_snapshot().unwrap())
        .unwrap()
        .is_empty());
    // updates are not snapshots
    let upd = b.export_delta_since(&Frontier::new()).unwrap();
    assert!(snapshot_version_vector(&upd).is_err());
    assert!(snapshot_version_vector(b"garbage").is_err());
}

#[test]
fn shallow_doc_cannot_export_history_it_does_not_have() {
    let a = block(1);
    a.apply_edit(b"old history").unwrap();
    let old_vv = a.version_vector();
    a.apply_edit(b" more").unwrap();
    let shallow = a.export_shallow_snapshot(&a.frontier().unwrap()).unwrap();
    let s = BlockDoc::from_snapshot(
        BlockId::new("b"),
        BlockKind::Text,
        &PeerId::new("2"),
        &shallow,
    )
    .unwrap();
    assert_eq!(text(&s), text(&a));
    // Asking a shallow doc for updates from before its root must not silently
    // produce a partial delta: either it errors (caller falls back to a snapshot)
    // or the delta imports cleanly.
    assert!(
        s.export_delta_since(&Frontier::new()).is_err(),
        "export from before the shallow root must fail so callers send a snapshot"
    );
    assert!(s.export_delta_since(&old_vv).is_err());
    // From the root onwards a delta is fine.
    assert!(s.export_delta_since(&s.version_vector()).is_ok());
    let partial = block(6);
    partial
        .import(&a.export_delta_since(&Frontier::new()).unwrap())
        .unwrap();
    let _ = old_vv;
}
