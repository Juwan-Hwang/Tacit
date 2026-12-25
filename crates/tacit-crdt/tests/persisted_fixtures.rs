//! Snapshots and updates already persisted by Tacit keep importing.
//!
//! `tests/fixtures/loro-1.13.6/` holds bytes exported through tacit-crdt at
//! commit 2259e25 (the 0.1.0 release), which encoded with loro 1.13.6: text,
//! todo and settings block snapshots, a text update and shallow snapshot, a log
//! update, and a meta-document snapshot and update.

use tacit_core::{BlockId, BlockKind, DocId, PeerId};
use tacit_crdt::{snapshot_version_vector, BlockDoc, MetaDoc};

fn pid(n: u64) -> PeerId {
    PeerId(n.to_string())
}

macro_rules! fixture {
    ($name:literal) => {
        include_bytes!(concat!("fixtures/loro-1.13.6/", $name)).as_slice()
    };
}

fn render_json(block: &BlockDoc) -> serde_json::Value {
    serde_json::from_slice(&block.export_render_bytes().unwrap()).unwrap()
}

#[test]
fn text_snapshot_update_and_shallow_snapshot_import() {
    let snapshot = fixture!("text.snapshot");
    let block =
        BlockDoc::from_snapshot(BlockId::new("text"), BlockKind::Text, &pid(10), snapshot).unwrap();
    assert_eq!(
        block.export_render_bytes().unwrap(),
        "hello 你好".as_bytes()
    );
    assert_eq!(
        snapshot_version_vector(snapshot).unwrap(),
        block.version_vector()
    );

    let result = block.import(fixture!("text.update")).unwrap();
    assert!(result.changed);
    assert!(!result.missing_deps);
    assert_eq!(
        block.export_render_bytes().unwrap(),
        "hello 你好, world".as_bytes()
    );

    // The same bytes through `import` on an empty document.
    let fresh = BlockDoc::new(BlockId::new("text"), BlockKind::Text, &pid(11)).unwrap();
    fresh.import(snapshot).unwrap();
    fresh.import(fixture!("text.update")).unwrap();
    assert_eq!(fresh.frontier().unwrap(), block.frontier().unwrap());

    let shallow = BlockDoc::new(BlockId::new("text"), BlockKind::Text, &pid(12)).unwrap();
    shallow.import(fixture!("text.shallow_snapshot")).unwrap();
    assert_eq!(
        shallow.export_render_bytes().unwrap(),
        "hello 你好, world".as_bytes()
    );

    // Imported documents keep editing and re-exporting.
    block.apply_edit(b"!").unwrap();
    let again = BlockDoc::from_snapshot(
        BlockId::new("text"),
        BlockKind::Text,
        &pid(13),
        &block.export_snapshot().unwrap(),
    )
    .unwrap();
    assert_eq!(
        again.export_render_bytes().unwrap(),
        "hello 你好, world!".as_bytes()
    );
}

#[test]
fn todo_settings_and_log_import() {
    let todo = BlockDoc::from_snapshot(
        BlockId::new("todo"),
        BlockKind::Todo,
        &pid(10),
        fixture!("todo.snapshot"),
    )
    .unwrap();
    assert_eq!(
        render_json(&todo),
        serde_json::json!([
            {"text": "buy milk", "completed": true},
            {"text": "call mom", "completed": false},
        ])
    );
    todo.apply_todo_update(1, true).unwrap();
    assert_eq!(render_json(&todo)[1]["completed"], true);

    let settings = BlockDoc::from_snapshot(
        BlockId::new("settings"),
        BlockKind::Settings,
        &pid(10),
        fixture!("settings.snapshot"),
    )
    .unwrap();
    assert_eq!(
        render_json(&settings),
        serde_json::json!({"theme": "dark", "font_size": 14})
    );

    let log = BlockDoc::new(BlockId::new("log"), BlockKind::Log, &pid(10)).unwrap();
    assert!(log.import(fixture!("log.update")).unwrap().changed);
    assert_eq!(
        render_json(&log),
        serde_json::json!([{"msg": "boot"}, {"msg": "sync"}])
    );
}

#[test]
fn meta_snapshot_and_update_import() {
    let snapshot = fixture!("meta.snapshot");
    let meta = MetaDoc::from_snapshot(DocId::new("doc"), &pid(10), snapshot).unwrap();
    assert_eq!(meta.doc_kind().as_deref(), Some("note"));
    assert_eq!(
        snapshot_version_vector(snapshot).unwrap(),
        meta.version_vector()
    );
    let blocks: Vec<_> = meta
        .list_blocks()
        .unwrap()
        .into_iter()
        .map(|r| (r.block_id.as_str().to_string(), r.kind, r.deleted))
        .collect();
    assert_eq!(
        blocks,
        vec![
            ("settings".to_string(), BlockKind::Settings, false),
            ("text".to_string(), BlockKind::Text, false),
            ("todo".to_string(), BlockKind::Todo, true),
        ]
    );

    let result = meta.import(fixture!("meta.update")).unwrap();
    assert!(result.changed);
    assert!(!result.missing_deps);
    let active: Vec<_> = meta
        .list_active_blocks()
        .unwrap()
        .into_iter()
        .map(|r| r.block_id.as_str().to_string())
        .collect();
    assert_eq!(active, vec!["settings", "text", "log"]);

    // Same bytes through `import` on an empty meta document.
    let fresh = MetaDoc::new(DocId::new("doc"), &pid(11)).unwrap();
    fresh.import(snapshot).unwrap();
    fresh.import(fixture!("meta.update")).unwrap();
    assert_eq!(fresh.frontier().unwrap(), meta.frontier().unwrap());
}
