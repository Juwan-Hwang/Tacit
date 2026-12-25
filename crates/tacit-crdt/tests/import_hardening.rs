//! Hostile bytes fed through tacit-crdt's import paths must come back as
//! `Err`, never as a panic.
//!
//! Remote peers hand us snapshots and updates that we import as-is, so every
//! entry point that decodes Loro bytes is covered: [`BlockDoc::import`] and
//! [`MetaDoc::import`] (into empty documents and into documents with local
//! edits), [`BlockDoc::from_snapshot`], [`MetaDoc::from_snapshot`] and
//! [`snapshot_version_vector`].
//!
//! The fixed cases are the reproducers from the Loro issues fixed in loro 1.18+
//! (crafted run-length columns, damaged header counts, and snapshots whose
//! tables are corrupted behind valid checksums). The sweep test corrupts every
//! byte of real Tacit snapshots and updates and repairs the envelope checksum,
//! so each corruption reaches the decoder instead of stopping at the checksum.

use std::panic::{catch_unwind, AssertUnwindSafe};

use loro::{ExportMode, LoroDoc};
use loro_kv_store::compress::{compress, decompress, CompressionType};
use tacit_core::{BlockId, BlockKind, DocId, PeerId};
use tacit_crdt::{snapshot_version_vector, BlockDoc, MetaDoc};

fn pid(n: u64) -> PeerId {
    PeerId(n.to_string())
}

/// Loro's envelope checksum: xxh32 over everything after byte 20, seeded with "LORO".
fn loro_checksum(bytes: &[u8]) -> [u8; 4] {
    xxhash_rust::xxh32::xxh32(bytes, u32::from_le_bytes(*b"LORO")).to_le_bytes()
}

/// Rewrites the envelope checksum so the blob passes the integrity check.
fn fix_envelope_checksum(blob: &mut [u8]) {
    let sum = loro_checksum(&blob[20..]);
    blob[16..20].copy_from_slice(&sum);
}

fn decode_base64(s: &str) -> Vec<u8> {
    fn val(c: u8) -> u32 {
        match c {
            b'A'..=b'Z' => u32::from(c - b'A'),
            b'a'..=b'z' => u32::from(c - b'a') + 26,
            b'0'..=b'9' => u32::from(c - b'0') + 52,
            b'+' => 62,
            b'/' => 63,
            _ => panic!("invalid base64 byte {c}"),
        }
    }
    let digits: Vec<u8> = s.bytes().filter(|&c| c != b'=').collect();
    let mut out = Vec::with_capacity(digits.len() * 3 / 4);
    for chunk in digits.chunks(4) {
        let mut acc = 0u32;
        for (i, &c) in chunk.iter().enumerate() {
            acc |= val(c) << (18 - 6 * i);
        }
        let bytes = acc.to_be_bytes();
        out.extend_from_slice(&bytes[1..chunk.len()]);
    }
    out
}

/// Every tacit-crdt entry point that decodes Loro bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Path {
    /// `BlockDoc::import` into an empty block.
    BlockImportEmpty,
    /// `BlockDoc::import` into a block with local edits.
    BlockImport,
    BlockFromSnapshot,
    /// `MetaDoc::import` into an empty meta document.
    MetaImportEmpty,
    /// `MetaDoc::import` into a meta document with a local block.
    MetaImport,
    MetaFromSnapshot,
    SnapshotVersionVector,
}

const PATHS: [Path; 7] = [
    Path::BlockImportEmpty,
    Path::BlockImport,
    Path::BlockFromSnapshot,
    Path::MetaImportEmpty,
    Path::MetaImport,
    Path::MetaFromSnapshot,
    Path::SnapshotVersionVector,
];

/// Paths that must reject a snapshot whose state or history is corrupted.
/// Importing a snapshot into a document that already has edits only reads its
/// history, and `snapshot_version_vector` only reads its header, so those two
/// may accept a snapshot with a corrupted state table; they must still not panic.
const SNAPSHOT_REJECTING_PATHS: [Path; 4] = [
    Path::BlockImportEmpty,
    Path::BlockFromSnapshot,
    Path::MetaImportEmpty,
    Path::MetaFromSnapshot,
];

/// Runs `bytes` through `path` on a fresh document that already holds local
/// state. Returns whether the import succeeded; panics (failing the test) if
/// tacit-crdt panicked or if a failed import changed the document.
fn feed(path: Path, bytes: &[u8], label: &str) -> bool {
    let outcome = catch_unwind(AssertUnwindSafe(|| match path {
        Path::BlockImportEmpty => {
            let block = BlockDoc::new(BlockId::new("b"), BlockKind::Text, &pid(900)).unwrap();
            let ok = block.import(bytes).is_ok();
            if !ok {
                assert!(
                    block.frontier().unwrap().is_empty(),
                    "{label}: failed import changed the block"
                );
            }
            ok
        }
        Path::BlockImport => {
            let block = BlockDoc::new(BlockId::new("b"), BlockKind::Text, &pid(900)).unwrap();
            block.apply_edit(b"local").unwrap();
            let before = (
                block.frontier().unwrap(),
                block.export_render_bytes().unwrap(),
            );
            let ok = block.import(bytes).is_ok();
            if !ok {
                let after = (
                    block.frontier().unwrap(),
                    block.export_render_bytes().unwrap(),
                );
                assert_eq!(after, before, "{label}: failed import changed the block");
                // The block stays usable after a rejected import.
                block.apply_edit(b"!").unwrap();
                assert_eq!(block.export_render_bytes().unwrap(), b"local!");
            }
            ok
        }
        Path::BlockFromSnapshot => {
            BlockDoc::from_snapshot(BlockId::new("b"), BlockKind::Text, &pid(900), bytes).is_ok()
        }
        Path::MetaImportEmpty => {
            let meta = MetaDoc::new(DocId::new("d"), &pid(901)).unwrap();
            let ok = meta.import(bytes).is_ok();
            if !ok {
                assert!(
                    meta.frontier().unwrap().is_empty(),
                    "{label}: failed import changed the meta doc"
                );
            }
            ok
        }
        Path::MetaImport => {
            let meta = MetaDoc::new(DocId::new("d"), &pid(901)).unwrap();
            meta.add_block(BlockId::new("local"), BlockKind::Text)
                .unwrap();
            meta.commit();
            let before = meta.frontier().unwrap();
            let ok = meta.import(bytes).is_ok();
            if !ok {
                assert_eq!(
                    meta.frontier().unwrap(),
                    before,
                    "{label}: failed import changed the meta doc"
                );
                let ids: Vec<_> = meta
                    .list_blocks()
                    .unwrap()
                    .into_iter()
                    .map(|r| r.block_id)
                    .collect();
                assert_eq!(ids, vec![BlockId::new("local")], "{label}");
            }
            ok
        }
        Path::MetaFromSnapshot => MetaDoc::from_snapshot(DocId::new("d"), &pid(901), bytes).is_ok(),
        Path::SnapshotVersionVector => snapshot_version_vector(bytes).is_ok(),
    }));
    match outcome {
        Ok(ok) => ok,
        Err(_) => panic!("{label}: tacit-crdt panicked in {path:?} instead of returning an error"),
    }
}

fn assert_rejected_everywhere(bytes: &[u8], label: &str) {
    for path in PATHS {
        assert!(
            !feed(path, bytes, label),
            "{label}: {path:?} accepted the input"
        );
    }
}

fn assert_snapshot_rejected(bytes: &[u8], label: &str) {
    for path in PATHS {
        let accepted = feed(path, bytes, label);
        if SNAPSHOT_REJECTING_PATHS.contains(&path) {
            assert!(!accepted, "{label}: {path:?} accepted the snapshot");
        }
    }
}

/// Updates whose run-length columns declare far more rows than their bytes
/// (loro-dev/loro#1349). Older decoders expanded them into GiB-sized vectors.
#[test]
fn crafted_updates_are_rejected() {
    for (label, base64) in [
        (
            "delete start id run",
            "bG9ybwAAAAAAAAAAAAACAODPsigABKMBAA4ADgEQASoAAAAAAAAAAQEAAAAAAAUBAAABABUEBAEDAAYEAAAAAAQACAAADQACAAYXBHR5cGUGaW5saW5lBnN0cm9udwNkb2MJAQICAQADAQGAJgEECAUAAgAEAgYACQQAAwIBBgABEgluZwNkb2MJAQICAQADAQGAJgEECAUAAgAEAgYACfz//P0BBgABEgn/7/n2BwUMAAUGCAEBBwYBACYAAAABAQkh",
        ),
        (
            "position arena run",
            "bG9ybwAAAAAAAAAAAAAAACdVeW4ABKMBAA4ADgEQASoAAAAAAAAAAQEAAAAAAAUBAAABABUEBAEDAAZsb3JvAAAAVlVVVVVVVQEAVbM+kwA9np6engYAAAAAAAAAnp6enp6enp6enp6enp6enp6enp6enp6enp6enp6enp6enp6enp6enp6enp6enp6enp6enp6enp6enqMBAA4ADgEAAAAAAAAAABABKgAAAAAAAAABAQIAAAAABQEAAP0IAQAEBAACAAafjCGNhAUCAQEh",
        ),
    ] {
        assert_rejected_everywhere(&decode_base64(base64), label);
    }
}

/// An update whose header count is damaged, with and without a repaired checksum.
#[test]
fn update_with_damaged_header_is_rejected() {
    let source = LoroDoc::new();
    source.set_peer_id(1).unwrap();
    let text = source.get_text("text");
    text.insert(0, "hello").unwrap();
    source.commit();
    text.insert(5, " world").unwrap();
    source.commit();
    let valid = source.export(ExportMode::all_updates()).unwrap();
    assert_eq!(&valid[40..45], &[0; 5], "update layout changed");

    let mut damaged = valid.clone();
    damaged[40..45].copy_from_slice(&[0xff, 0xff, 0xff, 0xff, 0x0f]);
    let mut crafted = damaged.clone();
    fix_envelope_checksum(&mut crafted);

    assert_rejected_everywhere(&damaged, "damaged header");
    assert_rejected_everywhere(&crafted, "damaged header, valid checksum");

    // The untouched update still imports.
    let block = BlockDoc::new(BlockId::new("b"), BlockKind::Text, &pid(2)).unwrap();
    assert!(block.import(&valid).unwrap().changed);
}

fn size(bytes: &[u8]) -> usize {
    u32::from_le_bytes(bytes[..4].try_into().unwrap()) as usize
}

/// Snapshots whose state or history tables are corrupted behind valid block and
/// envelope checksums (the seven cases of loro-dev/loro#1392). Older decoders
/// panicked on unwraps, out-of-range reads and a history cycle.
#[test]
fn malicious_snapshots_with_valid_checksums_are_rejected() {
    let map = LoroDoc::new();
    map.set_peer_id(1).unwrap();
    map.get_map("m").insert("a", 1).unwrap();
    map.commit();
    let tree = LoroDoc::new();
    tree.set_peer_id(1).unwrap();
    tree.get_tree("t").create(None).unwrap();
    tree.commit();
    let history = LoroDoc::new();
    history.set_peer_id(1).unwrap();
    history.set_change_merge_interval(-1);
    history.get_map("m").insert("a0", 1).unwrap();
    history.commit();
    let other = history.fork();
    other.set_peer_id(2).unwrap();
    other.get_map("m").insert("b0", 2).unwrap();
    history
        .import(&other.export(ExportMode::all_updates()).unwrap())
        .unwrap();
    history.get_map("m").insert("c0", 3).unwrap();
    history.commit();

    // (case, source, corrupt the state table (else the history table), offset, old byte, new byte)
    for (case, source, state, offset, before, after) in [
        ("read-sstable", &map, true, 20, 0, 1),
        ("read-container", &map, true, 0, 0, 1),
        ("import-sstable", &map, false, 60, 0, 16),
        ("export-vv", &map, false, 75, 2, 18),
        ("unwrap-container-id", &tree, true, 11, 3, 1),
        ("unwrap-tree-meta", &tree, true, 16, 3, 1),
        ("dag-cycle", &history, false, 23, 1, 0),
    ] {
        let good = source.export(ExportMode::Snapshot).unwrap();
        // Each snapshot has one block per table. Rewrite that block, recompute
        // its checksum and the table and envelope lengths and checksum.
        let prefix = if state { 26 + size(&good[22..]) } else { 22 };
        let end = prefix + 4 + size(&good[prefix..]);
        let table = &good[prefix + 4..end];
        let index = size(&table[table.len() - 4..]);
        assert_eq!(size(&table[index..]), 1, "{case}: expected a single block");
        let start = size(&table[index + 4..]);
        let key_len = u16::from_le_bytes(table[index + 8..index + 10].try_into().unwrap()) as usize;
        let codec = CompressionType::try_from(table[index + 10 + key_len] & 0x7f).unwrap();
        let mut data = Vec::new();
        decompress(&mut data, table[start..index - 4].to_vec().into(), codec).unwrap();
        assert_eq!(data[offset], before, "{case}: snapshot layout changed");
        data[offset] = after;
        let mut block = Vec::new();
        compress(&mut block, &data, codec);
        let mut updated = table[..start].to_vec();
        updated.extend(&block);
        updated.extend(loro_checksum(&block));
        let index_offset = updated.len() as u32;
        updated.extend(&table[index..table.len() - 4]);
        updated.extend(index_offset.to_le_bytes());
        let mut bad = good[..prefix].to_vec();
        bad.extend((updated.len() as u32).to_le_bytes());
        bad.extend(updated);
        bad.extend(&good[end..]);
        fix_envelope_checksum(&mut bad);

        assert_snapshot_rejected(&bad, case);

        // The intact snapshot still imports through every path.
        for path in PATHS {
            assert!(
                feed(path, &good, case),
                "{case}: {path:?} rejected the intact snapshot"
            );
        }
    }
}

/// Real Tacit encodings: a snapshot, an update and a shallow snapshot of a text
/// block, a todo and a settings snapshot, and a meta-document snapshot and update.
fn tacit_encodings() -> Vec<(&'static str, Vec<u8>)> {
    let text = BlockDoc::new(BlockId::new("t"), BlockKind::Text, &pid(1)).unwrap();
    text.apply_edit("hello 你好".as_bytes()).unwrap();
    let base = text.version_vector();
    text.apply_edit(b", world").unwrap();

    let todo = BlockDoc::new(BlockId::new("todo"), BlockKind::Todo, &pid(2)).unwrap();
    todo.apply_edit(br#"{"text":"buy milk","completed":false}"#)
        .unwrap();
    todo.apply_todo_update(0, true).unwrap();

    let settings = BlockDoc::new(BlockId::new("s"), BlockKind::Settings, &pid(3)).unwrap();
    settings
        .apply_edit(br#"{"theme":"dark","font_size":14}"#)
        .unwrap();

    let meta = MetaDoc::new(DocId::new("d"), &pid(4)).unwrap();
    meta.set_doc_kind("note").unwrap();
    meta.add_block(BlockId::new("t"), BlockKind::Text).unwrap();
    meta.add_block(BlockId::new("todo"), BlockKind::Todo)
        .unwrap();
    meta.commit();
    let meta_base = meta.version_vector();
    meta.move_block(1, 0).unwrap();
    meta.soft_delete(&BlockId::new("t")).unwrap();
    meta.commit();

    vec![
        ("text snapshot", text.export_snapshot().unwrap()),
        ("text update", text.export_delta_since(&base).unwrap()),
        (
            "text shallow snapshot",
            text.export_shallow_snapshot(&text.frontier().unwrap())
                .unwrap(),
        ),
        ("todo snapshot", todo.export_snapshot().unwrap()),
        ("settings snapshot", settings.export_snapshot().unwrap()),
        ("meta snapshot", meta.export_snapshot().unwrap()),
        ("meta update", meta.export_delta_since(&meta_base).unwrap()),
    ]
}

/// Corrupts every byte after the envelope header of each Tacit encoding, keeps
/// the envelope checksum valid, and feeds the result through every import path.
/// Each must return `Ok` or `Err`; none may panic.
#[test]
fn corrupted_tacit_encodings_never_panic() {
    let mut cases = 0usize;
    for (label, good) in tacit_encodings() {
        if !label.contains("shallow") {
            assert!(
                feed(Path::BlockImport, &good, label),
                "{label}: intact encoding rejected"
            );
        }
        for offset in 22..good.len() {
            for mask in [0x01u8, 0xff] {
                let mut bad = good.clone();
                bad[offset] ^= mask;
                fix_envelope_checksum(&mut bad);
                let case = format!("{label}, byte {offset} ^ {mask:#04x}");
                for path in PATHS {
                    feed(path, &bad, &case);
                    cases += 1;
                }
            }
        }
    }
    assert!(cases > 1000, "only {cases} cases ran");
}
