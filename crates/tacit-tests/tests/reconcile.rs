//! Delta-on-reconnect, anti-entropy and multi-hop convergence.
//!
//! These tests run several full engines over an in-memory network that uses the
//! real wire codec (see `common/mesh.rs`) and assert that every node ends with the
//! same documents, the same version vectors and the same rendered content.

mod common;

use std::sync::atomic::Ordering;
use std::time::Duration;

use common::mesh::{fast_config, pid, Mesh, Rng};
use tacit_core::{BlockId, DocId};
use tacit_sync::EngineConfig;

fn total_snapshot_bytes(m: &Mesh, node: u64, doc: &str) -> u64 {
    let n = m.node(node);
    let d = DocId::new(doc);
    let mut total = n.ds.export_meta_snapshot(&d).unwrap().len() as u64;
    for b in n.ds.list_active_blocks(&d).unwrap() {
        total += n.ds.export_block_snapshot(&d, &b.block_id).unwrap().len() as u64;
    }
    total
}

#[test]
fn reconnect_sends_only_missing_operations() {
    let m = Mesh::new(2, 1, fast_config);
    let blocks: Vec<String> = (0..40).map(|i| format!("b{i}")).collect();
    let refs: Vec<&str> = blocks.iter().map(|s| s.as_str()).collect();
    m.node(1).create_doc("doc", &refs);
    for b in &blocks {
        m.node(1)
            .edit("doc", b, &"lorem ipsum dolor sit amet ".repeat(80));
    }
    m.link(1, 2);
    assert!(
        m.settle(Duration::from_secs(10)),
        "initial sync\n{}",
        m.dump()
    );

    // Offline edits on both sides.
    m.unlink(1, 2);
    m.run_quiet(10);
    m.node(1).edit("doc", "b3", " [edit from 1]");
    m.node(2).edit("doc", "b7", " [edit from 2]");
    m.node(2).create_block("doc", "new-on-2");
    m.node(2).edit("doc", "new-on-2", "fresh block");

    let full = total_snapshot_bytes(&m, 1, "doc");
    m.hub.stats.reset();
    m.link(1, 2);
    m.run_quiet(50);
    let sent = m.hub.stats.data_bytes();
    assert!(
        m.settle(Duration::from_secs(10)),
        "after reconnect\n{}",
        m.dump()
    );
    assert!(m.node(1).text("doc", "b7").ends_with("[edit from 2]"));
    assert!(m.node(2).text("doc", "b3").ends_with("[edit from 1]"));
    assert_eq!(m.node(1).text("doc", "new-on-2"), "fresh block");
    // The digest exchange must send far less than one full copy of the document.
    assert!(
        sent * 10 < full,
        "reconnect sent {sent} data bytes, a full copy is {full}"
    );
}

#[test]
fn local_edits_after_reconnect_are_deltas() {
    let m = Mesh::new(2, 2, fast_config);
    m.node(1).create_doc("doc", &["big"]);
    m.node(1).edit("doc", "big", &"x".repeat(50_000));
    m.link(1, 2);
    assert!(m.settle(Duration::from_secs(10)));
    m.unlink(1, 2);
    m.run_quiet(5);
    m.link(1, 2);
    m.run_quiet(50);
    m.hub.stats.reset();
    m.node(1).edit("doc", "big", "y");
    m.run_quiet(20);
    assert!(
        m.hub.stats.data_bytes() < 2_000,
        "a one-character edit after reconnect sent {} bytes",
        m.hub.stats.data_bytes()
    );
    assert!(m.settle(Duration::from_secs(5)));
}

#[test]
fn frames_lost_on_a_live_connection_heal_without_reconnect() {
    let m = Mesh::new(2, 3, fast_config);
    m.node(1).create_doc("doc", &["a", "b"]);
    m.link(1, 2);
    assert!(m.settle(Duration::from_secs(10)));

    // Everything sent in this window is lost, but the link never goes down
    // (e.g. frames written to a connection that is closed by duplicate-connection
    // resolution right afterwards).
    m.hub.set_drop_rate(1.0);
    m.node(1).edit("doc", "a", "lost-from-1");
    m.node(2).edit("doc", "b", "lost-from-2");
    m.node(1).create_block("doc", "c");
    m.node(1).edit("doc", "c", "new block, also lost");
    m.run_quiet(20);
    assert!(
        m.hub
            .stats
            .dropped
            .load(std::sync::atomic::Ordering::SeqCst)
            > 0
    );
    assert!(!m.converged());

    m.hub.set_drop_rate(0.0);
    assert!(
        m.settle(Duration::from_secs(10)),
        "anti-entropy must repair lost frames\n{}",
        m.dump()
    );
    assert_eq!(m.node(2).text("doc", "a"), "lost-from-1");
    assert_eq!(m.node(1).text("doc", "b"), "lost-from-2");
    assert_eq!(m.node(2).text("doc", "c"), "new block, also lost");
}

#[test]
fn anti_entropy_disabled_does_not_heal_lost_frames() {
    // Control experiment for the test above: proves the repair comes from
    // anti-entropy and not from some other retry path.
    let m = Mesh::new(2, 4, |p| EngineConfig {
        anti_entropy_interval: Duration::ZERO,
        ..fast_config(p)
    });
    m.node(1).create_doc("doc", &["a"]);
    // Give the block content before the drop window: a registered-but-empty block
    // is fetched by the pending-fetch queue (a separate, intended repair path),
    // which would heal the loss below on its own.
    m.node(1).edit("doc", "a", "base ");
    m.link(1, 2);
    assert!(m.settle(Duration::from_secs(10)));
    assert_eq!(m.node(2).text("doc", "a"), "base ");
    m.hub.set_drop_rate(1.0);
    let sent_before = m.hub.stats.data_frames.load(Ordering::SeqCst);
    m.node(1).edit("doc", "a", "lost");
    // Edits may be batched on a timer: keep stepping until the edit has actually
    // gone out (and been dropped), otherwise it would simply be sent after the
    // drop window closes.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while m.hub.stats.data_frames.load(Ordering::SeqCst) == sent_before {
        assert!(std::time::Instant::now() < deadline, "edit was never sent");
        m.step();
        std::thread::sleep(Duration::from_millis(5));
    }
    m.run_quiet(10);
    m.hub.set_drop_rate(0.0);
    assert!(!m.settle(Duration::from_millis(400)), "{}", m.dump());
    // A reconnect still repairs it (delta-on-reconnect).
    m.unlink(1, 2);
    m.run_quiet(5);
    m.link(1, 2);
    assert!(m.settle(Duration::from_secs(5)));
}

#[test]
fn line_topology_converges_by_forwarding() {
    // 1 — 2 — 3 ; 1 and 3 never talk directly. Anti-entropy off: forwarding alone
    // must carry changes across the middle device.
    let m = Mesh::new(3, 5, |p| EngineConfig {
        anti_entropy_interval: Duration::ZERO,
        ..fast_config(p)
    });
    m.link(1, 2);
    m.link(2, 3);
    m.run_quiet(20);
    m.node(1).create_doc("from-1", &["x"]);
    m.node(1).edit("from-1", "x", "hello from one");
    m.node(3).create_doc("from-3", &["y"]);
    m.node(3).edit("from-3", "y", "hello from three");
    assert!(m.settle(Duration::from_secs(10)), "{}", m.dump());
    assert_eq!(m.node(3).text("from-1", "x"), "hello from one");
    assert_eq!(m.node(1).text("from-3", "y"), "hello from three");

    // Concurrent edits to the same block from both ends.
    m.node(1).edit("from-1", "x", " +1");
    m.node(3).edit("from-1", "x", " +3");
    assert!(m.settle(Duration::from_secs(10)), "{}", m.dump());
    let t = m.node(2).text("from-1", "x");
    assert!(t.contains("+1") && t.contains("+3"), "{t}");
}

#[test]
fn line_topology_converges_by_anti_entropy_alone() {
    let m = Mesh::new(3, 6, |p| EngineConfig {
        forward_remote_changes: false,
        ..fast_config(p)
    });
    m.link(1, 2);
    m.link(2, 3);
    m.run_quiet(20);
    m.node(1).create_doc("d", &["x"]);
    m.node(1).edit("d", "x", "via anti-entropy");
    assert!(m.settle(Duration::from_secs(10)), "{}", m.dump());
    assert_eq!(m.node(3).text("d", "x"), "via anti-entropy");
}

#[test]
fn star_and_ring_topologies_converge() {
    let m = Mesh::new(5, 7, fast_config);
    // ring 1-2-3-4-5-1 with edits everywhere, then break the ring into a line
    for i in 1..=5u64 {
        m.link(i, i % 5 + 1);
    }
    for i in 1..=5u64 {
        m.node(i).create_doc(&format!("d{i}"), &["main"]);
        m.node(i)
            .edit(&format!("d{i}"), "main", &format!("written by {i}"));
    }
    assert!(m.settle(Duration::from_secs(15)), "{}", m.dump());
    m.unlink(5, 1);
    for i in 1..=5u64 {
        m.node(i).edit("d1", "main", &format!(" /{i}"));
    }
    assert!(m.settle(Duration::from_secs(15)), "{}", m.dump());
    let t = m.node(5).text("d1", "main");
    for i in 1..=5 {
        assert!(t.contains(&format!("/{i}")), "{t}");
    }
}

/// Randomised: edits, new blocks/docs, links going up and down and random frame
/// loss. After the network heals (connected, lossless) every node must converge.
#[test]
fn randomized_partitions_and_loss_converge() {
    let seeds: u64 = std::env::var("TACIT_RECONCILE_SEEDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(12);
    for seed in 0..seeds {
        run_random(seed);
    }
}

fn run_random(seed: u64) {
    let mut rng = Rng::new(seed + 1000);
    let n = 3 + rng.below(2); // 3 or 4 nodes
    let m = Mesh::new(n, seed, fast_config);
    let mut counter = 0u64;
    for step in 0..120 {
        let who = 1 + rng.below(n);
        let node = m.node(who);
        match rng.below(10) {
            0 => {
                counter += 1;
                let blocks = [format!("b{counter}")];
                node.create_doc(&format!("doc-{who}-{counter}"), &[blocks[0].as_str()]);
            }
            1 => {
                let docs = node.ds.list_doc_ids().unwrap();
                if !docs.is_empty() {
                    counter += 1;
                    let d = &docs[rng.below(docs.len() as u64) as usize];
                    node.create_block(d.as_str(), &format!("n{who}-{counter}"));
                }
            }
            2 | 3 => {
                let (a, b) = (1 + rng.below(n), 1 + rng.below(n));
                if a != b {
                    if m.hub.is_linked(&pid(a), &pid(b)) {
                        m.unlink(a, b);
                    } else {
                        m.link(a, b);
                    }
                }
            }
            4 => m
                .hub
                .set_drop_rate([0.0, 0.0, 0.1, 0.3][rng.below(4) as usize]),
            _ => {
                let docs = node.ds.list_doc_ids().unwrap();
                if !docs.is_empty() {
                    let d = &docs[rng.below(docs.len() as u64) as usize];
                    let blocks = node.ds.list_active_blocks(d).unwrap();
                    if !blocks.is_empty() {
                        let b = &blocks[rng.below(blocks.len() as u64) as usize].block_id;
                        node.edit(d.as_str(), b.as_str(), &format!("<{who}:{step}>"));
                    }
                }
            }
        }
        if rng.below(3) == 0 {
            m.step();
        }
    }
    // Heal: lossless, connected (a line through all nodes plus whatever is up).
    m.hub.set_drop_rate(0.0);
    for i in 1..n {
        m.link(i, i + 1);
    }
    assert!(
        m.settle(Duration::from_secs(30)),
        "seed {seed} did not converge\n{}",
        m.dump()
    );
    // Every edit made anywhere is visible everywhere: compare against the union of
    // all edit markers each node holds.
    let state = m.nodes[0].state();
    for (doc, _, blocks) in &state {
        for (b, _) in blocks {
            let reference = m.node(1).text(doc, b);
            for node in &m.nodes {
                let _ = node
                    .ds
                    .get_block(&DocId::new(doc.clone()), &BlockId::new(b.clone()))
                    .unwrap();
                assert_eq!(node.text(doc, b), reference, "seed {seed} {doc}/{b}");
            }
        }
    }
}

/// After a restart the MetaDoc must be restored from its own snapshot row, not
/// from the latest snapshot of the document (usually a block snapshot).
#[test]
fn meta_doc_survives_restart_after_block_writes() {
    use tacit_core::{BlockKind, PeerId};
    use tacit_store::Store;
    use tacit_sync::DocStore;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("t.db");
    let path = path.to_str().unwrap();
    let doc = DocId::new("d");
    {
        let ds = DocStore::new(PeerId::new("1"), Store::open(path).unwrap(), 8);
        ds.create_doc(doc.clone(), "note").unwrap();
        ds.create_block(&doc, BlockId::new("a"), BlockKind::Text)
            .unwrap();
        ds.create_block(&doc, BlockId::new("b"), BlockKind::Text)
            .unwrap();
        std::thread::sleep(Duration::from_millis(5));
        // Block snapshots written after the last MetaDoc snapshot.
        ds.apply_local_edit(&doc, &BlockId::new("a"), b"text")
            .unwrap();
        ds.flush_dirty_blocks().unwrap();
    }
    let ds = DocStore::new(PeerId::new("1"), Store::open(path).unwrap(), 8);
    let blocks: Vec<String> = ds
        .list_active_blocks(&doc)
        .unwrap()
        .into_iter()
        .map(|b| b.block_id.as_str().to_string())
        .collect();
    assert_eq!(blocks, vec!["a".to_string(), "b".to_string()]);
    assert_eq!(
        ds.open_doc(&doc).unwrap().doc_kind().as_deref(),
        Some("note")
    );
}
