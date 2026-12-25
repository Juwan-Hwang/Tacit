//! Benchmarks for the sync and storage paths (informational; not a CI gate).
//!
//! - `sync/catch_up`: bringing a peer up to date after the last N of M edits, as a
//!   version-vector delta (delta-on-reconnect) vs. a full snapshot, export + import.
//! - `sync/doc_digest`: anti-entropy digest of a document with many blocks.
//! - `store/flush`: write-behind flush of dirty blocks to an on-disk SQLite database.
//! - `store/reopen_read`: cold start, opening an on-disk database and reading a block.
//! - `revocation/effective`: deciding the effective revocation set.
//!
//! Run with `cargo bench -p tacit-sync --bench sync_store`.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use criterion::{criterion_group, criterion_main, BatchSize, BenchmarkId, Criterion};
use std::hint::black_box;
use tacit_core::{BlockId, BlockKind, DocId, PeerId};
use tacit_store::Store;
use tacit_sync::revocation::{effective_edges, RevocationEdge};
use tacit_sync::DocStore;

fn d() -> DocId {
    DocId::new("doc")
}
fn b(i: usize) -> BlockId {
    BlockId::new(format!("b{i}"))
}

fn temp_db() -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    std::env::temp_dir().join(format!(
        "tacit-bench-{}-{}.db",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ))
}

fn remove_db(p: &Path) {
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", p.display()));
    }
}

/// A doc store with one text block holding `edits` edits.
fn doc_with_edits(peer: &str, edits: usize) -> DocStore {
    let ds = DocStore::new(PeerId::new(peer), Store::open_memory().unwrap(), 32);
    ds.create_doc(d(), "note").unwrap();
    ds.create_block(&d(), b(0), BlockKind::Text).unwrap();
    for i in 0..edits {
        ds.apply_local_edit(&d(), &b(0), format!("line {i}\n").as_bytes())
            .unwrap();
    }
    ds
}

fn bench_catch_up(c: &mut Criterion) {
    let mut group = c.benchmark_group("sync/catch_up");
    group.sample_size(20);
    let total = 2000;
    for missing in [10usize, 200] {
        let src = doc_with_edits("1", total - missing);
        // The peer's state before the last `missing` edits.
        let base = src.export_block_snapshot(&d(), &b(0)).unwrap();
        let meta = src.export_meta_snapshot(&d()).unwrap();
        let since = src.block_vv(&d(), &b(0)).unwrap();
        for i in 0..missing {
            src.apply_local_edit(&d(), &b(0), format!("new {i}\n").as_bytes())
                .unwrap();
        }
        let make_peer = || {
            let p = DocStore::new(PeerId::new("2"), Store::open_memory().unwrap(), 32);
            p.import_meta(&d(), &meta).unwrap();
            p.import_block(&d(), &b(0), &base).unwrap();
            p
        };
        group.bench_with_input(BenchmarkId::new("delta", missing), &missing, |bn, _| {
            bn.iter_batched(
                make_peer,
                |peer| {
                    let bytes = src.export_block_delta(&d(), &b(0), &since).unwrap();
                    black_box(peer.import_block(&d(), &b(0), &bytes).unwrap());
                },
                BatchSize::SmallInput,
            )
        });
        group.bench_with_input(BenchmarkId::new("snapshot", missing), &missing, |bn, _| {
            bn.iter_batched(
                make_peer,
                |peer| {
                    let bytes = src.export_block_snapshot(&d(), &b(0)).unwrap();
                    black_box(peer.import_block(&d(), &b(0), &bytes).unwrap());
                },
                BatchSize::SmallInput,
            )
        });
        let delta_len = src.export_block_delta(&d(), &b(0), &since).unwrap().len();
        let snap_len = src.export_block_snapshot(&d(), &b(0)).unwrap().len();
        eprintln!("catch_up missing={missing}: delta {delta_len} B, snapshot {snap_len} B");
    }
    group.finish();
}

fn bench_doc_digest(c: &mut Criterion) {
    let mut group = c.benchmark_group("sync/doc_digest");
    for blocks in [10usize, 100] {
        let ds = DocStore::new(PeerId::new("1"), Store::open_memory().unwrap(), 256);
        ds.create_doc(d(), "note").unwrap();
        for i in 0..blocks {
            ds.create_block(&d(), b(i), BlockKind::Text).unwrap();
            ds.apply_local_edit(&d(), &b(i), b"x").unwrap();
        }
        ds.flush_dirty_blocks().unwrap();
        group.bench_with_input(BenchmarkId::from_parameter(blocks), &blocks, |bn, _| {
            bn.iter(|| {
                let (vv, bl) = ds.doc_digest(&d()).unwrap();
                black_box(DocStore::digest_hash(&vv, &bl))
            })
        });
    }
    group.finish();
}

fn bench_flush(c: &mut Criterion) {
    let mut group = c.benchmark_group("store/flush");
    group.sample_size(10);
    for blocks in [1usize, 32] {
        group.bench_with_input(BenchmarkId::from_parameter(blocks), &blocks, |bn, &n| {
            bn.iter_batched(
                || {
                    let path = temp_db();
                    let ds = DocStore::new(
                        PeerId::new("1"),
                        Store::open(path.to_str().unwrap()).unwrap(),
                        64,
                    );
                    ds.create_doc(d(), "note").unwrap();
                    for i in 0..n {
                        ds.create_block(&d(), b(i), BlockKind::Text).unwrap();
                        for k in 0..20 {
                            ds.apply_local_edit(&d(), &b(i), format!("{k}").as_bytes())
                                .unwrap();
                        }
                    }
                    (ds, path)
                },
                |(ds, path)| {
                    black_box(ds.flush_dirty_blocks().unwrap());
                    drop(ds);
                    remove_db(&path);
                },
                BatchSize::PerIteration,
            )
        });
    }
    group.finish();
}

fn bench_reopen_read(c: &mut Criterion) {
    let path = temp_db();
    {
        let ds = DocStore::new(
            PeerId::new("1"),
            Store::open(path.to_str().unwrap()).unwrap(),
            8,
        );
        ds.create_doc(d(), "note").unwrap();
        ds.create_block(&d(), b(0), BlockKind::Text).unwrap();
        for i in 0..500 {
            ds.apply_local_edit(&d(), &b(0), format!("line {i}\n").as_bytes())
                .unwrap();
        }
        ds.flush_dirty_blocks().unwrap();
    }
    let mut group = c.benchmark_group("store/reopen_read");
    group.sample_size(20);
    group.bench_function("500_edits", |bn| {
        bn.iter(|| {
            let ds = DocStore::new(
                PeerId::new("1"),
                Store::open(path.to_str().unwrap()).unwrap(),
                8,
            );
            black_box(ds.get_block(&d(), &b(0)).unwrap());
        })
    });
    group.finish();
    remove_db(&path);
}

fn bench_revocation(c: &mut Criterion) {
    let mut group = c.benchmark_group("revocation/effective");
    for n in [16usize, 1024] {
        // A chain of revocations over 64 devices with interleaved timestamps.
        let edges: Vec<RevocationEdge> = (0..n)
            .map(|i| RevocationEdge {
                signer: PeerId::new(format!("p{}", i % 64)),
                target: PeerId::new(format!("p{}", (i * 7 + 3) % 64)),
                lamport: (i as u64 * 7919) % 10_007,
            })
            .collect();
        let me = PeerId::new("me");
        group.bench_with_input(BenchmarkId::from_parameter(n), &n, |bn, _| {
            bn.iter(|| black_box(effective_edges(&edges, |_| 0, &me)))
        });
    }
    group.finish();
}

criterion_group!(
    benches,
    bench_catch_up,
    bench_doc_digest,
    bench_flush,
    bench_reopen_read,
    bench_revocation
);
criterion_main!(benches);
