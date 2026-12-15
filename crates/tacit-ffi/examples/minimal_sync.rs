//! 最小集成示例：展示 Tacit 引擎的基本使用流程。
//!
//! 运行：`cargo run --example minimal_sync`
//!
//! 本示例演示：
//! 1. 创建内存引擎
//! 2. 自动生成/加载设备身份
//! 3. 创建文档和 block
//! 4. 编辑并读取内容
//! 5. 订阅事件总线
//! 6. 查看 sync 状态

use std::sync::Arc;

use tacit_crypto::InMemoryStorage;
use tacit_ffi::{KeyStorage, TacitEngine};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("=== Tacit 最小集成示例 ===\n");

    // 1+2. 打开内存引擎并生成设备身份。
    //    生产环境请使用 `KeyStorage::Secure(platform_secret_storage("your.app")?)`
    //    （桌面钥匙串）或通过 `open_with_secret_storage` 注入 iOS/Android 安全存储。
    //    PeerId 由设备公钥派生，网络身份与 CRDT actor 保持一致。
    let engine = TacitEngine::open_with_storage(
        "",
        KeyStorage::Secure(Arc::new(InMemoryStorage::new())),
    )?;
    let info = engine
        .ffi_get_device_public_info()
        .ok_or("引擎没有设备身份")?;
    println!("[1] 引擎已创建（内存模式）");
    println!("[2] 设备身份：PeerId = {}", info.peer_id);
    println!("    Ed25519 公钥 = {}", hex::encode(&info.verifying_key));
    println!("    X25519 公钥 = {}", hex::encode(&info.static_public));

    // 3. 创建文档和 block
    engine.create_document("doc1".into(), "note".into())?;
    engine.create_block("doc1".into(), "block1".into(), "text".into())?;
    println!("[3] 已创建文档 doc1 / block block1");

    // 4. 编辑 block 内容
    engine.apply_user_edit("doc1".into(), "block1".into(), b"Hello, Tacit!".to_vec())?;
    println!("[4] 已写入内容：\"Hello, Tacit!\"");

    // 5. 一次性读取文档（含 block 渲染内容）
    let view = engine.ffi_open_document_with_content("doc1".into())?;
    println!(
        "[5] 文档视图：{} 个 block，frontier = {}",
        view.blocks.len(),
        view.frontier_json
    );
    for block in &view.blocks {
        let content = String::from_utf8_lossy(&block.render_bytes);
        let preview = match content.char_indices().nth(60) {
            Some((idx, _)) => format!("{}...", &content[..idx]),
            None => content.to_string(),
        };
        println!(
            "    └─ block {} ({}): {}",
            block.block_id, block.kind, preview
        );
    }

    // 6. 订阅事件总线
    let (sub_id, receiver) = engine.event_bus().subscribe_with_filter(None);
    println!("[6] 已订阅事件（订阅 ID: {:?}）", sub_id);

    // 触发一个事件（模拟网络变化，会发布 PeerStatusChanged 到 EventBus）
    engine.ffi_notify_network_changed(true, "lan".into())?;
    println!("    已通知网络变化：online = true, net_type = lan");

    // 非阻塞检查事件
    match receiver.try_recv() {
        Ok(event) => println!("    收到事件：{:?}", event),
        Err(_) => println!("    （无事件或已处理）"),
    }

    // 7. 查看 sync 状态
    let status = engine.ffi_get_sync_status()?;
    println!(
        "[7] Sync 状态：{} 个在线 peer，{} 个待执行动作，{} 个等待中的 fetch",
        status.online_peers, status.pending_actions, status.pending_fetches
    );

    println!("\n=== 示例完成 ===");
    println!("\n下一步：");
    println!("  - 运行 `cargo run -p tacit-ffi --example two_device_sync` 看两台设备经 QUIC 同步");
    println!("  - 查看 README.md 的 Sync Protocol 章节了解同步流程");
    println!("  - 集成层（Kotlin/Swift）通过 UniFFI bindings 调用相同 API");

    Ok(())
}
