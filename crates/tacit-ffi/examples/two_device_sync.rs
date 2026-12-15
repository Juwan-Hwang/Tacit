//! 两台“设备”在本机经 QUIC 同步的可运行演示。
//!
//! ```bash
//! cargo run -p tacit-ffi --example two_device_sync
//! RUST_LOG=info cargo run -p tacit-ffi --example two_device_sync   # 查看连接/认证日志
//! ```
//!
//! 流程：
//! 1. 打开两个引擎（各自的 SQLite 文件 + 各自的设备身份）。
//! 2. 互相加入信任集合（真实应用中由扫码 + 6 位 SAS 确认完成）。
//! 3. 在 127.0.0.1 上各自启动 QUIC 端点，A 拨号 B（双向 Noise_XX 设备认证）。
//! 4. A 新建文档并写入，B 收到；B 回写，A 收到。
//! 5. 停掉 B，A 离线期间继续编辑；B 重启后凭持久化地址自动重连并追上。
//!
//! 演示使用进程内存“钥匙串”保存私钥，以便在无图形会话的 CI/服务器上运行；
//! 生产代码请使用 `tacit_ffi::platform_secret_storage` 或注入宿主安全存储。

use std::sync::Arc;
use std::time::{Duration, Instant};

use tacit_crypto::{InMemoryStorage, SecretStorage};
use tacit_ffi::{KeyStorage, NetworkConfig, TacitEngine};

fn wait_for(what: &str, timeout: Duration, mut f: impl FnMut() -> bool) -> Result<(), String> {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if f() {
            println!("    ✓ {what}（{} ms）", start.elapsed().as_millis());
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    Err(format!("超时：{what}"))
}

fn text(e: &TacitEngine, doc: &str, block: &str) -> Option<String> {
    e.get_block_content(doc.into(), block.into())
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
}

fn net() -> NetworkConfig {
    NetworkConfig {
        listen_addr: "127.0.0.1:0".parse().expect("static addr"),
        group_id: "demo-group".into(),
        relay: None,
        node: None,
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_target(false)
        .init();
    let dir = tempfile::tempdir()?;
    let db_a = dir.path().join("device-a.db");
    let db_b = dir.path().join("device-b.db");
    let keychain_a: Arc<dyn SecretStorage> = Arc::new(InMemoryStorage::new());
    let keychain_b: Arc<dyn SecretStorage> = Arc::new(InMemoryStorage::new());

    println!("[1] 打开两台设备");
    let a = TacitEngine::open_with_storage(
        db_a.to_str().ok_or("path")?,
        KeyStorage::Secure(keychain_a),
    )?;
    let b = TacitEngine::open_with_storage(
        db_b.to_str().ok_or("path")?,
        KeyStorage::Secure(keychain_b.clone()),
    )?;
    println!("    A = {}", a.peer_id());
    println!("    B = {}", b.peer_id());

    println!("[2] 配对（交换并信任对方的 Ed25519 公钥）");
    let pk = |e: &TacitEngine| e.ffi_get_device_public_info().map(|i| i.verifying_key);
    a.add_trusted_device(&pk(&b).ok_or("B 无身份")?)?;
    b.add_trusted_device(&pk(&a).ok_or("A 无身份")?)?;

    println!("[3] 启动网络");
    let addr_a = a.start_network(net())?;
    let addr_b = b.start_network(net())?;
    println!("    A 监听 {addr_a}，B 监听 {addr_b}");
    b.connect_peer(a.peer_id(), addr_a)?;
    wait_for(
        "A 与 B 完成双向设备认证",
        Duration::from_secs(10),
        || {
            a.network_status()
                .ok()
                .flatten()
                .is_some_and(|s| s.connected_peers.contains(b.peer_id()))
        },
    )?;

    println!("[4] A 写入，B 接收");
    a.create_document("journal".into(), "note".into())?;
    a.create_block("journal".into(), "today".into(), "text".into())?;
    a.apply_user_edit("journal".into(), "today".into(), b"Hello from A.".to_vec())?;
    wait_for("B 看到 A 的内容", Duration::from_secs(10), || {
        text(&b, "journal", "today").as_deref() == Some("Hello from A.")
    })?;
    b.apply_user_edit("journal".into(), "today".into(), b" Reply from B.".to_vec())?;
    wait_for("A 看到 B 的回复", Duration::from_secs(10), || {
        text(&a, "journal", "today").as_deref() == Some("Hello from A. Reply from B.")
    })?;

    println!("[5] B 下线；A 离线期间继续编辑");
    b.stop_network()?;
    drop(b);
    a.apply_user_edit(
        "journal".into(),
        "today".into(),
        b" (A, while B was offline)".to_vec(),
    )?;

    println!("[6] B 重启（同一数据库 + 同一钥匙串），自动重连并追赶");
    let b = TacitEngine::open_with_storage(
        db_b.to_str().ok_or("path")?,
        KeyStorage::Secure(keychain_b),
    )?;
    b.start_network(net())?;
    let expected = "Hello from A. Reply from B. (A, while B was offline)";
    wait_for(
        "B 追上离线期间的变更",
        Duration::from_secs(15),
        || text(&b, "journal", "today").as_deref() == Some(expected),
    )?;
    println!(
        "    B 的内容：{:?}",
        text(&b, "journal", "today").unwrap_or_default()
    );

    a.stop_network()?;
    b.stop_network()?;
    println!("\n完成：两台设备内容一致。");
    Ok(())
}
