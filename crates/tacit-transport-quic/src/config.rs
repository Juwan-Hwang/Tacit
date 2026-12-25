//! TLS 配置：基于设备身份的证书与 rustls 配置。
//!
//! 使用 rcgen 生成证书，CN 设为设备 PeerId，实现设备身份绑定。
//! 集成层通过 `generate_cert_with_peer_id` 生成与设备身份绑定的证书。

use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tacit_core::{CoreError, CoreResult, PeerId};

/// 构建 Quinn TransportConfig，应用 idle_timeout 与 keep_alive_interval。
///
/// - `idle_timeout_secs`：连接空闲超时（秒），超过此时间无活动则断开
/// - `keep_alive_interval_secs`：keep-alive 探测间隔（秒），定期发送 PING 帧保活
///
/// 返回 `Arc<TransportConfig>`，可直接传给 `ServerConfig::transport_config`
/// 或 `ClientConfig::transport_config`。
pub fn make_transport_config(
    idle_timeout_secs: u64,
    keep_alive_interval_secs: u64,
) -> CoreResult<Arc<quinn::TransportConfig>> {
    Ok(Arc::new(build_transport_config(
        idle_timeout_secs,
        keep_alive_interval_secs,
    )?))
}

/// 构建（未包装 `Arc` 的）Quinn TransportConfig，便于调用方继续调整流上限等参数。
pub fn build_transport_config(
    idle_timeout_secs: u64,
    keep_alive_interval_secs: u64,
) -> CoreResult<quinn::TransportConfig> {
    let mut transport_config = quinn::TransportConfig::default();
    let idle_ms = idle_timeout_secs
        .checked_mul(1000)
        .ok_or_else(|| CoreError::Config("idle_timeout_secs 换算毫秒溢出".into()))?;
    let idle_varint = quinn::VarInt::try_from(idle_ms)
        .map_err(|e| CoreError::Config(format!("idle_timeout VarInt 转换失败: {e}")))?;
    transport_config.max_idle_timeout(Some(quinn::IdleTimeout::from(idle_varint)));
    transport_config.keep_alive_interval(Some(Duration::from_secs(keep_alive_interval_secs)));
    Ok(transport_config)
}

/// 生成自签名证书（通用，CN 为 "tacit"）。
///
/// 返回 (cert_der, key_der)。
pub fn generate_self_signed_cert() -> CoreResult<(CertificateDer<'static>, PrivateKeyDer<'static>)>
{
    let rcgen::CertifiedKey {
        cert,
        signing_key: key_pair,
    } = rcgen::generate_simple_self_signed(vec!["tacit".into()])
        .map_err(|e| CoreError::Crypto(format!("生成证书失败: {e}")))?;
    let cert_der = cert.der().clone();
    let key_der = PrivateKeyDer::try_from(key_pair.serialize_der())
        .map_err(|e| CoreError::Crypto(format!("私钥转换失败: {e}")))?;
    Ok((cert_der, key_der))
}

/// 基于设备 PeerId 生成自签名证书。
///
/// 证书 CN（SAN）设为 PeerId，使对端可通过 SNI 校验设备身份。
/// 返回 (cert_der, key_der)。
pub fn generate_cert_with_peer_id(
    peer_id: &PeerId,
) -> CoreResult<(CertificateDer<'static>, PrivateKeyDer<'static>)> {
    let params = rcgen::CertificateParams::new(vec![peer_id.as_str().to_string()])
        .map_err(|e| CoreError::Crypto(format!("证书参数创建失败: {e}")))?;
    let key_pair = rcgen::KeyPair::generate()
        .map_err(|e| CoreError::Crypto(format!("密钥对生成失败: {e}")))?;
    let certified = params
        .self_signed(&key_pair)
        .map_err(|e| CoreError::Crypto(format!("证书签名失败: {e}")))?;
    let cert_der = certified.der().clone();
    let key_der = PrivateKeyDer::try_from(key_pair.serialize_der())
        .map_err(|e| CoreError::Crypto(format!("私钥转换失败: {e}")))?;
    Ok((cert_der, key_der))
}

/// 创建 server 配置。
pub fn make_server_config(
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
) -> CoreResult<quinn::ServerConfig> {
    let rustls_config = rustls::ServerConfig::builder_with_provider(tls_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| CoreError::Crypto(format!("rustls server 配置失败: {e}")))?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .map_err(|e| CoreError::Crypto(format!("rustls server 配置失败: {e}")))?;
    let quic_config = quinn::crypto::rustls::QuicServerConfig::try_from(rustls_config)
        .map_err(|e| CoreError::Crypto(format!("quinn server 配置失败: {e}")))?;
    Ok(quinn::ServerConfig::with_crypto(Arc::new(quic_config)))
}

/// 创建 client 配置（信任给定证书）。
pub fn make_client_config(cert: CertificateDer<'static>) -> CoreResult<quinn::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(cert)
        .map_err(|e| CoreError::Crypto(format!("添加根证书失败: {e}")))?;
    let tls = rustls::ClientConfig::builder_with_provider(tls_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| CoreError::Crypto(format!("rustls client 配置失败: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .map_err(|e| CoreError::Crypto(format!("quinn client 配置失败: {e}")))?;
    Ok(quinn::ClientConfig::new(Arc::new(quic)))
}

/// 将 PeerId 转为 ServerName（用于 QUIC 连接时 SNI 校验）。
///
/// 连接时传入此 ServerName，rustls 会校验对端证书 CN 与之匹配。
pub fn peer_id_to_server_name(peer_id: &PeerId) -> CoreResult<ServerName<'static>> {
    ServerName::try_from(peer_id.as_str().to_string())
        .map_err(|e| CoreError::Crypto(format!("ServerName 解析失败: {e}")))
}

/// ALPN 协议标识。版本号随 [`tacit_core::frame::PROTOCOL_VERSION`] 变化，
/// 不兼容的对端会在 TLS 握手阶段就因 ALPN 不匹配而失败，而不是在应用层误解析。
pub const ALPN_TACIT: &[u8] = b"tacit/1";

/// The rustls crypto provider used for every Tacit TLS endpoint (peer, pairing, relay).
///
/// AWS-LC (`aws-lc-rs`) restricted to TLS 1.3 key exchange **X25519MLKEM768 only**
/// (hybrid X25519 + ML-KEM-768, `draft-ietf-tls-ecdhe-mlkem`). Every Tacit endpoint
/// uses this provider, so a handshake either uses the hybrid group or fails; there is
/// no classical-only fallback an active attacker could force.
pub fn tls_provider() -> Arc<rustls::crypto::CryptoProvider> {
    let mut p = rustls::crypto::aws_lc_rs::default_provider();
    p.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    Arc::new(p)
}

/// 只验证 TLS 握手签名、不验证证书链的服务端证书校验器。
///
/// **仅用于对等 QUIC 链路**：设备之间没有 PKI，TLS 只负责机密性与完整性；
/// 对端身份由随后在 QUIC 流内进行、并通过 TLS exporter 做了通道绑定的
/// Noise_XX 握手认证（见 [`crate::auth`]）。中间人即使终结 TLS，也会因两侧
/// exporter 不同而导致 Noise 握手失败。
#[derive(Debug)]
struct ChannelBoundServerVerifier {
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl rustls::client::danger::ServerCertVerifier for ChannelBoundServerVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// 对等链路的 QUIC 客户端配置：TLS 1.3 only、ALPN `tacit/1`、通道绑定校验器。
pub fn make_peer_client_config(
    transport: Arc<quinn::TransportConfig>,
) -> CoreResult<quinn::ClientConfig> {
    make_peer_client_config_alpn(transport, ALPN_TACIT)
}

/// 同 [`make_peer_client_config`]，但使用指定 ALPN（例如配对通道）。
pub fn make_peer_client_config_alpn(
    transport: Arc<quinn::TransportConfig>,
    alpn: &[u8],
) -> CoreResult<quinn::ClientConfig> {
    let provider = tls_provider();
    let mut tls = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| CoreError::Crypto(format!("rustls client 配置失败: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(ChannelBoundServerVerifier { provider }))
        .with_no_client_auth();
    tls.alpn_protocols = vec![alpn.to_vec()];
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .map_err(|e| CoreError::Crypto(format!("quinn client 配置失败: {e}")))?;
    let mut cfg = quinn::ClientConfig::new(Arc::new(quic));
    cfg.transport_config(transport);
    Ok(cfg)
}

/// 对等链路的 QUIC 服务端配置：每个进程一张临时自签证书，TLS 1.3 only、ALPN `tacit/1`。
pub fn make_peer_server_config(
    transport: Arc<quinn::TransportConfig>,
) -> CoreResult<quinn::ServerConfig> {
    make_peer_server_config_alpn(transport, ALPN_TACIT)
}

/// 同 [`make_peer_server_config`]，但使用指定 ALPN（例如配对通道）。
pub fn make_peer_server_config_alpn(
    transport: Arc<quinn::TransportConfig>,
    alpn: &[u8],
) -> CoreResult<quinn::ServerConfig> {
    let (cert, key) = generate_self_signed_cert()?;
    let mut tls = rustls::ServerConfig::builder_with_provider(tls_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| CoreError::Crypto(format!("rustls server 配置失败: {e}")))?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .map_err(|e| CoreError::Crypto(format!("rustls server 证书配置失败: {e}")))?;
    tls.alpn_protocols = vec![alpn.to_vec()];
    let quic = quinn::crypto::rustls::QuicServerConfig::try_from(tls)
        .map_err(|e| CoreError::Crypto(format!("quinn server 配置失败: {e}")))?;
    let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(quic));
    cfg.transport_config(transport);
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_self_signed_cert_works() {
        let (cert, key) = generate_self_signed_cert().unwrap();
        assert!(!cert.as_ref().is_empty());
        assert!(!key.secret_der().is_empty());
    }

    #[test]
    fn generate_cert_with_peer_id_works() {
        let peer_id = PeerId::new("abc123def456");
        let (cert, key) = generate_cert_with_peer_id(&peer_id).unwrap();
        assert!(!cert.as_ref().is_empty());
        assert!(!key.secret_der().is_empty());
    }

    #[test]
    fn peer_id_to_server_name_works() {
        let peer_id = PeerId::new("abc123def456");
        let name = peer_id_to_server_name(&peer_id).unwrap();
        // ServerName::DnsName 变体包含原始字符串
        match &name {
            rustls::pki_types::ServerName::DnsName(dns) => {
                assert_eq!(dns.as_ref(), "abc123def456");
            }
            _ => panic!("预期 DnsName 变体"),
        }
    }
}
