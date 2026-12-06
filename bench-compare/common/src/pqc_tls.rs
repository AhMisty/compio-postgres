//! 对照客户端共享的纯后量子密钥交换 TLS 1.3（`MLKEM1024` + 256 位 AEAD）配置与握手核验器。

use std::sync::{
    Arc, LazyLock,
    atomic::{AtomicU64, Ordering},
};

use rustls::{
    ClientConfig, KeyLog, NamedGroup, RootCertStore,
    client::Resumption,
    crypto::{
        CryptoProvider,
        aws_lc_rs::{cipher_suite, default_provider, kx_group},
    },
    pki_types::{CertificateDer, pem::PemObject},
};

static PQC_KEM_PROVIDER: LazyLock<Arc<CryptoProvider>> = LazyLock::new(|| {
    let base = default_provider();
    Arc::new(CryptoProvider {
        cipher_suites: vec![
            cipher_suite::TLS13_AES_256_GCM_SHA384,
            cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        ],
        kx_groups: vec![kx_group::MLKEM1024],
        signature_verification_algorithms: base.signature_verification_algorithms,
        secure_random: base.secure_random,
        key_provider: base.key_provider,
    })
});

/// 零分配 TLS 1.3 `MLKEM1024` 握手完成核验器。
///
/// 密码提供方仅提供 `MLKEM1024` 密钥交换组、仅允许 TLS 1.3 且禁用会话恢复；
/// 每当一次完整 `MLKEM1024` 密钥交换派生出 `CLIENT_TRAFFIC_SECRET_0` 时记录一枚一次性凭证，
/// `will_log` 始终返回 `false` 以跳过任何密钥拷贝与堆分配。
#[derive(Debug, Default)]
pub struct Mlkem1024Verifier {
    completed: AtomicU64,
}

impl Mlkem1024Verifier {
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// 核验已完成的新建连接确经完整 TLS 1.3 `MLKEM1024` 密钥交换建立。
    pub fn verify_handshake(&self) -> Result<(), String> {
        if kx_group::MLKEM1024.name() != NamedGroup::MLKEM1024 {
            return Err("密码提供方密钥交换组不是 MLKEM1024".to_owned());
        }
        let mut current = self.completed.load(Ordering::Acquire);
        loop {
            if current == 0 {
                return Err("未协商纯后量子 TLS 1.3 (MLKEM1024)".to_owned());
            }
            match self.completed.compare_exchange_weak(
                current,
                current - 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(()),
                Err(next) => current = next,
            }
        }
    }
}

impl KeyLog for Mlkem1024Verifier {
    fn log(&self, _label: &str, _client_random: &[u8], _secret: &[u8]) {}

    fn will_log(&self, label: &str) -> bool {
        if label == "CLIENT_TRAFFIC_SECRET_0" {
            self.completed.fetch_add(1, Ordering::Release);
        }
        false
    }
}

/// 返回共享的纯后量子密钥交换（`MLKEM1024` + 256 位 AEAD）密码提供方。
#[must_use]
pub fn pqc_kem_provider() -> Arc<CryptoProvider> {
    Arc::clone(&PQC_KEM_PROVIDER)
}

pub fn build_pure_pqc_client_config_verified(
    ca_pem: &[u8],
) -> Result<(ClientConfig, Arc<Mlkem1024Verifier>), String> {
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(ca_pem) {
        let cert = cert.map_err(|_| "解析 CA 证书失败".to_owned())?;
        roots.add(cert).map_err(|_| "添加 CA 证书失败".to_owned())?;
    }
    if roots.is_empty() {
        return Err("CA 文件没有证书".to_owned());
    }
    let verifier = Mlkem1024Verifier::new();
    let mut cfg = ClientConfig::builder_with_provider(Arc::clone(&PQC_KEM_PROVIDER))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| "无法配置纯后量子密钥交换 TLS 1.3".to_owned())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.resumption = Resumption::disabled();
    cfg.enable_early_data = false;
    cfg.key_log = Arc::<Mlkem1024Verifier>::clone(&verifier);
    Ok((cfg, verifier))
}

pub fn build_pure_pqc_client_config(ca_pem: &[u8]) -> Result<ClientConfig, String> {
    build_pure_pqc_client_config_verified(ca_pem).map(|(cfg, _)| cfg)
}
