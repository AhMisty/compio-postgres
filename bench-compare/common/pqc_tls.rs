//! 对照客户端共享的纯后量子密钥交换 TLS 1.3（`MLKEM1024`/`MLKEM768` + 256 位 AEAD）配置构造器。

use std::sync::{Arc, LazyLock};

use rustls::{
    ClientConfig, RootCertStore,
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
        kx_groups: vec![kx_group::MLKEM1024, kx_group::MLKEM768],
        signature_verification_algorithms: base.signature_verification_algorithms,
        secure_random: base.secure_random,
        key_provider: base.key_provider,
    })
});

pub(crate) fn build_pure_pqc_client_config(ca_pem: &[u8]) -> Result<ClientConfig, String> {
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(ca_pem) {
        let cert = cert.map_err(|_| "解析 CA 证书失败".to_owned())?;
        roots.add(cert).map_err(|_| "添加 CA 证书失败".to_owned())?;
    }
    if roots.is_empty() {
        return Err("CA 文件没有证书".to_owned());
    }
    let mut cfg = ClientConfig::builder_with_provider(Arc::clone(&PQC_KEM_PROVIDER))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| "无法配置纯后量子密钥交换 TLS 1.3".to_owned())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.resumption = Resumption::disabled();
    cfg.enable_early_data = false;
    Ok(cfg)
}
