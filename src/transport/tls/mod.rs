//! PostgreSQL 19 TLS 1.3 配置、内置后量子安全策略、可插拔 [`CryptoProvider`] 与按需计算的 RFC 5929 通道绑定摘要。

#[cfg(feature = "tls")]
use std::sync::LazyLock;
use std::{fmt, mem::DropGuard, num::NonZeroUsize, sync::Arc};

pub use rustls::{CipherSuite, NamedGroup, crypto::CryptoProvider};
use rustls::{
    ClientConfig, RootCertStore,
    client::Resumption,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject},
    sign::{CertifiedKey, SingleCertAndKey},
};
use sha2::{Digest, Sha224, Sha256, Sha384, Sha512};
use zeroize::Zeroize;

use crate::Error;

pub(crate) mod unbuffered;
pub(crate) use unbuffered::UnbufferedTlsDriver;

pub(crate) const POSTGRES_ALPN: &[u8] = b"postgresql";

#[cfg(feature = "tls")]
const PURE_PQ_SIGNATURE_SCHEMES: [rustls::SignatureScheme; 3] = [
    rustls::SignatureScheme::ML_DSA_87,
    rustls::SignatureScheme::ML_DSA_65,
    rustls::SignatureScheme::ML_DSA_44,
];

#[cfg(feature = "tls")]
#[derive(Debug)]
struct PurePostQuantumKeyProvider(&'static dyn rustls::crypto::KeyProvider);

#[cfg(feature = "tls")]
impl rustls::crypto::KeyProvider for PurePostQuantumKeyProvider {
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn rustls::sign::SigningKey>, rustls::Error> {
        let key = self.0.load_private_key(key_der)?;
        if key.choose_scheme(&PURE_PQ_SIGNATURE_SCHEMES).is_none() {
            return Err(rustls::Error::General(
                "pure post-quantum policy requires an ML-DSA private key".to_owned(),
            ));
        }
        Ok(key)
    }

    fn fips(&self) -> bool {
        self.0.fips()
    }
}

#[cfg(feature = "tls")]
static PURE_PQ_SIG_MAPPING: LazyLock<
    Vec<(
        rustls::SignatureScheme,
        &'static [&'static dyn rustls::pki_types::SignatureVerificationAlgorithm],
    )>,
> = LazyLock::new(|| {
    let base = rustls::crypto::aws_lc_rs::default_provider();
    let mut out = Vec::with_capacity(PURE_PQ_SIGNATURE_SCHEMES.len());
    for target in PURE_PQ_SIGNATURE_SCHEMES {
        for &(scheme, algs) in base.signature_verification_algorithms.mapping {
            if scheme == target {
                out.push((scheme, algs));
                break;
            }
        }
    }
    out
});

#[cfg(feature = "tls")]
static PURE_PQ_SIG_ALL: LazyLock<
    Vec<&'static dyn rustls::pki_types::SignatureVerificationAlgorithm>,
> = LazyLock::new(|| {
    let mut out = Vec::with_capacity(PURE_PQ_SIG_MAPPING.len());
    for &(_, algs) in PURE_PQ_SIG_MAPPING.iter() {
        out.extend_from_slice(algs);
    }
    out
});

#[cfg(feature = "tls")]
static PURE_PQ_KEY_PROVIDER: LazyLock<PurePostQuantumKeyProvider> = LazyLock::new(|| {
    PurePostQuantumKeyProvider(rustls::crypto::aws_lc_rs::default_provider().key_provider)
});

#[cfg(feature = "tls")]
static POST_QUANTUM_KEM_CRYPTO_PROVIDER: LazyLock<Arc<CryptoProvider>> = LazyLock::new(|| {
    use rustls::crypto::aws_lc_rs::{cipher_suite, default_provider, kx_group};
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

#[cfg(feature = "tls")]
static PURE_PQ_CRYPTO_PROVIDER: LazyLock<Arc<CryptoProvider>> = LazyLock::new(|| {
    use rustls::crypto::aws_lc_rs::{cipher_suite, default_provider, kx_group};
    let base = default_provider();
    Arc::new(CryptoProvider {
        cipher_suites: vec![
            cipher_suite::TLS13_AES_256_GCM_SHA384,
            cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        ],
        kx_groups: vec![kx_group::MLKEM1024, kx_group::MLKEM768],
        signature_verification_algorithms: rustls::crypto::WebPkiSupportedAlgorithms {
            all: PURE_PQ_SIG_ALL.as_slice(),
            mapping: PURE_PQ_SIG_MAPPING.as_slice(),
        },
        secure_random: base.secure_random,
        key_provider: &*PURE_PQ_KEY_PROVIDER,
    })
});

#[cfg(feature = "tls")]
static HYBRID_PQ_CRYPTO_PROVIDER: LazyLock<Arc<CryptoProvider>> = LazyLock::new(|| {
    use rustls::crypto::aws_lc_rs::{cipher_suite, default_provider, kx_group};
    let base = default_provider();
    Arc::new(CryptoProvider {
        cipher_suites: vec![
            cipher_suite::TLS13_AES_256_GCM_SHA384,
            cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
            cipher_suite::TLS13_AES_128_GCM_SHA256,
        ],
        kx_groups: vec![
            kx_group::X25519MLKEM768,
            kx_group::SECP256R1MLKEM768,
            kx_group::MLKEM1024,
            kx_group::MLKEM768,
        ],
        signature_verification_algorithms: base.signature_verification_algorithms,
        secure_random: base.secure_random,
        key_provider: base.key_provider,
    })
});

/// 内置 `aws-lc-rs` 后端的 TLS 1.3 后量子安全策略。
#[cfg(feature = "tls")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TlsSecurityPolicy {
    /// 纯后量子密钥交换策略：密钥交换仅允许纯格密码 `MLKEM1024` / `MLKEM768`（禁绝一切经典与混合椭圆曲线），
    /// 对称 AEAD 仅允许 256 位套件（`TLS13_AES_256_GCM_SHA384`、`TLS13_CHACHA20_POLY1305_SHA256`），
    /// 证书链与客户端身份私钥同时支持 `ML-DSA-87` / `ML-DSA-65` / `ML-DSA-44` 与传统 X.509 算法。
    PostQuantumKem,
    /// 全链路纯后量子策略：在 [`Self::PostQuantumKem`] 基础上进一步强制服务端证书链、握手签名验证及客户端双向认证私钥
    /// 仅允许 `ML-DSA-87` / `ML-DSA-65` / `ML-DSA-44`（拒绝一切传统 X.509 证书与私钥）。
    PurePostQuantum,
    /// 混合后量子过渡策略：密钥交换允许 `X25519MLKEM768`、`SECP256R1MLKEM768`、`MLKEM1024`、`MLKEM768`（仍禁止回退至纯经典椭圆曲线），
    /// 证书与客户端私钥同时接受 `ML-DSA` 与传统 X.509 算法。
    HybridPostQuantum,
}

#[cfg(feature = "tls")]
impl TlsSecurityPolicy {
    /// 返回对应策略的共享 [`CryptoProvider`]。
    #[must_use]
    pub fn crypto_provider(self) -> Arc<CryptoProvider> {
        match self {
            Self::PostQuantumKem => Arc::clone(&POST_QUANTUM_KEM_CRYPTO_PROVIDER),
            Self::PurePostQuantum => Arc::clone(&PURE_PQ_CRYPTO_PROVIDER),
            Self::HybridPostQuantum => Arc::clone(&HYBRID_PQ_CRYPTO_PROVIDER),
        }
    }
}

/// PostgreSQL 启动阶段采用的 TLS 1.3 协商入口（失败后绝不静默回退）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TlsNegotiation {
    /// 标准 PostgreSQL 流程：先发送 8 字节 `SSLRequest` 并读取单字节应答，再进入 TLS 1.3 握手。
    SslRequest,
    /// PG 17+ 直连 TLS 1.3：省略 `SSLRequest` 往返，直接握手并校验 ALPN `"postgresql"`。
    Direct,
}

/// [`TlsOptions::send_buffer_limit`] 允许的最小字节数（容纳 8 字节 `SSLRequest` 与最小 TLS 1.3 控制记录）。
pub const MIN_TLS_SEND_BUFFER_LIMIT: usize = 32;

/// TLS 1.3 协商方式与密文发送缓冲上限。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TlsOptions {
    /// TLS 入口方式。
    pub negotiation: TlsNegotiation,
    /// 显式限制驱动持有的待发送 TLS 密文字节，包含在途未确认的写入和排队的控制记录。
    /// 计算有效载荷长度，不计空闲分配容量、内核发送队列或 rustls 内部状态。
    /// 显式设置时须不小于 [`MIN_TLS_SEND_BUFFER_LIMIT`]；单条必要输出无法容纳，或写入仍挂起且新的控制记录无法安全暂存时，
    /// 返回 [`Error::Limit`] 并结束连接。`None` 对应用数据使用 64 KiB 合并目标，握手与控制记录可按需增长。
    pub send_buffer_limit: Option<NonZeroUsize>,
}

impl TlsOptions {
    /// 标准 `SSLRequest` + TLS 1.3 预设。
    #[must_use]
    #[inline]
    pub const fn standard() -> Self {
        Self {
            negotiation: TlsNegotiation::SslRequest,
            send_buffer_limit: None,
        }
    }

    /// PG 19 直连 TLS 1.3 零额外往返预设。
    #[must_use]
    #[inline]
    pub const fn direct() -> Self {
        Self {
            negotiation: TlsNegotiation::Direct,
            send_buffer_limit: None,
        }
    }

    /// 设置 TLS 协商入口方式（`SSLRequest` 或直连 ALPN）。
    #[must_use]
    #[inline]
    pub const fn with_negotiation(mut self, negotiation: TlsNegotiation) -> Self {
        self.negotiation = negotiation;
        self
    }

    /// 设置 TLS 密文发送缓冲上限（`None` 表示使用默认 64 KiB 合并目标）。
    #[must_use]
    #[inline]
    pub const fn with_send_buffer_limit(mut self, limit: Option<NonZeroUsize>) -> Self {
        self.send_buffer_limit = limit;
        self
    }

    /// 校验 TLS 选项合法性；显式发送缓冲上限不得小于 [`MIN_TLS_SEND_BUFFER_LIMIT`]。
    #[inline]
    pub const fn validate(&self) -> Result<(), Error> {
        if let Some(limit) = self.send_buffer_limit
            && limit.get() < MIN_TLS_SEND_BUFFER_LIMIT
        {
            return Err(Error::InvalidInput(
                "TlsOptions::send_buffer_limit must be at least 32 bytes",
            ));
        }
        Ok(())
    }
}

/// 已建立 TLS 1.3 连接的可观测握手属性。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsInfo {
    /// 建连使用的入口方式。
    pub negotiation: TlsNegotiation,
    /// 协商密码套件。
    pub cipher_suite: CipherSuite,
    /// 协商密钥交换组（如 [`NamedGroup::MLKEM1024`]）。
    pub key_exchange_group: NamedGroup,
    /// 服务端叶证书是否支持 RFC 5929 `tls-server-end-point` 通道绑定。
    pub channel_binding_available: bool,
}

impl std::hash::Hash for TlsInfo {
    #[inline]
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.negotiation.hash(state);
        u16::from(self.cipher_suite).hash(state);
        u16::from(self.key_exchange_group).hash(state);
        self.channel_binding_available.hash(state);
    }
}

/// 可跨连接共享复用的 TLS 1.3 客户端配置。
///
/// 固定启用 TLS 1.3，禁用会话恢复（PostgreSQL 服务端不签发会话票据）与 TLS 早期数据，固定声明 ALPN `"postgresql"`。
#[derive(Clone)]
pub struct TlsConfig {
    pub(crate) config: Arc<ClientConfig>,
    pub(crate) server_name: ServerName<'static>,
    ip_server_name: Option<Arc<str>>,
    pub(crate) options: TlsOptions,
}

impl fmt::Debug for TlsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsConfig")
            .field("options", &self.options)
            .finish_non_exhaustive()
    }
}

impl TlsConfig {
    /// 使用 [`TlsSecurityPolicy::PostQuantumKem`] 纯后量子密钥交换策略从 PEM 字节解析一个或多个受信任 CA 证书。
    #[cfg(feature = "tls")]
    pub fn from_ca_pem(server_name: &str, pem: &[u8], options: TlsOptions) -> Result<Self, Error> {
        Self::from_ca_pem_with_provider(
            TlsSecurityPolicy::PostQuantumKem.crypto_provider(),
            server_name,
            pem,
            options,
        )
    }

    /// 使用 [`TlsSecurityPolicy::PostQuantumKem`] 纯后量子密钥交换策略信任单个 DER 编码 CA 证书。
    #[cfg(feature = "tls")]
    pub fn from_ca_der(
        server_name: &str,
        ca_der: &[u8],
        options: TlsOptions,
    ) -> Result<Self, Error> {
        Self::from_ca_der_with_provider(
            TlsSecurityPolicy::PostQuantumKem.crypto_provider(),
            server_name,
            ca_der,
            options,
        )
    }

    /// 使用 [`TlsSecurityPolicy::PostQuantumKem`] 纯后量子密钥交换策略信任给定 DER 证书集合。
    #[cfg(feature = "tls")]
    pub fn from_ca_certificates<I, B>(
        server_name: &str,
        certificates: I,
        options: TlsOptions,
    ) -> Result<Self, Error>
    where
        I: IntoIterator<Item = B>,
        B: AsRef<[u8]>,
    {
        Self::from_ca_certificates_with_provider(
            TlsSecurityPolicy::PostQuantumKem.crypto_provider(),
            server_name,
            certificates,
            options,
        )
    }

    /// 使用调用方显式提供的 [`CryptoProvider`]（如 `TlsSecurityPolicy::PurePostQuantum`、`TlsSecurityPolicy::HybridPostQuantum` 或自定义后端）从 PEM 构造配置。
    pub fn from_ca_pem_with_provider(
        provider: Arc<CryptoProvider>,
        server_name: &str,
        pem: &[u8],
        options: TlsOptions,
    ) -> Result<Self, Error> {
        options.validate()?;
        let certs = CertificateDer::pem_slice_iter(pem)
            .map(|cert| cert.map_err(|_| Error::InvalidInput("invalid CA certificate PEM")));
        Self::with_trust_anchors(provider, server_name, certs, options)
    }

    /// 使用调用方显式提供的 [`CryptoProvider`] 信任单个 DER 编码 CA 证书。
    pub fn from_ca_der_with_provider(
        provider: Arc<CryptoProvider>,
        server_name: &str,
        ca_der: &[u8],
        options: TlsOptions,
    ) -> Result<Self, Error> {
        Self::from_ca_certificates_with_provider(provider, server_name, [ca_der], options)
    }

    /// 使用调用方显式提供的 [`CryptoProvider`] 从 DER 证书集合构造配置。
    pub fn from_ca_certificates_with_provider<I, B>(
        provider: Arc<CryptoProvider>,
        server_name: &str,
        certificates: I,
        options: TlsOptions,
    ) -> Result<Self, Error>
    where
        I: IntoIterator<Item = B>,
        B: AsRef<[u8]>,
    {
        Self::with_trust_anchors(
            provider,
            server_name,
            certificates.into_iter().map(Ok),
            options,
        )
    }

    fn with_trust_anchors<B: AsRef<[u8]>>(
        provider: Arc<CryptoProvider>,
        server_name: &str,
        certificates: impl Iterator<Item = Result<B, Error>>,
        options: TlsOptions,
    ) -> Result<Self, Error> {
        options.validate()?;
        let parsed_name = ServerName::try_from(server_name)
            .map_err(|_| Error::InvalidInput("the TLS server name is invalid"))?
            .to_owned();
        let ip_server_name = match &parsed_name {
            ServerName::DnsName(_) => None,
            _ => Some(Arc::<str>::from(server_name)),
        };
        let mut roots = RootCertStore::empty();
        for cert in certificates {
            let cert = cert?;
            roots
                .add(CertificateDer::from(cert.as_ref()))
                .map_err(|_| Error::InvalidInput("invalid CA trust anchor certificate"))?;
        }
        if roots.is_empty() {
            return Err(Error::InvalidInput(
                "at least one TLS trust anchor is required",
            ));
        }
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| Error::InvalidInput("crypto provider does not support TLS 1.3"))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.resumption = Resumption::disabled();
        config.enable_early_data = false;
        config.alpn_protocols = vec![POSTGRES_ALPN.to_vec()];
        Ok(Self {
            config: Arc::new(config),
            server_name: parsed_name,
            ip_server_name,
            options,
        })
    }

    /// 配置 mTLS 客户端 PEM 证书链（叶证书在前）与唯一私钥。
    pub fn with_client_identity_pem(
        self,
        certificate_chain: &[u8],
        private_key: &[u8],
    ) -> Result<Self, Error> {
        let chain = CertificateDer::pem_slice_iter(certificate_chain)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| Error::InvalidInput("invalid TLS client certificate PEM"))?;
        if chain.is_empty() {
            return Err(Error::InvalidInput(
                "a TLS client certificate chain is required",
            ));
        }
        let mut keys = PrivateKeyDer::pem_slice_iter(private_key);
        let key = keys
            .next()
            .transpose()
            .map_err(|_| Error::InvalidInput("invalid TLS client private key PEM"))?
            .ok_or_else(|| Error::InvalidInput("a TLS client private key is required"))?;
        let key = DropGuard::new(key, |mut k| k.zeroize());
        match keys.next() {
            Some(Ok(mut extra_key)) => {
                extra_key.zeroize();
                return Err(Error::InvalidInput(
                    "TLS client identity requires exactly one private key",
                ));
            }
            Some(Err(_)) => {
                return Err(Error::InvalidInput("invalid TLS client private key PEM"));
            }
            None => {}
        }
        self.install_client_identity(chain, DropGuard::dismiss(key))
    }

    /// 配置 mTLS 客户端 DER 证书链与 DER 私钥。
    pub fn with_client_identity_der<I, B>(
        self,
        certificate_chain: I,
        private_key: &[u8],
    ) -> Result<Self, Error>
    where
        I: IntoIterator<Item = B>,
        B: AsRef<[u8]>,
    {
        let key = PrivateKeyDer::try_from(private_key).map_err(Error::InvalidInput)?;
        let chain: Vec<_> = certificate_chain
            .into_iter()
            .map(|cert| CertificateDer::from(cert.as_ref()).into_owned())
            .collect();
        if chain.is_empty() {
            return Err(Error::InvalidInput(
                "a TLS client certificate chain is required",
            ));
        }
        self.install_client_identity(chain, key.clone_key())
    }

    fn install_client_identity(
        mut self,
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> Result<Self, Error> {
        let key = DropGuard::new(key, |mut k| k.zeroize());
        let identity = CertifiedKey::from_der(
            chain,
            DropGuard::dismiss(key),
            self.config.crypto_provider(),
        )
        .map_err(|_| Error::InvalidInput("invalid or unsupported TLS client identity"))?;
        let config = Arc::make_mut(&mut self.config);
        config.client_auth_cert_resolver = Arc::new(SingleCertAndKey::from(identity));
        Ok(self)
    }

    /// 覆盖建连使用的 [`TlsOptions`]。
    #[must_use]
    #[inline]
    pub const fn with_options(mut self, options: TlsOptions) -> Self {
        self.options = options;
        self
    }

    /// 返回建连配置的目标服务器名称（DNS 主机名或 IP 地址文本）。
    #[must_use]
    #[inline]
    pub fn server_name(&self) -> &str {
        match &self.server_name {
            ServerName::DnsName(dns) => dns.as_ref(),
            _ => self.ip_server_name.as_deref().unwrap_or_default(),
        }
    }

    /// 返回建连配置选项副本。
    #[must_use]
    #[inline]
    pub const fn options(&self) -> TlsOptions {
        self.options
    }
}

/// 栈上内联保存的 RFC 5929 `tls-server-end-point` 摘要（28–64 字节，零堆分配，离开作用域自动清零）。
#[doc(hidden)]
pub struct ChannelBindingDigest {
    bytes: [u8; 64],
    len: u8,
}

impl fmt::Debug for ChannelBindingDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChannelBindingDigest")
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

impl ChannelBindingDigest {
    fn from_slice(src: &[u8]) -> Self {
        let mut bytes = [0_u8; 64];
        let len = src.len().min(bytes.len());
        if let (Some(dst), Some(input)) = (bytes.get_mut(..len), src.get(..len)) {
            dst.copy_from_slice(input);
        }
        Self {
            bytes,
            len: u8::try_from(len).unwrap_or(64),
        }
    }

    #[inline]
    pub(crate) fn as_slice(&self) -> &[u8] {
        self.bytes.get(..usize::from(self.len)).unwrap_or_default()
    }
}

impl Drop for ChannelBindingDigest {
    fn drop(&mut self) {
        self.bytes.zeroize();
        self.len = 0;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CertificateDigest {
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

impl CertificateDigest {
    /// 按 RFC 5929 对已验证叶证书完整 DER 计算 `tls-server-end-point` 摘要（零堆分配）。
    pub(crate) fn digest(self, der: &[u8]) -> ChannelBindingDigest {
        match self {
            Self::Sha224 => ChannelBindingDigest::from_slice(&Sha224::digest(der)),
            Self::Sha256 => ChannelBindingDigest::from_slice(&Sha256::digest(der)),
            Self::Sha384 => ChannelBindingDigest::from_slice(&Sha384::digest(der)),
            Self::Sha512 => ChannelBindingDigest::from_slice(&Sha512::digest(der)),
        }
    }
}

const DER_TAG_BIT_STRING: u8 = 0x03;
const DER_TAG_OID: u8 = 0x06;
const DER_TAG_SEQUENCE: u8 = 0x30;
const DER_TAG_CTX_CONSTRUCTED_0: u8 = 0xa0;
const DER_TAG_CTX_CONSTRUCTED_3: u8 = 0xa3;

const OID_HASH_MD5: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x05];
const OID_HASH_SHA1: &[u8] = &[0x2b, 0x0e, 0x03, 0x02, 0x1a];
const OID_HASH_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_HASH_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
const OID_HASH_SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];
const OID_HASH_SHA224: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x04];

const OID_PKCS1_MD5_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x04];
const OID_PKCS1_SHA1_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05];
const OID_PKCS1_RSASSA_PSS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];
const OID_PKCS1_SHA256_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
const OID_PKCS1_SHA384_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];
const OID_PKCS1_SHA512_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d];
const OID_PKCS1_SHA224_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0e];
const OID_OIW_MD5_WITH_RSA: &[u8] = &[0x2b, 0x0e, 0x03, 0x02, 0x19];
const OID_OIW_SHA1_WITH_RSA: &[u8] = &[0x2b, 0x0e, 0x03, 0x02, 0x1d];
const OID_DSA_WITH_SHA1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x38, 0x04, 0x03];
const OID_DSA_WITH_SHA224: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x01];
const OID_DSA_WITH_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x02];
const OID_DSA_WITH_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x03];
const OID_DSA_WITH_SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x04];
const OID_ECDSA_WITH_SHA1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x01];
const OID_ECDSA_WITH_SHA224: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x01];
const OID_ECDSA_WITH_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_ECDSA_WITH_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
const OID_ECDSA_WITH_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04];
// RFC 5929 §4.1 明确未定义无独立摘要算法的证书（如 ML-DSA、Ed25519、Ed448）的 tls-server-end-point，
// PostgreSQL 19 的 be_tls_get_certificate_hash 同样返回无摘要（NID_undef），因此仅对这 5 种纯签名算法返回 None。
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
const OID_ED448: &[u8] = &[0x2b, 0x65, 0x71];
const OID_ML_DSA_44: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11];
const OID_ML_DSA_65: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];
const OID_ML_DSA_87: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13];

fn read_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first_len, rest) = rest.split_first()?;
    let (len, body_and_tail) = if first_len < 0x80 {
        (usize::from(first_len), rest)
    } else {
        let len_octets = usize::from(first_len & 0x7f);
        if len_octets == 0 || len_octets > size_of::<usize>() {
            return None;
        }
        let (len_bytes, tail) = rest.split_at_checked(len_octets)?;
        if *len_bytes.first()? == 0 {
            return None;
        }
        let mut len = 0_usize;
        for &byte in len_bytes {
            len = (len << 8) | usize::from(byte);
        }
        if len < 0x80 {
            return None;
        }
        (len, tail)
    };
    let (value, trailing) = body_and_tail.split_at_checked(len)?;
    Some((tag, value, trailing))
}

fn expect_der_tag(input: &[u8], expected_tag: u8) -> Option<(&[u8], &[u8])> {
    let (tag, value, trailing) = read_der_tlv(input)?;
    (tag == expected_tag).then_some((value, trailing))
}

fn validate_der_bit_string(value: &[u8]) -> bool {
    let Some((&unused_bits, content)) = value.split_first() else {
        return false;
    };
    if unused_bits > 7 {
        return false;
    }
    if content.is_empty() {
        return unused_bits == 0;
    }
    let Some(&last) = content.last() else {
        return false;
    };
    let mask = (1_u8 << unused_bits).wrapping_sub(1);
    (last & mask) == 0
}

fn parse_algorithm_identifier(input: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    let (seq, trailing) = expect_der_tag(input, DER_TAG_SEQUENCE)?;
    let (oid, params) = expect_der_tag(seq, DER_TAG_OID)?;
    if oid.is_empty() {
        return None;
    }
    if !params.is_empty() {
        let (_, _, extra) = read_der_tlv(params)?;
        if !extra.is_empty() {
            return None;
        }
    }
    Some((oid, params, trailing))
}

fn parse_rsa_pss_hash_oid(params: &[u8]) -> Option<&[u8]> {
    let (mut rest, trailing) = expect_der_tag(params, DER_TAG_SEQUENCE)?;
    if !trailing.is_empty() {
        return None;
    }
    let mut hash_oid = OID_HASH_SHA1;
    let mut min_tag = DER_TAG_CTX_CONSTRUCTED_0;
    while !rest.is_empty() {
        let (tag, value, next) = read_der_tlv(rest)?;
        if tag < min_tag || tag > DER_TAG_CTX_CONSTRUCTED_3 {
            return None;
        }
        if tag == DER_TAG_CTX_CONSTRUCTED_0 {
            let (oid, _, extra) = parse_algorithm_identifier(value)?;
            if !extra.is_empty() {
                return None;
            }
            hash_oid = oid;
        } else {
            let (_, _, extra) = read_der_tlv(value)?;
            if !extra.is_empty() {
                return None;
            }
        }
        min_tag = tag + 1;
        rest = next;
    }
    Some(hash_oid)
}

fn digest_for_hash(algorithm: &[u8]) -> Option<CertificateDigest> {
    match algorithm {
        OID_HASH_SHA1 | OID_HASH_MD5 | OID_HASH_SHA256 => Some(CertificateDigest::Sha256),
        OID_HASH_SHA224 => Some(CertificateDigest::Sha224),
        OID_HASH_SHA384 => Some(CertificateDigest::Sha384),
        OID_HASH_SHA512 => Some(CertificateDigest::Sha512),
        _ => None,
    }
}

fn digest_for_signature(algorithm: &[u8]) -> Result<Option<CertificateDigest>, Error> {
    match algorithm {
        OID_PKCS1_MD5_WITH_RSA
        | OID_OIW_MD5_WITH_RSA
        | OID_PKCS1_SHA1_WITH_RSA
        | OID_OIW_SHA1_WITH_RSA
        | OID_DSA_WITH_SHA1
        | OID_ECDSA_WITH_SHA1
        | OID_PKCS1_SHA256_WITH_RSA
        | OID_ECDSA_WITH_SHA256
        | OID_DSA_WITH_SHA256 => Ok(Some(CertificateDigest::Sha256)),
        OID_PKCS1_SHA224_WITH_RSA | OID_ECDSA_WITH_SHA224 | OID_DSA_WITH_SHA224 => {
            Ok(Some(CertificateDigest::Sha224))
        }
        OID_PKCS1_SHA384_WITH_RSA | OID_ECDSA_WITH_SHA384 | OID_DSA_WITH_SHA384 => {
            Ok(Some(CertificateDigest::Sha384))
        }
        OID_PKCS1_SHA512_WITH_RSA | OID_ECDSA_WITH_SHA512 | OID_DSA_WITH_SHA512 => {
            Ok(Some(CertificateDigest::Sha512))
        }
        OID_ED25519 | OID_ED448 | OID_ML_DSA_44 | OID_ML_DSA_65 | OID_ML_DSA_87 => Ok(None),
        _ => Err(Error::Unsupported(
            "the certificate uses an unknown signature algorithm for channel binding",
        )),
    }
}

pub(crate) fn certificate_digest(der: &[u8]) -> Result<Option<CertificateDigest>, Error> {
    const INVALID_CERTIFICATE: Error =
        Error::Unsupported("the verified certificate cannot be parsed for channel binding");
    let Some((cert_body, trailing)) = expect_der_tag(der, DER_TAG_SEQUENCE) else {
        return Err(INVALID_CERTIFICATE);
    };
    let Some((_, remaining)) = expect_der_tag(cert_body, DER_TAG_SEQUENCE) else {
        return Err(INVALID_CERTIFICATE);
    };
    let Some((algorithm, params, remaining)) = parse_algorithm_identifier(remaining) else {
        return Err(INVALID_CERTIFICATE);
    };
    let Some((signature_bits, remaining)) = expect_der_tag(remaining, DER_TAG_BIT_STRING) else {
        return Err(INVALID_CERTIFICATE);
    };
    if !validate_der_bit_string(signature_bits) {
        return Err(INVALID_CERTIFICATE);
    }
    if !trailing.is_empty() || !remaining.is_empty() {
        return Err(Error::InvalidInput(
            "the channel binding certificate has trailing data",
        ));
    }
    if algorithm == OID_PKCS1_RSASSA_PSS {
        let hash_oid = parse_rsa_pss_hash_oid(params).ok_or(Error::Unsupported(
            "the certificate has unsupported RSA-PSS parameters",
        ))?;
        let digest = digest_for_hash(hash_oid).ok_or(Error::Unsupported(
            "the certificate uses an unsupported RSA-PSS hash algorithm",
        ))?;
        Ok(Some(digest))
    } else {
        digest_for_signature(algorithm)
    }
}

#[cfg(test)]
#[expect(
    clippy::unwrap_used,
    reason = "单元测试允许使用 unwrap 校验 RFC 5929 证书摘要夹具"
)]
mod tests {
    use super::*;

    #[test]
    fn rfc5929_certificate_digest_derives_sha256_sha384_and_rsassa_pss() {
        let cases: &[(&[u8], CertificateDigest, usize)] = &[
            (
                include_bytes!("../../../tests/fixtures/tls/sha256.pem"),
                CertificateDigest::Sha256,
                32,
            ),
            (
                include_bytes!("../../../tests/fixtures/tls/sha384.pem"),
                CertificateDigest::Sha384,
                48,
            ),
            (
                include_bytes!("../../../tests/fixtures/tls/pss-sha384.pem"),
                CertificateDigest::Sha384,
                48,
            ),
        ];

        for &(pem, expected_alg, expected_len) in cases {
            let cert = CertificateDer::from_pem_slice(pem).unwrap();
            let alg = certificate_digest(cert.as_ref()).unwrap();
            assert_eq!(alg, Some(expected_alg));
            let hash = expected_alg.digest(cert.as_ref());
            assert_eq!(hash.as_slice().len(), expected_len);
            let manual = match expected_alg {
                CertificateDigest::Sha256 => Sha256::digest(cert.as_ref()).to_vec(),
                CertificateDigest::Sha384 => Sha384::digest(cert.as_ref()).to_vec(),
                CertificateDigest::Sha224 => Sha224::digest(cert.as_ref()).to_vec(),
                CertificateDigest::Sha512 => Sha512::digest(cert.as_ref()).to_vec(),
            };
            assert_eq!(hash.as_slice(), manual.as_slice());
        }

        // 证书末尾附加多余字节或畸形 DER 必须被显式拒绝。
        let mut with_trailing = CertificateDer::from_pem_slice(include_bytes!(
            "../../../tests/fixtures/tls/sha256.pem"
        ))
        .unwrap()
        .as_ref()
        .to_vec();
        with_trailing.push(0x00);
        assert!(matches!(
            certificate_digest(&with_trailing),
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            certificate_digest(&[0x30, 0x00]),
            Err(Error::Unsupported(_))
        ));

        // RFC 5929 §4.1 与 PostgreSQL 服务端：ML-DSA / Ed25519 / Ed448 无独立摘要算法，必须报告通道绑定不可用（None），
        // 使 ScramSha256Auto 安全回退 SCRAM-SHA-256，ScramSha256Plus 本地拒绝连接。
        for oid in [
            OID_ED25519,
            OID_ED448,
            OID_ML_DSA_44,
            OID_ML_DSA_65,
            OID_ML_DSA_87,
        ] {
            let mut cert = Vec::new();
            let tbs: &[u8] = &[0x30, 0x00];
            let mut alg = vec![0x06, u8::try_from(oid.len()).unwrap()];
            alg.extend_from_slice(oid);
            let mut alg_seq = vec![0x30, u8::try_from(alg.len()).unwrap()];
            alg_seq.extend_from_slice(&alg);
            let sig_bits: &[u8] = &[0x03, 0x02, 0x00, 0xaa];
            let body_len = tbs.len() + alg_seq.len() + sig_bits.len();
            cert.push(0x30);
            cert.push(u8::try_from(body_len).unwrap());
            cert.extend_from_slice(tbs);
            cert.extend_from_slice(&alg_seq);
            cert.extend_from_slice(sig_bits);
            assert_eq!(certificate_digest(&cert).unwrap(), None);
        }

        // 未知签名算法 OID 与不受支持的 RSA-PSS 哈希 OID 必须显式返回 Error::Unsupported，防止静默降级通道绑定。
        let build_cert_with_alg = |oid: &[u8], params: &[u8]| -> Vec<u8> {
            let tbs: &[u8] = &[0x30, 0x00];
            let mut alg = vec![0x06, u8::try_from(oid.len()).unwrap()];
            alg.extend_from_slice(oid);
            alg.extend_from_slice(params);
            let mut alg_seq = vec![0x30, u8::try_from(alg.len()).unwrap()];
            alg_seq.extend_from_slice(&alg);
            let sig_bits: &[u8] = &[0x03, 0x02, 0x00, 0xaa];
            let body_len = tbs.len() + alg_seq.len() + sig_bits.len();
            let mut cert = vec![0x30, u8::try_from(body_len).unwrap()];
            cert.extend_from_slice(tbs);
            cert.extend_from_slice(&alg_seq);
            cert.extend_from_slice(sig_bits);
            cert
        };

        // ECDSA-with-SHA3-256 (2.16.840.1.101.3.4.3.10) 作为未知通道绑定签名 OID。
        let unknown_sig_cert =
            build_cert_with_alg(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x0a], &[]);
        assert!(matches!(
            certificate_digest(&unknown_sig_cert),
            Err(Error::Unsupported(_))
        ));

        // RSASSA-PSS 显式携带 SHA3-256 (2.16.840.1.101.3.4.2.8) 哈希算法参数。
        let sha3_256_oid: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x08];
        let mut hash_alg_seq = vec![0x30, u8::try_from(2 + sha3_256_oid.len()).unwrap(), 0x06];
        hash_alg_seq.push(u8::try_from(sha3_256_oid.len()).unwrap());
        hash_alg_seq.extend_from_slice(sha3_256_oid);
        let mut ctx0 = vec![0xa0, u8::try_from(hash_alg_seq.len()).unwrap()];
        ctx0.extend_from_slice(&hash_alg_seq);
        let mut pss_params = vec![0x30, u8::try_from(ctx0.len()).unwrap()];
        pss_params.extend_from_slice(&ctx0);
        let unsupported_pss_cert = build_cert_with_alg(OID_PKCS1_RSASSA_PSS, &pss_params);
        assert!(matches!(
            certificate_digest(&unsupported_pss_cert),
            Err(Error::Unsupported(_))
        ));

        // RFC 4055 §3.1：缺失 RSASSA-PSS-params SEQUENCE 时拒绝，默认空序列 30 00（SHA-1）按 RFC 5929 升级为 SHA-256。
        let missing_pss_seq_cert = build_cert_with_alg(OID_PKCS1_RSASSA_PSS, &[]);
        assert!(matches!(
            certificate_digest(&missing_pss_seq_cert),
            Err(Error::Unsupported(_))
        ));
        let default_pss_seq_cert = build_cert_with_alg(OID_PKCS1_RSASSA_PSS, &[0x30, 0x00]);
        assert!(matches!(
            certificate_digest(&default_pss_seq_cert),
            Ok(Some(CertificateDigest::Sha256))
        ));
    }

    #[cfg(feature = "tls")]
    #[test]
    fn post_quantum_security_policies_enforce_expected_algorithms() {
        let pq_kem = TlsSecurityPolicy::PostQuantumKem.crypto_provider();
        let pq_kem_groups: Vec<NamedGroup> = pq_kem.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(
            pq_kem_groups,
            vec![NamedGroup::MLKEM1024, NamedGroup::MLKEM768]
        );
        let pq_kem_suites: Vec<CipherSuite> =
            pq_kem.cipher_suites.iter().map(|s| s.suite()).collect();
        assert_eq!(
            pq_kem_suites,
            vec![
                CipherSuite::TLS13_AES_256_GCM_SHA384,
                CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            ]
        );
        assert!(pq_kem.signature_verification_algorithms.all.len() > 3);

        let pure = TlsSecurityPolicy::PurePostQuantum.crypto_provider();
        let pure_groups: Vec<NamedGroup> = pure.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(
            pure_groups,
            vec![NamedGroup::MLKEM1024, NamedGroup::MLKEM768]
        );
        let pure_suites: Vec<CipherSuite> = pure.cipher_suites.iter().map(|s| s.suite()).collect();
        assert_eq!(
            pure_suites,
            vec![
                CipherSuite::TLS13_AES_256_GCM_SHA384,
                CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            ]
        );
        let pure_schemes: Vec<rustls::SignatureScheme> = pure
            .signature_verification_algorithms
            .mapping
            .iter()
            .map(|&(scheme, _)| scheme)
            .collect();
        assert_eq!(
            pure_schemes,
            vec![
                rustls::SignatureScheme::ML_DSA_87,
                rustls::SignatureScheme::ML_DSA_65,
                rustls::SignatureScheme::ML_DSA_44,
            ]
        );
        assert_eq!(pure.signature_verification_algorithms.all.len(), 3);

        let hybrid = TlsSecurityPolicy::HybridPostQuantum.crypto_provider();
        let hybrid_groups: Vec<NamedGroup> = hybrid.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(
            hybrid_groups,
            vec![
                NamedGroup::X25519MLKEM768,
                NamedGroup::secp256r1MLKEM768,
                NamedGroup::MLKEM1024,
                NamedGroup::MLKEM768,
            ]
        );
        assert!(
            !hybrid_groups.iter().any(|g| matches!(
                g,
                NamedGroup::X25519 | NamedGroup::secp256r1 | NamedGroup::secp384r1
            )),
            "HybridPostQuantum 严禁包含纯经典椭圆曲线组"
        );
    }

    #[cfg(feature = "tls")]
    #[test]
    fn tls_options_and_config_validate_in_memory_inputs() {
        let ca_pem = include_bytes!("../../../tests/fixtures/tls/sha256.pem");
        let too_small = TlsOptions::direct().with_send_buffer_limit(NonZeroUsize::new(31));
        assert!(matches!(
            too_small.validate(),
            Err(Error::InvalidInput(
                "TlsOptions::send_buffer_limit must be at least 32 bytes"
            ))
        ));
        assert!(matches!(
            TlsConfig::from_ca_pem("localhost", ca_pem, too_small),
            Err(Error::InvalidInput(
                "TlsOptions::send_buffer_limit must be at least 32 bytes"
            ))
        ));

        let min_valid = TlsOptions::direct()
            .with_send_buffer_limit(NonZeroUsize::new(MIN_TLS_SEND_BUFFER_LIMIT));
        let dns_cfg = TlsConfig::from_ca_pem("db.example.internal", ca_pem, min_valid).unwrap();
        assert_eq!(dns_cfg.server_name(), "db.example.internal");
        let ip_cfg = TlsConfig::from_ca_pem("127.0.0.1", ca_pem, TlsOptions::standard()).unwrap();
        assert_eq!(ip_cfg.server_name(), "127.0.0.1");

        // 纯内存 PEM/证书输入错误统一返回 Error::InvalidInput。
        assert!(matches!(
            TlsConfig::from_ca_pem("localhost", b"not-a-pem-block", TlsOptions::direct()),
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            TlsConfig::from_ca_der("localhost", b"bad-der", TlsOptions::direct()),
            Err(Error::InvalidInput(_))
        ));
    }
}
