//! 通过 PostgreSQL 19 的纯后量子密钥交换（`MLKEM1024`）、客户端证书校验与 `SCRAM-SHA-256-PLUS` 通道绑定验证 PEM、DER 身份配置。
#![cfg(feature = "tls")]
#![expect(
    clippy::expect_used,
    reason = "真库测试须明确报告缺少的凭证或失败的认证阶段"
)]

mod support;

use compio_postgres::{Connection, Error, Executor, NamedGroup, TlsConnectConfig, WireTransport};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use support::live;
use zeroize::Zeroizing;

async fn verify_mtls_with<T, F, Fut>(connect: F)
where
    T: WireTransport,
    F: Fn(TlsConnectConfig) -> Fut,
    Fut: Future<Output = Result<Connection<T>, Error>>,
{
    let mut config = live::tls_config();
    config.database = live::required("CPG_MTLS_DATABASE");
    let rejected = connect(config.clone())
        .await
        .expect_err("无客户端证书的连接须被专用数据库拒绝");
    assert!(
        matches!(&rejected, Error::Database(db) if db.code() == "28000" && db.is_fatal()),
        "预期服务端 FATAL 28000，收到 {rejected}"
    );

    let chain =
        std::fs::read(live::required("CPG_TLS_CLIENT_CERT_PEM")).expect("读取客户端证书链失败");
    let key = Zeroizing::new(
        std::fs::read(live::required("CPG_TLS_CLIENT_KEY_PEM")).expect("读取客户端私钥失败"),
    );
    let der_chain = CertificateDer::pem_slice_iter(&chain)
        .collect::<Result<Vec<_>, _>>()
        .expect("解码客户端证书链失败");
    let der_key = PrivateKeyDer::from_pem_slice(&key).expect("解码客户端私钥失败");
    let pem = config
        .tls
        .clone()
        .with_client_identity_pem(&chain, &key)
        .expect("加载 PEM 身份失败");
    let der = config
        .tls
        .clone()
        .with_client_identity_der(der_chain, der_key.secret_der())
        .expect("加载 DER 身份失败");
    for tls in [pem, der] {
        let mut conn = connect(TlsConnectConfig {
            tls,
            ..config.clone()
        })
        .await
        .expect("客户端证书与 SCRAM-SHA-256-PLUS 联合认证失败");
        assert_eq!(
            conn.tls_info()
                .expect("mTLS 连接必须返回 TlsInfo")
                .key_exchange_group,
            NamedGroup::MLKEM1024
        );
        let stmt = conn
            .prepare(
                "SELECT ssl AND client_dn IS NOT NULL AND client_serial IS NOT NULL \
                 FROM pg_catalog.pg_stat_ssl WHERE pid = pg_backend_pid()",
            )
            .await
            .expect("读取当前后端的 TLS 身份信息失败");
        assert!(
            conn.query_one::<bool>(&stmt, &[])
                .await
                .expect("查询 TLS 状态失败")
        );
        conn.close().await.expect("关闭 mTLS 连接失败");
    }
}

#[test]
#[ignore = "需要以 clientcert=verify-full 强制校验客户端证书的 PostgreSQL 19 真库"]
fn client_certificate_required_with_scram() {
    live::run(verify_mtls_with(Connection::connect_tls));
}

#[cfg(unix)]
#[test]
#[ignore = "需要以 clientcert=verify-full 强制校验客户端证书的 PostgreSQL 19 真库"]
fn client_certificate_required_with_scram_readiness() {
    live::run(verify_mtls_with(Connection::connect_tls_readiness));
}
