//! 示例与基准共享的环境变量配置解析与连接辅助。

use std::{
    env, error,
    net::{SocketAddr, ToSocketAddrs},
};

#[cfg(unix)]
use compio_postgres::SendPolicy;
use compio_postgres::{AuthenticationPolicy, ConnectionOptions, TcpConfig, TcpOptions, WireLimits};

/// 示例与基准统一错误类型。
pub(crate) type AppResult<T = ()> = Result<T, Box<dyn error::Error>>;

/// 命令行选择的传输形态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TransportKind {
    /// 完成式明文 TCP。
    Tcp,
    /// 基于 TCP 的跨平台无缓冲 TLS。
    Tls,
    /// Unix 域套接字完成式传输。
    Unix,
    /// 跨 Unix 平台乐观就绪式 TCP 传输。
    TcpReadiness,
    /// 跨 Unix 平台乐观就绪式无缓冲 TLS 传输。
    TlsReadiness,
    /// Unix 域套接字就绪式传输。
    UnixReadiness,
}

impl TransportKind {
    /// 解析命令行参数。
    pub(crate) fn parse(arg: Option<&str>) -> AppResult<Self> {
        match arg {
            None | Some("tcp") => Ok(Self::Tcp),
            Some("tls") => Ok(Self::Tls),
            Some("unix") => Ok(Self::Unix),
            Some("tcp_readiness") => Ok(Self::TcpReadiness),
            Some("tls_readiness") => Ok(Self::TlsReadiness),
            Some("unix_readiness") => Ok(Self::UnixReadiness),
            Some(other) => Err(format!(
                "未知传输模式 {other:?}，可选值为 tcp、tls、unix、tcp_readiness、tls_readiness、unix_readiness"
            )
            .into()),
        }
    }
}

/// 读取非空环境变量。
fn required_env(name: &str) -> AppResult<String> {
    let val = env::var(name).map_err(|_| format!("缺少环境变量 {name}"))?;
    if val.is_empty() {
        return Err(format!("环境变量 {name} 不能为空").into());
    }
    Ok(val)
}

/// 解析 `CPG_HOST` 与 `CPG_PORT`。
fn tcp_endpoint() -> AppResult<SocketAddr> {
    let host = required_env("CPG_HOST")?;
    let port: u16 = required_env("CPG_PORT")?
        .parse()
        .map_err(|_| "CPG_PORT 必须是 1..=65535 范围内的整数")?;
    if port == 0 {
        return Err("CPG_PORT 不能为 0".into());
    }
    (host.as_str(), port)
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| "CPG_HOST 无法解析为有效套接字地址".into())
}

/// 按环境变量构造明文 TCP 配置。
pub(crate) fn load_tcp_config(wire: WireLimits, tcp: TcpOptions) -> AppResult<TcpConfig> {
    let mut opts = ConnectionOptions::internet_service();
    opts.wire_limits = wire;
    Ok(TcpConfig::plaintext(
        tcp_endpoint()?,
        required_env("CPG_USER")?,
        required_env("CPG_DATABASE")?,
        AuthenticationPolicy::scram_sha256(required_env("CPG_PASSWORD")?),
        tcp,
        opts,
    ))
}

/// 按环境变量构造 TLS 配置（仅启用 `tls` 特性时可用）。
#[cfg(feature = "tls")]
pub(crate) fn load_tls_config(
    wire: WireLimits,
    tcp: TcpOptions,
) -> AppResult<compio_postgres::TlsConnectConfig> {
    let ca_pem = std::fs::read(required_env("CPG_TLS_CA_PEM")?)?;
    let server_name = required_env("CPG_TLS_SERVER_NAME")?;
    let tls = compio_postgres::TlsConfig::from_ca_pem(
        &server_name,
        &ca_pem,
        compio_postgres::TlsOptions::standard(),
    )?;
    let mut opts = ConnectionOptions::internet_service();
    opts.wire_limits = wire;
    Ok(compio_postgres::TlsConnectConfig::new(
        tcp_endpoint()?,
        required_env("CPG_USER")?,
        required_env("CPG_DATABASE")?,
        AuthenticationPolicy::scram_sha256_auto(required_env("CPG_PASSWORD")?),
        tls,
        tcp,
        opts,
    ))
}

/// 按环境变量构造 Unix 域套接字配置。
#[cfg(unix)]
pub(crate) fn load_unix_config(
    wire: WireLimits,
    send_policy: SendPolicy,
) -> AppResult<compio_postgres::UnixConfig> {
    let mut opts = ConnectionOptions::internet_service();
    opts.wire_limits = wire;
    Ok(compio_postgres::UnixConfig::new(
        required_env("CPG_UNIX_PATH")?,
        required_env("CPG_USER")?,
        required_env("CPG_DATABASE")?,
        AuthenticationPolicy::scram_sha256(required_env("CPG_PASSWORD")?),
        send_policy,
        opts,
    ))
}
