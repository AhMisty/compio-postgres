//! 示例共享的环境变量配置解析、运行时构建与连接辅助。

use std::{
    env, error, fmt,
    io::{self, Write},
    net::{SocketAddr, ToSocketAddrs},
    process::ExitCode,
};

#[cfg(unix)]
use compio_postgres::UnixOptions;
use compio_postgres::{AuthenticationPolicy, ConnectionOptions, TcpConfig, TcpOptions};

/// 示例统一错误类型。
pub(crate) type AppResult<T = ()> = Result<T, Box<dyn error::Error>>;

/// 示例共享的环境变量说明文本。
pub(crate) const ENV_VARS_HELP: &str = "环境变量：CPG_USER、CPG_DATABASE、CPG_PASSWORD；\
TCP/TLS 模式额外读取 CPG_HOST、CPG_PORT（TLS 另需 CPG_TLS_CA_PEM、CPG_TLS_SERVER_NAME），\
Unix 模式读取 CPG_UNIX_PATH";

/// 向标准错误输出诊断消息并返回对应进程退出码（`2` 为命令行用法错误，`1` 为运行期错误）。
pub(crate) fn report_error(err: &dyn fmt::Display, code: u8) -> ExitCode {
    drop(writeln!(io::stderr().lock(), "{err}"));
    ExitCode::from(code)
}

/// 命令行选择的传输形态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TransportKind {
    /// 明文 TCP 传输。
    Tcp,
    /// 基于 TCP 的跨平台无缓冲 TLS 传输。
    Tls,
    /// Unix 域套接字传输。
    Unix,
}

impl TransportKind {
    /// 解析命令行参数。
    pub(crate) fn parse(arg: Option<&str>) -> Result<Self, String> {
        match arg {
            None | Some("tcp") => Ok(Self::Tcp),
            Some("tls") => Ok(Self::Tls),
            Some("unix") => Ok(Self::Unix),
            Some(other) => Err(format!("未知传输模式 {other:?}，可选值为 tcp、tls、unix")),
        }
    }
}

/// 构造单线程 worker 推荐配置的 Compio `Runtime`（Linux 6.1+ 优先启用 `io_uring` 低锁竞争标志，旧内核自动回退）。
pub(crate) fn build_runtime() -> io::Result<compio::runtime::Runtime> {
    let mut proactor = compio::driver::ProactorBuilder::new();
    proactor.thread_pool_limit(4);
    #[cfg(target_os = "linux")]
    {
        let mut fast_proactor = proactor.clone();
        fast_proactor
            .single_issuer(true)
            .coop_taskrun(true)
            .taskrun_flag(true)
            .defer_taskrun(true);
        if let Ok(rt) = compio::runtime::RuntimeBuilder::new()
            .with_proactor(fast_proactor)
            .build()
        {
            return Ok(rt);
        }
    }
    compio::runtime::RuntimeBuilder::new()
        .with_proactor(proactor)
        .build()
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
pub(crate) fn load_tcp_config(tcp: TcpOptions) -> AppResult<TcpConfig> {
    Ok(TcpConfig::new(
        tcp_endpoint()?,
        required_env("CPG_USER")?,
        required_env("CPG_DATABASE")?,
        AuthenticationPolicy::scram_sha256(required_env("CPG_PASSWORD")?),
        tcp,
        ConnectionOptions::internet_service(),
    ))
}

/// 按环境变量构造 TLS 配置（仅启用 `tls` 特性时可用）。
#[cfg(feature = "tls")]
pub(crate) fn load_tls_config(tcp: TcpOptions) -> AppResult<compio_postgres::TlsConnectConfig> {
    let ca_pem = std::fs::read(required_env("CPG_TLS_CA_PEM")?)?;
    let server_name = required_env("CPG_TLS_SERVER_NAME")?;
    let tls = compio_postgres::TlsConfig::from_ca_pem(
        &server_name,
        &ca_pem,
        compio_postgres::TlsOptions::standard(),
    )?;
    Ok(compio_postgres::TlsConnectConfig::new(
        tcp_endpoint()?,
        required_env("CPG_USER")?,
        required_env("CPG_DATABASE")?,
        AuthenticationPolicy::scram_sha256_auto(required_env("CPG_PASSWORD")?),
        tls,
        tcp,
        ConnectionOptions::internet_service(),
    ))
}

/// 按环境变量构造 Unix 域套接字配置。
#[cfg(unix)]
pub(crate) fn load_unix_config(unix: UnixOptions) -> AppResult<compio_postgres::UnixConfig> {
    Ok(compio_postgres::UnixConfig::new(
        required_env("CPG_UNIX_PATH")?,
        required_env("CPG_USER")?,
        required_env("CPG_DATABASE")?,
        AuthenticationPolicy::scram_sha256(required_env("CPG_PASSWORD")?),
        unix,
        ConnectionOptions::internet_service(),
    ))
}
