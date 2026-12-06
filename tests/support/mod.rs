//! 集成测试公共夹具：本地模拟 PostgreSQL 19 对端、线协议 3.2 帧构造器与真库运行入口。
#![expect(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "测试夹具按需被各集成测试二进制复用，断言允许直接解包"
)]

use std::{
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use compio_postgres::{
    AuthenticationPolicy, ConnectionOptions, ExecutionScheduling, OnError, QueryLimits, SendPolicy,
    StatementLimits, TcpConfig, TcpNoDelay, TcpOptions, WireLimits,
    types::{Format, Oid},
};

/// PostgreSQL 的 aclitem 提供文本输入函数，没有二进制输入函数。
pub(crate) struct TextAclItem<'a>(pub(crate) &'a str);

impl<'a> compio_postgres::types::TypedParameter<'a> for TextAclItem<'a> {
    const DEFAULT_OID: Oid = Oid(1033);
    const DEFAULT_FORMAT: Format = Format::Text;
    fn into_parameter(self) -> compio_postgres::types::Parameter<'a> {
        compio_postgres::types::Parameter::text_raw(Self::DEFAULT_OID, self.0)
    }
}

/// 本地模拟对端测试统一时限。
pub(crate) const LOCAL_DEADLINE: Duration = Duration::from_secs(10);
/// 单次套接字 I/O 时限。
pub(crate) const IO_DEADLINE: Duration = Duration::from_secs(5);
/// 真实 PostgreSQL 19 集成测试统一时限。
const LIVE_DEADLINE: Duration = Duration::from_secs(30);

/// 在指定 Compio runtime 上执行本地测试并施加统一超时。
pub(crate) fn block_on_local<T>(
    runtime: &compio::runtime::Runtime,
    future: impl Future<Output = T>,
) -> T {
    runtime.block_on(async {
        compio::time::timeout(LOCAL_DEADLINE, future)
            .await
            .expect("本地模拟对端测试超时")
    })
}

/// 在新建的 Compio runtime 上执行本地测试并施加统一超时。
pub(crate) fn run_local<T>(future: impl Future<Output = T>) -> T {
    let runtime = compio::runtime::Runtime::new().expect("创建 Compio 测试 runtime 失败");
    block_on_local(&runtime, future)
}

/// 标准测试连接选项（显式小限额、连续执行调度与自动排空恢复）。
pub(crate) fn test_connection_options(wire_limits: WireLimits) -> ConnectionOptions {
    ConnectionOptions::new(
        wire_limits,
        StatementLimits::standard(),
        QueryLimits::short_queries(),
        ExecutionScheduling::Uninterrupted,
        OnError::DrainToReady,
    )
}

/// 标准测试 TCP 选项。
pub(crate) const fn test_tcp_options() -> TcpOptions {
    TcpOptions::new(TcpNoDelay::Enabled, SendPolicy::BeforeBufferedRead)
}

/// 本地模拟 PostgreSQL 19 对端线程。
pub(crate) struct MockPeer {
    pub(crate) endpoint: SocketAddr,
    worker: Option<JoinHandle<io::Result<()>>>,
}

impl MockPeer {
    /// 启动单连接模拟对端。
    pub(crate) fn start(
        script: impl FnOnce(&mut TcpStream) -> io::Result<()> + Send + 'static,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("绑定本地测试监听端口失败");
        let endpoint = listener.local_addr().expect("读取监听地址失败");
        listener.set_nonblocking(true).expect("设置监听非阻塞失败");
        let worker = thread::spawn(move || {
            let deadline = Instant::now() + LOCAL_DEADLINE;
            let mut socket = loop {
                match listener.accept() {
                    Ok((socket, _)) => break socket,
                    Err(err)
                        if err.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                    {
                        thread::sleep(Duration::from_millis(1));
                    }
                    Err(err) => return Err(err),
                }
            };
            socket.set_nonblocking(false)?;
            socket.set_nodelay(true)?;
            socket.set_read_timeout(Some(IO_DEADLINE))?;
            socket.set_write_timeout(Some(IO_DEADLINE))?;
            script(&mut socket)
        });
        Self {
            endpoint,
            worker: Some(worker),
        }
    }

    /// 启动可接受多个顺序/并发连接的模拟对端（用于连接池、取消句柄等测试）。
    pub(crate) fn start_multi(
        expected_conns: usize,
        script: impl Fn(usize, &mut TcpStream) -> io::Result<()> + Send + Sync + 'static,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("绑定本地多连接监听端口失败");
        let endpoint = listener.local_addr().expect("读取监听地址失败");
        listener.set_nonblocking(true).expect("设置监听非阻塞失败");
        let script = std::sync::Arc::new(script);
        let worker = thread::spawn(move || {
            thread::scope(|scope| {
                let deadline = Instant::now() + LOCAL_DEADLINE;
                let mut handles = Vec::with_capacity(expected_conns);
                for idx in 0..expected_conns {
                    let mut socket = loop {
                        match listener.accept() {
                            Ok((socket, _)) => break socket,
                            Err(err)
                                if err.kind() == io::ErrorKind::WouldBlock
                                    && Instant::now() < deadline =>
                            {
                                thread::sleep(Duration::from_millis(1));
                            }
                            Err(err) => return Err(err),
                        }
                    };
                    socket.set_nonblocking(false)?;
                    socket.set_nodelay(true)?;
                    socket.set_read_timeout(Some(IO_DEADLINE))?;
                    socket.set_write_timeout(Some(IO_DEADLINE))?;
                    let s = std::sync::Arc::clone(&script);
                    handles.push(scope.spawn(move || s(idx, &mut socket)));
                }
                for h in handles {
                    h.join()
                        .map_err(|_| io::Error::other("对端连接线程发生 panic"))??;
                }
                Ok(())
            })
        });
        Self {
            endpoint,
            worker: Some(worker),
        }
    }

    /// 构造指向本模拟对端的默认明文 TCP 配置。
    pub(crate) fn config(&self) -> TcpConfig {
        self.config_with(WireLimits::standard(), test_tcp_options())
    }

    /// 使用自定义协议限额与 TCP 选项构造配置。
    pub(crate) fn config_with(&self, wire: WireLimits, tcp: TcpOptions) -> TcpConfig {
        TcpConfig::new(
            self.endpoint,
            "test_user",
            "test_db",
            AuthenticationPolicy::AllowAuthenticationOk,
            tcp,
            test_connection_options(wire),
        )
    }

    /// 等待模拟对端脚本执行完成并校验无 I/O 错误。
    pub(crate) fn join(mut self) {
        if let Some(worker) = self.worker.take() {
            let res = worker.join().expect("模拟对端线程发生 panic");
            assert!(res.is_ok(), "模拟对端脚本执行失败：{res:?}");
        }
    }
}

impl Drop for MockPeer {
    fn drop(&mut self) {
        if let Some(worker) = self.worker.take() {
            drop(worker.join());
        }
    }
}

/// 读取客户端发来的无标签启动包（4 字节总长 + 载荷）。
pub(crate) fn read_startup_packet(stream: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut len_buf = [0_u8; 4];
    stream.read_exact(&mut len_buf)?;
    let len = usize::try_from(u32::from_be_bytes(len_buf))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "非法启动包长度"))?;
    if !(4..=compio_postgres::protocol::MAX_STARTUP_PACKET_LEN).contains(&len) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "非法启动包长度"));
    }
    let mut body = vec![0_u8; len - 4];
    stream.read_exact(&mut body)?;
    Ok(body)
}

/// 读取一条带 1 字节类型标签的前端消息，返回 `(tag, payload)`。
pub(crate) fn read_frontend_msg(stream: &mut impl Read) -> io::Result<(u8, Vec<u8>)> {
    let mut header = [0_u8; 5];
    stream.read_exact(&mut header)?;
    let [tag, b1, b2, b3, b4] = header;
    let len = usize::try_from(u32::from_be_bytes([b1, b2, b3, b4]))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "前端帧长度超出测试报文范围"))?;
    if !(4..=WireLimits::large().max_request_len).contains(&len) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "前端帧长度超出测试报文范围",
        ));
    }
    let mut payload = vec![0_u8; len - 4];
    stream.read_exact(&mut payload)?;
    Ok((tag, payload))
}

/// 构造一条后端协议帧。
pub(crate) fn backend_frame(tag: u8, payload: &[u8]) -> Vec<u8> {
    let len = u32::try_from(payload.len() + 4).expect("后端测试帧长度溢出");
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(tag);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

pub(crate) fn msg_auth_ok() -> Vec<u8> {
    backend_frame(b'R', &0_u32.to_be_bytes())
}

pub(crate) fn msg_auth_sasl(mechanisms: &[&str]) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&10_u32.to_be_bytes());
    for m in mechanisms {
        p.extend_from_slice(m.as_bytes());
        p.push(0);
    }
    p.push(0);
    backend_frame(b'R', &p)
}

pub(crate) fn msg_auth_sasl_continue(data: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(4 + data.len());
    p.extend_from_slice(&11_u32.to_be_bytes());
    p.extend_from_slice(data);
    backend_frame(b'R', &p)
}

pub(crate) fn msg_auth_sasl_final(data: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(4 + data.len());
    p.extend_from_slice(&12_u32.to_be_bytes());
    p.extend_from_slice(data);
    backend_frame(b'R', &p)
}

pub(crate) fn msg_param_status(name: &str, value: &str) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(name.as_bytes());
    p.push(0);
    p.extend_from_slice(value.as_bytes());
    p.push(0);
    backend_frame(b'S', &p)
}

pub(crate) fn msg_backend_key(pid: i32, secret: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(4 + secret.len());
    p.extend_from_slice(&pid.to_be_bytes());
    p.extend_from_slice(secret);
    backend_frame(b'K', &p)
}

pub(crate) fn msg_ready(status: u8) -> Vec<u8> {
    backend_frame(b'Z', &[status])
}

pub(crate) fn msg_parse_complete() -> Vec<u8> {
    backend_frame(b'1', &[])
}

pub(crate) fn msg_bind_complete() -> Vec<u8> {
    backend_frame(b'2', &[])
}

pub(crate) fn msg_close_complete() -> Vec<u8> {
    backend_frame(b'3', &[])
}

pub(crate) fn msg_no_data() -> Vec<u8> {
    backend_frame(b'n', &[])
}

pub(crate) fn msg_portal_suspended() -> Vec<u8> {
    backend_frame(b's', &[])
}

pub(crate) fn msg_param_desc(oids: &[Oid]) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&u16::try_from(oids.len()).unwrap().to_be_bytes());
    for oid in oids {
        p.extend_from_slice(&oid.0.to_be_bytes());
    }
    backend_frame(b't', &p)
}

pub(crate) fn msg_row_desc(cols: &[(&str, Oid, Format)]) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&u16::try_from(cols.len()).unwrap().to_be_bytes());
    for (name, oid, fmt) in cols {
        p.extend_from_slice(name.as_bytes());
        p.push(0);
        p.extend_from_slice(&0_u32.to_be_bytes()); // 表 OID
        p.extend_from_slice(&0_i16.to_be_bytes()); // 列编号
        p.extend_from_slice(&oid.0.to_be_bytes());
        p.extend_from_slice(&(-1_i16).to_be_bytes()); // 类型字节宽
        p.extend_from_slice(&(-1_i32).to_be_bytes()); // 类型修饰符
        p.extend_from_slice(&fmt.code().to_be_bytes());
    }
    backend_frame(b'T', &p)
}

pub(crate) fn msg_data_row(fields: &[Option<&[u8]>]) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&u16::try_from(fields.len()).unwrap().to_be_bytes());
    for field in fields {
        match field {
            None => p.extend_from_slice(&(-1_i32).to_be_bytes()),
            Some(bytes) => {
                p.extend_from_slice(&i32::try_from(bytes.len()).unwrap().to_be_bytes());
                p.extend_from_slice(bytes);
            }
        }
    }
    backend_frame(b'D', &p)
}

pub(crate) fn msg_command_complete(tag: &str) -> Vec<u8> {
    let mut p = Vec::with_capacity(tag.len() + 1);
    p.extend_from_slice(tag.as_bytes());
    p.push(0);
    backend_frame(b'C', &p)
}

pub(crate) fn msg_error(severity: &str, code: &str, message: &str) -> Vec<u8> {
    let mut p = Vec::new();
    for (k, v) in [
        (b'S', severity),
        (b'V', severity),
        (b'C', code),
        (b'M', message),
    ] {
        p.push(k);
        p.extend_from_slice(v.as_bytes());
        p.push(0);
    }
    p.push(0);
    backend_frame(b'E', &p)
}

pub(crate) fn msg_notification(pid: i32, channel: &str, payload: &str) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&pid.to_be_bytes());
    p.extend_from_slice(channel.as_bytes());
    p.push(0);
    p.extend_from_slice(payload.as_bytes());
    p.push(0);
    backend_frame(b'A', &p)
}

pub(crate) fn msg_copy_in_response(overall_format: u8, col_formats: &[i16]) -> Vec<u8> {
    let mut p = Vec::new();
    p.push(overall_format);
    p.extend_from_slice(&u16::try_from(col_formats.len()).unwrap().to_be_bytes());
    for f in col_formats {
        p.extend_from_slice(&f.to_be_bytes());
    }
    backend_frame(b'G', &p)
}

pub(crate) fn msg_copy_out_response(overall_format: u8, col_formats: &[i16]) -> Vec<u8> {
    let mut p = Vec::new();
    p.push(overall_format);
    p.extend_from_slice(&u16::try_from(col_formats.len()).unwrap().to_be_bytes());
    for f in col_formats {
        p.extend_from_slice(&f.to_be_bytes());
    }
    backend_frame(b'H', &p)
}

pub(crate) fn msg_copy_data(data: &[u8]) -> Vec<u8> {
    backend_frame(b'd', data)
}

pub(crate) fn msg_copy_done() -> Vec<u8> {
    backend_frame(b'c', &[])
}

pub(crate) fn msg_negotiate_protocol_version(version: i32, unrecognized: &[&str]) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&version.to_be_bytes());
    p.extend_from_slice(&i32::try_from(unrecognized.len()).unwrap().to_be_bytes());
    for opt in unrecognized {
        p.extend_from_slice(opt.as_bytes());
        p.push(0);
    }
    backend_frame(b'v', &p)
}

/// 执行标准 PostgreSQL 19 / Wire 3.2 启动握手（`AuthenticationOk` + `server_version=19.0`）。
pub(crate) fn complete_pg19_startup(stream: &mut (impl Read + Write)) -> io::Result<()> {
    complete_pg19_startup_with_params(stream, &[])
}

/// 执行带自定义 `ParameterStatus` 的标准 PG 19 启动握手。
#[expect(
    clippy::panic_in_result_fn,
    reason = "模拟对端握手校验允许用断言直接报告非法启动包"
)]
fn complete_pg19_startup_with_params(
    stream: &mut (impl Read + Write),
    extra_params: &[(&str, &str)],
) -> io::Result<()> {
    let body = read_startup_packet(stream)?;
    let version = u32::from_be_bytes(*body.first_chunk::<4>().expect("启动包缺少协议版本字段"));
    assert_eq!(version, 0x0003_0002, "客户端必须发送 PostgreSQL Wire 3.2");

    let mut reply = Vec::new();
    reply.extend_from_slice(&msg_auth_ok());
    reply.extend_from_slice(&msg_param_status("server_version", "19.0 (Debian 19.0-1)"));
    reply.extend_from_slice(&msg_param_status("server_encoding", "UTF8"));
    reply.extend_from_slice(&msg_param_status("client_encoding", "UTF8"));
    reply.extend_from_slice(&msg_param_status("integer_datetimes", "on"));
    reply.extend_from_slice(&msg_param_status("standard_conforming_strings", "on"));
    for &(k, v) in extra_params {
        reply.extend_from_slice(&msg_param_status(k, v));
    }
    reply.extend_from_slice(&msg_backend_key(
        4242,
        &[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
    ));
    reply.extend_from_slice(&msg_ready(b'I'));
    stream.write_all(&reply)?;
    stream.flush()
}

/// 真实 PostgreSQL 19 集成测试环境变量与运行辅助。
pub(crate) mod live {
    use super::*;

    /// 在新建 Compio runtime 上运行真库测试，受 30 秒统一超时约束。
    pub(crate) fn run(future: impl Future<Output = ()>) {
        compio::runtime::Runtime::new()
            .expect("创建真库测试 runtime 失败")
            .block_on(async move {
                compio::time::timeout(LIVE_DEADLINE, future)
                    .await
                    .expect("真实 PostgreSQL 19 集成测试超时");
            });
    }

    pub(crate) fn required(name: &str) -> String {
        let value = std::env::var(name).unwrap_or_else(|_| panic!("缺少必须设置的环境变量 {name}"));
        assert!(!value.is_empty(), "环境变量 {name} 不能为空");
        value
    }

    pub(crate) fn endpoint() -> SocketAddr {
        let host = required("CPG_HOST");
        let port = required("CPG_PORT")
            .parse::<u16>()
            .expect("CPG_PORT 必须是合法端口号");
        assert_ne!(port, 0, "CPG_PORT 不能为 0");
        (host.as_str(), port)
            .to_socket_addrs()
            .expect("解析 CPG_HOST/CPG_PORT 失败")
            .next()
            .expect("CPG_HOST 没有返回任何套接字地址")
    }

    pub(crate) fn scram_auth() -> AuthenticationPolicy {
        AuthenticationPolicy::scram_sha256(required("CPG_PASSWORD"))
    }

    pub(crate) fn tcp_config() -> TcpConfig {
        TcpConfig::new(
            endpoint(),
            required("CPG_USER"),
            required("CPG_DATABASE"),
            scram_auth(),
            TcpOptions::low_latency(),
            ConnectionOptions::internet_service(),
        )
    }

    #[cfg(unix)]
    pub(crate) fn unix_config() -> compio_postgres::UnixConfig {
        compio_postgres::UnixConfig::new(
            required("CPG_UNIX_PATH"),
            required("CPG_USER"),
            required("CPG_DATABASE"),
            scram_auth(),
            compio_postgres::UnixOptions::low_latency(),
            ConnectionOptions::internet_service(),
        )
    }

    #[cfg(feature = "tls")]
    pub(crate) fn tls_config_with_options(
        options: compio_postgres::TlsOptions,
    ) -> compio_postgres::TlsConnectConfig {
        let ca = std::fs::read(required("CPG_TLS_CA_PEM")).expect("读取 CPG_TLS_CA_PEM 失败");
        let tls =
            compio_postgres::TlsConfig::from_ca_pem(&required("CPG_TLS_SERVER_NAME"), &ca, options)
                .expect("构造真库 TLS 配置失败");
        compio_postgres::TlsConnectConfig::new(
            endpoint(),
            required("CPG_USER"),
            required("CPG_DATABASE"),
            AuthenticationPolicy::scram_sha256_plus(required("CPG_PASSWORD")),
            tls,
            TcpOptions::low_latency(),
            ConnectionOptions::internet_service(),
        )
    }

    #[cfg(feature = "tls")]
    pub(crate) fn tls_config() -> compio_postgres::TlsConnectConfig {
        tls_config_with_options(compio_postgres::TlsOptions::standard())
    }
}
