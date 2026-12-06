//! 传输层套接字选项、全平台无缓冲 TLS（含断连关闭安全与自定义 CryptoProvider）与 Unix 域套接字完成式驱动测试。
#![forbid(unsafe_code)]
#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "集成测试断言允许直接解包"
)]

mod support;

use std::{num::NonZeroU32, time::Duration};

use compio_postgres::{
    Connection, Executor, ReuseState, SendPolicy, SocketBufferPolicy, TcpKeepalive, TcpNoDelay,
    TcpOptions, WireLimits,
};
use support::{MockPeer, complete_pg19_startup, read_frontend_msg, run_local};

#[test]
fn connecting_without_a_compio_runtime_returns_wrong_runtime() {
    use std::task::{Context, Poll, Waker};

    let config = compio_postgres::TcpConfig::new(
        ([127, 0, 0, 1], 5432).into(),
        "fixture",
        "fixture",
        compio_postgres::AuthenticationPolicy::AllowAuthenticationOk,
        TcpOptions::low_latency(),
        support::test_connection_options(WireLimits::standard()),
    );
    let mut connect = std::pin::pin!(Connection::connect_tcp(config));
    assert!(matches!(
        connect
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop())),
        Poll::Ready(Err(compio_postgres::Error::WrongRuntime))
    ));
}

#[test]
fn connect_transports_check_owner_runtime_with_all_receive_modes() {
    use compio_postgres::{AuthenticationPolicy, Error, ReceiveMode};
    #[cfg(unix)]
    use compio_postgres::{UnixConfig, UnixOptions};
    use std::task::{Context, Poll, Waker};

    fn poll_connect<T>(future: impl Future<Output = Result<T, Error>>) {
        let mut future = std::pin::pin!(future);
        let mut cx = Context::from_waker(Waker::noop());
        let result = future.as_mut().poll(&mut cx);
        assert!(matches!(result, Poll::Ready(Err(Error::WrongRuntime))));
    }

    let options = support::test_connection_options(WireLimits::standard());
    for mode in [ReceiveMode::SingleShot, ReceiveMode::PreferMultishot] {
        let tcp = TcpOptions::low_latency().with_receive_mode(mode);
        let endpoint = (std::net::Ipv4Addr::LOCALHOST, 5432).into();
        let cfg = compio_postgres::TcpConfig::new(
            endpoint,
            "u",
            "d",
            AuthenticationPolicy::AllowAuthenticationOk,
            tcp,
            options.clone(),
        );
        poll_connect(Connection::connect_tcp(cfg));
        #[cfg(unix)]
        {
            let unix = UnixOptions::low_latency().with_receive_mode(mode);
            let cfg = UnixConfig::new(
                "/tmp/.s.PGSQL.5432",
                "u",
                "d",
                AuthenticationPolicy::AllowAuthenticationOk,
                unix,
                options.clone(),
            );
            poll_connect(Connection::connect_unix(cfg));
        }
        #[cfg(feature = "tls")]
        {
            let tls = compio_postgres::TlsConfig::from_ca_pem(
                "localhost",
                include_bytes!("fixtures/tls/sha256.pem"),
                compio_postgres::TlsOptions::standard(),
            )
            .unwrap();
            let cfg = compio_postgres::TlsConnectConfig::new(
                endpoint,
                "u",
                "d",
                AuthenticationPolicy::AllowAuthenticationOk,
                tls,
                tcp,
                options.clone(),
            );
            assert!(cfg.validate().is_ok());
            poll_connect(Connection::connect_tls(cfg));
        }
    }
}

#[test]
fn invalid_startup_parameters_are_rejected_before_transport_initialization() {
    use compio_postgres::{AuthenticationPolicy, Error};
    use std::task::{Context, Poll, Waker};
    fn assert_local_error<T>(future: impl Future<Output = Result<T, Error>>) {
        let mut future = std::pin::pin!(future);
        assert!(matches!(
            future
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Err(Error::InvalidInput(_) | Error::Limit(_)))
        ));
    }
    let endpoint = (std::net::Ipv4Addr::LOCALHOST, 5432).into();
    for (user, database, params) in [
        ("u\0", "d", &[][..]),
        ("u", "d\0", &[][..]),
        ("u", "d", &[("a", "a"), ("a", "b")][..]),
        ("u", "d", &[("client_encoding", "other")][..]),
        ("u", "d", &[("flag", "bad\0")][..]),
    ] {
        let make_options = || {
            let mut options = support::test_connection_options(WireLimits::standard());
            options.startup_parameters = params
                .iter()
                .map(|&(k, v)| (k.to_owned(), v.to_owned()))
                .collect();
            options
        };
        let cfg = compio_postgres::TcpConfig::new(
            endpoint,
            user,
            database,
            AuthenticationPolicy::AllowAuthenticationOk,
            TcpOptions::low_latency(),
            make_options(),
        );
        assert!(cfg.validate().is_err());
        #[cfg(unix)]
        {
            let local = compio_postgres::UnixConfig::new(
                "/tmp/.s.PGSQL.5432",
                user,
                database,
                AuthenticationPolicy::AllowAuthenticationOk,
                compio_postgres::UnixOptions::low_latency(),
                make_options(),
            );
            assert_local_error(Connection::connect_unix(local));
        }
        assert_local_error(Connection::connect_tcp(cfg));
        #[cfg(feature = "tls")]
        {
            let tls = compio_postgres::TlsConfig::from_ca_pem(
                "localhost",
                include_bytes!("fixtures/tls/sha256.pem"),
                compio_postgres::TlsOptions::standard(),
            )
            .unwrap();
            let tls_cfg = compio_postgres::TlsConnectConfig::new(
                endpoint,
                user,
                database,
                AuthenticationPolicy::AllowAuthenticationOk,
                tls,
                TcpOptions::low_latency(),
                make_options(),
            );
            assert_local_error(Connection::connect_tls(tls_cfg));
        }
    }
    let auth = AuthenticationPolicy::ScramSha256 {
        password: "test".to_owned().into(),
        max_iterations: 0,
    };
    let cfg = compio_postgres::TcpConfig::new(
        endpoint,
        "u",
        "d",
        auth,
        TcpOptions::low_latency(),
        support::test_connection_options(WireLimits::standard()),
    );
    assert_local_error(Connection::connect_tcp(cfg));
    #[cfg(feature = "tls")]
    {
        let tls = compio_postgres::TlsConfig::from_ca_pem(
            "localhost",
            include_bytes!("fixtures/tls/sha256.pem"),
            compio_postgres::TlsOptions::standard(),
        )
        .unwrap();
        for auth in [
            AuthenticationPolicy::oauth_bearer(""),
            AuthenticationPolicy::oauth_bearer("line\n"),
            AuthenticationPolicy::oauth_bearer("two words"),
            AuthenticationPolicy::oauth_bearer("a=b"),
            AuthenticationPolicy::oauth_bearer("="),
            AuthenticationPolicy::oauth_bearer("非ASCII"),
            AuthenticationPolicy::oauth_bearer_with_endpoint("valid", Some("x\0".into()), None),
            AuthenticationPolicy::oauth_bearer_with_endpoint("valid", Some("x\t".into()), None),
            AuthenticationPolicy::oauth_bearer("a".repeat(65_536)),
        ] {
            let cfg = compio_postgres::TlsConnectConfig::new(
                endpoint,
                "u",
                "d",
                auth,
                tls.clone(),
                TcpOptions::low_latency(),
                support::test_connection_options(WireLimits::standard()),
            );
            assert_local_error(Connection::connect_tls(cfg));
        }
    }
}

#[test]
fn tcp_socket_options_keepalive_and_pre_connect_buffers_snapshot() {
    let keepalive = TcpKeepalive::new(Duration::from_secs(1));
    for invalid in [
        TcpKeepalive::new(Duration::ZERO),
        keepalive.with_interval(Duration::ZERO),
        keepalive.with_retries(0),
        keepalive.with_retries(u32::MAX),
    ] {
        assert!(
            TcpOptions::low_latency()
                .with_keepalive(invalid)
                .validate()
                .is_err()
        );
    }
    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            let (tag, _) = read_frontend_msg(sock)?;
            assert_eq!(tag, b'X');
            Ok(())
        });

        let tcp = TcpOptions::new(TcpNoDelay::Enabled, SendPolicy::BeforeBufferedRead)
            .with_keepalive(
                TcpKeepalive::new(Duration::from_secs(30))
                    .with_interval(Duration::from_secs(10))
                    .with_retries(3),
            )
            .with_recv_buffer(SocketBufferPolicy::RequestBytes(
                NonZeroU32::new(128 * 1024).unwrap(),
            ))
            .with_send_buffer(SocketBufferPolicy::RequestBytes(
                NonZeroU32::new(128 * 1024).unwrap(),
            ));

        let conn = Connection::connect_tcp(peer.config_with(WireLimits::standard(), tcp))
            .await
            .unwrap();
        let snap = conn
            .socket_buffer_snapshot()
            .expect("显式请求 SO_RCVBUF/SO_SNDBUF 时必须产出快照");
        assert_eq!(snap.requested_recv_bytes, Some(128 * 1024));
        assert_eq!(snap.requested_send_bytes, Some(128 * 1024));
        assert!(snap.actual_recv_bytes > 0);
        assert!(snap.actual_send_bytes > 0);
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);
        conn.close().await.unwrap();
        peer.join();
    });
}

/// 接收缓冲中紧随合法帧之后的第 2 帧帧头损坏（`len < 4`）时，
/// 探测或读取该帧必须立即返回 `Error::Protocol` 并将连接毒化为 `ReuseState::DiscardOnly`。
#[test]
fn corrupt_second_frame_header_poisons_connection() {
    use std::io::Write;

    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            assert_eq!(read_frontend_msg(sock)?.0, b'Q');
            // 同一 TCP 段合包写入合法 DataRow 帧与紧邻的畸形帧头（length = 2 < 4）。
            let mut reply = Vec::new();
            reply.extend_from_slice(&support::msg_row_desc(&[(
                "x",
                compio_postgres::types::Oid::TEXT,
                compio_postgres::types::Format::Text,
            )]));
            reply.extend_from_slice(&[b'D', 0, 0, 0, 2]);
            sock.write_all(&reply)?;
            sock.flush()?;
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let err = conn.simple_execute("SELECT 'x'").await.unwrap_err();
        assert!(
            matches!(err, compio_postgres::Error::Protocol(_)),
            "畸形帧头必须报 Error::Protocol，实际 {err:?}"
        );
        assert_eq!(
            conn.reuse_state(),
            ReuseState::DiscardOnly,
            "帧头损坏后连接必须立刻毒化为 DiscardOnly"
        );
        conn.close_local().await.unwrap();
        peer.join();
    });
}

#[test]
fn diagnostic_budget_preserves_fatal_status_and_retires_connection() {
    use compio_postgres::Error;
    use std::io::Write;
    use support::msg_error;

    run_local(async {
        let peer = MockPeer::start(|socket| {
            complete_pg19_startup(socket)?;
            assert_eq!(read_frontend_msg(socket)?.0, b'Q');
            socket.write_all(&msg_error("FATAL", "57P01", "connection closed"))
        });
        let mut cfg = peer.config();
        cfg.options.wire_limits.max_diagnostic_bytes = 8;
        let mut conn = Connection::connect_tcp(cfg).await.unwrap();
        assert!(matches!(conn.simple_execute("SELECT 1").await,
            Err(Error::DiagnosticLimit { bytes, limit: 8, fatal: true }) if bytes > 8));
        assert_eq!(conn.reuse_state(), ReuseState::DiscardOnly);
        conn.close_local().await.unwrap();
        peer.join();
    });
}

#[cfg(feature = "tls")]
#[expect(clippy::indexing_slicing, reason = "TLS 集成测试断言允许直接索引")]
mod tls_tests {
    use super::*;
    use std::{
        io::{Read, Write},
        sync::Arc,
    };

    use compio_postgres::{
        AuthenticationPolicy, CipherSuite, Error, NamedGroup, TlsConfig, TlsConnectConfig,
        TlsNegotiation, TlsOptions, TlsSecurityPolicy,
        types::{Format, Oid},
    };
    use rustls::{
        ServerConfig, ServerConnection, StreamOwned,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    };
    use support::{
        msg_auth_ok, msg_auth_sasl, msg_auth_sasl_continue, msg_bind_complete,
        msg_command_complete, msg_data_row, msg_error, msg_param_desc, msg_param_status,
        msg_parse_complete, msg_ready, msg_row_desc, read_startup_packet, test_connection_options,
        test_tcp_options,
    };

    #[test]
    fn tls_config_parses_all_fixture_certificates_and_supports_custom_provider() {
        for fixture in [
            include_bytes!("fixtures/tls/sha256.pem").as_slice(),
            include_bytes!("fixtures/tls/sha384.pem").as_slice(),
            include_bytes!("fixtures/tls/pss-sha384.pem").as_slice(),
        ] {
            let cfg = TlsConfig::from_ca_pem("localhost", fixture, TlsOptions::standard())
                .expect("默认 aws-lc-rs 提供方必须成功解析测试 CA PEM");
            assert_eq!(cfg.options(), TlsOptions::standard());

            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let der = CertificateDer::pem_slice_iter(fixture)
                .next()
                .unwrap()
                .unwrap();
            let der_cfg = TlsConfig::from_ca_der("localhost", der.as_ref(), TlsOptions::standard())
                .expect("默认提供方应支持单张 DER 证书");
            assert_eq!(der_cfg.options(), TlsOptions::standard());
            let multi_cfg =
                TlsConfig::from_ca_certificates("localhost", [der.as_ref()], TlsOptions::direct())
                    .expect("from_ca_certificates 应支持 DER 集合");
            assert_eq!(multi_cfg.options(), TlsOptions::direct());
            TlsConfig::from_ca_der_with_provider(
                Arc::clone(&provider),
                "localhost",
                der.as_ref(),
                TlsOptions::direct(),
            )
            .expect("显式提供方应支持单张 DER 证书");
            let custom = TlsConfig::from_ca_pem_with_provider(
                provider,
                "localhost",
                fixture,
                TlsOptions::direct(),
            )
            .expect("from_ca_pem_with_provider 必须接受外部 CryptoProvider");
            assert_eq!(custom.options(), TlsOptions::direct());
        }

        // 空信任库、非法 SNI 与畸形/空 mTLS 身份必须被显式拒绝。
        assert!(matches!(
            TlsConfig::from_ca_pem("localhost", b"", TlsOptions::standard()),
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            TlsConfig::from_ca_certificates(
                "localhost",
                std::iter::empty::<&[u8]>(),
                TlsOptions::standard(),
            ),
            Err(Error::InvalidInput(_))
        ));
        let valid_pem = include_bytes!("fixtures/tls/sha256.pem").as_slice();
        assert!(matches!(
            TlsConfig::from_ca_pem("bad host name!", valid_pem, TlsOptions::standard()),
            Err(Error::InvalidInput(_))
        ));
        let base = TlsConfig::from_ca_pem("localhost", valid_pem, TlsOptions::standard()).unwrap();
        assert!(matches!(
            base.clone().with_client_identity_pem(b"", b""),
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            base.with_client_identity_der(std::iter::empty::<&[u8]>(), &[]),
            Err(Error::InvalidInput(_))
        ));
    }

    #[test]
    fn ssl_request_rejection_refuses_plaintext_fallback() {
        run_local(async {
            let peer = MockPeer::start(|sock| {
                let mut req = [0_u8; 8];
                sock.read_exact(&mut req)?;
                assert_eq!(
                    req,
                    [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f],
                    "SSLRequest 必须发送 8 字节协议请求"
                );
                // 服务端以 'N' 拒绝 TLS 升级，客户端必须报错，绝不静默降级明文。
                sock.write_all(b"N")?;
                Ok(())
            });
            let ca = include_bytes!("fixtures/tls/sha256.pem").as_slice();
            let tls_cfg = TlsConfig::from_ca_pem("localhost", ca, TlsOptions::standard()).unwrap();
            let cfg = TlsConnectConfig::new(
                peer.endpoint,
                "test_user",
                "test_db",
                AuthenticationPolicy::AllowAuthenticationOk,
                tls_cfg,
                test_tcp_options(),
                test_connection_options(WireLimits::standard()),
            );
            let err = Connection::connect_tls(cfg).await.unwrap_err();
            assert!(
                matches!(err, Error::Authentication(_) | Error::Unsupported(_)),
                "服务端拒绝 SSLRequest 时必须拒绝连接而非静默回退明文，实际为 {err:?}"
            );
            peer.join();
        });
    }

    fn load_env_tls_server_config(
        alpn: Vec<Vec<u8>>,
    ) -> Option<(Arc<ServerConfig>, Vec<u8>, String)> {
        let ca_path = std::env::var("CPG_TLS_CA_PEM").ok()?;
        let cert_path = std::env::var("CPG_TLS_SERVER_CERT_PEM").ok()?;
        let key_path = std::env::var("CPG_TLS_SERVER_KEY_PEM").ok()?;
        let server_name = std::env::var("CPG_TLS_SERVER_NAME").ok()?;

        let ca_pem = std::fs::read(ca_path).ok()?;
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
            .ok()?
            .collect::<Result<Vec<_>, _>>()
            .ok()?;
        let key = PrivateKeyDer::from_pem_file(key_path).ok()?;

        let provider = TlsSecurityPolicy::PostQuantumKem.crypto_provider();
        let mut cfg = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        cfg.alpn_protocols = alpn;
        Some((Arc::new(cfg), ca_pem, server_name))
    }

    #[test]
    #[ignore = "需要 OpenSSL 生成的本地临时 TLS 证书，使用 bash scripts/test-postgres.sh --tls-only 运行"]
    fn tls_cancel_accepts_complete_shutdown_and_rejects_partial_records() {
        let (server, ca, name) =
            load_env_tls_server_config(vec![b"postgresql".to_vec()]).expect("需要 TLS 测试证书");
        let tls = TlsConfig::from_ca_pem(&name, &ca, TlsOptions::direct()).unwrap();
        run_local(async {
            let session = MockPeer::start(|sock| {
                complete_pg19_startup(sock)?;
                assert_eq!(read_frontend_msg(sock)?.0, b'X');
                Ok(())
            });
            let db = Connection::connect_tcp(session.config()).await.unwrap();
            let cancel = db.cancel_handle().unwrap();
            for alert_bytes in [Some(0), None, Some(2), Some(6)] {
                let config = server.clone();
                let peer = MockPeer::start(move |socket| {
                    let conn = ServerConnection::new(config).map_err(std::io::Error::other)?;
                    let mut stream = StreamOwned::new(conn, socket);
                    let packet = read_startup_packet(&mut stream)?;
                    assert_eq!(
                        packet.first_chunk::<4>(),
                        Some(&80_877_102_u32.to_be_bytes())
                    );
                    stream.conn.send_close_notify();
                    let mut alert = Vec::new();
                    stream.conn.write_tls(&mut alert)?;
                    let n = alert_bytes.unwrap_or(alert.len());
                    stream.sock.write_all(&alert[..n])?;
                    if alert_bytes.is_none() {
                        let mut byte = [0];
                        assert_eq!(stream.read(&mut byte)?, 0);
                        assert!(stream.conn.process_new_packets().unwrap().peer_has_closed());
                    }
                    Ok(())
                });
                let result = cancel.cancel_tls(peer.endpoint, &tls).await;
                if alert_bytes.is_some_and(|n| n > 0) {
                    assert!(
                        matches!(result, Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof)
                    );
                } else {
                    result.unwrap();
                }
                peer.join();
            }
            db.close().await.unwrap();
            session.join();
        });
    }

    #[test]
    #[ignore = "需要 OpenSSL 生成的本地临时 TLS 证书，使用 bash scripts/test-postgres.sh --tls-only 运行"]
    fn local_tls_retirement_closes_socket_without_termination_records() {
        let (server, ca, name) =
            load_env_tls_server_config(vec![b"postgresql".to_vec()]).expect("需要临时 TLS 证书");
        let tls = TlsConfig::from_ca_pem(&name, &ca, TlsOptions::direct()).unwrap();
        run_local(async {
            let peer = MockPeer::start(move |socket| {
                let mut stream = StreamOwned::new(ServerConnection::new(server).unwrap(), socket);
                complete_pg19_startup(&mut stream)?;
                let mut byte = [0];
                assert!(matches!(stream.read(&mut byte), Err(err) if matches!(
                    err.kind(), std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
                )));
                Ok(())
            });
            let cfg = TlsConnectConfig::new(
                peer.endpoint,
                "test_user",
                "test_db",
                AuthenticationPolicy::AllowAuthenticationOk,
                tls,
                test_tcp_options(),
                test_connection_options(WireLimits::standard()),
            );
            Connection::connect_tls(cfg)
                .await
                .unwrap()
                .close_local()
                .await
                .unwrap();
            peer.join();
        });
    }

    fn oauth_tls_peer(
        script: impl FnOnce(
            &mut StreamOwned<ServerConnection, &mut std::net::TcpStream>,
        ) -> std::io::Result<()>
        + Send
        + 'static,
    ) -> (MockPeer, TlsConnectConfig) {
        let (server, ca, name) =
            load_env_tls_server_config(vec![b"postgresql".to_vec()]).expect("需要 TLS 测试证书");
        let peer = MockPeer::start(move |socket| {
            let session = ServerConnection::new(server).map_err(std::io::Error::other)?;
            let mut stream = StreamOwned::new(session, socket);
            script(&mut stream)?;
            stream.conn.send_close_notify();
            stream.flush()
        });
        let cfg = TlsConnectConfig::new(
            peer.endpoint,
            "test_user",
            "test_db",
            AuthenticationPolicy::oauth_bearer("fixture"),
            TlsConfig::from_ca_pem(&name, &ca, TlsOptions::direct()).unwrap(),
            test_tcp_options(),
            test_connection_options(WireLimits::standard()),
        );
        (peer, cfg)
    }

    #[test]
    #[ignore = "需要 OpenSSL 生成的本地临时 TLS 证书，使用 bash scripts/test-postgres.sh --tls-only 运行"]
    fn oauthbearer_success_and_rfc7628_error_challenge_ack() {
        // 1. OAUTHBEARER 正常认证成功 + ParameterStatus GUC 缓存验证。
        run_local(async {
            let (peer, mut cfg) = oauth_tls_peer(|sock| {
                drop(read_startup_packet(sock)?);
                sock.write_all(&msg_auth_sasl(&["OAUTHBEARER", "SCRAM-SHA-256"]))?;
                let (tag, payload) = read_frontend_msg(sock)?;
                assert_eq!(tag, b'p', "客户端必须发送 SASLInitialResponse");
                let nul = payload.iter().position(|&b| b == 0).unwrap();
                assert_eq!(&payload[..nul], b"OAUTHBEARER");
                let len = usize::try_from(i32::from_be_bytes(
                    payload[nul + 1..nul + 5].try_into().unwrap(),
                ))
                .unwrap();
                let body = std::str::from_utf8(&payload[nul + 5..nul + 5 + len]).unwrap();
                assert!(
                    body.contains("auth=Bearer fixture\x01"),
                    "缺少 Bearer 令牌声明"
                );
                assert!(body.contains("host=db.internal\x01"), "缺少 host 声明");
                assert!(body.contains("port=5432\x01"), "缺少 port 声明");

                let mut ok = Vec::new();
                ok.extend_from_slice(&msg_auth_ok());
                ok.extend_from_slice(&msg_param_status("server_version", "19.1"));
                ok.extend_from_slice(&msg_param_status("server_encoding", "UTF8"));
                ok.extend_from_slice(&msg_param_status("client_encoding", "UTF8"));
                ok.extend_from_slice(&msg_param_status("integer_datetimes", "on"));
                ok.extend_from_slice(&msg_param_status("standard_conforming_strings", "on"));
                ok.extend_from_slice(&msg_param_status("in_hot_standby", "on"));
                ok.extend_from_slice(&msg_param_status("TimeZone", "UTC"));
                ok.extend_from_slice(&msg_ready(b'I'));
                sock.write_all(&ok)?;

                let (term, _) = read_frontend_msg(sock)?;
                assert_eq!(term, b'X');
                Ok(())
            });

            cfg.auth = AuthenticationPolicy::oauth_bearer_with_endpoint(
                "fixture",
                Some("db.internal".to_owned()),
                Some(5432),
            );
            let conn = Connection::connect_tls(cfg).await.unwrap();
            assert_eq!(conn.server_info().server_major_version, 19);
            assert_eq!(conn.parameter_status("in_hot_standby"), Some("on"));
            assert_eq!(conn.parameter_status("TimeZone"), Some("UTC"));
            conn.close().await.unwrap();
            peer.join();
        });

        // 2. OAUTHBEARER 失败挑战（RFC 7628：收到 SASLContinue JSON 后客户端必须回复单字节 0x01）。
        run_local(async {
            let (peer, mut cfg) = oauth_tls_peer(|sock| {
                drop(read_startup_packet(sock)?);
                sock.write_all(&msg_auth_sasl(&["OAUTHBEARER"]))?;
                let (tag1, _) = read_frontend_msg(sock)?;
                assert_eq!(tag1, b'p');
                sock.write_all(&msg_auth_sasl_continue(br#"{"status":"invalid_token"}"#))?;
                let (tag2, ack) = read_frontend_msg(sock)?;
                assert_eq!(tag2, b'p');
                assert_eq!(ack, &[0x01], "RFC 7628 错误挑战必须回复单字节 0x01");
                sock.write_all(&msg_error("FATAL", "28P01", "oauth token rejected"))?;
                Ok(())
            });

            cfg.auth = AuthenticationPolicy::oauth_bearer("expired_token");
            let err = Connection::connect_tls(cfg).await.unwrap_err();
            assert!(
                matches!(err, Error::Database(ref db) if db.code() == "28P01"),
                "应返回服务端 28P01 数据库认证错误，实际为 {err:?}"
            );
            peer.join();
        });
    }

    #[test]
    #[ignore = "需要 OpenSSL 生成的本地临时 TLS 证书，使用 bash scripts/test-postgres.sh --tls-only 运行"]
    fn oauth_failure_ack_rejects_subsequent_authentication_ok() {
        run_local(async {
            let (peer, mut cfg) = oauth_tls_peer(|sock| {
                drop(read_startup_packet(sock)?);
                sock.write_all(&msg_auth_sasl(&["OAUTHBEARER"]))?;
                assert_eq!(read_frontend_msg(sock)?.0, b'p');
                sock.write_all(&msg_auth_sasl_continue(br#"{"status":"invalid_token"}"#))?;
                let (tag2, ack) = read_frontend_msg(sock)?;
                assert_eq!(tag2, b'p');
                assert_eq!(ack, &[0x01]);
                // 故意违反协议：在 OAuth 失败确认后下发 AuthenticationOk。
                sock.write_all(&msg_auth_ok())?;
                Ok(())
            });

            cfg.auth = AuthenticationPolicy::oauth_bearer("expired_token");
            let err = Connection::connect_tls(cfg).await.unwrap_err();
            assert!(
                matches!(err, Error::Authentication(_)),
                "OAuth 失败确认后收到 AuthenticationOk 必须判定认证拒绝错误，实际 {err:?}"
            );
            peer.join();
        });
    }

    #[test]
    fn post_quantum_kem_policy_and_tls_options_validation_enforced() {
        let provider = TlsSecurityPolicy::PostQuantumKem.crypto_provider();
        assert_eq!(
            provider.kx_groups.first().map(|g| g.name()),
            Some(NamedGroup::MLKEM1024),
            "PostQuantumKem 策略必须优先提供纯后量子密钥交换 MLKEM1024"
        );
        assert_eq!(
            provider.cipher_suites.first().map(|s| s.suite()),
            Some(CipherSuite::TLS13_AES_256_GCM_SHA384),
            "PostQuantumKem 策略必须优先提供 256 位 AEAD 套件"
        );

        for too_small in [1_usize, 8, 31] {
            let opts = TlsOptions::standard()
                .with_send_buffer_limit(std::num::NonZeroUsize::new(too_small));
            assert!(
                matches!(opts.validate(), Err(Error::InvalidInput(_))),
                "过小的 send_buffer_limit={too_small} 必须在预检阶段返回 InvalidInput"
            );
        }
        let ok_opts = TlsOptions::direct().with_send_buffer_limit(std::num::NonZeroUsize::new(32));
        assert!(ok_opts.validate().is_ok());

        assert!(matches!(
            TlsConfig::from_ca_pem("db.internal", b"", TlsOptions::standard()),
            Err(Error::InvalidInput(_))
        ));
    }

    #[test]
    #[ignore = "需要 OpenSSL 生成的本地临时 TLS 证书，使用 bash scripts/test-postgres.sh --tls-only 运行"]
    fn pure_and_hybrid_post_quantum_policies_enforce_kem_and_signature_boundaries() {
        let sni = std::env::var("CPG_TLS_SERVER_NAME").unwrap();
        let pq_ca = std::fs::read(std::env::var("CPG_TLS_PQC_CA_PEM").unwrap()).unwrap();
        let pq_cert_pem = std::fs::read(std::env::var("CPG_TLS_PQC_CERT_PEM").unwrap()).unwrap();
        let pq_key_pem = std::fs::read(std::env::var("CPG_TLS_PQC_KEY_PEM").unwrap()).unwrap();
        let pq_certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&pq_cert_pem)
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let pq_key = PrivateKeyDer::from_pem_slice(&pq_key_pem).unwrap();

        let legacy_ca = std::fs::read(std::env::var("CPG_TLS_LEGACY_CA_PEM").unwrap()).unwrap();
        let legacy_cert_pem =
            std::fs::read(std::env::var("CPG_TLS_LEGACY_CERT_PEM").unwrap()).unwrap();
        let legacy_key_pem =
            std::fs::read(std::env::var("CPG_TLS_LEGACY_KEY_PEM").unwrap()).unwrap();
        let legacy_certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(&legacy_cert_pem)
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
        let legacy_key = PrivateKeyDer::from_pem_slice(&legacy_key_pem).unwrap();

        // 1. PurePostQuantum 接受 ML-DSA-87 客户端私钥，且必须在本地加载阶段拒绝非 ML-DSA 客户端私钥（如 ECDSA P-256）。
        let pure_base = TlsConfig::from_ca_pem_with_provider(
            TlsSecurityPolicy::PurePostQuantum.crypto_provider(),
            &sni,
            &pq_ca,
            TlsOptions::direct(),
        )
        .unwrap();
        assert!(
            pure_base
                .clone()
                .with_client_identity_pem(&pq_cert_pem, &pq_key_pem)
                .is_ok(),
            "PurePostQuantum 必须支持加载 ML-DSA-87 客户端身份"
        );
        assert!(
            pure_base
                .with_client_identity_pem(&legacy_cert_pem, &legacy_key_pem)
                .is_err(),
            "PurePostQuantum 必须拒绝加载传统 ECDSA 客户端私钥"
        );

        // 2. PurePostQuantum 成功完成 MLKEM1024 + ML-DSA-87 全纯后量子握手，且必须拒绝传统 ECDSA 服务端证书（即便服务端支持 MLKEM1024）。
        {
            let mut pure_srv_cfg = ServerConfig::builder_with_provider(
                TlsSecurityPolicy::PurePostQuantum.crypto_provider(),
            )
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(pq_certs.clone(), pq_key.clone_key())
            .unwrap();
            pure_srv_cfg.alpn_protocols = vec![b"postgresql".to_vec()];
            let pure_srv = Arc::new(pure_srv_cfg);
            let ca = pq_ca.clone();
            let name = sni.clone();
            run_local(async move {
                let peer = MockPeer::start(move |sock| {
                    let conn = ServerConnection::new(pure_srv).unwrap();
                    let mut tls = StreamOwned::new(conn, sock);
                    complete_pg19_startup(&mut tls)?;
                    assert_eq!(read_frontend_msg(&mut tls)?.0, b'X');
                    Ok(())
                });
                let tls_cfg = TlsConfig::from_ca_pem_with_provider(
                    TlsSecurityPolicy::PurePostQuantum.crypto_provider(),
                    &name,
                    &ca,
                    TlsOptions::direct(),
                )
                .unwrap();
                let cfg = TlsConnectConfig::new(
                    peer.endpoint,
                    "test_user",
                    "test_db",
                    AuthenticationPolicy::AllowAuthenticationOk,
                    tls_cfg,
                    test_tcp_options(),
                    test_connection_options(WireLimits::standard()),
                );
                let conn = Connection::connect_tls(cfg).await.unwrap();
                let info = conn.tls_info().expect("PurePostQuantum 必须暴露 TlsInfo");
                assert_eq!(info.key_exchange_group, NamedGroup::MLKEM1024);
                assert_eq!(info.cipher_suite, CipherSuite::TLS13_AES_256_GCM_SHA384);
                assert!(!info.channel_binding_available);
                conn.close().await.unwrap();
                peer.join();
            });

            let mut mixed_provider = rustls::crypto::aws_lc_rs::default_provider();
            mixed_provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::MLKEM1024];
            let mut srv_cfg = ServerConfig::builder_with_provider(Arc::new(mixed_provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(legacy_certs.clone(), legacy_key.clone_key())
                .unwrap();
            srv_cfg.alpn_protocols = vec![b"postgresql".to_vec()];
            let srv = Arc::new(srv_cfg);
            let ca = legacy_ca.clone();
            let name = sni.clone();
            run_local(async move {
                let peer = MockPeer::start(move |sock| {
                    let conn = ServerConnection::new(srv).unwrap();
                    let mut tls = StreamOwned::new(conn, sock);
                    let mut b = [0_u8; 1];
                    drop(tls.read(&mut b));
                    Ok(())
                });
                let tls_cfg = TlsConfig::from_ca_pem_with_provider(
                    TlsSecurityPolicy::PurePostQuantum.crypto_provider(),
                    &name,
                    &ca,
                    TlsOptions::direct(),
                )
                .unwrap();
                let cfg = TlsConnectConfig::new(
                    peer.endpoint,
                    "test_user",
                    "test_db",
                    AuthenticationPolicy::AllowAuthenticationOk,
                    tls_cfg,
                    test_tcp_options(),
                    test_connection_options(WireLimits::standard()),
                );
                assert!(
                    matches!(
                        Connection::connect_tls(cfg).await,
                        Err(Error::Authentication(_))
                    ),
                    "PurePostQuantum 必须拒绝传统 ECDSA 服务端证书"
                );
                peer.join();
            });
        }

        // 3. 三档策略（PostQuantumKem / PurePostQuantum / HybridPostQuantum）均必须拒绝仅支持纯经典椭圆曲线（X25519 / P-256）的服务端降级。
        for policy in [
            TlsSecurityPolicy::PostQuantumKem,
            TlsSecurityPolicy::PurePostQuantum,
            TlsSecurityPolicy::HybridPostQuantum,
        ] {
            let mut classical_kx = rustls::crypto::aws_lc_rs::default_provider();
            classical_kx.kx_groups = vec![
                rustls::crypto::aws_lc_rs::kx_group::X25519,
                rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
            ];
            let mut srv_cfg = ServerConfig::builder_with_provider(Arc::new(classical_kx))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(pq_certs.clone(), pq_key.clone_key())
                .unwrap();
            srv_cfg.alpn_protocols = vec![b"postgresql".to_vec()];
            let srv = Arc::new(srv_cfg);
            let ca = pq_ca.clone();
            let name = sni.clone();
            run_local(async move {
                let peer = MockPeer::start(move |sock| {
                    let conn = ServerConnection::new(srv).unwrap();
                    let mut tls = StreamOwned::new(conn, sock);
                    let mut b = [0_u8; 1];
                    drop(tls.read(&mut b));
                    Ok(())
                });
                let tls_cfg = TlsConfig::from_ca_pem_with_provider(
                    policy.crypto_provider(),
                    &name,
                    &ca,
                    TlsOptions::direct(),
                )
                .unwrap();
                let cfg = TlsConnectConfig::new(
                    peer.endpoint,
                    "test_user",
                    "test_db",
                    AuthenticationPolicy::AllowAuthenticationOk,
                    tls_cfg,
                    test_tcp_options(),
                    test_connection_options(WireLimits::standard()),
                );
                assert!(
                    matches!(
                        Connection::connect_tls(cfg).await,
                        Err(Error::Authentication(_))
                    ),
                    "{policy:?} 必须拒绝仅提供纯经典椭圆曲线的服务端"
                );
                peer.join();
            });
        }

        // 4. HybridPostQuantum 可与传统 X.509 证书建立 X25519MLKEM768 握手并暴露 RFC 5929 通道绑定能力。
        {
            let mut srv_cfg = ServerConfig::builder_with_provider(
                TlsSecurityPolicy::HybridPostQuantum.crypto_provider(),
            )
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(legacy_certs, legacy_key)
            .unwrap();
            srv_cfg.alpn_protocols = vec![b"postgresql".to_vec()];
            let srv = Arc::new(srv_cfg);
            run_local(async move {
                let peer = MockPeer::start(move |sock| {
                    let conn = ServerConnection::new(srv).unwrap();
                    let mut tls = StreamOwned::new(conn, sock);
                    complete_pg19_startup(&mut tls)?;
                    assert_eq!(read_frontend_msg(&mut tls)?.0, b'X');
                    Ok(())
                });
                let tls_cfg = TlsConfig::from_ca_pem_with_provider(
                    TlsSecurityPolicy::HybridPostQuantum.crypto_provider(),
                    &sni,
                    &legacy_ca,
                    TlsOptions::direct(),
                )
                .unwrap();
                let cfg = TlsConnectConfig::new(
                    peer.endpoint,
                    "test_user",
                    "test_db",
                    AuthenticationPolicy::AllowAuthenticationOk,
                    tls_cfg,
                    test_tcp_options(),
                    test_connection_options(WireLimits::standard()),
                );
                let conn = Connection::connect_tls(cfg).await.unwrap();
                let info = conn.tls_info().expect("Hybrid TLS 必须返回 TlsInfo");
                assert_eq!(info.key_exchange_group, NamedGroup::X25519MLKEM768);
                assert!(info.channel_binding_available);
                conn.close().await.unwrap();
                peer.join();
            });
        }
    }

    #[test]
    #[ignore = "需要 OpenSSL 生成的本地临时 TLS 证书，使用 bash scripts/test-postgres.sh --tls-only 运行"]
    fn bounded_tls_handles_handshake_application_records_key_update_and_close() {
        fn check<T, F>(size: usize, connect: impl FnOnce(TlsConnectConfig) -> F)
        where
            T: compio_postgres::WireTransport,
            F: Future<Output = Result<Connection<T>, Error>>,
        {
            let (server, ca, name) = load_env_tls_server_config(vec![b"postgresql".to_vec()])
                .expect("需要临时 TLS 证书");
            run_local(async move {
                let sql = format!("SELECT '{}'", "x".repeat(24_000));
                let expected = sql.clone();
                let peer = MockPeer::start(move |socket| {
                    let mut tls = StreamOwned::new(ServerConnection::new(server).unwrap(), socket);
                    complete_pg19_startup(&mut tls)?;
                    assert_eq!(
                        tls.conn.negotiated_key_exchange_group().map(|g| g.name()),
                        Some(NamedGroup::MLKEM1024),
                        "TLS 1.3 本地握手默认必须协商纯后量子密钥交换 MLKEM1024"
                    );
                    tls.conn.refresh_traffic_keys().unwrap();
                    tls.flush()?;
                    let (tag, payload) = read_frontend_msg(&mut tls)?;
                    assert_eq!(tag, b'Q');
                    assert_eq!(payload.strip_suffix(&[0]), Some(expected.as_bytes()));
                    tls.write_all(&[msg_command_complete("SELECT 0"), msg_ready(b'I')].concat())?;
                    tls.flush()?;
                    assert_eq!(read_frontend_msg(&mut tls)?.0, b'X');
                    let mut end = [0_u8; 1];
                    assert_eq!(tls.read(&mut end)?, 0);
                    assert!(tls.conn.process_new_packets().unwrap().peer_has_closed());
                    Ok(())
                });
                let mut opts = TlsOptions::direct();
                opts.send_buffer_limit = std::num::NonZeroUsize::new(size);
                let tls = TlsConfig::from_ca_pem(&name, &ca, opts).unwrap();
                let cfg = TlsConnectConfig::new(
                    peer.endpoint,
                    "test_user",
                    "test_db",
                    AuthenticationPolicy::AllowAuthenticationOk,
                    tls,
                    test_tcp_options(),
                    test_connection_options(WireLimits::standard()),
                );
                let mut db = connect(cfg).await.unwrap();
                assert_eq!(
                    db.tls_info().unwrap().key_exchange_group,
                    NamedGroup::MLKEM1024
                );
                db.simple_execute(&sql).await.unwrap();
                db.close().await.unwrap();
                peer.join();
            });
        }
        // 纯后量子 MLKEM1024 的 ClientHello 约 1.95 KiB，选用 2048 与 4096 仍远小于 24 KiB 查询载荷以覆盖分片加密与 KeyUpdate。
        for size in [2048, 4096] {
            check(size, Connection::connect_tls);
        }
    }

    #[test]
    #[ignore = "需要 OpenSSL 生成的本地临时 TLS 证书，使用 bash scripts/test-postgres.sh --tls-only 运行"]
    fn unbuffered_tls_ssl_request_direct_alpn_and_close_safety() {
        let (srv_cfg, ca_pem, server_name) =
            load_env_tls_server_config(vec![b"postgresql".to_vec()]).expect(
                "缺少 CPG_TLS_* 环境变量，请使用 bash scripts/test-postgres.sh --tls-only 运行",
            );

        // 1. SSLRequest + TLS 1.3 + 常规查询 + 优雅关闭。
        {
            let srv = Arc::clone(&srv_cfg);
            let ca = ca_pem.clone();
            let sni = server_name.clone();
            run_local(async move {
                let peer = MockPeer::start(move |sock| {
                    let mut req = [0_u8; 8];
                    sock.read_exact(&mut req)?;
                    assert_eq!(
                        req,
                        [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f],
                        "必须先发 SSLRequest"
                    );
                    sock.write_all(b"S")?;
                    sock.flush()?;

                    let conn = ServerConnection::new(srv).unwrap();
                    let mut tls = StreamOwned::new(conn, sock);
                    complete_pg19_startup(&mut tls)?;

                    for expected in *b"PDS" {
                        assert_eq!(read_frontend_msg(&mut tls)?.0, expected);
                    }
                    let mut prep = Vec::new();
                    prep.extend_from_slice(&msg_parse_complete());
                    prep.extend_from_slice(&msg_param_desc(&[]));
                    prep.extend_from_slice(&msg_row_desc(&[("v", Oid::INT4, Format::Binary)]));
                    prep.extend_from_slice(&msg_ready(b'I'));
                    tls.write_all(&prep)?;
                    tls.flush()?;

                    for expected in *b"BES" {
                        assert_eq!(read_frontend_msg(&mut tls)?.0, expected);
                    }
                    let mut q = Vec::new();
                    q.extend_from_slice(&msg_bind_complete());
                    q.extend_from_slice(&msg_data_row(&[Some(&2026_i32.to_be_bytes())]));
                    q.extend_from_slice(&msg_command_complete("SELECT 1"));
                    q.extend_from_slice(&msg_ready(b'I'));
                    tls.write_all(&q)?;
                    tls.flush()?;

                    assert_eq!(read_frontend_msg(&mut tls)?.0, b'X');
                    Ok(())
                });

                let tls_cfg = TlsConfig::from_ca_pem(&sni, &ca, TlsOptions::standard()).unwrap();
                let cfg = TlsConnectConfig::new(
                    peer.endpoint,
                    "test_user",
                    "test_db",
                    AuthenticationPolicy::AllowAuthenticationOk,
                    tls_cfg,
                    test_tcp_options(),
                    test_connection_options(WireLimits::standard()),
                );
                let mut conn = Connection::connect_tls(cfg).await.unwrap();
                let info = conn.tls_info().expect("TLS 连接必须暴露 TlsInfo");
                assert_eq!(info.negotiation, TlsNegotiation::SslRequest);
                assert_eq!(info.key_exchange_group, NamedGroup::MLKEM1024);
                assert_eq!(info.cipher_suite, CipherSuite::TLS13_AES_256_GCM_SHA384);
                let expect_cb =
                    std::env::var("CPG_TLS_CA_PEM") != std::env::var("CPG_TLS_PQC_CA_PEM");
                assert_eq!(info.channel_binding_available, expect_cb);

                let stmt = conn.prepare("SELECT 2026").await.unwrap();
                let val: i32 = conn.query_one(&stmt, &[]).await.unwrap();
                assert_eq!(val, 2026);
                conn.close().await.unwrap();
                peer.join();
            });
        }

        // 2. Direct TLS 缺少或错配 "postgresql" ALPN 必须拒绝（含服务端空 ALPN 完成握手后由驱动后置校验拒绝）。
        for server_alpn in [vec![b"http/1.1".to_vec()], Vec::new()] {
            let (no_alpn_srv, _, _) = load_env_tls_server_config(server_alpn).unwrap();
            let ca = ca_pem.clone();
            let sni = server_name.clone();
            run_local(async move {
                let peer = MockPeer::start(move |sock| {
                    let conn = ServerConnection::new(no_alpn_srv).unwrap();
                    let mut tls = StreamOwned::new(conn, sock);
                    let mut b = [0_u8; 1];
                    drop(tls.read(&mut b));
                    Ok(())
                });

                let tls_cfg = TlsConfig::from_ca_pem(
                    &sni,
                    &ca,
                    TlsOptions {
                        negotiation: TlsNegotiation::Direct,
                        send_buffer_limit: None,
                    },
                )
                .unwrap();
                let cfg = TlsConnectConfig::new(
                    peer.endpoint,
                    "test_user",
                    "test_db",
                    AuthenticationPolicy::AllowAuthenticationOk,
                    tls_cfg,
                    test_tcp_options(),
                    test_connection_options(WireLimits::standard()),
                );
                let err = Connection::connect_tls(cfg).await.unwrap_err();
                assert!(
                    matches!(err, Error::Authentication(_)),
                    "缺少或错配 postgresql ALPN 的直连 TLS 必须返回 Error::Authentication，实际为 {err:?}"
                );
                peer.join();
            });
        }

        // 3. 对端突发断连后调用 close() 绝不可发生切片越界或 panic，且必须正确落入 DiscardOnly 并可关闭。
        {
            let srv = Arc::clone(&srv_cfg);
            run_local(async {
                let peer = MockPeer::start(move |sock| {
                    let conn = ServerConnection::new(srv).unwrap();
                    let mut tls = StreamOwned::new(conn, sock);
                    complete_pg19_startup(&mut tls)?;
                    // 握手完成后立即强制关闭连接，模拟网络中断。
                    Ok(())
                });

                let tls_cfg =
                    TlsConfig::from_ca_pem(&server_name, &ca_pem, TlsOptions::direct()).unwrap();
                let cfg = TlsConnectConfig::new(
                    peer.endpoint,
                    "test_user",
                    "test_db",
                    AuthenticationPolicy::AllowAuthenticationOk,
                    tls_cfg,
                    test_tcp_options(),
                    test_connection_options(WireLimits::standard()),
                );
                let mut conn = Connection::connect_tls(cfg).await.unwrap();
                let exec_err = conn.simple_execute("SELECT 1").await.unwrap_err();
                assert!(
                    matches!(exec_err, Error::Io(_)),
                    "对端突发断连必须返回 Error::Io，实际为 {exec_err:?}"
                );
                assert_eq!(conn.reuse_state(), ReuseState::DiscardOnly);
                conn.close().await.unwrap();
                peer.join();
            });
        }

        // 4. 跨多 TLS 记录（> 32 KiB 载荷）连续查询，覆盖部分密文帧续读与零截断发包。
        {
            let srv = Arc::clone(&srv_cfg);
            let big_payload = "z".repeat(40_000);
            let expected_big = big_payload.clone();
            run_local(async {
                let peer = MockPeer::start(move |sock| {
                    let conn = ServerConnection::new(srv).unwrap();
                    let mut tls = StreamOwned::new(conn, sock);
                    complete_pg19_startup(&mut tls)?;

                    for expected in *b"PDS" {
                        assert_eq!(read_frontend_msg(&mut tls)?.0, expected);
                    }
                    let mut prep = Vec::new();
                    prep.extend_from_slice(&msg_parse_complete());
                    prep.extend_from_slice(&msg_param_desc(&[]));
                    prep.extend_from_slice(&msg_row_desc(&[("v", Oid::TEXT, Format::Binary)]));
                    prep.extend_from_slice(&msg_ready(b'I'));
                    tls.write_all(&prep)?;
                    tls.flush()?;

                    for _ in 0..2 {
                        for expected in *b"BES" {
                            assert_eq!(read_frontend_msg(&mut tls)?.0, expected);
                        }
                        let mut q = Vec::new();
                        q.extend_from_slice(&msg_bind_complete());
                        q.extend_from_slice(&msg_data_row(&[Some(big_payload.as_bytes())]));
                        q.extend_from_slice(&msg_command_complete("SELECT 1"));
                        q.extend_from_slice(&msg_ready(b'I'));
                        tls.write_all(&q)?;
                        tls.flush()?;
                    }

                    assert_eq!(read_frontend_msg(&mut tls)?.0, b'X');
                    Ok(())
                });

                let tls_cfg =
                    TlsConfig::from_ca_pem(&server_name, &ca_pem, TlsOptions::direct()).unwrap();
                let cfg = TlsConnectConfig::new(
                    peer.endpoint,
                    "test_user",
                    "test_db",
                    AuthenticationPolicy::AllowAuthenticationOk,
                    tls_cfg,
                    test_tcp_options(),
                    test_connection_options(WireLimits::standard()),
                );
                let mut conn = Connection::connect_tls(cfg).await.unwrap();
                let stmt = conn.prepare("SELECT repeat('z', 40000)").await.unwrap();
                for _ in 0..2 {
                    let got: String = conn.query_one(&stmt, &[]).await.unwrap();
                    assert_eq!(got, expected_big);
                }
                conn.close().await.unwrap();
                peer.join();
            });
        }

        // 5. 细粒度分片握手飞行 + 后握手 KeyUpdate 与半条记录粘包：验证 HandshakeDeframer 原地分片（outer_discard > 0）下
        //    complete_handshake_with / poll_send_ring / poll_read_into 不发生空切片越界或全双工死锁。
        {
            let srv = Arc::clone(&srv_cfg);
            let ca = ca_pem;
            let sni = server_name;
            run_local(async move {
                let peer = MockPeer::start(move |sock| {
                    let mut conn = ServerConnection::new(srv).unwrap();
                    let mut raw_in = [0_u8; 4096];
                    let mut out = Vec::new();
                    while conn.is_handshaking() {
                        while conn.wants_write() {
                            out.clear();
                            conn.write_tls(&mut out)?;
                            // 按 97 字节奇偶切片逐段推送握手密文，强制客户端跨多次小分片推进 HandshakeDeframer。
                            for chunk in out.chunks(97) {
                                sock.write_all(chunk)?;
                                sock.flush()?;
                            }
                        }
                        if !conn.is_handshaking() {
                            break;
                        }
                        let n = sock.read(&mut raw_in)?;
                        if n == 0 {
                            return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof));
                        }
                        let mut rd = std::io::Cursor::new(&raw_in[..n]);
                        conn.read_tls(&mut rd)?;
                        conn.process_new_packets().map_err(std::io::Error::other)?;
                    }
                    let mut tls = StreamOwned::new(conn, sock);
                    complete_pg19_startup(&mut tls)?;

                    // 触发服务端 KeyUpdate 并与下一条查询响应分两段粘包写出。
                    let (q_tag, _) = read_frontend_msg(&mut tls)?;
                    assert_eq!(q_tag, b'Q');
                    tls.conn.refresh_traffic_keys().unwrap();
                    tls.conn
                        .writer()
                        .write_all(&[msg_command_complete("SELECT 1"), msg_ready(b'I')].concat())?;
                    let mut mixed = Vec::new();
                    while tls.conn.wants_write() {
                        tls.conn.write_tls(&mut mixed)?;
                    }
                    let split_at = (mixed.len() / 2).max(1);
                    tls.sock.write_all(&mixed[..split_at])?;
                    tls.sock.flush()?;
                    std::thread::sleep(Duration::from_millis(2));
                    tls.sock.write_all(&mixed[split_at..])?;
                    tls.sock.flush()?;

                    assert_eq!(read_frontend_msg(&mut tls)?.0, b'X');
                    Ok(())
                });

                let tls_cfg = TlsConfig::from_ca_pem(&sni, &ca, TlsOptions::direct()).unwrap();
                let cfg = TlsConnectConfig::new(
                    peer.endpoint,
                    "test_user",
                    "test_db",
                    AuthenticationPolicy::AllowAuthenticationOk,
                    tls_cfg,
                    test_tcp_options(),
                    test_connection_options(WireLimits::standard()),
                );
                let mut conn = Connection::connect_tls(cfg).await.unwrap();
                conn.simple_execute("SELECT 1").await.unwrap();
                conn.close().await.unwrap();
                peer.join();
            });
        }
    }
}

#[cfg(feature = "tls-custom")]
mod tls_custom_tests {
    use std::sync::Arc;

    use compio_postgres::{CryptoProvider, Error, TlsConfig, TlsNegotiation, TlsOptions};
    use rustls::crypto::{GetRandomFailed, KeyProvider, SecureRandom, WebPkiSupportedAlgorithms};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    use rustls::sign::SigningKey;

    #[derive(Debug)]
    struct StubRandom;

    impl SecureRandom for StubRandom {
        fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
            buf.fill(0x5A);
            Ok(())
        }
    }

    #[derive(Debug)]
    struct StubKeyProvider;

    impl KeyProvider for StubKeyProvider {
        fn load_private_key(
            &self,
            _key_der: PrivateKeyDer<'static>,
        ) -> Result<Arc<dyn SigningKey>, rustls::Error> {
            Err(rustls::Error::General(
                "stub provider does not load keys".to_owned(),
            ))
        }
    }

    fn empty_provider() -> Arc<CryptoProvider> {
        Arc::new(CryptoProvider {
            cipher_suites: Vec::new(),
            kx_groups: Vec::new(),
            signature_verification_algorithms: WebPkiSupportedAlgorithms {
                all: &[],
                mapping: &[],
            },
            secure_random: &StubRandom,
            key_provider: &StubKeyProvider,
        })
    }

    #[test]
    fn tls_custom_feature_validates_options_server_name_and_trust_anchors() {
        let std_opts = TlsOptions::standard();
        assert_eq!(std_opts.negotiation, TlsNegotiation::SslRequest);
        assert!(std_opts.send_buffer_limit.is_none());

        let direct_opts = TlsOptions::direct();
        assert_eq!(direct_opts.negotiation, TlsNegotiation::Direct);
        assert!(direct_opts.send_buffer_limit.is_none());

        let provider = empty_provider();
        let valid_pem = include_bytes!("fixtures/tls/sha256.pem").as_slice();
        let der = CertificateDer::pem_slice_iter(valid_pem)
            .next()
            .unwrap()
            .unwrap();

        // 非法 SNI 与空信任锚在进入 provider 校验前即被拒绝。
        assert!(matches!(
            TlsConfig::from_ca_pem_with_provider(
                Arc::clone(&provider),
                "bad host name!",
                valid_pem,
                std_opts,
            ),
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            TlsConfig::from_ca_pem_with_provider(Arc::clone(&provider), "localhost", b"", std_opts),
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            TlsConfig::from_ca_certificates_with_provider(
                Arc::clone(&provider),
                "localhost",
                std::iter::empty::<&[u8]>(),
                direct_opts,
            ),
            Err(Error::InvalidInput(_))
        ));

        // 合法 CA + 空密码套件 provider 会进入 rustls TLS 1.3 配置校验并统一返回 Error::InvalidInput。
        for opts in [std_opts, direct_opts] {
            let err = TlsConfig::from_ca_der_with_provider(
                Arc::clone(&provider),
                "localhost",
                der.as_ref(),
                opts,
            )
            .unwrap_err();
            assert!(
                matches!(err, Error::InvalidInput(_)),
                "空套件自定义 provider 应返回 Error::InvalidInput，实际为 {err:?}"
            );
        }
    }
}

#[cfg(unix)]
mod unix_tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    use compio_postgres::{AuthenticationPolicy, Error, ReceiveMode, UnixConfig, UnixOptions};
    use support::test_connection_options;

    #[test]
    fn unix_options_presets_and_builders_are_symmetric_with_tcp_options() {
        let low = UnixOptions::low_latency();
        assert_eq!(low.send_policy, SendPolicy::BeforeBufferedRead);
        assert_eq!(low.recv_buffer, SocketBufferPolicy::SystemManaged);
        assert_eq!(low.send_buffer, SocketBufferPolicy::SystemManaged);
        assert_eq!(low.receive_mode, ReceiveMode::SingleShot);
        assert!(low.validate().is_ok());

        let high = UnixOptions::high_throughput()
            .with_receive_mode(ReceiveMode::PreferMultishot)
            .with_send_policy(SendPolicy::CoalesceBuffered);
        assert_eq!(high.send_policy, SendPolicy::CoalesceBuffered);
        assert_eq!(high.receive_mode, ReceiveMode::PreferMultishot);
        assert!(high.validate().is_ok());
    }

    #[test]
    fn unix_socket_transport_roundtrip_and_cancel() {
        run_local(async {
            let path =
                std::env::temp_dir().join(format!("cpg-{:016x}.sock", getrandom::u64().unwrap()));
            // bind 排他创建套接字；已有同名路径时直接失败，只有成功创建后才安装清理守卫。
            let listener = UnixListener::bind(&path).unwrap();
            listener.set_nonblocking(true).unwrap();
            let sock_path = std::mem::DropGuard::new(path, |owned| {
                drop(std::fs::remove_file(owned));
            });

            let server = std::thread::spawn(move || -> std::io::Result<()> {
                let accept_with_deadline =
                    |listener: &UnixListener| -> std::io::Result<std::os::unix::net::UnixStream> {
                        let deadline = std::time::Instant::now() + support::LOCAL_DEADLINE;
                        let stream = loop {
                            match listener.accept() {
                                Ok((s, _)) => break s,
                                Err(err)
                                    if err.kind() == std::io::ErrorKind::WouldBlock
                                        && std::time::Instant::now() < deadline =>
                                {
                                    std::thread::sleep(Duration::from_millis(1));
                                }
                                Err(err) => return Err(err),
                            }
                        };
                        stream.set_nonblocking(false)?;
                        stream.set_read_timeout(Some(support::IO_DEADLINE))?;
                        stream.set_write_timeout(Some(support::IO_DEADLINE))?;
                        Ok(stream)
                    };
                let mut stream = accept_with_deadline(&listener)?;
                complete_pg19_startup(&mut stream)?;
                let mut cancel = accept_with_deadline(&listener)?;
                let packet = support::read_startup_packet(&mut cancel)?;
                assert_eq!(
                    packet.first_chunk::<4>(),
                    Some(&80_877_102_u32.to_be_bytes())
                );
                drop(cancel);
                assert_eq!(read_frontend_msg(&mut stream)?.0, b'X');
                Ok(())
            });

            let cfg1 = UnixConfig::new(
                sock_path.as_path(),
                "u",
                "d",
                AuthenticationPolicy::AllowAuthenticationOk,
                UnixOptions::low_latency(),
                test_connection_options(WireLimits::standard()),
            )
            .with_recv_buffer(SocketBufferPolicy::RequestBytes(
                NonZeroU32::new(128 * 1024).unwrap(),
            ))
            .with_send_buffer(SocketBufferPolicy::RequestBytes(
                NonZeroU32::new(128 * 1024).unwrap(),
            ));
            assert!(cfg1.validate().is_ok());
            let c1 = Connection::connect_unix(cfg1).await.unwrap();
            let snap = c1.socket_buffer_snapshot().unwrap();
            assert_eq!(snap.requested_recv_bytes, Some(128 * 1024));
            assert_eq!(snap.requested_send_bytes, Some(128 * 1024));
            assert!(snap.actual_recv_bytes > 0 && snap.actual_send_bytes > 0);
            assert_eq!(c1.reuse_state(), ReuseState::ProtocolIdle);

            // 空路径、内嵌 NUL 与超长路径必须在发包或建套接字前被拒绝。
            let handle = c1.cancel_handle().unwrap();
            assert!(matches!(
                handle.cancel_unix("").await,
                Err(Error::InvalidInput(_))
            ));
            let nul_os =
                <std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(b"/tmp/pg\0bad");
            assert!(matches!(
                UnixConfig::new(
                    nul_os,
                    "u",
                    "d",
                    AuthenticationPolicy::AllowAuthenticationOk,
                    UnixOptions::low_latency(),
                    test_connection_options(WireLimits::standard()),
                )
                .validate(),
                Err(Error::InvalidInput(_))
            ));
            assert!(matches!(
                handle.cancel_unix(std::path::Path::new(nul_os)).await,
                Err(Error::InvalidInput(_))
            ));
            let overlong = format!("/tmp/{}", "a".repeat(200));
            assert!(matches!(
                handle.cancel_unix(overlong.as_str()).await,
                Err(Error::InvalidInput(_))
            ));

            handle.cancel_unix(sock_path.as_path()).await.unwrap();
            c1.close().await.unwrap();

            server.join().unwrap().unwrap();
            std::fs::remove_file(std::mem::DropGuard::dismiss(sock_path)).unwrap();
        });
    }
}
