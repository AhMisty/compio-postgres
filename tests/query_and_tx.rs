//! 连接启动握手、认证（SCRAM/SASLprep）、共享 `Executor`、查询、事务、游标与监听测试。
#![forbid(unsafe_code)]
#![expect(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "集成测试断言允许直接解包与索引"
)]

mod support;

use std::io::Write;

use compio_postgres::{
    AuthenticationPolicy, Connection, Error, ExecutionScheduling, Executor, IsolationLevel,
    OnError, PortalFetchLimits, PrepareSpec, PreparedStatementStorage, QueryLimits, QueryOptions,
    ResultFormats, ReuseState, TransactionAccess, TransactionOptions, TransactionStatus,
    WireLimits,
    types::{CodecError, Format, Oid, Parameter},
};
use support::{
    MockPeer, block_on_local, complete_pg19_startup, msg_auth_ok, msg_auth_sasl,
    msg_auth_sasl_continue, msg_auth_sasl_final, msg_bind_complete, msg_close_complete,
    msg_command_complete, msg_data_row, msg_error, msg_negotiate_protocol_version, msg_no_data,
    msg_notification, msg_param_desc, msg_param_status, msg_parse_complete, msg_portal_suspended,
    msg_ready, msg_row_desc, read_frontend_msg, read_startup_packet, run_local,
    test_connection_options, test_tcp_options,
};

fn scram_hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::Sha256;

    let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
    mac.update(message);
    mac.finalize().into_bytes().into()
}

fn scram_hi_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::Sha256;

    let mut mac = Hmac::<Sha256>::new_from_slice(password).unwrap();
    mac.update(salt);
    mac.update(&1_u32.to_be_bytes());
    let mut u: [u8; 32] = mac.finalize().into_bytes().into();
    let mut acc = u;
    for _ in 1..iterations {
        u = scram_hmac_sha256(password, &u);
        for (a, &b) in acc.iter_mut().zip(u.iter()) {
            *a ^= b;
        }
    }
    acc
}

/// 读取客户端发出的 `SASLInitialResponse`（标签 `'p'`），校验 `SCRAM-SHA-256` 机制并返回 `(bare, client_nonce)`。
fn read_scram_client_first(sock: &mut impl std::io::Read) -> std::io::Result<(String, String)> {
    use std::io::{Error as IoError, ErrorKind};

    let (tag, init) = read_frontend_msg(sock)?;
    if tag != b'p' {
        return Err(IoError::new(
            ErrorKind::InvalidData,
            "expected SASLInitialResponse tag 'p'",
        ));
    }
    let nul = init
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| IoError::new(ErrorKind::InvalidData, "missing mechanism NUL"))?;
    if init.get(..nul) != Some(b"SCRAM-SHA-256".as_slice()) {
        return Err(IoError::new(
            ErrorKind::InvalidData,
            "unexpected SASL mechanism",
        ));
    }
    let len_bytes: [u8; 4] = init
        .get(nul + 1..nul + 5)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| IoError::new(ErrorKind::InvalidData, "truncated SASL length"))?;
    let len = usize::try_from(i32::from_be_bytes(len_bytes))
        .map_err(|_| IoError::new(ErrorKind::InvalidData, "negative SASL length"))?;
    let payload = init
        .get(nul + 5..nul + 5 + len)
        .ok_or_else(|| IoError::new(ErrorKind::InvalidData, "truncated SASL payload"))?;
    let client_first = std::str::from_utf8(payload)
        .map_err(|_| IoError::new(ErrorKind::InvalidData, "non-UTF8 client-first"))?;
    let bare = client_first
        .strip_prefix("n,,")
        .ok_or_else(|| IoError::new(ErrorKind::InvalidData, "missing GS2 n,, prefix"))?
        .to_owned();
    let c_nonce = bare
        .split("r=")
        .nth(1)
        .ok_or_else(|| IoError::new(ErrorKind::InvalidData, "missing client nonce"))?
        .to_owned();
    Ok((bare, c_nonce))
}

/// 驱动模拟对端完成完整的 PostgreSQL 19 `SCRAM-SHA-256` 启动握手并进入空闲就绪态。
fn complete_scram_sha256_startup(
    sock: &mut std::net::TcpStream,
    mechanisms: &[&str],
    normalized_password: &[u8],
) -> std::io::Result<()> {
    use std::io::{Error as IoError, ErrorKind};

    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use sha2::{Digest, Sha256};

    drop(read_startup_packet(sock)?);
    sock.write_all(&msg_auth_sasl(mechanisms))?;
    let (bare, c_nonce) = read_scram_client_first(sock)?;

    let salt = b"0123456789abcdef";
    let salt_b64 = "MDEyMzQ1Njc4OWFiY2RlZg==";
    let combined_nonce = format!("{c_nonce}srvnonce");
    let server_first = format!("r={combined_nonce},s={salt_b64},i=4096");
    sock.write_all(&msg_auth_sasl_continue(server_first.as_bytes()))?;

    let (tag2, client_final_bytes) = read_frontend_msg(sock)?;
    if tag2 != b'p' {
        return Err(IoError::new(
            ErrorKind::InvalidData,
            "expected SASLResponse tag 'p'",
        ));
    }
    let client_final = std::str::from_utf8(&client_final_bytes)
        .map_err(|_| IoError::new(ErrorKind::InvalidData, "non-UTF8 client-final"))?;
    let (without_proof, proof) = client_final
        .rsplit_once(",p=")
        .ok_or_else(|| IoError::new(ErrorKind::InvalidData, "missing SCRAM proof"))?;
    if without_proof != format!("c=biws,r={combined_nonce}") {
        return Err(IoError::new(
            ErrorKind::InvalidData,
            "unexpected client-final-without-proof",
        ));
    }

    let auth_msg = format!("{bare},{server_first},{without_proof}");
    let salted = scram_hi_sha256(normalized_password, salt, 4096);
    let client_key = scram_hmac_sha256(&salted, b"Client Key");
    let signature = scram_hmac_sha256(&Sha256::digest(client_key), auth_msg.as_bytes());
    let expected: [u8; 32] = std::array::from_fn(|i| client_key[i] ^ signature[i]);
    let mut b64_buf = [0_u8; 44];
    let n = STANDARD
        .encode_slice(expected, &mut b64_buf)
        .map_err(|_| IoError::new(ErrorKind::InvalidData, "base64 client proof encode"))?;
    if Some(proof.as_bytes()) != b64_buf.get(..n) {
        return Err(IoError::new(
            ErrorKind::PermissionDenied,
            "SCRAM client proof mismatch",
        ));
    }

    let server_key = scram_hmac_sha256(&salted, b"Server Key");
    let n = STANDARD
        .encode_slice(
            scram_hmac_sha256(&server_key, auth_msg.as_bytes()),
            &mut b64_buf,
        )
        .map_err(|_| IoError::new(ErrorKind::InvalidData, "base64 server sig encode"))?;
    let server_sig_str = b64_buf
        .get(..n)
        .and_then(|s| std::str::from_utf8(s).ok())
        .ok_or_else(|| IoError::new(ErrorKind::InvalidData, "non-UTF8 server sig"))?;
    let server_final = format!("v={server_sig_str}");

    let mut done = Vec::new();
    done.extend_from_slice(&msg_auth_sasl_final(server_final.as_bytes()));
    done.extend_from_slice(&msg_auth_ok());
    done.extend_from_slice(&msg_param_status("server_version", "19.0"));
    done.extend_from_slice(&msg_param_status("server_encoding", "UTF8"));
    done.extend_from_slice(&msg_param_status("client_encoding", "UTF8"));
    done.extend_from_slice(&msg_param_status("integer_datetimes", "on"));
    done.extend_from_slice(&msg_param_status("standard_conforming_strings", "on"));
    done.extend_from_slice(&msg_ready(b'I'));
    sock.write_all(&done)
}

/// 业务泛型函数同时兼容 `Connection` 与 `Transaction`（验证共享 `Executor` 契约）。
async fn shared_executor_query(db: &mut impl Executor) -> Result<i32, Error> {
    let stmt = db.prepare("SELECT $1::int4 AS v").await?;
    let wrong = db.query_one::<i32>(&stmt, &[Parameter::from(77_f32)]).await;
    assert!(matches!(
        wrong,
        Err(Error::ParameterType {
            position: 1,
            expected: Oid::INT4,
            actual: Oid::FLOAT4,
        })
    ));
    let inherited = db.default_query_options();
    let restricted = QueryOptions {
        limits: QueryLimits {
            max_columns: 0,
            ..inherited.limits
        },
        ..inherited
    };
    assert!(matches!(
        db.query_opt_with::<i32>(&stmt, &[Parameter::from(77_i32)], restricted)
            .await,
        Err(Error::Limit(_))
    ));
    let val: i32 = db
        .query_one_with(&stmt, &[Parameter::from(77_i32)], inherited)
        .await?;
    db.close_statement(&stmt).await?;
    Ok(val)
}

#[test]
fn startup_rejects_wire_downgrade_and_non_pg19_versions() {
    for version in [0x0003_0000, 0x0004_0000] {
        run_local(async move {
            let peer = MockPeer::start(move |sock| {
                drop(read_startup_packet(sock)?);
                sock.write_all(&msg_negotiate_protocol_version(version, &[]))
            });
            let err = Connection::connect_tcp(peer.config()).await.unwrap_err();
            assert!(matches!(err, Error::Unsupported(_)));
            peer.join();
        });
    }

    // 2. 拒绝旧主版本（18.4）与非法版本前缀（19foo、19beta、19rc、19.）。
    for bad_ver in ["18.4", "19foo", "19beta", "19rc", "19.", "abc"] {
        let ver_owned = bad_ver.to_owned();
        run_local(async move {
            let peer = MockPeer::start(move |sock| {
                drop(read_startup_packet(sock)?);
                let mut reply = Vec::new();
                reply.extend_from_slice(&msg_auth_ok());
                reply.extend_from_slice(&msg_param_status("server_version", &ver_owned));
                reply.extend_from_slice(&msg_param_status("server_encoding", "UTF8"));
                reply.extend_from_slice(&msg_param_status("client_encoding", "UTF8"));
                reply.extend_from_slice(&msg_param_status("integer_datetimes", "on"));
                reply.extend_from_slice(&msg_param_status("standard_conforming_strings", "on"));
                reply.extend_from_slice(&msg_ready(b'I'));
                sock.write_all(&reply)?;
                Ok(())
            });
            let err = Connection::connect_tcp(peer.config()).await.unwrap_err();
            assert!(
                matches!(err, Error::Unsupported(_) | Error::Protocol(_)),
                "版本 {bad_ver} 必须被拒绝，实际为 {err:?}"
            );
            peer.join();
        });
    }

    // 3. 接受合法的 PostgreSQL 19 正式版与预发布版本串（19.0、19beta1、19rc2、19devel）。
    for good_ver in ["19.0", "19beta1", "19rc2", "19devel"] {
        let ver_owned = good_ver.to_owned();
        run_local(async move {
            let peer = MockPeer::start(move |sock| {
                drop(read_startup_packet(sock)?);
                let mut reply = Vec::new();
                reply.extend_from_slice(&msg_auth_ok());
                reply.extend_from_slice(&msg_param_status("server_version", &ver_owned));
                reply.extend_from_slice(&msg_param_status("server_encoding", "UTF8"));
                reply.extend_from_slice(&msg_param_status("client_encoding", "UTF8"));
                reply.extend_from_slice(&msg_param_status("integer_datetimes", "on"));
                reply.extend_from_slice(&msg_param_status("standard_conforming_strings", "on"));
                reply.extend_from_slice(&msg_ready(b'I'));
                sock.write_all(&reply)?;
                assert_eq!(read_frontend_msg(sock)?.0, b'X');
                Ok(())
            });
            let conn = Connection::connect_tcp(peer.config()).await.unwrap();
            assert_eq!(conn.server_info().server_major_version, 19);
            conn.close().await.unwrap();
            peer.join();
        });
    }
}

#[test]
fn startup_lengths_apply_both_server_and_connection_limits() {
    use compio_postgres::protocol::{MAX_STARTUP_PACKET_LEN, encode_startup};
    assert_eq!(MAX_STARTUP_PACKET_LEN, 10_004);
    for (total, wire_limit, allowed) in [
        (10_000, 10_000, true),
        (10_001, 10_001, true),
        (10_004, 10_004, true),
        (10_005, 10_005, false),
        (10_004, 10_003, false),
    ] {
        run_local(async move {
            let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
            listener.set_nonblocking(true).unwrap();
            let peer = allowed.then(|| {
                MockPeer::start(|socket| {
                    complete_pg19_startup(socket)?;
                    assert_eq!(read_frontend_msg(socket)?.0, b'X');
                    Ok(())
                })
            });
            let mut cfg = compio_postgres::TcpConfig::new(
                peer.as_ref()
                    .map_or_else(|| listener.local_addr().unwrap(), |server| server.endpoint),
                "test_user",
                "test_db",
                AuthenticationPolicy::AllowAuthenticationOk,
                test_tcp_options(),
                test_connection_options(WireLimits::standard()),
            );
            cfg.options.wire_limits.max_request_len = wire_limit;
            let key = "application_name";
            let mut base = Vec::new();
            encode_startup(&mut base, &cfg.user, &cfg.database, &[(key, "")]).unwrap();
            cfg.options
                .startup_parameters
                .push((key.into(), "x".repeat(total - base.len())));
            assert_eq!(cfg.validate().is_ok(), allowed);
            let result = Connection::connect_tcp(cfg).await;
            if let Some(peer) = peer {
                result.unwrap().close().await.unwrap();
                peer.join();
            } else {
                assert!(matches!(result, Err(Error::Limit(_))));
                assert_eq!(
                    listener.accept().unwrap_err().kind(),
                    std::io::ErrorKind::WouldBlock
                );
            }
        });
    }
}

#[test]
fn startup_and_runtime_enforce_parameter_budgets() {
    let bytes = "server_version19client_encodingUTF8application_nameone".len();
    for (frames, names, budget, expected_error) in [
        (4, 3, bytes, Some("startup exceeded max_startup_messages")),
        (5, 2, bytes, Some("session exceeded max_parameters")),
        (
            5,
            3,
            bytes - 1,
            Some("session exceeded max_parameter_bytes"),
        ),
        (5, 3, bytes, None),
    ] {
        run_local(async move {
            let peer = MockPeer::start(move |socket| {
                drop(read_startup_packet(socket)?);
                socket.write_all(
                    &[
                        msg_auth_ok(),
                        msg_param_status("server_version", "19"),
                        msg_param_status("client_encoding", "UTF8"),
                        msg_param_status("application_name", "one"),
                        msg_ready(b'I'),
                    ]
                    .concat(),
                )?;
                if expected_error.is_none() {
                    assert_eq!(read_frontend_msg(socket)?.0, b'Q');
                    socket.write_all(
                        &[
                            msg_param_status("application_name", "two"),
                            msg_command_complete("SET"),
                            msg_ready(b'I'),
                        ]
                        .concat(),
                    )?;
                    assert_eq!(read_frontend_msg(socket)?.0, b'Q');
                    socket.write_all(&msg_param_status("application_name", "four"))?;
                }
                Ok(())
            });
            let mut cfg = peer.config();
            cfg.options.session_limits = compio_postgres::SessionLimits {
                max_startup_messages: frames,
                max_parameters: names,
                max_parameter_bytes: budget,
            };
            let result = Connection::connect_tcp(cfg).await;
            if let Some(expected) = expected_error {
                assert!(matches!(result, Err(Error::Limit(reason)) if reason == expected));
            } else {
                let mut conn = result.unwrap();
                conn.simple_execute("SET application_name='two'")
                    .await
                    .unwrap();
                assert_eq!(conn.parameter_status("application_name"), Some("two"));
                assert!(matches!(
                    conn.simple_execute("SET application_name='four'").await,
                    Err(Error::Limit("session exceeded max_parameter_bytes"))
                ));
                assert_eq!(conn.reuse_state(), ReuseState::DiscardOnly);
                assert_eq!(conn.parameter_status("application_name"), Some("two"));
                conn.close().await.unwrap();
            }
            peer.join();
        });
    }
}

#[test]
fn listener_backlog_counts_undelivered_items_and_utf8_bytes() {
    for (count, bytes, overflow) in [
        (1, 16, Some("listener exceeded max_notifications")),
        (2, 7, Some("listener exceeded max_notification_bytes")),
        (2, 8, None),
    ] {
        run_local(async move {
            let peer = MockPeer::start(move |socket| {
                complete_pg19_startup(socket)?;
                assert_eq!(read_frontend_msg(socket)?.0, b'Q');
                socket.write_all(
                    &[
                        msg_notification(1, "a", "甲"),
                        msg_notification(1, "b", "乙"),
                        msg_command_complete("LISTEN"),
                        msg_ready(b'I'),
                    ]
                    .concat(),
                )?;
                if overflow.is_none() {
                    assert_eq!(read_frontend_msg(socket)?.0, b'Q');
                    socket.write_all(
                        &[
                            msg_notification(1, "c", "丙"),
                            msg_command_complete("UNLISTEN"),
                            msg_ready(b'I'),
                        ]
                        .concat(),
                    )?;
                    assert_eq!(read_frontend_msg(socket)?.0, b'X');
                }
                Ok(())
            });
            let mut cfg = peer.config();
            cfg.options.listener_limits = compio_postgres::ListenerLimits {
                max_notifications: count,
                max_notification_bytes: bytes,
            };
            let mut listener = Connection::connect_tcp(cfg)
                .await
                .unwrap()
                .into_listener()
                .unwrap();
            let result = listener.listen("events").await;
            assert_eq!(listener.try_next_notification().unwrap().payload, "甲");
            if let Some(expected) = overflow {
                assert!(matches!(result, Err(Error::Limit(reason)) if reason == expected));
                assert_eq!(
                    listener.into_connection().reuse_state(),
                    ReuseState::DiscardOnly
                );
            } else {
                result.unwrap();
                listener.unlisten_all().await.unwrap();
                assert_eq!(listener.next_notification().await.unwrap().payload, "乙");
                assert_eq!(listener.next_notification().await.unwrap().payload, "丙");
                listener.into_connection().close().await.unwrap();
            }
            peer.join();
        });
    }
}

#[test]
fn listener_accounts_for_notifications_queued_before_conversion() {
    for max_notification_bytes in [3, 4] {
        run_local(async move {
            let peer = MockPeer::start(move |socket| {
                complete_pg19_startup(socket)?;
                assert_eq!(read_frontend_msg(socket)?.0, b'Q');
                socket.write_all(
                    &[
                        msg_notification(1, "a", "甲"),
                        msg_command_complete("SET"),
                        msg_ready(b'I'),
                    ]
                    .concat(),
                )?;
                if max_notification_bytes == 4 {
                    assert_eq!(read_frontend_msg(socket)?.0, b'Q');
                    socket.write_all(&msg_notification(1, "b", "乙"))?;
                } else {
                    assert_eq!(read_frontend_msg(socket)?.0, b'X');
                }
                Ok(())
            });
            let mut cfg = peer.config();
            cfg.options.notification_policy =
                compio_postgres::NotificationPolicy::KeepLatest(std::num::NonZeroUsize::MIN);
            cfg.options.listener_limits.max_notification_bytes = max_notification_bytes;
            let mut conn = Connection::connect_tcp(cfg).await.unwrap();
            conn.simple_execute("SET application_name='test'")
                .await
                .unwrap();
            let result = conn.into_listener();
            if max_notification_bytes == 4 {
                let mut listener = result.unwrap();
                assert_eq!(listener.reuse_state(), ReuseState::ProtocolIdle);
                assert_eq!(listener.transaction_status(), TransactionStatus::Idle);
                assert_eq!(
                    listener.options().listener_limits.max_notification_bytes,
                    max_notification_bytes
                );
                assert!(listener.server_info().backend_pid > 0);
                assert!(matches!(
                    listener.listen("events").await,
                    Err(Error::Limit("listener exceeded max_notification_bytes"))
                ));
                assert_eq!(listener.try_next_notification().unwrap().payload, "甲");
                assert_eq!(listener.reuse_state(), ReuseState::DiscardOnly);
                listener.close_local().await.unwrap();
            } else {
                let (conn, err) = result.unwrap_err();
                assert!(matches!(
                    err,
                    Error::Limit("listener exceeded max_notification_bytes")
                ));
                // 转换被拒后原连接必须完好归还且仍可继续关闭或复用。
                assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);
                conn.close().await.unwrap();
            }
            peer.join();
        });
    }
}

#[test]
fn notification_channel_limit_counts_utf8_bytes_and_preserves_quotes() {
    run_local(async {
        let channel = format!("{}\"Ab", "界".repeat(20));
        assert_eq!(channel.len(), 63);
        let escaped = channel.replace('"', "\"\"");
        let peer = MockPeer::start(move |socket| {
            complete_pg19_startup(socket)?;
            for command in ["LISTEN", "UNLISTEN"] {
                let (tag, bytes) = read_frontend_msg(socket)?;
                assert_eq!(tag, b'Q');
                assert_eq!(bytes, format!("{command} \"{escaped}\"\0").as_bytes());
                socket.write_all(&[msg_command_complete(command), msg_ready(b'I')].concat())?;
            }
            assert_eq!(read_frontend_msg(socket)?.0, b'X');
            Ok(())
        });
        let mut listener = Connection::connect_tcp(peer.config())
            .await
            .unwrap()
            .into_listener()
            .unwrap();
        let long = format!("{channel}x");
        assert!(matches!(
            listener.listen(&long).await,
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            listener.unlisten(&long).await,
            Err(Error::InvalidInput(_))
        ));
        listener.listen(&channel).await.unwrap();
        listener.unlisten(&channel).await.unwrap();
        listener.close().await.unwrap();
        peer.join();
    });
}

#[test]
fn typed_null_of_a_text_input_type_preserves_its_bind_format() {
    use compio_postgres::types::TypedParameter;
    use support::TextAclItem;
    for (item, empty) in [
        (Some(TextAclItem("=r/pg_read_all_data")), false),
        (None, true),
    ] {
        let value = Parameter::from(item);
        assert_eq!(value.oid(), TextAclItem::DEFAULT_OID);
        assert_eq!(value.format(), Format::Text);
        assert_eq!(value.is_null(), empty);
    }
}

#[test]
fn plaintext_configs_reject_authentication_that_requires_tls() {
    for auth in [
        AuthenticationPolicy::oauth_bearer("fixture"),
        AuthenticationPolicy::scram_sha256_plus("fixture"),
    ] {
        #[cfg(unix)]
        {
            let cfg = compio_postgres::UnixConfig::new(
                "/tmp/.s.PGSQL.5432",
                "test_user",
                "test_db",
                auth.clone(),
                compio_postgres::UnixOptions::low_latency(),
                test_connection_options(WireLimits::standard()),
            );
            assert!(matches!(cfg.validate(), Err(Error::InvalidInput(_))));
        }
        let cfg = compio_postgres::TcpConfig::new(
            (std::net::Ipv4Addr::LOCALHOST, 5432).into(),
            "test_user",
            "test_db",
            auth,
            test_tcp_options(),
            test_connection_options(WireLimits::standard()),
        );
        assert!(matches!(cfg.validate(), Err(Error::InvalidInput(_))));
    }
}

fn text_select_result(column: &str, values: &[&str]) -> Vec<u8> {
    let mut response = msg_row_desc(&[(column, Oid::TEXT, Format::Text)]);
    for &value in values {
        response.extend_from_slice(&msg_data_row(&[Some(value.as_bytes())]));
    }
    response.extend_from_slice(&msg_command_complete(&format!("SELECT {}", values.len())));
    response
}

#[test]
fn simple_collect_returns_the_last_statement_result() {
    run_local(async {
        let peer = MockPeer::start(|socket| {
            complete_pg19_startup(socket)?;
            let first = text_select_result("old", &["a", "b"]);
            for last in [
                text_select_result("last", &["c"]),
                msg_command_complete("SET"),
                text_select_result("empty_last", &[]),
                msg_error("ERROR", "22012", "division by zero"),
            ] {
                assert_eq!(read_frontend_msg(socket)?.0, b'Q');
                socket.write_all(&[first.as_slice(), &last, &msg_ready(b'I')].concat())?;
            }
            assert_eq!(read_frontend_msg(socket)?.0, b'Q');
            socket.write_all(&[text_select_result("again", &["ok"]), msg_ready(b'I')].concat())?;
            assert_eq!(read_frontend_msg(socket)?.0, b'X');
            Ok(())
        });
        let mut db = Connection::connect_tcp(peer.config()).await.unwrap();
        let first = "SELECT v AS old FROM (VALUES ('a'), ('b')) AS t(v)";
        let (rows, result) = db
            .simple_collect(&format!("{first}; SELECT 'c' AS last"))
            .await
            .unwrap();
        assert_eq!((rows.len(), result.rows_returned), (1, 1));
        assert_eq!(result.tag.as_deref(), Some("SELECT 1"));
        assert_eq!(result.rows_affected, Some(1));
        assert_eq!(rows.layout().column_index("old"), None);
        assert_eq!(
            rows.get(0).unwrap().get_by_name::<&str>("last").unwrap(),
            "c"
        );

        let (rows, result) = db
            .simple_collect(&format!("{first}; SET work_mem TO DEFAULT"))
            .await
            .unwrap();
        assert!(rows.is_empty() && rows.layout().is_empty());
        assert_eq!(
            (
                result.tag.as_deref(),
                result.rows_returned,
                result.rows_affected
            ),
            (Some("SET"), 0, None)
        );

        let (rows, result) = db
            .simple_collect(&format!("{first}; SELECT 'c' AS empty_last WHERE false"))
            .await
            .unwrap();
        assert!(rows.is_empty());
        let columns = rows.layout().columns();
        assert_eq!(columns.len(), 1);
        assert_eq!(
            (&*columns[0].name, columns[0].type_oid, columns[0].format),
            ("empty_last", Oid::TEXT, Format::Text)
        );
        assert_eq!(
            (
                result.tag.as_deref(),
                result.rows_returned,
                result.rows_affected
            ),
            (Some("SELECT 0"), 0, Some(0))
        );

        let error = db
            .simple_collect(&format!("{first}; SELECT 1 / 0"))
            .await
            .unwrap_err();
        assert!(matches!(error, Error::Database(e) if e.code() == "22012"));
        assert_eq!(db.reuse_state(), ReuseState::ProtocolIdle);
        let (rows, result) = db.simple_collect("SELECT 'ok' AS again").await.unwrap();
        assert_eq!(result.rows_returned, 1);
        assert_eq!(
            rows.get(0).unwrap().get_by_name::<&str>("again").unwrap(),
            "ok"
        );
        db.close().await.unwrap();
        peer.join();
    });
}

#[test]
fn explicit_simple_query_options_are_shared_by_connections_and_transactions() {
    use compio_postgres::{AllocationPolicy, OwnedBatch};

    async fn check(db: &mut impl Executor, rows: &mut OwnedBatch) {
        let defaults = db.default_query_options();
        let restricted = QueryOptions {
            limits: QueryLimits {
                max_rows: 0,
                ..defaults.limits
            },
            on_error: OnError::DrainToReady,
            ..defaults
        };
        assert!(matches!(
            db.simple_collect_with("SELECT 'v' AS v", restricted).await,
            Err(Error::Limit(_))
        ));
        let completion = db
            .simple_collect_into("SELECT 'v' AS v", rows)
            .await
            .unwrap();
        assert_eq!(completion.rows_returned, 1);
        assert_eq!(rows.get(0).unwrap().get::<&str>(0).unwrap(), "v");
    }

    run_local(async {
        let peer = MockPeer::start(|socket| {
            complete_pg19_startup(socket)?;
            for status in *b"IT" {
                if status == b'T' {
                    assert_eq!(read_frontend_msg(socket)?.0, b'Q');
                    socket
                        .write_all(&[msg_command_complete("BEGIN"), msg_ready(status)].concat())?;
                }
                for _ in 0..2 {
                    assert_eq!(read_frontend_msg(socket)?.0, b'Q');
                    socket.write_all(
                        &[text_select_result("v", &["v"]), msg_ready(status)].concat(),
                    )?;
                }
            }
            assert_eq!(read_frontend_msg(socket)?.0, b'Q');
            socket.write_all(&[msg_command_complete("ROLLBACK"), msg_ready(b'I')].concat())?;
            assert_eq!(read_frontend_msg(socket)?.0, b'X');
            Ok(())
        });
        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let mut rows = OwnedBatch::with_capacity(128, 32, 2, AllocationPolicy::Fixed).unwrap();
        check(&mut conn, &mut rows).await;
        let mut tx = conn.begin().await.unwrap();
        check(&mut tx, &mut rows).await;
        tx.rollback().await.unwrap();
        conn.close().await.unwrap();
        peer.join();
    });
}

#[test]
fn regular_notifications_respect_retention_overflow_and_fifo() {
    use compio_postgres::NotificationPolicy;
    use std::num::NonZeroUsize;

    let cap = NonZeroUsize::new(2).unwrap();
    for policy in [
        NotificationPolicy::Ignore,
        NotificationPolicy::KeepLatest(cap),
        NotificationPolicy::FailOnOverflow(cap),
    ] {
        run_local(async move {
            let peer = MockPeer::start(move |socket| {
                complete_pg19_startup(socket)?;
                assert_eq!(read_frontend_msg(socket)?.0, b'Q');
                let mut bytes = Vec::new();
                for payload in ["a", "b", "c"] {
                    bytes.extend(msg_notification(1, "events", payload));
                }
                bytes.extend(msg_command_complete("SET"));
                bytes.extend(msg_ready(b'I'));
                socket.write_all(&bytes)?;
                Ok(())
            });
            let mut cfg = peer.config();
            cfg.options.notification_policy = policy;
            let mut conn = Connection::connect_tcp(cfg).await.unwrap();
            let result = conn.simple_execute("SET application_name='test'").await;
            let retained = std::iter::from_fn(|| conn.try_next_notification())
                .map(|n| n.payload)
                .collect::<Vec<_>>();
            match policy {
                NotificationPolicy::Ignore => {
                    result.unwrap();
                    assert!(retained.is_empty());
                }
                NotificationPolicy::KeepLatest(_) => {
                    result.unwrap();
                    assert_eq!(retained, ["b", "c"]);
                }
                NotificationPolicy::FailOnOverflow(_) => {
                    assert!(matches!(result, Err(Error::Limit(_))));
                    assert_eq!(conn.reuse_state(), ReuseState::DiscardOnly);
                    assert_eq!(retained, ["a", "b"]);
                }
            }
            conn.close_local().await.unwrap();
            peer.join();
        });
    }
}

#[test]
fn simple_collect_counts_all_statements_against_query_limits() {
    // 每条结果都单独符合预算。每行的 DataRow 载荷为 2 字节列数、4 字节长度和 10 字节值。
    for (max_rows, max_row_bytes, expected) in [
        (1, 1024, "query exceeded max_rows"),
        (2, 31, "query exceeded max_row_bytes"),
    ] {
        run_local(async move {
            let peer = MockPeer::start(|socket| {
                complete_pg19_startup(socket)?;
                assert_eq!(read_frontend_msg(socket)?.0, b'Q');
                socket.write_all(
                    &[
                        text_select_result("old", &["abcdefghij"]),
                        text_select_result("last", &["klmnopqrst"]),
                        msg_ready(b'I'),
                    ]
                    .concat(),
                )?;
                assert_eq!(read_frontend_msg(socket)?.0, b'Q');
                socket
                    .write_all(&[text_select_result("again", &["ok"]), msg_ready(b'I')].concat())?;
                assert_eq!(read_frontend_msg(socket)?.0, b'X');
                Ok(())
            });
            let mut cfg = peer.config();
            cfg.options.query_limits.max_rows = max_rows;
            cfg.options.query_limits.max_row_bytes = max_row_bytes;
            let mut db = Connection::connect_tcp(cfg).await.unwrap();
            let err = db
                .simple_collect("SELECT 'abcdefghij' AS old; SELECT 'klmnopqrst' AS last")
                .await
                .unwrap_err();
            assert!(matches!(err, Error::Limit(message) if message == expected));
            assert_eq!(db.reuse_state(), ReuseState::ProtocolIdle);
            let (rows, _) = db.simple_collect("SELECT 'ok' AS again").await.unwrap();
            assert_eq!(rows.get(0).unwrap().get::<&str>(0).unwrap(), "ok");
            db.close().await.unwrap();
            peer.join();
        });
    }
}

#[test]
fn encoding_change_invalidates_connection_before_next_query() {
    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            assert_eq!(read_frontend_msg(sock)?.0, b'Q');
            let mut response = msg_command_complete("SET");
            response.extend_from_slice(&msg_param_status("client_encoding", "LATIN1"));
            response.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&response)
        });
        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let err = conn
            .simple_execute("SET client_encoding = 'LATIN1'")
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Unsupported(_)));
        assert_eq!(conn.reuse_state(), ReuseState::DiscardOnly);
        assert!(matches!(
            conn.simple_execute("SELECT 1").await,
            Err(Error::Broken)
        ));
        conn.close_local().await.unwrap();
        peer.join();
    });
}

#[test]
fn scram_sha256_saslprep_and_shared_executor_on_conn_and_tx() {
    run_local(async {
        let peer = MockPeer::start(|sock| {
            // 用 SASLprep 规范化密码 "p\u{00A0}w" -> "p w" 推导服务端验证值。
            complete_scram_sha256_startup(sock, &["SCRAM-SHA-256"], b"p w")?;

            // 在 Connection 上执行 shared_executor_query。
            serve_prepare_query_close(sock, b'I')?;

            // 可重复读只读事务开启（BEGIN ISOLATION LEVEL REPEATABLE READ, READ ONLY）。
            let (q_tag, q_sql) = read_frontend_msg(sock)?;
            assert_eq!(q_tag, b'Q');
            assert_eq!(
                std::str::from_utf8(&q_sql).unwrap(),
                "BEGIN ISOLATION LEVEL REPEATABLE READ, READ ONLY\0"
            );
            let mut b_reply = Vec::new();
            b_reply.extend_from_slice(&msg_command_complete("BEGIN"));
            b_reply.extend_from_slice(&msg_ready(b'T'));
            sock.write_all(&b_reply)?;

            // 在 Transaction 上复用同一个 shared_executor_query。
            serve_prepare_query_close(sock, b'T')?;

            // 事务保存点、回滚至保存点、释放保存点与连续提交。
            for (expected_sql, tag_str, ready_st) in [
                ("SAVEPOINT \"Select\"\0", "SAVEPOINT", b'T'),
                ("ROLLBACK TO SAVEPOINT \"Select\"\0", "ROLLBACK", b'T'),
                ("RELEASE SAVEPOINT \"Select\"\0", "RELEASE", b'T'),
                ("COMMIT AND CHAIN\0", "COMMIT", b'T'),
                ("COMMIT\0", "COMMIT", b'I'),
            ] {
                let (t, p) = read_frontend_msg(sock)?;
                assert_eq!(t, b'Q');
                assert_eq!(std::str::from_utf8(&p).unwrap(), expected_sql);
                let mut r = Vec::new();
                r.extend_from_slice(&msg_command_complete(tag_str));
                r.extend_from_slice(&msg_ready(ready_st));
                sock.write_all(&r)?;
            }

            let (term, _) = read_frontend_msg(sock)?;
            assert_eq!(term, b'X');
            Ok(())
        });

        let mut cfg = peer.config();
        // 包含非 ASCII 不间断空格 U+00A0，验证 SASLprep 映射为 ASCII 空格 0x20。
        cfg.auth = AuthenticationPolicy::scram_sha256("p\u{00A0}w");
        let mut conn = Connection::connect_tcp(cfg).await.unwrap();

        let v1 = shared_executor_query(&mut conn).await.unwrap();
        assert_eq!(v1, 77);

        let mut tx = conn
            .begin_with(
                TransactionOptions::default_server()
                    .with_isolation(IsolationLevel::RepeatableRead)
                    .with_access(TransactionAccess::ReadOnly),
            )
            .await
            .unwrap();
        let v2 = shared_executor_query(&mut tx).await.unwrap();
        assert_eq!(v2, 77);
        tx.set_send_policy(compio_postgres::SendPolicy::CoalesceBuffered)
            .unwrap();
        assert_eq!(
            tx.send_policy(),
            compio_postgres::SendPolicy::CoalesceBuffered
        );

        tx.savepoint("Select").await.unwrap();
        tx.rollback_to_savepoint("Select").await.unwrap();
        tx.release_savepoint("Select").await.unwrap();
        tx.commit_and_chain().await.unwrap();
        tx.commit().await.unwrap();

        assert_eq!(
            conn.send_policy(),
            compio_postgres::SendPolicy::CoalesceBuffered
        );
        assert_eq!(conn.transaction_status(), TransactionStatus::Idle);
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);
        conn.close().await.unwrap();
        peer.join();
    });
}

/// 验证逐行回调或解码器返回错误（如 `UnexpectedNull` / `WrongType`）时不毒化健康连接。
#[test]
fn decode_error_in_row_view_does_not_poison_connection() {
    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;

            // 预备测试语句。
            for expected in *b"PDS" {
                let (t, _) = read_frontend_msg(sock)?;
                assert_eq!(t, expected);
            }
            let mut prep = Vec::new();
            prep.extend_from_slice(&msg_parse_complete());
            prep.extend_from_slice(&msg_param_desc(&[]));
            prep.extend_from_slice(&msg_row_desc(&[("id", Oid::INT4, Format::Binary)]));
            prep.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&prep)?;

            // 第一次查询返回含 NULL 的行（解码为非空 i32 会触发 UnexpectedNull）。
            for expected in *b"BES" {
                let (t, _) = read_frontend_msg(sock)?;
                assert_eq!(t, expected);
            }
            let mut r1 = Vec::new();
            r1.extend_from_slice(&msg_bind_complete());
            r1.extend_from_slice(&msg_data_row(&[None]));
            r1.extend_from_slice(&msg_data_row(&[Some(&2_i32.to_be_bytes())]));
            r1.extend_from_slice(&msg_command_complete("SELECT 2"));
            r1.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&r1)?;

            // 第二次查询在同一连接上立即成功执行，证明连接未被毒化！
            for expected in *b"BES" {
                let (t, _) = read_frontend_msg(sock)?;
                assert_eq!(t, expected);
            }
            let mut r2 = Vec::new();
            r2.extend_from_slice(&msg_bind_complete());
            r2.extend_from_slice(&msg_data_row(&[Some(&99_i32.to_be_bytes())]));
            r2.extend_from_slice(&msg_command_complete("SELECT 1"));
            r2.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&r2)?;

            let (term, _) = read_frontend_msg(sock)?;
            assert_eq!(term, b'X');
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let stmt = conn.prepare("SELECT id FROM t").await.unwrap();

        let err = conn
            .query_for_each(&stmt, &[], |row| {
                let _id: i32 = row.get_by_name("id")?;
                Ok(())
            })
            .await
            .unwrap_err();
        assert!(
            matches!(err, Error::Codec(ref c) if matches!(**c, CodecError::UnexpectedNull)),
            "NULL 解码为非空类型必须返回 UnexpectedNull，实际为 {err:?}"
        );
        assert_eq!(
            conn.reuse_state(),
            ReuseState::ProtocolIdle,
            "OnError::DrainToReady 下解码错误后连接必须恢复为 ProtocolIdle"
        );

        let ok_val: i32 = conn.query_one(&stmt, &[]).await.unwrap();
        assert_eq!(ok_val, 99);
        conn.close().await.unwrap();
        peer.join();
    });
}

#[test]
fn portal_fetch_caps_rows_before_delivery() {
    run_local(async {
        let peer = MockPeer::start(|socket| {
            complete_pg19_startup(socket)?;
            for expected in *b"PDS" {
                assert_eq!(read_frontend_msg(socket)?.0, expected);
            }
            socket.write_all(&msg_parse_complete())?;
            socket.write_all(&msg_param_desc(&[]))?;
            socket.write_all(&msg_row_desc(&[("n", Oid::INT4, Format::Binary)]))?;
            socket.write_all(&msg_ready(b'I'))?;
            for expected in *b"BH" {
                assert_eq!(read_frontend_msg(socket)?.0, expected);
            }
            socket.write_all(&msg_bind_complete())?;
            for expected in *b"EH" {
                assert_eq!(read_frontend_msg(socket)?.0, expected);
            }
            let row = msg_data_row(&[Some(&1_i32.to_be_bytes())]);
            socket.write_all(&row)?;
            socket.write_all(&row)
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let stmt = conn.prepare("SELECT n FROM t").await.unwrap();
        let mut portal = conn.bind_portal(&stmt, &[]).await.unwrap();
        let mut delivered = 0;
        let result = portal
            .fetch_for_each(PortalFetchLimits::batch(1), |_| {
                delivered += 1;
                Ok(())
            })
            .await;
        assert!(matches!(result, Err(Error::Protocol(_))));
        assert_eq!(delivered, 1);
        drop(portal);
        assert_eq!(conn.reuse_state(), ReuseState::DiscardOnly);
        peer.join();
    });
}

#[test]
fn portal_exhausted_close_and_listener_unlisten_all_and_fatal_after_complete() {
    // 1. 批量 prepare_batch、Portal 穷尽后关闭与批量 close_statements。
    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;

            // 预备测试语句。
            for expected in *b"PDS" {
                let (t, _) = read_frontend_msg(sock)?;
                assert_eq!(t, expected);
            }
            let mut prep = Vec::new();
            prep.extend_from_slice(&msg_parse_complete());
            prep.extend_from_slice(&msg_param_desc(&[]));
            prep.extend_from_slice(&msg_row_desc(&[("n", Oid::INT4, Format::Binary)]));
            prep.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&prep)?;

            // 绑定命名游标（Bind + Flush）。
            assert_eq!(read_frontend_msg(sock)?.0, b'B');
            assert_eq!(read_frontend_msg(sock)?.0, b'H');
            sock.write_all(&msg_bind_complete())?;

            // 第 1 批 fetch -> PortalSuspended。
            assert_eq!(read_frontend_msg(sock)?.0, b'E');
            assert_eq!(read_frontend_msg(sock)?.0, b'H');
            let mut f1 = Vec::new();
            f1.extend_from_slice(&msg_data_row(&[Some(&10_i32.to_be_bytes())]));
            f1.extend_from_slice(&msg_portal_suspended());
            sock.write_all(&f1)?;

            // 第 2 批 fetch -> CommandComplete（游标进入 Exhausted）。
            assert_eq!(read_frontend_msg(sock)?.0, b'E');
            assert_eq!(read_frontend_msg(sock)?.0, b'H');
            let mut f2 = Vec::new();
            f2.extend_from_slice(&msg_data_row(&[Some(&20_i32.to_be_bytes())]));
            f2.extend_from_slice(&msg_command_complete("SELECT 1"));
            sock.write_all(&f2)?;

            // Close('P') + Sync（Exhausted 态关闭必须成功）。
            assert_eq!(read_frontend_msg(sock)?.0, b'C');
            assert_eq!(read_frontend_msg(sock)?.0, b'S');
            let mut closed = Vec::new();
            closed.extend_from_slice(&msg_close_complete());
            closed.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&closed)?;

            // 批量预备并关闭语句。
            assert_eq!(read_frontend_msg(sock)?.0, b'P');
            assert_eq!(read_frontend_msg(sock)?.0, b'D');
            assert_eq!(read_frontend_msg(sock)?.0, b'S');
            let mut pb = Vec::new();
            pb.extend_from_slice(&msg_parse_complete());
            pb.extend_from_slice(&msg_param_desc(&[]));
            pb.extend_from_slice(&msg_no_data());
            pb.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&pb)?;

            assert_eq!(read_frontend_msg(sock)?.0, b'C');
            assert_eq!(read_frontend_msg(sock)?.0, b'S');
            let mut cs = Vec::new();
            cs.extend_from_slice(&msg_close_complete());
            cs.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&cs)?;

            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let stmt = conn.prepare("SELECT n FROM t").await.unwrap();
        let mut portal = conn.bind_portal(&stmt, &[]).await.unwrap();

        let mut seen = Vec::new();
        let c1 = portal
            .fetch_for_each(PortalFetchLimits::batch(1), |row| {
                seen.push(row.get::<i32>(0)?);
                Ok(())
            })
            .await
            .unwrap();
        assert!(c1.suspended);

        let c2 = portal
            .fetch_for_each(PortalFetchLimits::batch(1), |row| {
                seen.push(row.get::<i32>(0)?);
                Ok(())
            })
            .await
            .unwrap();
        assert!(!c2.suspended);
        portal.close().await.unwrap();
        assert_eq!(seen, vec![10, 20]);
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

        let specs = [PrepareSpec {
            sql: "DO $$ BEGIN END $$",
            param_types: &[],
            result_formats: ResultFormats::BINARY,
        }];
        let batch_stmts = conn.prepare_batch(&specs).await.unwrap();
        conn.close_statements(&[&batch_stmts[0]]).await.unwrap();
        conn.close().await.unwrap();
        peer.join();
    });

    // 2. Listener::unlisten_all 必须发送原始 UNLISTEN *，且 CommandComplete 后紧跟 FATAL 必须返回 Error::Database。
    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;

            let (t1, p1) = read_frontend_msg(sock)?;
            assert_eq!(t1, b'Q');
            assert_eq!(std::str::from_utf8(&p1).unwrap(), "LISTEN \"events\"\0");
            let mut r1 = Vec::new();
            r1.extend_from_slice(&msg_command_complete("LISTEN"));
            r1.extend_from_slice(&msg_ready(b'I'));
            r1.extend_from_slice(&msg_notification(9001, "events", "hello"));
            sock.write_all(&r1)?;

            let (t2, p2) = read_frontend_msg(sock)?;
            assert_eq!(t2, b'Q');
            assert_eq!(
                std::str::from_utf8(&p2).unwrap(),
                "UNLISTEN *\0",
                "unlisten_all 必须发出原始 UNLISTEN * 而非带引号的 \"*\""
            );
            let mut r2 = Vec::new();
            r2.extend_from_slice(&msg_command_complete("UNLISTEN"));
            r2.extend_from_slice(&msg_error("FATAL", "57P01", "admin shutdown"));
            sock.write_all(&r2)?;
            Ok(())
        });

        let conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let mut listener = conn.into_listener().unwrap();
        listener.listen("events").await.unwrap();
        let note = listener.next_notification().await.unwrap();
        assert_eq!(note.channel, "events");
        assert_eq!(note.payload, "hello");

        let err = listener.unlisten_all().await.unwrap_err();
        assert!(
            matches!(err, Error::Database(ref d) if d.is_fatal() && d.code() == "57P01"),
            "CommandComplete 后紧跟 FATAL 必须返回 Error::Database，实际为 {err:?}"
        );
        assert_eq!(
            listener.into_connection().reuse_state(),
            ReuseState::DiscardOnly
        );
        peer.join();
    });
}

#[test]
fn buffered_notification_stays_queued_after_wrong_runtime_poll() {
    let peer = MockPeer::start(|socket| {
        complete_pg19_startup(socket)?;
        assert_eq!(read_frontend_msg(socket)?.0, b'Q');
        socket.write_all(
            &[
                msg_command_complete("LISTEN"),
                msg_notification(1, "events", "queued"),
                msg_ready(b'I'),
            ]
            .concat(),
        )?;
        assert_eq!(read_frontend_msg(socket)?.0, b'X');
        Ok(())
    });
    let owner = compio::runtime::Runtime::new().unwrap();
    let other = compio::runtime::Runtime::new().unwrap();
    let mut listener = block_on_local(&owner, async {
        let mut listener = Connection::connect_tcp(peer.config())
            .await
            .unwrap()
            .into_listener()
            .unwrap();
        listener.listen("events").await.unwrap();
        listener
    });
    assert!(matches!(
        block_on_local(&other, listener.next_notification()),
        Err(Error::WrongRuntime)
    ));
    let note = block_on_local(&owner, listener.next_notification()).unwrap();
    assert_eq!(
        (note.channel.as_str(), note.payload.as_str()),
        ("events", "queued")
    );
    block_on_local(&owner, listener.into_connection().close()).unwrap();
    peer.join();
}

#[test]
fn cancel_handle_tcp_and_wrong_runtime_isolation() {
    // 1. CancelHandle 通过独立 TCP 连接发送 PG 3.2 CancelRequest。
    run_local(async {
        let (received_tx, received_rx) = std::sync::mpsc::channel();
        let (close_tx, close_rx) = std::sync::mpsc::channel();
        let close_rx = std::sync::Mutex::new(close_rx);
        let peer = MockPeer::start_multi(2, move |idx, sock| {
            if idx == 0 {
                complete_pg19_startup(sock)?;
                let (term, _) = read_frontend_msg(sock)?;
                assert_eq!(term, b'X');
                Ok(())
            } else {
                let body = read_startup_packet(sock)?;
                let code = u32::from_be_bytes(body[0..4].try_into().unwrap());
                assert_eq!(code, 80_877_102, "必须发送 CancelRequest 魔数 80877102");
                let pid = i32::from_be_bytes(body[4..8].try_into().unwrap());
                assert_eq!(pid, 4242);
                assert_eq!(
                    &body[8..],
                    &[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]
                );
                received_tx.send(()).unwrap();
                close_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(support::IO_DEADLINE)
                    .unwrap();
                Ok(())
            }
        });

        let conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let cancel = conn.cancel_handle().unwrap();
        {
            let mut cancelling = std::pin::pin!(cancel.cancel_tcp(peer.endpoint));
            let deadline = std::time::Instant::now() + support::IO_DEADLINE;
            loop {
                std::future::poll_fn(|cx| {
                    assert!(cancelling.as_mut().poll(cx).is_pending());
                    std::task::Poll::Ready(())
                })
                .await;
                if received_rx.try_recv().is_ok() {
                    break;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "等待取消连接到达服务端超时"
                );
                compio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
            close_tx.send(()).unwrap();
            cancelling.await.unwrap();
        }
        conn.close().await.unwrap();
        peer.join();
    });

    // 2. 跨 Compio runtime 使用连接必须被拦截并返回 Error::WrongRuntime。
    let peer = MockPeer::start(|sock| {
        complete_pg19_startup(sock)?;
        drop(read_frontend_msg(sock));
        Ok(())
    });
    let rt1 = compio::runtime::Runtime::new().unwrap();
    let rt2 = compio::runtime::Runtime::new().unwrap();
    let mut conn = block_on_local(&rt1, async {
        Connection::connect_tcp(peer.config()).await.unwrap()
    });
    let err = block_on_local(&rt2, async {
        conn.simple_execute("SELECT 1").await.unwrap_err()
    });
    assert!(
        matches!(err, Error::WrongRuntime),
        "跨 runtime 访问必须返回 WrongRuntime，实际为 {err:?}"
    );
    // 原 runtime 仍可安全关闭，证明 WrongRuntime 未破坏归属检查语义。
    block_on_local(&rt1, async { conn.close_local().await }).unwrap();
    peer.join();
}

#[test]
fn abandoned_named_preparations_retire_the_connection() {
    for batch in [false, true] {
        run_local(async move {
            let (tx_read, rx_read) = std::sync::mpsc::sync_channel::<()>(1);
            let (tx_done, rx_done) = std::sync::mpsc::sync_channel::<()>(1);
            let peer = MockPeer::start(move |socket| {
                complete_pg19_startup(socket)?;
                for expected in *b"PDS" {
                    assert_eq!(read_frontend_msg(socket)?.0, expected);
                }
                tx_read.send(()).map_err(std::io::Error::other)?;
                rx_done
                    .recv_timeout(support::IO_DEADLINE)
                    .map_err(std::io::Error::other)?;
                Ok(())
            });
            let mut db = Connection::connect_tcp(peer.config()).await.unwrap();
            {
                let mut prepare = std::pin::pin!(async {
                    if batch {
                        db.prepare_batch(&[PrepareSpec {
                            sql: "SELECT 1",
                            param_types: &[],
                            result_formats: ResultFormats::BINARY,
                        }])
                        .await
                        .map(|_| ())
                    } else {
                        db.prepare("SELECT 1").await.map(|_| ())
                    }
                });
                let deadline = std::time::Instant::now() + support::IO_DEADLINE;
                loop {
                    let step = compio::time::timeout(
                        std::time::Duration::from_millis(2),
                        prepare.as_mut(),
                    )
                    .await;
                    assert!(step.is_err(), "对端未回包前 prepare 必须保持 Pending");
                    if rx_read.try_recv().is_ok() {
                        break;
                    }
                    assert!(
                        std::time::Instant::now() < deadline,
                        "等待模拟对端读完 Parse+Describe+Sync 超时"
                    );
                }
            }
            assert_eq!(db.reuse_state(), ReuseState::DiscardOnly);
            assert!(matches!(db.recover_to_ready().await, Err(Error::Broken)));
            tx_done.send(()).unwrap();
            db.close_local().await.unwrap();
            peer.join();
        });
    }
}

#[test]
fn per_call_column_limits_and_recovered_statement_invalidation() {
    use compio_postgres::{PipelineOptions, PipelineRequest, SyncMode};
    use std::num::NonZeroUsize;

    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            for tag in ["DISCARD ALL", "DEALLOCATE ALL"] {
                for desc in [
                    msg_row_desc(&[("v", Oid::INT4, Format::Binary)]),
                    msg_no_data(),
                ] {
                    for expected in *b"PDS" {
                        assert_eq!(read_frontend_msg(sock)?.0, expected);
                    }
                    sock.write_all(
                        &[
                            msg_parse_complete(),
                            msg_param_desc(&[]),
                            desc,
                            msg_ready(b'I'),
                        ]
                        .concat(),
                    )?;
                }
                for expected in *b"BES" {
                    assert_eq!(read_frontend_msg(sock)?.0, expected);
                }
                sock.write_all(
                    &[
                        msg_bind_complete(),
                        msg_command_complete(tag),
                        msg_ready(b'I'),
                    ]
                    .concat(),
                )?;
            }
            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });

        let mut db = Connection::connect_tcp(peer.config()).await.unwrap();
        let scheduling = ExecutionScheduling::Uninterrupted;
        let limits = QueryLimits {
            max_columns: 0,
            ..QueryLimits::short_queries()
        };
        let restricted = QueryOptions::new(limits, scheduling, OnError::RecoverExplicitly);
        for tag in ["DISCARD ALL", "DEALLOCATE ALL"] {
            let stmt = db.prepare("SELECT 1").await.unwrap();
            assert!(matches!(
                db.execute_with(&stmt, &[], restricted).await,
                Err(Error::Limit(_))
            ));
            assert!(matches!(
                db.query_stream_with(&stmt, &[], restricted),
                Err(Error::Limit(_))
            ));
            let request = PipelineRequest::new(&stmt, &[]);
            for mode in [SyncMode::PerStatement, SyncMode::Group] {
                let mut options = PipelineOptions::per_statement(NonZeroUsize::MIN, scheduling);
                options.sync = mode;
                options.member_limits = limits;
                assert!(matches!(
                    db.pipeline_collect(&[request], options, 1024 * 1024).await,
                    Err(Error::Limit(_))
                ));
            }
            assert_eq!(db.reuse_state(), ReuseState::ProtocolIdle);

            let reset = db.prepare(tag).await.unwrap();
            assert_eq!(db.prepared_statement_count(), 2);
            drop(db.query_stream_with(&reset, &[], restricted).unwrap());
            db.recover_to_ready().await.unwrap();
            assert_eq!(db.prepared_statement_count(), 0);
            assert_eq!(db.prepared_metadata_bytes(), 0);
            assert!(matches!(
                db.execute(&stmt, &[]).await,
                Err(Error::InvalidInput(_))
            ));
            assert_eq!(db.reuse_state(), ReuseState::ProtocolIdle);
        }
        db.close().await.unwrap();
        peer.join();
    });
}

#[test]
fn metadata_budget_tracks_named_and_current_unnamed_statements() {
    use compio_postgres::PreparedStatement;

    run_local(async {
        let peer = MockPeer::start(|socket| {
            complete_pg19_startup(socket)?;
            for types in [&[][..], &[], &[], &[Oid::INT4]] {
                for tag in *b"PDS" {
                    assert_eq!(read_frontend_msg(socket)?.0, tag);
                }
                socket.write_all(
                    &[
                        msg_parse_complete(),
                        msg_param_desc(types),
                        msg_no_data(),
                        msg_ready(b'I'),
                    ]
                    .concat(),
                )?;
            }
            assert_eq!(read_frontend_msg(socket)?.0, b'Q');
            socket.write_all(&[msg_command_complete("SET"), msg_ready(b'I')].concat())?;
            assert_eq!(read_frontend_msg(socket)?.0, b'X');
            Ok(())
        });
        let unit = size_of::<PreparedStatement>();
        let mut cfg = peer.config();
        cfg.options.statement_limits.max_metadata_bytes = 2 * unit;
        let mut db = Connection::connect_tcp(cfg).await.unwrap();
        let named = db.prepare("SET work_mem TO DEFAULT").await.unwrap();
        assert_eq!(named.metadata_bytes(), unit);
        let storage = PreparedStatementStorage::Unnamed;
        let sql = "SET jit TO DEFAULT";
        let old = db
            .prepare_with(sql, &[], storage, ResultFormats::BINARY)
            .await
            .unwrap();
        assert_eq!(db.prepared_metadata_bytes(), 2 * unit);
        assert!(matches!(db.prepare(sql).await, Err(Error::Limit(_))));
        let current = db
            .prepare_with(sql, &[], storage, ResultFormats::BINARY)
            .await
            .unwrap();
        assert_eq!(db.prepared_metadata_bytes(), 2 * unit);
        assert_eq!(db.prepared_statement_count(), 1);
        assert!(matches!(
            db.execute(&old, &[]).await,
            Err(Error::InvalidInput(_))
        ));
        // 发包前发现显式参数超限，当前无名句柄仍占有其预算。
        assert!(matches!(
            db.prepare_with(
                "DELETE FROM t WHERE id = $1",
                &[Oid::INT4],
                storage,
                ResultFormats::BINARY
            )
            .await,
            Err(Error::Limit(_))
        ));
        assert_eq!(db.prepared_metadata_bytes(), 2 * unit);
        // 服务端推断出超预算的参数时，新 Parse 已替换旧槽，命名语句继续有效。
        assert!(matches!(
            db.prepare_with(
                "DELETE FROM t WHERE id = $1",
                &[],
                storage,
                ResultFormats::BINARY
            )
            .await,
            Err(Error::Limit(_))
        ));
        assert_eq!(db.prepared_metadata_bytes(), unit);
        assert!(matches!(
            db.execute(&current, &[]).await,
            Err(Error::InvalidInput(_))
        ));
        db.simple_execute(sql).await.unwrap();
        assert_eq!(db.reuse_state(), ReuseState::ProtocolIdle);
        db.close().await.unwrap();
        peer.join();
    });
}

#[test]
fn per_column_formats_require_result_columns() {
    run_local(async {
        let peer = MockPeer::start(|socket| {
            complete_pg19_startup(socket)?;
            for _ in 0..2 {
                for tag in *b"PDS" {
                    assert_eq!(read_frontend_msg(socket)?.0, tag);
                }
                socket.write_all(
                    &[
                        msg_parse_complete(),
                        msg_param_desc(&[]),
                        msg_no_data(),
                        msg_ready(b'I'),
                    ]
                    .concat(),
                )?;
                for tag in *b"CS" {
                    assert_eq!(read_frontend_msg(socket)?.0, tag);
                }
                socket.write_all(&[msg_close_complete(), msg_ready(b'I')].concat())?;
            }
            assert_eq!(read_frontend_msg(socket)?.0, b'X');
            Ok(())
        });
        let mut db = Connection::connect_tcp(peer.config()).await.unwrap();
        let sql = "SET work_mem TO DEFAULT";
        let formats = ResultFormats::Columns(Box::from([Format::Binary]));
        assert!(matches!(
            db.prepare_with(sql, &[], PreparedStatementStorage::Named, formats.clone())
                .await,
            Err(Error::InvalidInput(_))
        ));
        let spec = PrepareSpec {
            sql,
            param_types: &[],
            result_formats: formats,
        };
        assert!(matches!(
            db.prepare_batch(&[spec]).await,
            Err(Error::InvalidInput(_))
        ));
        assert_eq!(db.prepared_metadata_bytes(), 0);
        assert_eq!(db.reuse_state(), ReuseState::ProtocolIdle);
        db.close().await.unwrap();
        peer.join();
    });
}

#[test]
fn batch_metadata_includes_each_column_format_and_cleans_up_on_overflow() {
    use compio_postgres::{Column, PreparedStatement};
    run_local(async {
        let peer = MockPeer::start(|socket| {
            complete_pg19_startup(socket)?;
            for _ in 0..2 {
                for tag in *b"PDS" {
                    assert_eq!(read_frontend_msg(socket)?.0, tag);
                }
                socket.write_all(
                    &[
                        msg_parse_complete(),
                        msg_param_desc(&[]),
                        msg_row_desc(&[("v", Oid::INT4, Format::Text)]),
                        msg_ready(b'I'),
                    ]
                    .concat(),
                )?;
            }
            for tag in *b"CCS" {
                assert_eq!(read_frontend_msg(socket)?.0, tag);
            }
            socket.write_all(
                &[msg_close_complete(), msg_close_complete(), msg_ready(b'I')].concat(),
            )?;
            assert_eq!(read_frontend_msg(socket)?.0, b'X');
            Ok(())
        });
        let mut cfg = peer.config();
        let cost = size_of::<PreparedStatement>() + size_of::<Column>() + 1 + size_of::<Format>();
        cfg.options.statement_limits.max_metadata_bytes = 2 * cost - 1;
        let mut db = Connection::connect_tcp(cfg).await.unwrap();
        let spec = PrepareSpec {
            sql: "SELECT 1 AS v",
            param_types: &[],
            result_formats: ResultFormats::Columns(vec![Format::Binary].into_boxed_slice()),
        };
        assert!(matches!(
            db.prepare_batch(&[spec.clone(), spec]).await,
            Err(Error::Limit(_))
        ));
        assert_eq!(db.prepared_metadata_bytes(), 0);
        assert_eq!(db.prepared_statement_count(), 0);
        assert_eq!(db.reuse_state(), ReuseState::ProtocolIdle);
        db.close().await.unwrap();
        peer.join();
    });
}

#[test]
fn unnamed_statement_handles_follow_the_server_slot() {
    use compio_postgres::{PipelineItemOutcome, PipelineOptions, PipelineRequest};
    use std::num::NonZeroUsize;

    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            let prep = [
                msg_parse_complete(),
                msg_param_desc(&[]),
                msg_no_data(),
                msg_ready(b'I'),
            ]
            .concat();
            for _ in 0..2 {
                for tag in *b"PDS" {
                    assert_eq!(read_frontend_msg(sock)?.0, tag);
                }
                sock.write_all(&prep)?;
            }
            for tag in *b"BES" {
                assert_eq!(read_frontend_msg(sock)?.0, tag);
            }
            sock.write_all(
                &[
                    msg_bind_complete(),
                    msg_command_complete("SET"),
                    msg_ready(b'I'),
                ]
                .concat(),
            )?;
            assert_eq!(read_frontend_msg(sock)?.0, b'Q');
            sock.write_all(&[msg_command_complete("SET"), msg_ready(b'I')].concat())?;
            for tag in *b"PDS" {
                assert_eq!(read_frontend_msg(sock)?.0, tag);
            }
            sock.write_all(&prep)?;
            let (tag, name) = read_frontend_msg(sock)?;
            assert_eq!((tag, name.as_slice()), (b'C', b"S\0".as_slice()));
            assert_eq!(read_frontend_msg(sock)?.0, b'S');
            sock.write_all(&[msg_close_complete(), msg_ready(b'I')].concat())?;
            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });
        let mut db = Connection::connect_tcp(peer.config()).await.unwrap();
        let storage = PreparedStatementStorage::Unnamed;
        let first = db
            .prepare_with(
                "SET work_mem TO DEFAULT",
                &[],
                storage,
                ResultFormats::BINARY,
            )
            .await
            .unwrap();
        let second = db
            .prepare_with("SET jit TO DEFAULT", &[], storage, ResultFormats::BINARY)
            .await
            .unwrap();
        assert!(matches!(
            db.execute(&first, &[]).await,
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            db.close_statement(&first).await,
            Err(Error::InvalidInput(_))
        ));
        let pipeline =
            PipelineOptions::per_statement(NonZeroUsize::MIN, ExecutionScheduling::Uninterrupted);
        assert!(matches!(
            db.pipeline_collect(&[PipelineRequest::new(&first, &[])], pipeline, 1024 * 1024)
                .await,
            Err(Error::InvalidInput(_))
        ));
        let result = db
            .pipeline_collect(&[PipelineRequest::new(&second, &[])], pipeline, 1024 * 1024)
            .await
            .unwrap();
        assert!(matches!(
            result.as_slice(),
            [PipelineItemOutcome::Success { .. }]
        ));
        db.simple_execute("SET search_path TO DEFAULT")
            .await
            .unwrap();
        assert!(matches!(
            db.execute(&second, &[]).await,
            Err(Error::InvalidInput(_))
        ));
        let current = db
            .prepare_with("SET jit TO DEFAULT", &[], storage, ResultFormats::BINARY)
            .await
            .unwrap();
        db.close_statement(&current).await.unwrap();
        assert!(matches!(
            db.execute(&current, &[]).await,
            Err(Error::InvalidInput(_))
        ));
        db.close().await.unwrap();
        peer.join();
    });
}

#[test]
fn row_stream_and_unnamed_prepared_statement() {
    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;

            // 预备未命名语句（Parse + Describe + Sync）。
            for expected in *b"PDS" {
                let (t, _) = read_frontend_msg(sock)?;
                assert_eq!(t, expected);
            }
            let mut prep = Vec::new();
            prep.extend_from_slice(&msg_parse_complete());
            prep.extend_from_slice(&msg_param_desc(&[]));
            prep.extend_from_slice(&msg_row_desc(&[("x", Oid::INT4, Format::Binary)]));
            prep.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&prep)?;

            // RowStream 执行。
            for expected in *b"BES" {
                let (t, _) = read_frontend_msg(sock)?;
                assert_eq!(t, expected);
            }
            let mut r = Vec::new();
            r.extend_from_slice(&msg_bind_complete());
            r.extend_from_slice(&msg_data_row(&[Some(&1_i32.to_be_bytes())]));
            r.extend_from_slice(&msg_data_row(&[Some(&2_i32.to_be_bytes())]));
            r.extend_from_slice(&msg_command_complete("SELECT 2"));
            r.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&r)?;

            for reply in [
                r,
                [
                    msg_bind_complete(),
                    msg_error("ERROR", "22012", "division by zero"),
                    msg_ready(b'I'),
                ]
                .concat(),
            ] {
                for expected in *b"BES" {
                    assert_eq!(read_frontend_msg(sock)?.0, expected);
                }
                sock.write_all(&reply)?;
            }
            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });

        let cfg = compio_postgres::TcpConfig::new(
            peer.endpoint,
            "u",
            "d",
            AuthenticationPolicy::AllowAuthenticationOk,
            test_tcp_options(),
            test_connection_options(WireLimits::standard()),
        );
        let mut conn = Connection::connect_tcp(cfg).await.unwrap();
        let stmt = conn
            .prepare_with(
                "SELECT x",
                &[],
                PreparedStatementStorage::Unnamed,
                ResultFormats::BINARY,
            )
            .await
            .unwrap();
        let mut stream = conn
            .query_stream_with(
                &stmt,
                &[],
                QueryOptions::new(
                    QueryLimits::short_queries(),
                    ExecutionScheduling::Uninterrupted,
                    OnError::DrainToReady,
                ),
            )
            .unwrap();
        let mut out = Vec::new();
        while let Some(row) = stream.next_row().await.unwrap() {
            let mut cur = row.cursor();
            out.push(cur.decode_next::<i32>().unwrap());
        }
        let done = stream.finish().await.unwrap();
        assert_eq!(out, vec![1, 2]);
        assert_eq!(done.rows_returned, 2);
        assert_eq!(done.rows_affected, Some(2));
        let options = QueryOptions::new(
            QueryLimits::short_queries(),
            ExecutionScheduling::Uninterrupted,
            OnError::DrainToReady,
        );
        let mut partial = conn.query_stream_with(&stmt, &[], options).unwrap();
        assert!(partial.next_row().await.unwrap().is_some());
        let done = partial.finish().await.unwrap();
        assert_eq!(done.rows_returned, 1);
        assert_eq!(done.rows_affected, Some(2));
        assert_eq!(done.tag.unwrap().as_str(), "SELECT 2");
        let err = conn
            .query_stream_with(&stmt, &[], options)
            .unwrap()
            .finish()
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Database(ref d) if d.code() == "22012"));
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);
        conn.close().await.unwrap();
        peer.join();
    });
}

/// 验证标量查询发包前置单列校验（零网络往返拦截）。
#[test]
fn query_scalar_pre_send_column_check() {
    // 两列语句调用 query_one 必须在发包前拒绝，绝不向服务端发送 Bind/Execute/Sync。
    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            for expected in *b"PDS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            let mut prep = Vec::new();
            prep.extend_from_slice(&msg_parse_complete());
            prep.extend_from_slice(&msg_param_desc(&[]));
            prep.extend_from_slice(&msg_row_desc(&[
                ("a", Oid::INT4, Format::Binary),
                ("b", Oid::INT4, Format::Binary),
            ]));
            prep.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&prep)?;

            // 客户端拦截后直接关闭连接，服务端不应收到任何 Bind/Execute。
            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let stmt = conn.prepare("SELECT 1, 2").await.unwrap();
        let err = conn.query_one::<i32>(&stmt, &[]).await.unwrap_err();
        assert!(
            matches!(err, Error::InvalidInput(_)),
            "非单列语句调用 query_one 必须在发包前返回 InvalidInput，实际为 {err:?}"
        );
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);
        conn.close().await.unwrap();
        peer.join();
    });
}

#[test]
fn unfinished_portal_operations_keep_the_connection_exclusive() {
    for pending_bind in [true, false] {
        run_local(async move {
            let (tx_read, rx_read) = std::sync::mpsc::sync_channel::<()>(1);
            let (finished, release) = std::sync::mpsc::sync_channel::<()>(1);
            let peer = MockPeer::start(move |sock| {
                complete_pg19_startup(sock)?;
                for tag in *b"PDS" {
                    assert_eq!(read_frontend_msg(sock)?.0, tag);
                }
                sock.write_all(
                    &[
                        msg_parse_complete(),
                        msg_param_desc(&[]),
                        msg_row_desc(&[("v", Oid::INT4, Format::Binary)]),
                        msg_ready(b'I'),
                    ]
                    .concat(),
                )?;
                for tag in *b"BH" {
                    assert_eq!(read_frontend_msg(sock)?.0, tag);
                }
                if !pending_bind {
                    sock.write_all(&msg_bind_complete())?;
                    for tag in *b"EH" {
                        assert_eq!(read_frontend_msg(sock)?.0, tag);
                    }
                }
                tx_read.send(()).map_err(std::io::Error::other)?;
                release
                    .recv_timeout(support::IO_DEADLINE)
                    .map_err(std::io::Error::other)
            });
            let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
            let stmt = conn.prepare("SELECT 1").await.unwrap();
            if pending_bind {
                let mut bind = Box::pin(conn.bind_portal(&stmt, &[]));
                let deadline = std::time::Instant::now() + support::IO_DEADLINE;
                loop {
                    let step =
                        compio::time::timeout(std::time::Duration::from_millis(2), bind.as_mut())
                            .await;
                    assert!(step.is_err(), "对端未回包前 bind_portal 必须保持 Pending");
                    if rx_read.try_recv().is_ok() {
                        break;
                    }
                    assert!(
                        std::time::Instant::now() < deadline,
                        "等待模拟对端读完 Bind+Flush 超时"
                    );
                }
                let _future = std::mem::ManuallyDrop::new(bind);
            } else {
                let mut portal = conn.bind_portal(&stmt, &[]).await.unwrap();
                let limits = PortalFetchLimits::batch(1);
                let mut fetch = Box::pin(portal.fetch_for_each(limits, |_| Ok(())));
                let deadline = std::time::Instant::now() + support::IO_DEADLINE;
                loop {
                    let step =
                        compio::time::timeout(std::time::Duration::from_millis(2), fetch.as_mut())
                            .await;
                    assert!(
                        step.is_err(),
                        "对端未回包前 fetch_for_each 必须保持 Pending"
                    );
                    if rx_read.try_recv().is_ok() {
                        break;
                    }
                    assert!(
                        std::time::Instant::now() < deadline,
                        "等待模拟对端读完 Execute+Flush 超时"
                    );
                }
                let _future = std::mem::ManuallyDrop::new(fetch);
                assert!(matches!(
                    portal.fetch_for_each(limits, |_| Ok(())).await,
                    Err(Error::Busy)
                ));
                assert!(matches!(portal.close().await, Err(Error::Busy)));
            }
            assert_eq!(conn.reuse_state(), ReuseState::DiscardOnly);
            assert!(matches!(conn.recover_to_ready().await, Err(Error::Broken)));
            finished.send(()).unwrap();
            conn.close_local().await.unwrap();
            peer.join();
        });
    }
}

/// 验证 `Portal` 未关闭析构（含 Open 与 Exhausted 态）、异步中途取消与访客回调出错清理契约。
#[test]
fn portal_drop_cancel_and_visitor_error_cleanup_contracts() {
    // 1. Open 态与 Exhausted 态未显式 close().await 即 drop 均必须标记 DiscardOnly。
    for (exhaust_first, forgotten) in [(false, false), (true, false), (false, true), (true, true)] {
        run_local(async move {
            let peer = MockPeer::start(move |sock| {
                complete_pg19_startup(sock)?;
                for expected in *b"PDS" {
                    assert_eq!(read_frontend_msg(sock)?.0, expected);
                }
                let mut prep = Vec::new();
                prep.extend_from_slice(&msg_parse_complete());
                prep.extend_from_slice(&msg_param_desc(&[]));
                prep.extend_from_slice(&msg_row_desc(&[("n", Oid::INT4, Format::Binary)]));
                prep.extend_from_slice(&msg_ready(b'I'));
                sock.write_all(&prep)?;

                assert_eq!(read_frontend_msg(sock)?.0, b'B');
                assert_eq!(read_frontend_msg(sock)?.0, b'H');
                sock.write_all(&msg_bind_complete())?;

                if exhaust_first {
                    assert_eq!(read_frontend_msg(sock)?.0, b'E');
                    assert_eq!(read_frontend_msg(sock)?.0, b'H');
                    let mut f = Vec::new();
                    f.extend_from_slice(&msg_data_row(&[Some(&1_i32.to_be_bytes())]));
                    f.extend_from_slice(&msg_command_complete("SELECT 1"));
                    sock.write_all(&f)?;
                }
                Ok(())
            });

            let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
            let stmt = conn.prepare("SELECT n FROM t").await.unwrap();
            {
                let mut portal = conn.bind_portal(&stmt, &[]).await.unwrap();
                if exhaust_first {
                    let done = portal
                        .fetch_for_each(PortalFetchLimits::batch(4), |_| Ok(()))
                        .await
                        .unwrap();
                    assert!(!done.suspended);
                }
                if forgotten {
                    // 子句柄的析构不是 Rust 安全代码的必经路径。
                    let _handle = std::mem::ManuallyDrop::new(portal);
                }
            }
            assert_eq!(
                conn.reuse_state(),
                ReuseState::DiscardOnly,
                "未显式 close().await 即丢弃 Portal（exhausted={exhaust_first}）必须标记 DiscardOnly"
            );
            if forgotten {
                assert!(matches!(conn.recover_to_ready().await, Err(Error::Broken)));
                assert!(matches!(
                    conn.query_one::<i32>(&stmt, &[]).await,
                    Err(Error::Busy)
                ));
            }
            conn.close_local().await.unwrap();
            peer.join();
        });
    }

    // 2. fetch_for_each 在途被取消必须标记 DiscardOnly（且在丢弃 Portal 前即生效）。
    run_local(async {
        let (tx_read, rx_read) = std::sync::mpsc::sync_channel::<()>(1);
        let (tx_done, rx_done) = std::sync::mpsc::sync_channel::<()>(1);
        let peer = MockPeer::start(move |sock| {
            complete_pg19_startup(sock)?;
            for expected in *b"PDS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            let mut prep = Vec::new();
            prep.extend_from_slice(&msg_parse_complete());
            prep.extend_from_slice(&msg_param_desc(&[]));
            prep.extend_from_slice(&msg_row_desc(&[("n", Oid::INT4, Format::Binary)]));
            prep.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&prep)?;

            assert_eq!(read_frontend_msg(sock)?.0, b'B');
            assert_eq!(read_frontend_msg(sock)?.0, b'H');
            sock.write_all(&msg_bind_complete())?;
            assert_eq!(read_frontend_msg(sock)?.0, b'E');
            assert_eq!(read_frontend_msg(sock)?.0, b'H');
            tx_read.send(()).map_err(std::io::Error::other)?;

            // 等客户端在接收挂起态取消 fetch Future 后再退出，避免 Windows IOCP 重叠发送竞争。
            rx_done
                .recv_timeout(support::IO_DEADLINE)
                .map_err(std::io::Error::other)?;
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let stmt = conn.prepare("SELECT n FROM t").await.unwrap();
        {
            let mut portal = conn.bind_portal(&stmt, &[]).await.unwrap();
            {
                let mut fut =
                    std::pin::pin!(portal.fetch_for_each(PortalFetchLimits::batch(2), |_| Ok(())));
                let deadline = std::time::Instant::now() + support::IO_DEADLINE;
                loop {
                    let step =
                        compio::time::timeout(std::time::Duration::from_millis(2), fut.as_mut())
                            .await;
                    assert!(
                        step.is_err(),
                        "对端未回包前 fetch_for_each 必须保持 Pending"
                    );
                    if rx_read.try_recv().is_ok() {
                        break;
                    }
                    assert!(
                        std::time::Instant::now() < deadline,
                        "等待模拟对端读完 Execute+Flush 超时"
                    );
                }
            }
            // 在丢弃 Portal 之前，后续操作必须已因 fetch_for_each 的取消守卫返回 Error::Broken。
            assert!(matches!(
                portal
                    .fetch_for_each(PortalFetchLimits::batch(1), |_| Ok(()))
                    .await,
                Err(Error::Broken)
            ));
            assert!(matches!(portal.close().await, Err(Error::Broken)));
        }
        tx_done.send(()).unwrap();
        assert_eq!(conn.reuse_state(), ReuseState::DiscardOnly);
        conn.close_local().await.unwrap();
        peer.join();
    });

    // 3. fetch_for_each 访客报错时必须发送 Close('P')+Sync 清理服务端游标并保持连接可复用。
    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            for expected in *b"PDS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            let mut prep = Vec::new();
            prep.extend_from_slice(&msg_parse_complete());
            prep.extend_from_slice(&msg_param_desc(&[]));
            prep.extend_from_slice(&msg_row_desc(&[("n", Oid::INT4, Format::Binary)]));
            prep.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&prep)?;

            assert_eq!(read_frontend_msg(sock)?.0, b'B');
            assert_eq!(read_frontend_msg(sock)?.0, b'H');
            sock.write_all(&msg_bind_complete())?;

            assert_eq!(read_frontend_msg(sock)?.0, b'E');
            assert_eq!(read_frontend_msg(sock)?.0, b'H');
            let mut f = Vec::new();
            f.extend_from_slice(&msg_data_row(&[Some(&7_i32.to_be_bytes())]));
            f.extend_from_slice(&msg_portal_suspended());
            sock.write_all(&f)?;

            // 访客出错后客户端必须发出 Close('P') + Sync 清理服务端游标。
            let (c_tag, c_payload) = read_frontend_msg(sock)?;
            assert_eq!(c_tag, b'C');
            assert_eq!(c_payload.first().copied(), Some(b'P'));
            assert_eq!(read_frontend_msg(sock)?.0, b'S');
            let mut cl = Vec::new();
            cl.extend_from_slice(&msg_close_complete());
            cl.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&cl)?;

            // 后续普通查询在同一连接上成功执行。
            for expected in *b"BES" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            let mut after = Vec::new();
            after.extend_from_slice(&msg_bind_complete());
            after.extend_from_slice(&msg_data_row(&[Some(&88_i32.to_be_bytes())]));
            after.extend_from_slice(&msg_command_complete("SELECT 1"));
            after.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&after)?;

            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let stmt = conn.prepare("SELECT n FROM t").await.unwrap();
        {
            let mut portal = conn.bind_portal(&stmt, &[]).await.unwrap();
            let err = portal
                .fetch_for_each(PortalFetchLimits::batch(2), |_| {
                    Err(Error::InvalidInput("visitor-stop"))
                })
                .await
                .unwrap_err();
            assert!(matches!(err, Error::InvalidInput("visitor-stop")));
        }
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);
        assert_eq!(conn.query_one::<i32>(&stmt, &[]).await.unwrap(), 88);
        conn.close().await.unwrap();
        peer.join();
    });
}

#[expect(
    clippy::panic_in_result_fn,
    reason = "模拟对端脚本在 Result 返回中直接用断言检验前端消息序"
)]
fn serve_prepare_query_close(
    sock: &mut std::net::TcpStream,
    ready_state: u8,
) -> std::io::Result<()> {
    for expected in *b"PDS" {
        assert_eq!(read_frontend_msg(sock)?.0, expected);
    }
    let mut prep = Vec::new();
    prep.extend_from_slice(&msg_parse_complete());
    prep.extend_from_slice(&msg_param_desc(&[Oid::INT4]));
    prep.extend_from_slice(&msg_row_desc(&[("v", Oid::INT4, Format::Binary)]));
    prep.extend_from_slice(&msg_ready(ready_state));
    sock.write_all(&prep)?;

    for expected in *b"BES" {
        assert_eq!(read_frontend_msg(sock)?.0, expected);
    }
    let mut q = Vec::new();
    q.extend_from_slice(&msg_bind_complete());
    q.extend_from_slice(&msg_data_row(&[Some(&77_i32.to_be_bytes())]));
    q.extend_from_slice(&msg_command_complete("SELECT 1"));
    q.extend_from_slice(&msg_ready(ready_state));
    sock.write_all(&q)?;

    for expected in *b"CS" {
        assert_eq!(read_frontend_msg(sock)?.0, expected);
    }
    let mut cl = Vec::new();
    cl.extend_from_slice(&msg_close_complete());
    cl.extend_from_slice(&msg_ready(ready_state));
    sock.write_all(&cl)?;
    Ok(())
}

#[test]
fn halted_row_stream_reports_server_completion_and_errors_at_finish() {
    for policy in [OnError::RecoverExplicitly, OnError::DrainToReady] {
        run_local(async move {
            let peer = MockPeer::start(|socket| {
                complete_pg19_startup(socket)?;
                for tag in *b"PDS" {
                    assert_eq!(read_frontend_msg(socket)?.0, tag);
                }
                socket.write_all(
                    &[
                        msg_parse_complete(),
                        msg_param_desc(&[]),
                        msg_row_desc(&[("n", Oid::INT4, Format::Binary)]),
                        msg_ready(b'I'),
                    ]
                    .concat(),
                )?;
                for final_reply in [
                    [msg_command_complete("SELECT 2"), msg_ready(b'I')].concat(),
                    [
                        msg_error("ERROR", "22012", "division by zero"),
                        msg_ready(b'I'),
                    ]
                    .concat(),
                    msg_error("FATAL", "57P01", "shutdown"),
                ] {
                    for tag in *b"BES" {
                        assert_eq!(read_frontend_msg(socket)?.0, tag);
                    }
                    socket.write_all(
                        &[
                            msg_bind_complete(),
                            msg_data_row(&[Some(&1_i32.to_be_bytes())]),
                            msg_data_row(&[Some(&2_i32.to_be_bytes())]),
                            final_reply,
                        ]
                        .concat(),
                    )?;
                }
                Ok(())
            });
            let mut db = Connection::connect_tcp(peer.config()).await.unwrap();
            let stmt = db.prepare("SELECT n FROM items").await.unwrap();
            let options = QueryOptions::new(
                QueryLimits {
                    max_rows: 1,
                    ..QueryLimits::short_queries()
                },
                ExecutionScheduling::Uninterrupted,
                policy,
            );
            for expected_error in [None, Some("22012"), Some("57P01")] {
                let mut rows = db.query_stream_with(&stmt, &[], options).unwrap();
                assert_eq!(
                    rows.next_row()
                        .await
                        .unwrap()
                        .unwrap()
                        .get::<i32>(0)
                        .unwrap(),
                    1
                );
                let err = rows.next_row().await.unwrap_err();
                if expected_error == Some("57P01") && policy == OnError::DrainToReady {
                    assert!(matches!(err, Error::Cleanup { primary, cleanup }
                        if matches!(*primary, Error::Limit(_)) && cleanup.as_database().is_some_and(|db| db.code() == "57P01")));
                    assert!(matches!(rows.finish().await, Err(Error::Broken)));
                } else {
                    assert!(matches!(err, Error::Limit(_)));
                    match expected_error {
                        None => {
                            let result = rows.finish().await.unwrap();
                            assert_eq!(
                                (
                                    result.tag.as_deref(),
                                    result.rows_affected,
                                    result.rows_returned
                                ),
                                (Some("SELECT 2"), Some(2), 1)
                            );
                        }
                        Some(code) => {
                            assert!(
                                matches!(rows.finish().await, Err(Error::Database(error)) if error.code() == code)
                            );
                        }
                    }
                }
                let expected_state = if expected_error == Some("57P01") {
                    ReuseState::DiscardOnly
                } else {
                    ReuseState::ProtocolIdle
                };
                assert_eq!(db.reuse_state(), expected_state);
            }
            db.close_local().await.unwrap();
            peer.join();
        });
    }
}

/// `RowStream::next_row` 在 `OnError::RecoverExplicitly` 触发 `max_rows` 越界时：
/// 1. 返回 `Error::Limit` 且不把被拒超限行计入 `QueryCompletion::rows_returned`；
/// 2. 再次调用 `next_row()` 返回 `Error::Busy`（绝不伪造流结束 `Ok(None)`）；
/// 3. 调用 `finish()` 正常排空返回 `ProtocolIdle`；若直接丢弃流则保留 `ReuseState::Recoverable` 供显式恢复。
#[test]
fn row_stream_limit_under_recover_explicitly_preserves_state_and_drains() {
    // 1. 触发 Limit 后显式 finish() 排空恢复至 ProtocolIdle。
    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            for expected in *b"PDS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            let mut prep = Vec::new();
            prep.extend_from_slice(&msg_parse_complete());
            prep.extend_from_slice(&msg_param_desc(&[]));
            prep.extend_from_slice(&msg_row_desc(&[("v", Oid::INT4, Format::Binary)]));
            prep.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&prep)?;

            for expected in *b"BES" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            let mut reply = Vec::new();
            reply.extend_from_slice(&msg_bind_complete());
            reply.extend_from_slice(&msg_data_row(&[Some(&10_i32.to_be_bytes())]));
            reply.extend_from_slice(&msg_data_row(&[Some(&20_i32.to_be_bytes())]));
            reply.extend_from_slice(&msg_data_row(&[Some(&30_i32.to_be_bytes())]));
            reply.extend_from_slice(&msg_command_complete("SELECT 3"));
            reply.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&reply)?;

            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let stmt = conn.prepare("SELECT v FROM t").await.unwrap();
        let mut limits = QueryLimits::short_queries();
        limits.max_rows = 1;
        let opts = QueryOptions {
            limits,
            scheduling: ExecutionScheduling::Uninterrupted,
            on_error: OnError::RecoverExplicitly,
        };
        let mut stream = conn.query_stream_with(&stmt, &[], opts).unwrap();
        let first = stream.next_row().await.unwrap().unwrap();
        assert_eq!(first.get::<i32>(0).unwrap(), 10);

        assert!(matches!(stream.next_row().await, Err(Error::Limit(_))));
        assert!(
            matches!(stream.next_row().await, Err(Error::Busy)),
            "可恢复挂起状态下再调 next_row 不得误返 Ok(None)"
        );

        let comp = stream.finish().await.unwrap();
        assert_eq!(comp.rows_returned, 1, "超限被拒行绝不可计入 rows_returned");
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);
        conn.close().await.unwrap();
        peer.join();
    });

    // 2. 触发 Limit 后直接 drop RowStream，连接必须保持 ReuseState::Recoverable 并可 recover_to_ready。
    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            for expected in *b"PDS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            let mut prep = Vec::new();
            prep.extend_from_slice(&msg_parse_complete());
            prep.extend_from_slice(&msg_param_desc(&[]));
            prep.extend_from_slice(&msg_row_desc(&[("v", Oid::INT4, Format::Binary)]));
            prep.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&prep)?;

            for expected in *b"BES" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            let mut reply = Vec::new();
            reply.extend_from_slice(&msg_bind_complete());
            reply.extend_from_slice(&msg_data_row(&[Some(&10_i32.to_be_bytes())]));
            reply.extend_from_slice(&msg_data_row(&[Some(&20_i32.to_be_bytes())]));
            reply.extend_from_slice(&msg_command_complete("SELECT 2"));
            reply.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&reply)?;

            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let stmt = conn.prepare("SELECT v FROM t").await.unwrap();
        let mut limits = QueryLimits::short_queries();
        limits.max_rows = 1;
        let opts = QueryOptions {
            limits,
            scheduling: ExecutionScheduling::Uninterrupted,
            on_error: OnError::RecoverExplicitly,
        };
        {
            let mut stream = conn.query_stream_with(&stmt, &[], opts).unwrap();
            assert_eq!(
                stream
                    .next_row()
                    .await
                    .unwrap()
                    .unwrap()
                    .get::<i32>(0)
                    .unwrap(),
                10
            );
            assert!(matches!(stream.next_row().await, Err(Error::Limit(_))));
        }
        assert_eq!(conn.reuse_state(), ReuseState::Recoverable);
        conn.recover_to_ready().await.unwrap();
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);
        conn.close().await.unwrap();
        peer.join();
    });
}

/// `prepare_batch` 中第 2 条语句报错时，绝不得将第 1 条已解析语句泄漏到连接预备语句表，
/// 并自动发送 `Close('S')` 清理服务端槽位；同时验证 `DatabaseError::field`/`fields` 与 `OwnedRows::nth`/`RowView::iter_raw`。
#[test]
fn prepare_batch_failure_does_not_leak_earlier_statements_into_registry() {
    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            // 批量预备 2 条：P D S P D S。
            for _ in 0..2 {
                for expected in *b"PDS" {
                    assert_eq!(read_frontend_msg(sock)?.0, expected);
                }
            }
            let mut batch_reply = Vec::new();
            // 第 1 条成功。
            batch_reply.extend_from_slice(&msg_parse_complete());
            batch_reply.extend_from_slice(&msg_param_desc(&[]));
            batch_reply.extend_from_slice(&msg_row_desc(&[("a", Oid::INT4, Format::Binary)]));
            batch_reply.extend_from_slice(&msg_ready(b'I'));
            // 第 2 条报带 D 详情字段的 SQL 语法错误。
            let mut err_payload = Vec::new();
            for (tag, val) in [
                (b'S', "ERROR"),
                (b'V', "ERROR"),
                (b'C', "42601"),
                (b'M', "syntax error"),
                (b'D', "near INVALID"),
            ] {
                err_payload.push(tag);
                err_payload.extend_from_slice(val.as_bytes());
                err_payload.push(0);
            }
            err_payload.push(0);
            batch_reply.extend_from_slice(&support::backend_frame(b'E', &err_payload));
            batch_reply.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&batch_reply)?;

            // 客户端必须发 Close('S') + Sync 清理第 1 条已成功 Parse 的服务端命名语句。
            let (c_tag, c_payload) = read_frontend_msg(sock)?;
            assert_eq!(c_tag, b'C');
            assert_eq!(c_payload.first().copied(), Some(b'S'));
            assert_eq!(read_frontend_msg(sock)?.0, b'S');
            let mut cl = Vec::new();
            cl.extend_from_slice(&msg_close_complete());
            cl.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&cl)?;

            // 后续重新预备 2 条新语句必须全部通过（证明 max_statements=2 注册表零泄漏）。
            for _ in 0..2 {
                for expected in *b"PDS" {
                    assert_eq!(read_frontend_msg(sock)?.0, expected);
                }
                let mut ok_prep = Vec::new();
                ok_prep.extend_from_slice(&msg_parse_complete());
                ok_prep.extend_from_slice(&msg_param_desc(&[]));
                ok_prep.extend_from_slice(&msg_row_desc(&[
                    ("a", Oid::INT4, Format::Binary),
                    ("b", Oid::TEXT, Format::Text),
                ]));
                ok_prep.extend_from_slice(&msg_ready(b'I'));
                sock.write_all(&ok_prep)?;
            }

            // 执行 query_collect 返回 4 行，验证 OwnedRows::nth 与 RowView::raw / iter_raw。
            for expected in *b"BES" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            let mut rows_reply = Vec::new();
            rows_reply.extend_from_slice(&msg_bind_complete());
            for i in 0_i32..4 {
                let s = format!("row-{i}");
                let second = if i == 2 { None } else { Some(s.as_bytes()) };
                rows_reply.extend_from_slice(&msg_data_row(&[Some(&i.to_be_bytes()), second]));
            }
            rows_reply.extend_from_slice(&msg_command_complete("SELECT 4"));
            rows_reply.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&rows_reply)?;

            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });

        let mut conn_opts = test_connection_options(WireLimits::standard());
        conn_opts.statement_limits.max_statements = 2;
        let cfg = compio_postgres::TcpConfig::new(
            peer.endpoint,
            "test_user",
            "test_db",
            AuthenticationPolicy::AllowAuthenticationOk,
            test_tcp_options(),
            conn_opts,
        );
        let mut conn = Connection::connect_tcp(cfg).await.unwrap();
        let specs = [
            PrepareSpec {
                sql: "SELECT 1",
                param_types: &[],
                result_formats: ResultFormats::BINARY,
            },
            PrepareSpec {
                sql: "SELECT INVALID",
                param_types: &[],
                result_formats: ResultFormats::BINARY,
            },
        ];
        let err = conn.prepare_batch(&specs).await.unwrap_err();
        let Error::Database(dbe) = err else {
            panic!("预期 DatabaseError，实际 {err:?}");
        };
        assert_eq!(dbe.field(b'S'), Some("ERROR"));
        assert_eq!(dbe.field(b'V'), Some("ERROR"));
        assert_eq!(dbe.field(b'C'), Some("42601"));
        assert_eq!(dbe.field(b'M'), Some("syntax error"));
        assert_eq!(dbe.field(b'D'), Some("near INVALID"));
        assert_eq!(dbe.field(b'H'), None);
        assert_eq!(dbe.fields().count(), 5);
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

        // 若失败批次中的第 1 条泄漏占用槽位，此处在 max_statements=2 下连续预备 2 条必会触发 Limit。
        let fresh1 = conn.prepare("SELECT 2").await.unwrap();
        let fresh2 = conn.prepare("SELECT 3").await.unwrap();
        assert_eq!(fresh1.layout().len(), 2);
        assert_eq!(fresh2.layout().len(), 2);

        let (batch, comp) = conn.query_collect(&fresh1, &[]).await.unwrap();
        assert_eq!(comp.rows_returned, 4);
        let mut rows = batch.rows();
        let r2 = rows.nth(2).unwrap();
        assert_eq!(r2.get::<i32>(0).unwrap(), 2);
        assert_eq!(r2.raw(1).unwrap().bytes, None);
        let raws: Vec<Option<&[u8]>> = r2.iter_raw().map(|rv| rv.bytes).collect();
        assert_eq!(raws, vec![Some(&2_i32.to_be_bytes()[..]), None]);
        let r3 = rows.next().unwrap();
        assert_eq!(r3.get::<&str>(1).unwrap(), "row-3");
        assert!(rows.next().is_none());

        conn.close().await.unwrap();
        peer.join();
    });
}

/// 查询限额、事务收尾与认证状态的边界条件。
/// 1. 截断/畸形 `RowDescription` 即使列数越界也必须优先报 `Error::Protocol` 并毒化连接，断连态下 `trim_buffers()`/`set_send_policy()` 报 `Broken`；
/// 2. `query_one_with`/`query_opt_with`/`execute_with` 严格执行 `max_rows` 与 `max_row_bytes`，且 `Recoverable` 下 `trim_buffers()`/`set_send_policy()` 报 `Busy`；
/// 3. 事务失败态下 `commit()` 收到服务端 `ROLLBACK` 必须报错而非静默 `Ok(())`，且 `commit_and_chain()` 返回 `Ready('I')` 必须毒化；
/// 4. `prepare()` 在 `ParseComplete` 后遭遇 `Describe('S')` 错误时自动 `Close('S') + Sync` 清理孤儿语句；
/// 5. SCRAM 认证拒绝重复 `AuthenticationSASL`、重复 `AuthenticationSASLContinue` 与 RFC 5802 强制扩展 `m=`。
#[test]
fn query_limits_transaction_cleanup_and_scram_state() {
    use compio_postgres::SendPolicy;

    // 1. 截断的 RowDescription（声明 500 列 > max_columns，但载荷截断）必须返回 Protocol 且标记 DiscardOnly。
    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            for expected in *b"PDS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            let mut reply = Vec::new();
            reply.extend_from_slice(&msg_parse_complete());
            reply.extend_from_slice(&msg_param_desc(&[]));
            // 仅写 2 字节列数 500（无后续列元数据，属于畸形截断帧）。
            reply.extend_from_slice(&support::backend_frame(b'T', &500_u16.to_be_bytes()));
            reply.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&reply)?;
            Ok(())
        });

        let mut opts = test_connection_options(WireLimits::standard());
        opts.query_limits.max_columns = 2;
        let cfg = compio_postgres::TcpConfig::new(
            peer.endpoint,
            "test_user",
            "test_db",
            AuthenticationPolicy::AllowAuthenticationOk,
            test_tcp_options(),
            opts,
        );
        let mut conn = Connection::connect_tcp(cfg).await.unwrap();
        let err = conn.prepare("SELECT bad").await.unwrap_err();
        assert!(
            matches!(err, Error::Protocol(_)),
            "截断 RowDescription 必须优先报 Protocol，实际 {err:?}"
        );
        assert_eq!(conn.reuse_state(), ReuseState::DiscardOnly);
        // 断连态下 trim_buffers 与 set_send_policy 必须返回 Error::Broken。
        assert!(matches!(conn.trim_buffers(), Err(Error::Broken)));
        assert!(matches!(
            conn.set_send_policy(SendPolicy::CoalesceBuffered),
            Err(Error::Broken)
        ));
        conn.close_local().await.unwrap();
        peer.join();
    });

    // 2. query_one_with / query_opt_with / execute_with 严格执行 max_rows=0 与 max_row_bytes 并排空恢复空闲。
    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            for expected in *b"PDS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            let mut prep = Vec::new();
            prep.extend_from_slice(&msg_parse_complete());
            prep.extend_from_slice(&msg_param_desc(&[]));
            prep.extend_from_slice(&msg_row_desc(&[("v", Oid::TEXT, Format::Text)]));
            prep.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&prep)?;

            // 三次执行：query_one(max_rows=0)、query_opt(max_row_bytes 超限)、execute(意外 DataRow max_row_bytes 超限)。
            for _ in 0..3 {
                for expected in *b"BES" {
                    assert_eq!(read_frontend_msg(sock)?.0, expected);
                }
                let mut reply = Vec::new();
                reply.extend_from_slice(&msg_bind_complete());
                reply.extend_from_slice(&msg_data_row(&[Some(b"0123456789abcdef")]));
                reply.extend_from_slice(&msg_command_complete("SELECT 1"));
                reply.extend_from_slice(&msg_ready(b'I'));
                sock.write_all(&reply)?;
            }

            // 第 4 次：用于验证 Recoverable 状态下 trim_buffers / set_send_policy 返回 Busy。
            for expected in *b"BES" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            let mut reply = Vec::new();
            reply.extend_from_slice(&msg_bind_complete());
            reply.extend_from_slice(&msg_data_row(&[Some(b"a")]));
            reply.extend_from_slice(&msg_data_row(&[Some(b"b")]));
            reply.extend_from_slice(&msg_command_complete("SELECT 2"));
            reply.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&reply)?;

            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let stmt = conn.prepare("SELECT v FROM t").await.unwrap();

        let mut zero_rows = QueryLimits::short_queries();
        zero_rows.max_rows = 0;
        let opts_zero = QueryOptions {
            limits: zero_rows,
            scheduling: ExecutionScheduling::Uninterrupted,
            on_error: OnError::DrainToReady,
        };
        assert!(matches!(
            conn.query_one_with::<String>(&stmt, &[], opts_zero).await,
            Err(Error::Limit(_))
        ));
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

        let mut tiny_bytes = QueryLimits::short_queries();
        tiny_bytes.max_row_bytes = 8;
        let opts_tiny = QueryOptions {
            limits: tiny_bytes,
            scheduling: ExecutionScheduling::Uninterrupted,
            on_error: OnError::DrainToReady,
        };
        assert!(matches!(
            conn.query_opt_with::<String>(&stmt, &[], opts_tiny).await,
            Err(Error::Limit(_))
        ));
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

        assert!(matches!(
            conn.execute_with(&stmt, &[], opts_tiny).await,
            Err(Error::Limit(_))
        ));
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

        // Recoverable 状态下 trim_buffers 与 set_send_policy 必须报 Busy。
        let mut lim1 = QueryLimits::short_queries();
        lim1.max_rows = 1;
        let opts_rec = QueryOptions {
            limits: lim1,
            scheduling: ExecutionScheduling::Uninterrupted,
            on_error: OnError::RecoverExplicitly,
        };
        {
            let mut stream = conn.query_stream_with(&stmt, &[], opts_rec).unwrap();
            assert!(stream.next_row().await.unwrap().is_some());
            assert!(matches!(stream.next_row().await, Err(Error::Limit(_))));
        }
        assert_eq!(conn.reuse_state(), ReuseState::Recoverable);
        assert!(matches!(conn.trim_buffers(), Err(Error::Busy)));
        assert!(matches!(
            conn.set_send_policy(SendPolicy::CoalesceBuffered),
            Err(Error::Busy)
        ));
        conn.recover_to_ready().await.unwrap();
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);
        conn.trim_buffers().unwrap();
        conn.set_send_policy(SendPolicy::CoalesceBuffered).unwrap();

        conn.close().await.unwrap();
        peer.join();
    });

    // 3. 事务失败态下 commit() 返回 ROLLBACK 必须报错；commit_and_chain 返回 Ready('I') 必须毒化。
    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            // 事务 1：BEGIN -> COMMIT 返回 CommandComplete("ROLLBACK") + Ready('I')。
            assert_eq!(read_frontend_msg(sock)?.0, b'Q');
            let mut b1 = Vec::new();
            b1.extend_from_slice(&msg_command_complete("BEGIN"));
            b1.extend_from_slice(&msg_ready(b'T'));
            sock.write_all(&b1)?;

            assert_eq!(read_frontend_msg(sock)?.0, b'Q');
            let mut c1 = Vec::new();
            c1.extend_from_slice(&msg_command_complete("ROLLBACK"));
            c1.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&c1)?;

            // 事务 2：BEGIN -> COMMIT AND CHAIN 返回 CommandComplete("COMMIT") + Ready('I')（协议违约）。
            assert_eq!(read_frontend_msg(sock)?.0, b'Q');
            sock.write_all(&b1)?;

            assert_eq!(read_frontend_msg(sock)?.0, b'Q');
            let mut c2 = Vec::new();
            c2.extend_from_slice(&msg_command_complete("COMMIT"));
            c2.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&c2)?;
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let tx1 = conn.begin().await.unwrap();
        let err1 = tx1.commit().await.unwrap_err();
        assert!(
            matches!(err1, Error::InvalidInput(_)),
            "服务端静默回滚事务时 commit 必须报错，实际 {err1:?}"
        );
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

        let mut tx2 = conn.begin().await.unwrap();
        let err2 = tx2.commit_and_chain().await.unwrap_err();
        assert!(
            matches!(err2, Error::Protocol(_)),
            "commit_and_chain 返回 Idle 必须报 Protocol，实际 {err2:?}"
        );
        assert_eq!(conn.reuse_state(), ReuseState::DiscardOnly);
        conn.close_local().await.unwrap();
        peer.join();
    });

    // 4. prepare 单条语句：ParseComplete 成功但 Describe('S') 返回错误时自动发送 Close('S') + Sync。
    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            for expected in *b"PDS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            let mut reply = Vec::new();
            reply.extend_from_slice(&msg_parse_complete());
            reply.extend_from_slice(&msg_error("ERROR", "42P01", "describe failed"));
            reply.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&reply)?;

            let (c_tag, c_payload) = read_frontend_msg(sock)?;
            assert_eq!(c_tag, b'C');
            assert_eq!(c_payload.first().copied(), Some(b'S'));
            assert_eq!(read_frontend_msg(sock)?.0, b'S');
            let mut cl = Vec::new();
            cl.extend_from_slice(&msg_close_complete());
            cl.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&cl)?;

            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let err = conn.prepare("SELECT 1").await.unwrap_err();
        assert!(matches!(err, Error::Database(ref d) if d.code() == "42P01"));
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);
        conn.close().await.unwrap();
        peer.join();
    });

    // 5. SCRAM 状态机：拒绝重复 AuthenticationSASL、重复 AuthenticationSASLContinue 与强制扩展 m=。
    // 5a. 重复 AuthenticationSASL。
    run_local(async {
        let peer = MockPeer::start(|sock| {
            drop(read_startup_packet(sock)?);
            sock.write_all(&msg_auth_sasl(&["SCRAM-SHA-256"]))?;
            drop(read_frontend_msg(sock)?);
            sock.write_all(&msg_auth_sasl(&["SCRAM-SHA-256"]))?;
            Ok(())
        });
        let mut cfg = peer.config();
        cfg.auth = AuthenticationPolicy::scram_sha256("pw");
        let err = Connection::connect_tcp(cfg).await.unwrap_err();
        assert!(matches!(err, Error::Authentication(_)));
        peer.join();
    });

    // 5b. 重复 AuthenticationSASLContinue。
    run_local(async {
        let peer = MockPeer::start(|sock| {
            drop(read_startup_packet(sock)?);
            sock.write_all(&msg_auth_sasl(&["SCRAM-SHA-256"]))?;
            let (_, c_nonce) = read_scram_client_first(sock)?;
            let sf = format!("r={c_nonce}srv,s=MDEyMzQ1Njc4OWFiY2RlZg==,i=4096");
            sock.write_all(&msg_auth_sasl_continue(sf.as_bytes()))?;
            drop(read_frontend_msg(sock)?);
            // 重复发送第二次 SASLContinue。
            sock.write_all(&msg_auth_sasl_continue(sf.as_bytes()))?;
            Ok(())
        });
        let mut cfg = peer.config();
        cfg.auth = AuthenticationPolicy::scram_sha256("pw");
        let err = Connection::connect_tcp(cfg).await.unwrap_err();
        assert!(matches!(err, Error::Authentication(_)));
        peer.join();
    });

    // 5c. RFC 5802 §5.1 强制未知扩展 m=。
    run_local(async {
        let peer = MockPeer::start(|sock| {
            drop(read_startup_packet(sock)?);
            sock.write_all(&msg_auth_sasl(&["SCRAM-SHA-256"]))?;
            let (_, c_nonce) = read_scram_client_first(sock)?;
            let sf = format!("m=unsupported,r={c_nonce}srv,s=MDEyMzQ1Njc4OWFiY2RlZg==,i=4096");
            sock.write_all(&msg_auth_sasl_continue(sf.as_bytes()))?;
            Ok(())
        });
        let mut cfg = peer.config();
        cfg.auth = AuthenticationPolicy::scram_sha256("pw");
        let err = Connection::connect_tcp(cfg).await.unwrap_err();
        assert!(matches!(err, Error::Authentication(_)));
        peer.join();
    });
}

#[test]
fn prepared_statement_requires_both_descriptions() {
    for batch in [false, true] {
        for omitted_parameters in [false, true] {
            run_local(async move {
                let peer = MockPeer::start(move |sock| {
                    complete_pg19_startup(sock)?;
                    for tag in *b"PDS" {
                        assert_eq!(read_frontend_msg(sock)?.0, tag);
                    }
                    let description = if omitted_parameters {
                        msg_no_data()
                    } else {
                        msg_param_desc(&[])
                    };
                    sock.write_all(&[msg_parse_complete(), description, msg_ready(b'I')].concat())
                });
                let mut db = Connection::connect_tcp(peer.config()).await.unwrap();
                let result = if batch {
                    db.prepare_batch(&[PrepareSpec {
                        sql: "SELECT 1",
                        param_types: &[],
                        result_formats: ResultFormats::BINARY,
                    }])
                    .await
                    .map(|_| ())
                } else {
                    db.prepare("SELECT 1").await.map(|_| ())
                };
                assert!(matches!(result, Err(Error::Protocol(_))));
                assert_eq!(db.reuse_state(), ReuseState::DiscardOnly);
                db.close_local().await.unwrap();
                peer.join();
            });
        }
    }
}

#[test]
fn transaction_and_listen_require_matching_command_confirmation() {
    for (listen, tag, status) in [
        (false, None, b'I'),
        (false, Some("SET"), b'I'),
        (false, Some("COMMIT"), b'T'),
        (true, None, b'I'),
        (true, Some("UNLISTEN"), b'I'),
    ] {
        run_local(async move {
            let peer = MockPeer::start(move |socket| {
                complete_pg19_startup(socket)?;
                if !listen {
                    assert_eq!(read_frontend_msg(socket)?.0, b'Q');
                    socket.write_all(&[msg_command_complete("BEGIN"), msg_ready(b'T')].concat())?;
                }
                assert_eq!(read_frontend_msg(socket)?.0, b'Q');
                let mut reply = tag.map(msg_command_complete).unwrap_or_default();
                reply.extend_from_slice(&msg_ready(status));
                socket.write_all(&reply)?;
                Ok(())
            });
            let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
            if listen {
                let mut listener = conn.into_listener().unwrap();
                assert!(matches!(
                    listener.listen("events").await,
                    Err(Error::Protocol(_))
                ));
                conn = listener.into_connection();
            } else {
                let tx = conn.begin().await.unwrap();
                assert!(matches!(tx.commit().await, Err(Error::Protocol(_))));
            }
            assert_eq!(conn.reuse_state(), ReuseState::DiscardOnly);
            peer.join();
        });
    }
}

#[test]
fn recovery_applies_column_limit_to_descriptions_and_rows_after_protocol_validation() {
    for scenario in ["description", "row", "malformed", "allowed"] {
        run_local(async move {
            let (tx_peer_read, rx_peer_read) = std::sync::mpsc::sync_channel::<()>(1);
            let (go, wait) = std::sync::mpsc::sync_channel::<()>(1);
            let desc = msg_row_desc(&[
                ("a", Oid::TEXT, Format::Text),
                ("b", Oid::TEXT, Format::Text),
            ]);
            let peer = MockPeer::start(move |sock| {
                complete_pg19_startup(sock)?;
                if scenario == "description" {
                    assert_eq!(read_frontend_msg(sock)?.0, b'Q');
                    tx_peer_read.send(()).map_err(std::io::Error::other)?;
                    wait.recv_timeout(support::IO_DEADLINE)
                        .map_err(std::io::Error::other)?;
                    sock.write_all(
                        &[desc, msg_command_complete("SELECT 0"), msg_ready(b'I')].concat(),
                    )?;
                } else {
                    for tag in *b"PDS" {
                        assert_eq!(read_frontend_msg(sock)?.0, tag);
                    }
                    sock.write_all(
                        &[
                            msg_parse_complete(),
                            msg_param_desc(&[]),
                            desc,
                            msg_ready(b'I'),
                        ]
                        .concat(),
                    )?;
                    for tag in *b"BES" {
                        assert_eq!(read_frontend_msg(sock)?.0, tag);
                    }
                    let row = if scenario == "malformed" {
                        support::backend_frame(b'D', &[0, 2, 0])
                    } else {
                        msg_data_row(&[Some(b"a"), Some(b"b")])
                    };
                    sock.write_all(
                        &[
                            msg_bind_complete(),
                            row,
                            msg_command_complete("SELECT 1"),
                            msg_ready(b'I'),
                        ]
                        .concat(),
                    )?;
                }
                if scenario == "allowed" {
                    assert_eq!(read_frontend_msg(sock)?.0, b'X');
                }
                Ok(())
            });
            let mut db = Connection::connect_tcp(peer.config()).await.unwrap();
            if scenario == "description" {
                {
                    let mut query = std::pin::pin!(db.simple_execute("SELECT a,b FROM items"));
                    let deadline = std::time::Instant::now() + support::IO_DEADLINE;
                    loop {
                        let step = compio::time::timeout(
                            std::time::Duration::from_millis(2),
                            query.as_mut(),
                        )
                        .await;
                        assert!(step.is_err(), "对端回包前 simple_execute 必须保持 Pending");
                        if rx_peer_read.try_recv().is_ok() {
                            break;
                        }
                        assert!(
                            std::time::Instant::now() < deadline,
                            "等待模拟对端接收简单查询请求超时"
                        );
                    }
                }
                go.send(()).unwrap();
            } else {
                let stmt = db.prepare("SELECT a,b FROM items").await.unwrap();
                drop(
                    db.query_stream_with(
                        &stmt,
                        &[],
                        QueryOptions::new(
                            QueryLimits::short_queries(),
                            ExecutionScheduling::Uninterrupted,
                            OnError::RecoverExplicitly,
                        ),
                    )
                    .unwrap(),
                );
            }
            let limits = QueryLimits {
                max_columns: if scenario == "allowed" { 2 } else { 1 },
                ..QueryLimits::short_queries()
            };
            let result = db
                .recover_to_ready_with(QueryOptions::new(
                    limits,
                    ExecutionScheduling::Uninterrupted,
                    OnError::RecoverExplicitly,
                ))
                .await;
            match scenario {
                "allowed" => {
                    result.unwrap();
                    db.close().await.unwrap();
                }
                "malformed" => {
                    assert!(matches!(result, Err(Error::Protocol(_))));
                    assert_eq!(db.reuse_state(), ReuseState::DiscardOnly);
                }
                _ => {
                    assert!(matches!(
                        result,
                        Err(Error::Limit("recovery exceeded max_columns"))
                    ));
                    assert_eq!(db.reuse_state(), ReuseState::DiscardOnly);
                }
            }
            peer.join();
        });
    }
}

#[test]
fn management_budget_is_per_prepare_or_close_member_and_preserves_fatal_errors() {
    let notice = support::backend_frame(b'N', b"VNOTICE\0Mprogress\0\0");
    for scenario in [
        "batch-ok",
        "single-limit",
        "batch-limit",
        "close-limit",
        "fatal",
    ] {
        let notice = notice.clone();
        run_local(async move {
            let peer = MockPeer::start(move |sock| {
                complete_pg19_startup(sock)?;
                let single = scenario == "single-limit" || scenario == "fatal";
                let count = if single { 1 } else { 2 };
                for _ in 0..count {
                    for tag in *b"PDS" {
                        assert_eq!(read_frontend_msg(sock)?.0, tag);
                    }
                }
                let mut reply = Vec::new();
                for i in 0..count {
                    reply.extend(msg_parse_complete());
                    reply.extend(msg_param_desc(&[]));
                    if scenario == "fatal" {
                        reply.extend(&notice);
                        reply.extend(msg_error("FATAL", "57P01", "stop"));
                        break;
                    }
                    if scenario == "single-limit" || (scenario == "batch-limit" && i == 1) {
                        reply.extend(&notice);
                    }
                    reply.extend(msg_no_data());
                    reply.extend(msg_ready(b'I'));
                }
                sock.write_all(&reply)?;
                if matches!(scenario, "batch-ok" | "close-limit") {
                    for tag in *b"CCS" {
                        assert_eq!(read_frontend_msg(sock)?.0, tag);
                    }
                    let mut close = Vec::new();
                    for i in 0..2 {
                        close.extend(&notice);
                        close.extend(&notice);
                        if i == 1 && scenario == "close-limit" {
                            close.extend(&notice);
                        }
                        close.extend(msg_close_complete());
                    }
                    close.extend(msg_ready(b'I'));
                    sock.write_all(&close)?;
                    if scenario == "batch-ok" {
                        assert_eq!(read_frontend_msg(sock)?.0, b'X');
                    }
                }
                Ok(())
            });
            let mut cfg = peer.config();
            cfg.options.query_limits.max_control_messages = 3;
            let mut db = Connection::connect_tcp(cfg).await.unwrap();
            let spec = PrepareSpec {
                sql: "SET work_mem TO DEFAULT",
                param_types: &[],
                result_formats: ResultFormats::BINARY,
            };
            let result = if matches!(scenario, "single-limit" | "fatal") {
                db.prepare(spec.sql).await.map(|_| ())
            } else {
                match db.prepare_batch(&[spec.clone(), spec]).await {
                    Ok(stmts) => db.close_statements(&[&stmts[0], &stmts[1]]).await,
                    Err(err) => Err(err),
                }
            };
            match scenario {
                "batch-ok" => {
                    result.unwrap();
                    db.close().await.unwrap();
                }
                "fatal" => {
                    assert!(matches!(result,Err(Error::Database(e)) if e.is_fatal()));
                    assert_eq!(db.reuse_state(), ReuseState::DiscardOnly);
                }
                _ => {
                    assert!(matches!(result, Err(Error::Limit(_))));
                    assert_eq!(db.reuse_state(), ReuseState::DiscardOnly);
                }
            }
            peer.join();
        });
    }
}

#[test]
fn portal_and_listen_commands_enforce_separate_control_budgets() {
    for failure in ["none", "bind", "fetch", "close", "listen"] {
        run_local(async move {
            let peer = MockPeer::start(move |sock| {
                complete_pg19_startup(sock)?;
                let notice = support::backend_frame(b'N', b"VNOTICE\0Mprogress\0\0");
                if failure == "listen" {
                    assert_eq!(read_frontend_msg(sock)?.0, b'Q');
                    return sock.write_all(
                        &[
                            notice.repeat(3),
                            msg_command_complete("LISTEN"),
                            msg_ready(b'I'),
                        ]
                        .concat(),
                    );
                }
                for tag in *b"PDS" {
                    assert_eq!(read_frontend_msg(sock)?.0, tag);
                }
                sock.write_all(
                    &[
                        msg_parse_complete(),
                        msg_param_desc(&[]),
                        msg_row_desc(&[("v", Oid::INT4, Format::Binary)]),
                        msg_ready(b'I'),
                    ]
                    .concat(),
                )?;
                for (name, expected, ack) in [
                    ("bind", b"BH".as_slice(), msg_bind_complete()),
                    ("fetch", b"EH".as_slice(), msg_portal_suspended()),
                    ("close", b"CS".as_slice(), msg_close_complete()),
                ] {
                    for tag in expected {
                        assert_eq!(read_frontend_msg(sock)?.0, *tag);
                    }
                    let mut replies = notice.repeat(if failure == name { 3 } else { 2 });
                    replies.extend(ack);
                    if name == "close" {
                        replies.extend(msg_ready(b'I'));
                    }
                    sock.write_all(&replies)?;
                    if failure == name {
                        return Ok(());
                    }
                }
                assert_eq!(read_frontend_msg(sock)?.0, b'X');
                Ok(())
            });
            let mut cfg = peer.config();
            cfg.options.query_limits.max_control_messages = 3;
            let mut db = Connection::connect_tcp(cfg).await.unwrap();
            let result = if failure == "listen" {
                let mut listener = db.into_listener().unwrap();
                let result = listener.listen("events").await;
                db = listener.into_connection();
                result
            } else {
                let stmt = db.prepare("SELECT 1").await.unwrap();
                match db.bind_portal(&stmt, &[]).await {
                    Ok(mut portal) => match portal
                        .fetch_for_each(PortalFetchLimits::batch(1), |_| Ok(()))
                        .await
                    {
                        Ok(_) => portal.close().await,
                        Err(error) => Err(error),
                    },
                    Err(error) => Err(error),
                }
            };
            if failure == "none" {
                result.unwrap();
                db.close().await.unwrap();
            } else {
                assert!(matches!(result, Err(Error::Limit(_))));
                assert_eq!(db.reuse_state(), ReuseState::DiscardOnly);
            }
            peer.join();
        });
    }
}

#[test]
fn interrupted_simple_query_still_requires_a_command_boundary_after_rows() {
    use compio_postgres::types::Format;
    run_local(async {
        let peer = MockPeer::start(|socket| {
            complete_pg19_startup(socket)?;
            assert_eq!(read_frontend_msg(socket)?.0, b'Q');
            socket.write_all(
                &[
                    msg_row_desc(&[("v", Oid::INT4, Format::Text)]),
                    msg_data_row(&[Some(b"1")]),
                    msg_ready(b'I'),
                ]
                .concat(),
            )?;
            Ok(())
        });
        let mut cfg = peer.config();
        cfg.options.default_on_error = OnError::RecoverExplicitly;
        cfg.options.query_limits.max_rows = 0;
        let mut conn = Connection::connect_tcp(cfg).await.unwrap();
        assert!(matches!(
            conn.simple_execute("SELECT 1").await,
            Err(Error::Limit(_))
        ));
        assert!(matches!(
            conn.recover_to_ready().await,
            Err(Error::Protocol(_))
        ));
        assert_eq!(conn.reuse_state(), ReuseState::DiscardOnly);
        peer.join();
    });
}

#[test]
fn extended_query_success_requires_execution_completion_even_after_early_finish() {
    use compio_postgres::{PipelineOptions, PipelineRequest, SyncMode};
    use std::num::NonZeroUsize;
    #[derive(Clone, Copy)]
    enum Method {
        Execute,
        Stream,
        Pipeline(SyncMode),
    }
    for method in [
        Method::Execute,
        Method::Stream,
        Method::Pipeline(SyncMode::PerStatement),
        Method::Pipeline(SyncMode::Group),
    ] {
        run_local(async move {
            let peer = MockPeer::start(|sock| {
                complete_pg19_startup(sock)?;
                for tag in *b"PDS" {
                    assert_eq!(read_frontend_msg(sock)?.0, tag);
                }
                sock.write_all(
                    &[
                        msg_parse_complete(),
                        msg_param_desc(&[]),
                        msg_row_desc(&[("v", Oid::INT4, Format::Binary)]),
                        msg_ready(b'I'),
                    ]
                    .concat(),
                )?;
                for tag in *b"BES" {
                    assert_eq!(read_frontend_msg(sock)?.0, tag);
                }
                sock.write_all(&[msg_bind_complete(), msg_ready(b'I')].concat())
            });
            let mut db = Connection::connect_tcp(peer.config()).await.unwrap();
            let stmt = db.prepare("SELECT 1").await.unwrap();
            let result = match method {
                Method::Stream => {
                    let options = QueryOptions::new(
                        QueryLimits::short_queries(),
                        ExecutionScheduling::Uninterrupted,
                        OnError::DrainToReady,
                    );
                    db.query_stream_with(&stmt, &[], options)
                        .unwrap()
                        .finish()
                        .await
                        .map(|_| ())
                }
                Method::Execute => db.execute(&stmt, &[]).await.map(|_| ()),
                Method::Pipeline(mode) => {
                    let mut options = PipelineOptions::per_statement(
                        NonZeroUsize::MIN,
                        ExecutionScheduling::Uninterrupted,
                    );
                    options.sync = mode;
                    db.pipeline_collect(&[PipelineRequest::new(&stmt, &[])], options, 1024 * 1024)
                        .await
                        .map(|_| ())
                }
            };
            assert!(matches!(result, Err(Error::Protocol(_))));
            assert_eq!(db.reuse_state(), ReuseState::DiscardOnly);
            db.close_local().await.unwrap();
            peer.join();
        });
    }
}

#[test]
fn closing_portals_and_statements_accounts_for_each_acknowledgement() {
    for (portal, acknowledged, rejected) in [
        (true, 0, false),
        (false, 1, false),
        (false, 1, true),
        (false, 2, false),
    ] {
        run_local(async move {
            let count = if portal { 1 } else { 2 };
            let complete = acknowledged == count;
            let peer = MockPeer::start(move |socket| {
                complete_pg19_startup(socket)?;
                for _ in 0..count {
                    for tag in *b"PDS" {
                        assert_eq!(read_frontend_msg(socket)?.0, tag);
                    }
                    socket.write_all(
                        &[
                            msg_parse_complete(),
                            msg_param_desc(&[]),
                            msg_row_desc(&[("v", Oid::INT4, Format::Binary)]),
                            msg_ready(b'I'),
                        ]
                        .concat(),
                    )?;
                }
                if portal {
                    for tag in *b"BH" {
                        assert_eq!(read_frontend_msg(socket)?.0, tag);
                    }
                    socket.write_all(&msg_bind_complete())?;
                }
                for _ in 0..count {
                    assert_eq!(read_frontend_msg(socket)?.0, b'C');
                }
                assert_eq!(read_frontend_msg(socket)?.0, b'S');
                for _ in 0..acknowledged {
                    socket.write_all(&msg_close_complete())?;
                }
                if rejected {
                    socket.write_all(&msg_error("ERROR", "57014", "statement cancelled"))?;
                }
                socket.write_all(&msg_ready(b'I'))?;
                if complete {
                    assert_eq!(read_frontend_msg(socket)?.0, b'X');
                }
                Ok(())
            });
            let mut db = Connection::connect_tcp(peer.config()).await.unwrap();
            let stmt = db.prepare("SELECT 1").await.unwrap();
            let result = if portal {
                db.bind_portal(&stmt, &[]).await.unwrap().close().await
            } else {
                let other = db.prepare("SELECT 2").await.unwrap();
                db.close_statements(&[&stmt, &other]).await
            };
            if complete {
                result.unwrap();
                assert_eq!(db.reuse_state(), ReuseState::ProtocolIdle);
                db.close().await.unwrap();
            } else {
                if rejected {
                    assert!(
                        matches!(result, Err(Error::Database(error)) if error.code() == "57014")
                    );
                } else {
                    assert!(matches!(result, Err(Error::Protocol(_))));
                }
                assert_eq!(db.reuse_state(), ReuseState::DiscardOnly);
                db.close_local().await.unwrap();
            }
            peer.join();
        });
    }
}

#[test]
fn ended_transaction_handle_rejects_every_request_before_it_reaches_the_server() {
    use compio_postgres::{CopyInLimits, CopyOutLimits, PipelineOptions, PipelineSupply};
    use std::num::NonZeroUsize;
    macro_rules! ended {
        ($result:expr) => {
            assert!(matches!(
                $result,
                Err(Error::InvalidInput("transaction handle has ended"))
            ))
        };
    }
    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            for tag in *b"PDS" {
                assert_eq!(read_frontend_msg(sock)?.0, tag);
            }
            sock.write_all(
                &[
                    msg_parse_complete(),
                    msg_param_desc(&[]),
                    msg_no_data(),
                    msg_ready(b'I'),
                ]
                .concat(),
            )?;
            for (command, status) in [("BEGIN", b'T'), ("ROLLBACK", b'I')] {
                assert_eq!(read_frontend_msg(sock)?.0, b'Q');
                sock.write_all(&[msg_command_complete(command), msg_ready(status)].concat())?;
            }
            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });
        let mut db = Connection::connect_tcp(peer.config()).await.unwrap();
        let stmt = db.prepare("SET work_mem TO DEFAULT").await.unwrap();
        let mut tx = db.begin().await.unwrap();
        tx.simple_execute("ROLLBACK").await.unwrap();
        assert_eq!(tx.transaction_status(), TransactionStatus::Idle);
        ended!(tx.prepare("SELECT 1").await);
        ended!(
            tx.prepare_with(
                "SELECT 1",
                &[],
                PreparedStatementStorage::Unnamed,
                ResultFormats::BINARY
            )
            .await
        );
        ended!(tx.prepare_batch(&[]).await);
        ended!(tx.execute(&stmt, &[]).await);
        ended!(tx.close_statement(&stmt).await);
        ended!(
            tx.close_statements::<&compio_postgres::PreparedStatement>(&[])
                .await
        );
        ended!(tx.query_one::<i32>(&stmt, &[]).await);
        ended!(tx.query_opt::<i32>(&stmt, &[]).await);
        ended!(tx.query_for_each(&stmt, &[], |_| Ok(())).await);
        ended!(tx.query_collect(&stmt, &[]).await);
        let mut rows =
            compio_postgres::OwnedBatch::new(64, compio_postgres::AllocationPolicy::Grow);
        ended!(tx.query_collect_into(&stmt, &[], &mut rows).await);
        ended!(tx.simple_collect("SELECT 1").await);
        ended!(tx.simple_execute("SELECT 1").await);
        let opts = QueryOptions::new(
            QueryLimits::short_queries(),
            ExecutionScheduling::Uninterrupted,
            OnError::DrainToReady,
        );
        ended!(tx.query_stream_with(&stmt, &[], opts));
        ended!(tx.bind_portal(&stmt, &[]).await);
        let pipe =
            PipelineOptions::per_statement(NonZeroUsize::MIN, ExecutionScheduling::Uninterrupted);
        ended!(tx.pipeline_collect(&[], pipe, 1024 * 1024).await);
        ended!(
            tx.pipeline_window(
                pipe,
                |_| Ok(PipelineSupply::Exhausted),
                |_, _| panic!("已结束事务不得再交付流水线事件"),
                |_, _| panic!("已结束事务不得再交付流水线事件")
            )
            .await
        );
        ended!(
            tx.copy_in("COPY t FROM STDIN", CopyInLimits::standard())
                .await
        );
        ended!(
            tx.copy_out("COPY t TO STDOUT", CopyOutLimits::standard())
                .await
        );
        ended!(tx.savepoint("s").await);
        ended!(tx.savepoint_with("s", opts).await);
        ended!(tx.rollback_to_savepoint("s").await);
        ended!(tx.rollback_to_savepoint_with("s", opts).await);
        ended!(tx.release_savepoint("s").await);
        ended!(tx.release_savepoint_with("s", opts).await);
        ended!(
            tx.prepare_with_options(
                "SELECT 1",
                &[],
                PreparedStatementStorage::Unnamed,
                ResultFormats::BINARY,
                opts,
            )
            .await
        );
        ended!(tx.prepare_batch_with(&[], opts).await);
        ended!(tx.close_statement_with(&stmt, opts).await);
        ended!(
            tx.close_statements_with::<&compio_postgres::PreparedStatement>(&[], opts)
                .await
        );
        ended!(tx.commit_and_chain().await);
        ended!(tx.commit_and_chain_with(opts).await);
        ended!(tx.rollback_and_chain().await);
        ended!(tx.rollback_and_chain_with(opts).await);
        ended!(tx.commit().await);
        db.close().await.unwrap();
        peer.join();
    });
}

#[test]
fn transaction_pipeline_keeps_observed_end_across_later_ready_boundaries() {
    use compio_postgres::{PipelineItemOutcome, PipelineOptions, PipelineRequest, SyncMode};
    use std::num::NonZeroUsize;
    for (mode, depth) in [
        (SyncMode::PerStatement, 1),
        (SyncMode::GroupStream, 1),
        (SyncMode::PerStatement, 2),
    ] {
        run_local(async move {
            let peer = MockPeer::start(move |socket| {
                complete_pg19_startup(socket)?;
                for _ in 0..2 {
                    for tag in *b"PDS" {
                        assert_eq!(read_frontend_msg(socket)?.0, tag);
                    }
                    socket.write_all(
                        &[
                            msg_parse_complete(),
                            msg_param_desc(&[]),
                            msg_no_data(),
                            msg_ready(b'I'),
                        ]
                        .concat(),
                    )?;
                }
                assert_eq!(read_frontend_msg(socket)?.0, b'Q');
                socket.write_all(&[msg_command_complete("BEGIN"), msg_ready(b'T')].concat())?;
                // 深度 2 的两条请求已在首次 ReadyForQuery 前发布，后一个 BEGIN 会建立另一事务。
                for (tag, status) in [("COMMIT", b'I'), ("BEGIN", b'T')].into_iter().take(depth) {
                    for expected in *b"BES" {
                        assert_eq!(read_frontend_msg(socket)?.0, expected);
                    }
                    socket.write_all(
                        &[
                            msg_bind_complete(),
                            msg_command_complete(tag),
                            msg_ready(status),
                        ]
                        .concat(),
                    )?;
                }
                if depth == 2 {
                    assert_eq!(read_frontend_msg(socket)?.0, b'Q');
                    socket
                        .write_all(&[msg_command_complete("ROLLBACK"), msg_ready(b'I')].concat())?;
                }
                assert_eq!(read_frontend_msg(socket)?.0, b'X');
                Ok(())
            });
            let mut db = Connection::connect_tcp(peer.config()).await.unwrap();
            let commit = db.prepare("COMMIT").await.unwrap();
            let begin = db.prepare("BEGIN").await.unwrap();
            let mut tx = db.begin().await.unwrap();
            let mut opts = PipelineOptions::per_statement(
                NonZeroUsize::new(depth).unwrap(),
                ExecutionScheduling::Uninterrupted,
            );
            opts.sync = mode;
            let result = tx
                .pipeline_collect(
                    &[
                        PipelineRequest::new(&commit, &[]),
                        PipelineRequest::new(&begin, &[]),
                    ],
                    opts,
                    1024 * 1024,
                )
                .await;
            if depth == 2 {
                assert!(matches!(
                    result.unwrap().as_slice(),
                    [
                        PipelineItemOutcome::Success { .. },
                        PipelineItemOutcome::Success { .. }
                    ]
                ));
                assert_eq!(tx.transaction_status(), TransactionStatus::InTransaction);
            } else {
                assert!(matches!(
                    result,
                    Err(Error::InvalidInput("transaction handle has ended"))
                ));
            }
            assert!(matches!(
                tx.rollback().await,
                Err(Error::InvalidInput("transaction handle has ended"))
            ));
            if depth == 2 {
                db.simple_execute("ROLLBACK").await.unwrap();
            }
            db.close().await.unwrap();
            peer.join();
        });
    }
}

/// 配置限额与 RFC 7628 校验、认证前拒绝 `BackendKeyData`、`Portal` 本地错误与非致命 SQL 错误的 `OnError` 对称语义、
/// 控制帧预算对首条非致命 `ErrorResponse` 的豁免，以及 `Transaction` 与 `Connection` 的对称能力。
#[test]
fn config_validation_portal_on_error_and_transaction_symmetry() {
    use compio_postgres::{CopyInLimits, CopyOutLimits, ListenerLimits, SessionLimits};

    // 1. WireLimits / SessionLimits / PortalFetchLimits / ListenerLimits / ConnectionOptions / TransactionOptions / OAuthBearer 校验。
    let mut bad_wire = WireLimits::standard();
    bad_wire.max_diagnostic_bytes = 0;
    assert!(matches!(bad_wire.validate(), Err(Error::InvalidInput(_))));

    let mut bad_session = SessionLimits::standard();
    bad_session.max_startup_messages = 0;
    assert!(matches!(
        bad_session.validate(),
        Err(Error::InvalidInput(_))
    ));

    let bad_portal_fetch = PortalFetchLimits {
        max_rows: u32::MAX,
        max_row_bytes: 1024,
    };
    assert!(matches!(
        bad_portal_fetch.validate(),
        Err(Error::InvalidInput(_))
    ));

    let bad_listener = ListenerLimits {
        max_notifications: 4,
        max_notification_bytes: 0,
    };
    assert!(matches!(
        bad_listener.validate(),
        Err(Error::InvalidInput(_))
    ));

    let mut bad_opts = test_connection_options(WireLimits::standard());
    bad_opts.query_limits.max_control_messages = 0;
    assert!(matches!(bad_opts.validate(), Err(Error::InvalidInput(_))));

    let mut bad_opts_listener = test_connection_options(WireLimits::standard());
    bad_opts_listener.listener_limits = bad_listener;
    assert!(matches!(
        bad_opts_listener.validate(),
        Err(Error::InvalidInput(_))
    ));

    assert!(TransactionOptions::serializable().access.is_none());

    for bad_host in ["", "db.local\r\n"] {
        let cfg = compio_postgres::TcpConfig::new(
            "127.0.0.1:5432".parse().unwrap(),
            "u",
            "d",
            AuthenticationPolicy::oauth_bearer_with_endpoint(
                "token",
                Some(bad_host.to_owned()),
                None,
            ),
            test_tcp_options(),
            test_connection_options(WireLimits::standard()),
        );
        assert!(matches!(
            cfg.validate(),
            Err(Error::InvalidInput("OAUTHBEARER requires TLS"))
        ));
        #[cfg(feature = "tls")]
        {
            let tls = compio_postgres::TlsConfig::from_ca_pem(
                "localhost",
                include_bytes!("fixtures/tls/sha256.pem"),
                compio_postgres::TlsOptions::standard(),
            )
            .unwrap();
            let tls_cfg = compio_postgres::TlsConnectConfig::new(
                "127.0.0.1:5432".parse().unwrap(),
                "u",
                "d",
                AuthenticationPolicy::oauth_bearer_with_endpoint(
                    "token",
                    Some(bad_host.to_owned()),
                    None,
                ),
                tls,
                test_tcp_options(),
                test_connection_options(WireLimits::standard()),
            );
            assert!(matches!(
                tls_cfg.validate(),
                Err(Error::InvalidInput("invalid OAUTHBEARER host"))
            ));
        }
    }

    // RFC 7628 要求 port 为 1..=65535，拒绝 port == Some(0)。
    #[cfg(feature = "tls")]
    {
        let tls = compio_postgres::TlsConfig::from_ca_pem(
            "localhost",
            include_bytes!("fixtures/tls/sha256.pem"),
            compio_postgres::TlsOptions::standard(),
        )
        .unwrap();
        let bad_port_cfg = compio_postgres::TlsConnectConfig::new(
            "127.0.0.1:5432".parse().unwrap(),
            "u",
            "d",
            AuthenticationPolicy::oauth_bearer_with_endpoint(
                "token",
                Some("db.local".into()),
                Some(0),
            ),
            tls.clone(),
            test_tcp_options(),
            test_connection_options(WireLimits::standard()),
        );
        assert!(matches!(
            bad_port_cfg.validate(),
            Err(Error::InvalidInput("invalid OAUTHBEARER port"))
        ));
        let ok_port_cfg = compio_postgres::TlsConnectConfig::new(
            "127.0.0.1:5432".parse().unwrap(),
            "u",
            "d",
            AuthenticationPolicy::oauth_bearer_with_endpoint(
                "Ab09-._~+/==",
                Some("db.local".into()),
                Some(5432),
            ),
            tls,
            test_tcp_options(),
            test_connection_options(WireLimits::standard()),
        );
        ok_port_cfg.validate().unwrap();
    }

    // TcpKeepalive::validate 独立校验时长与重试上限。
    compio_postgres::TcpKeepalive::new(std::time::Duration::from_secs(30))
        .with_interval(std::time::Duration::from_secs(5))
        .with_retries(3)
        .validate()
        .unwrap();
    assert!(matches!(
        compio_postgres::TcpKeepalive::new(std::time::Duration::ZERO).validate(),
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        compio_postgres::TcpKeepalive::new(std::time::Duration::from_secs(10))
            .with_interval(std::time::Duration::ZERO)
            .validate(),
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        compio_postgres::TcpKeepalive::new(std::time::Duration::from_secs(10))
            .with_retries(0)
            .validate(),
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        compio_postgres::TcpKeepalive::new(std::time::Duration::from_secs(10))
            .with_retries(u32::MAX)
            .validate(),
        Err(Error::InvalidInput(_))
    ));

    // 2. DatabaseError::fields 与 RowView::iter_raw 均实现 ExactSizeIterator + FusedIterator + Clone。
    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            assert_eq!(read_frontend_msg(sock)?.0, b'Q');
            let mut resp = Vec::new();
            resp.extend_from_slice(&msg_row_desc(&[("a", Oid::INT4, Format::Binary)]));
            resp.extend_from_slice(&msg_data_row(&[Some(&42_i32.to_be_bytes())]));
            resp.extend_from_slice(&msg_command_complete("SELECT 1"));
            resp.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&resp)?;
            assert_eq!(read_frontend_msg(sock)?.0, b'Q');
            let mut err_resp = Vec::new();
            err_resp.extend_from_slice(&msg_error("ERROR", "22012", "div0"));
            err_resp.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&err_resp)?;
            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });
        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let (batch, _) = conn.simple_collect("SELECT 42").await.unwrap();
        let mut owned_rows = batch.rows().clone();
        assert_eq!(owned_rows.len(), 1);
        let row = owned_rows.next().unwrap();
        let fused_rows: &dyn std::iter::FusedIterator<Item = _> = &owned_rows;
        let _ = fused_rows;
        assert!(owned_rows.next().is_none());
        assert!(owned_rows.next().is_none());
        let mut raw_iter = row.iter_raw().clone();
        assert_eq!(raw_iter.len(), 1);
        assert!(raw_iter.next().is_some());
        assert_eq!(raw_iter.len(), 0);
        let fused_check: &dyn std::iter::FusedIterator<Item = _> = &raw_iter;
        let _ = fused_check;
        assert!(raw_iter.next().is_none());
        assert!(raw_iter.next().is_none());

        let Err(Error::Database(db_err)) = conn.simple_collect("SELECT 1/0").await else {
            panic!("预期 DatabaseError");
        };
        let mut fields_iter = db_err.fields().clone();
        let field_count = fields_iter.len();
        assert!(field_count >= 3);
        let fused_fields: &dyn std::iter::FusedIterator<Item = _> = &fields_iter;
        let _ = fused_fields;
        let mut seen = 0;
        while fields_iter.next().is_some() {
            seen += 1;
        }
        assert_eq!(seen, field_count);
        assert!(fields_iter.next().is_none());
        assert!(fields_iter.next().is_none());

        // 验证 Listener 的 parameter_status / socket_buffer_snapshot / tls_info 只读状态查询。
        let listener = conn.into_listener().unwrap();
        assert_eq!(listener.parameter_status("client_encoding"), Some("UTF8"));
        assert_eq!(listener.socket_buffer_snapshot(), None);
        #[cfg(feature = "tls-custom")]
        assert!(listener.tls_info().is_none());
        let conn = listener.into_connection();

        conn.close().await.unwrap();
        peer.join();
    });

    // QueryOptions::validate 与 PipelineOptions::validate 对称校验限额与在途深度溢出。
    let mut bad_q = QueryOptions::new(
        QueryLimits::short_queries(),
        ExecutionScheduling::Uninterrupted,
        OnError::DrainToReady,
    );
    bad_q.validate().unwrap();
    bad_q.limits.max_control_messages = 0;
    assert!(matches!(bad_q.validate(), Err(Error::InvalidInput(_))));

    let mut bad_p = compio_postgres::PipelineOptions::per_statement(
        std::num::NonZeroUsize::new(8).unwrap(),
        ExecutionScheduling::Uninterrupted,
    );
    bad_p.validate().unwrap();
    bad_p.member_limits.max_control_messages = 0;
    assert!(matches!(bad_p.validate(), Err(Error::InvalidInput(_))));
    bad_p.member_limits = QueryLimits::short_queries();
    bad_p.max_inflight = std::num::NonZeroUsize::MAX;
    assert!(matches!(bad_p.validate(), Err(Error::Limit(_))));

    // 会话参数与取消凭证属于认证完成后的同一后端会话。
    let key = support::msg_backend_key(99, &[1, 2, 3, 4]);
    for response in [
        key.clone(),
        msg_param_status("client_encoding", "UTF8"),
        [msg_auth_ok(), key.clone(), key].concat(),
    ] {
        run_local(async move {
            let peer = MockPeer::start(move |sock| {
                drop(read_startup_packet(sock)?);
                sock.write_all(&response)
            });
            let err = Connection::connect_tcp(peer.config()).await.unwrap_err();
            assert!(matches!(err, Error::Protocol(_)));
            peer.join();
        });
    }

    // 3a. Portal::bind_portal_with 遇本地回调/限额中断时显式遵循 OnError::Discard / RecoverExplicitly / DrainToReady。
    for (on_error, close_via_portal) in [
        (OnError::Discard, false),
        (OnError::DrainToReady, false),
        (OnError::RecoverExplicitly, false),
        (OnError::RecoverExplicitly, true),
    ] {
        run_local(async move {
            let peer = MockPeer::start(move |sock| {
                complete_pg19_startup(sock)?;
                for expected in *b"PDS" {
                    assert_eq!(read_frontend_msg(sock)?.0, expected);
                }
                sock.write_all(
                    &[
                        msg_parse_complete(),
                        msg_param_desc(&[]),
                        msg_row_desc(&[("v", Oid::INT4, Format::Binary)]),
                        msg_ready(b'I'),
                    ]
                    .concat(),
                )?;
                for expected in *b"BH" {
                    assert_eq!(read_frontend_msg(sock)?.0, expected);
                }
                sock.write_all(&msg_bind_complete())?;
                for expected in *b"EH" {
                    assert_eq!(read_frontend_msg(sock)?.0, expected);
                }
                sock.write_all(
                    &[
                        msg_data_row(&[Some(&1_i32.to_be_bytes())]),
                        msg_data_row(&[Some(&2_i32.to_be_bytes())]),
                        msg_portal_suspended(),
                    ]
                    .concat(),
                )?;
                if on_error != OnError::Discard {
                    for expected in *b"CS" {
                        assert_eq!(read_frontend_msg(sock)?.0, expected);
                    }
                    sock.write_all(&[msg_close_complete(), msg_ready(b'I')].concat())?;
                    assert_eq!(read_frontend_msg(sock)?.0, b'X');
                }
                Ok(())
            });
            let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
            let stmt = conn.prepare("SELECT v FROM t").await.unwrap();
            let opts = QueryOptions::new(
                QueryLimits::short_queries(),
                ExecutionScheduling::Uninterrupted,
                on_error,
            );
            let mut portal = conn.bind_portal_with(&stmt, &[], opts).await.unwrap();
            let err = portal
                .fetch_for_each(PortalFetchLimits::batch(4), |_| {
                    Err(Error::InvalidInput("stop"))
                })
                .await
                .unwrap_err();
            assert!(matches!(err, Error::InvalidInput("stop")));
            match on_error {
                OnError::Discard => {
                    drop(portal);
                    assert_eq!(conn.reuse_state(), ReuseState::DiscardOnly);
                    conn.close_local().await.unwrap();
                }
                OnError::DrainToReady => {
                    assert!(portal.is_exhausted());
                    drop(portal);
                    assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);
                    conn.close().await.unwrap();
                }
                OnError::RecoverExplicitly if close_via_portal => {
                    assert!(!portal.is_exhausted());
                    assert!(matches!(
                        portal
                            .fetch_for_each(PortalFetchLimits::batch(4), |_| Ok(()))
                            .await,
                        Err(Error::Busy)
                    ));
                    portal.close().await.unwrap();
                    assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);
                    conn.close().await.unwrap();
                }
                OnError::RecoverExplicitly => {
                    assert!(!portal.is_exhausted());
                    drop(portal);
                    assert_eq!(conn.reuse_state(), ReuseState::Recoverable);
                    conn.recover_to_ready().await.unwrap();
                    assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);
                    conn.close().await.unwrap();
                }
            }
            peer.join();
        });
    }

    // 3b. Portal 遇非致命服务端 SQL 错误（如 22012）时严格遵循显式 OnError 策略且不发无效的 ClosePortal：
    //     - Discard：不发起第二轮 Sync 往返，直接标记 DiscardOnly；
    //     - RecoverExplicitly：仅暂存 Sync 并立即返回，待调用方显式恢复后回到 ProtocolIdle；
    //     - DrainToReady：发送单条 Sync 排空至 ReadyForQuery，回到 ProtocolIdle。
    for on_error in [
        OnError::Discard,
        OnError::DrainToReady,
        OnError::RecoverExplicitly,
    ] {
        run_local(async move {
            let peer = MockPeer::start(move |sock| {
                complete_pg19_startup(sock)?;
                for expected in *b"PDS" {
                    assert_eq!(read_frontend_msg(sock)?.0, expected);
                }
                sock.write_all(
                    &[
                        msg_parse_complete(),
                        msg_param_desc(&[]),
                        msg_row_desc(&[("v", Oid::INT4, Format::Binary)]),
                        msg_ready(b'I'),
                    ]
                    .concat(),
                )?;
                for expected in *b"BH" {
                    assert_eq!(read_frontend_msg(sock)?.0, expected);
                }
                sock.write_all(&msg_bind_complete())?;
                for expected in *b"EH" {
                    assert_eq!(read_frontend_msg(sock)?.0, expected);
                }
                sock.write_all(&msg_error("ERROR", "22012", "division by zero"))?;
                if on_error != OnError::Discard {
                    assert_eq!(read_frontend_msg(sock)?.0, b'S');
                    sock.write_all(&msg_ready(b'I'))?;
                    assert_eq!(read_frontend_msg(sock)?.0, b'X');
                }
                Ok(())
            });
            let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
            let stmt = conn.prepare("SELECT 1/0").await.unwrap();
            let opts = QueryOptions::new(
                QueryLimits::short_queries(),
                ExecutionScheduling::Uninterrupted,
                on_error,
            );
            let mut portal = conn.bind_portal_with(&stmt, &[], opts).await.unwrap();
            let err = portal
                .fetch_for_each(PortalFetchLimits::batch(4), |_| Ok(()))
                .await
                .unwrap_err();
            assert!(matches!(err, Error::Database(e) if e.code() == "22012"));
            match on_error {
                OnError::Discard => {
                    assert!(portal.is_exhausted());
                    drop(portal);
                    assert_eq!(conn.reuse_state(), ReuseState::DiscardOnly);
                    conn.close_local().await.unwrap();
                }
                OnError::RecoverExplicitly => {
                    assert!(!portal.is_exhausted());
                    drop(portal);
                    assert_eq!(conn.reuse_state(), ReuseState::Recoverable);
                    conn.recover_to_ready().await.unwrap();
                    assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);
                    conn.close().await.unwrap();
                }
                OnError::DrainToReady => {
                    assert!(portal.is_exhausted());
                    drop(portal);
                    assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);
                    conn.close().await.unwrap();
                }
            }
            peer.join();
        });
    }

    // 3c. 首条非致命 ErrorResponse 不消耗 max_control_messages 预算（避免满额后丢失数据库诊断），
    //     而异常重复的 ErrorResponse 洪水仍受控制帧预算拦截。
    for duplicate_error in [false, true] {
        run_local(async move {
            let peer = MockPeer::start(move |sock| {
                complete_pg19_startup(sock)?;
                assert_eq!(read_frontend_msg(sock)?.0, b'Q');
                let mut reply = support::backend_frame(b'N', b"VNOTICE\0Mprogress\0\0");
                reply.extend_from_slice(&msg_error("ERROR", "22012", "division by zero"));
                if duplicate_error {
                    reply.extend_from_slice(&msg_error("ERROR", "22012", "duplicate flood"));
                }
                reply.extend_from_slice(&msg_ready(b'I'));
                sock.write_all(&reply)?;
                assert_eq!(read_frontend_msg(sock)?.0, b'X');
                Ok(())
            });
            let mut cfg = peer.config();
            cfg.options.query_limits.max_control_messages = 1;
            let mut conn = Connection::connect_tcp(cfg).await.unwrap();
            let err = conn.simple_execute("SELECT 1/0").await.unwrap_err();
            if duplicate_error {
                assert!(matches!(err, Error::Limit(_)));
            } else {
                assert!(matches!(err, Error::Database(e) if e.code() == "22012"));
            }
            assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);
            conn.close().await.unwrap();
            peer.join();
        });
    }

    // 4. Transaction 与 Connection 的能力对称验证：options / socket_buffer_snapshot / tls_info /
    //    cancel_handle / prepared_statement_* / try_next_notification / bind_portal_with /
    //    copy_in_with / recover_to_ready，以及单次限额覆盖发包前校验。
    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            assert_eq!(read_frontend_msg(sock)?.0, b'Q');
            sock.write_all(&[msg_command_complete("BEGIN"), msg_ready(b'T')].concat())?;

            for expected in *b"PDS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            sock.write_all(
                &[
                    msg_parse_complete(),
                    msg_param_desc(&[]),
                    msg_row_desc(&[("v", Oid::INT4, Format::Binary)]),
                    msg_ready(b'T'),
                ]
                .concat(),
            )?;

            // Transaction::bind_portal_with 完整绑定、拉取与关闭。
            for expected in *b"BH" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            sock.write_all(&msg_bind_complete())?;
            for expected in *b"EH" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            sock.write_all(
                &[
                    msg_data_row(&[Some(&7_i32.to_be_bytes())]),
                    msg_command_complete("SELECT 1"),
                ]
                .concat(),
            )?;
            for expected in *b"CS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            sock.write_all(&[msg_close_complete(), msg_ready(b'T')].concat())?;

            // RowStream 超限后在 Transaction 上直接调用 recover_to_ready。
            for expected in *b"BES" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            sock.write_all(
                &[
                    msg_bind_complete(),
                    msg_data_row(&[Some(&1_i32.to_be_bytes())]),
                    msg_data_row(&[Some(&2_i32.to_be_bytes())]),
                    msg_command_complete("SELECT 2"),
                    msg_ready(b'T'),
                ]
                .concat(),
            )?;

            // 事务内带显式调度的 COPY IN。
            assert_eq!(read_frontend_msg(sock)?.0, b'Q');
            sock.write_all(&support::msg_copy_in_response(0, &[0]))?;
            assert_eq!(read_frontend_msg(sock)?.0, b'c');
            sock.write_all(&[msg_command_complete("COPY 0"), msg_ready(b'T')].concat())?;

            // 混大小写 DEALLOCATE all 同样失效本地预备语句缓存。
            assert_eq!(read_frontend_msg(sock)?.0, b'Q');
            sock.write_all(&[msg_command_complete("DEALLOCATE all"), msg_ready(b'T')].concat())?;

            // 提交事务并正常关闭连接。
            assert_eq!(read_frontend_msg(sock)?.0, b'Q');
            sock.write_all(&[msg_command_complete("COMMIT"), msg_ready(b'I')].concat())?;
            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let mut tx = conn.begin().await.unwrap();
        assert!(tx.cancel_handle().is_some());
        assert_eq!(tx.socket_buffer_snapshot(), None);
        #[cfg(feature = "tls-custom")]
        assert!(tx.tls_info().is_none());
        assert_eq!(
            tx.options().wire_limits.max_request_len,
            WireLimits::standard().max_request_len
        );
        assert!(tx.try_next_notification().is_none());

        let stmt = tx.prepare("SELECT v FROM t").await.unwrap();
        assert_eq!(tx.prepared_statement_count(), 1);
        assert!(tx.prepared_metadata_bytes() > 0);

        // 单次限额覆盖发包前校验（零控制帧 / 零列 / 小于 5 字节包上限均在发包前报错，不发网络包也不毒化连接）。
        let mut zero_ctrl = QueryLimits::short_queries();
        zero_ctrl.max_control_messages = 0;
        let zero_ctrl_opts = QueryOptions::new(
            zero_ctrl,
            ExecutionScheduling::Uninterrupted,
            OnError::DrainToReady,
        );
        assert!(matches!(
            tx.execute_with(&stmt, &[], zero_ctrl_opts).await,
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            tx.simple_execute_with("SELECT 1", zero_ctrl_opts).await,
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            tx.bind_portal_with(&stmt, &[], zero_ctrl_opts).await,
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            tx.recover_to_ready_with(zero_ctrl_opts).await,
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            tx.copy_in(
                "COPY t FROM STDIN",
                CopyInLimits {
                    max_chunks: 0,
                    max_packet_bytes: 64,
                },
            )
            .await,
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            tx.copy_in(
                "COPY t FROM STDIN",
                CopyInLimits {
                    max_chunks: 1,
                    max_packet_bytes: 4,
                },
            )
            .await,
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            tx.copy_out_with(
                "COPY t TO STDOUT",
                CopyOutLimits {
                    max_packet_bytes: 4,
                    max_total_bytes: 64,
                },
                tx.default_query_options(),
            )
            .await,
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            tx.copy_out_with(
                "COPY t TO STDOUT",
                CopyOutLimits::standard(),
                zero_ctrl_opts
            )
            .await,
            Err(Error::InvalidInput(_))
        ));
        let mut zero_cols = QueryLimits::short_queries();
        zero_cols.max_columns = 0;
        assert!(matches!(
            tx.bind_portal_with(
                &stmt,
                &[],
                QueryOptions::new(
                    zero_cols,
                    ExecutionScheduling::Uninterrupted,
                    OnError::DrainToReady,
                ),
            )
            .await,
            Err(Error::Limit(_))
        ));

        // 事务上使用 bind_portal_with 正常拉取与关闭。
        let mut tx_portal = tx
            .bind_portal_with(&stmt, &[], tx.default_query_options())
            .await
            .unwrap();
        let mut got = None;
        let done = tx_portal
            .fetch_for_each(PortalFetchLimits::batch(4), |row| {
                got = Some(row.get::<i32>(0)?);
                Ok(())
            })
            .await
            .unwrap();
        assert!(!done.suspended);
        assert_eq!(got, Some(7));
        tx_portal.close().await.unwrap();

        let mut limits = QueryLimits::short_queries();
        limits.max_rows = 1;
        let opts = QueryOptions::new(
            limits,
            ExecutionScheduling::Uninterrupted,
            OnError::RecoverExplicitly,
        );
        {
            let mut stream = tx.query_stream_with(&stmt, &[], opts).unwrap();
            assert_eq!(
                stream
                    .next_row()
                    .await
                    .unwrap()
                    .unwrap()
                    .get::<i32>(0)
                    .unwrap(),
                1
            );
            assert!(matches!(stream.next_row().await, Err(Error::Limit(_))));
        }
        tx.recover_to_ready().await.unwrap();

        let copy_opts = tx
            .default_query_options()
            .with_scheduling(ExecutionScheduling::Uninterrupted);
        let copy = tx
            .copy_in_with("COPY t FROM STDIN", CopyInLimits::standard(), copy_opts)
            .await
            .unwrap();
        assert_eq!(copy.finish().await.unwrap().rows, 0);

        tx.simple_execute("deallocate all").await.unwrap();
        assert_eq!(tx.prepared_statement_count(), 0);

        tx.commit().await.unwrap();
        conn.close().await.unwrap();
        peer.join();
    });
}

/// 契约验证：
/// 1. 排空期间跨多个 TCP 分包到达的重复非致命 `ErrorResponse` 必须持续计入控制预算，不得随读包重置；
/// 2. `prepare()`、`Portal::bind_portal_with()`、`Portal::close()` 与 `Listener::listen()` 对首条非致命
///    `ErrorResponse` 豁免控制预算，且 `Portal` 排空严格遵循单次覆盖的 `max_control_messages`。
#[test]
fn control_budget_exempts_first_error_and_persists_across_drain_packets() {
    // 1. 多分包排空期间重复非致命 ErrorResponse 必须触发 Error::Limit，不会在分包间重置豁免状态。
    run_local(async {
        let (tx_row1, rx_row1) = std::sync::mpsc::sync_channel::<()>(1);
        let (tx_pkt1, rx_pkt1) = std::sync::mpsc::sync_channel::<()>(1);
        let (tx_release, rx_release) = std::sync::mpsc::sync_channel::<()>(1);
        let peer = MockPeer::start(move |sock| {
            complete_pg19_startup(sock)?;
            for expected in *b"PDS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            sock.write_all(
                &[
                    msg_parse_complete(),
                    msg_param_desc(&[]),
                    msg_row_desc(&[("v", Oid::INT4, Format::Binary)]),
                    msg_ready(b'I'),
                ]
                .concat(),
            )?;

            for expected in *b"BES" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            // 先单独发第 1 行供客户端消费排空缓冲，待客户端确认后再发超限第 2 行 + 首条非致命 ErrorResponse。
            sock.write_all(
                &[
                    msg_bind_complete(),
                    msg_data_row(&[Some(&1_i32.to_be_bytes())]),
                ]
                .concat(),
            )?;
            sock.flush()?;
            rx_row1
                .recv_timeout(support::IO_DEADLINE)
                .map_err(|_| std::io::Error::other("等待客户端消费第 1 行超时"))?;
            sock.write_all(
                &[
                    msg_data_row(&[Some(&2_i32.to_be_bytes())]),
                    msg_error("ERROR", "22012", "first"),
                ]
                .concat(),
            )?;
            sock.flush()?;
            tx_pkt1.send(()).map_err(std::io::Error::other)?;

            // 确定性等待客户端进入 recover_to_ready_with 消费完首包并挂起在下一包读等待，杜绝跨平台 TCP 合包。
            rx_release
                .recv_timeout(support::IO_DEADLINE)
                .map_err(|_| std::io::Error::other("等待客户端排空首包超时"))?;
            sock.write_all(
                &[
                    msg_error("ERROR", "22012", "second"),
                    msg_error("ERROR", "22012", "third"),
                    msg_ready(b'I'),
                ]
                .concat(),
            )?;
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let stmt = conn.prepare("SELECT v FROM t").await.unwrap();
        let mut limits = QueryLimits::short_queries();
        limits.max_rows = 1;
        limits.max_control_messages = 1;
        let opts = QueryOptions::new(
            limits,
            ExecutionScheduling::Uninterrupted,
            OnError::RecoverExplicitly,
        );
        {
            let mut stream = conn.query_stream_with(&stmt, &[], opts).unwrap();
            assert!(stream.next_row().await.unwrap().is_some());
            tx_row1.send(()).unwrap();
            rx_pkt1.recv_timeout(support::IO_DEADLINE).unwrap();
            assert!(matches!(stream.next_row().await, Err(Error::Limit(_))));
        }
        assert_eq!(conn.reuse_state(), ReuseState::Recoverable);
        // 首条 ErrorResponse 豁免，跨包到达的第 2 条计 1、第 3 条计 2 > max_control_messages(1) 必须报 Limit。
        let err = {
            let mut recover_fut = std::pin::pin!(conn.recover_to_ready_with(QueryOptions::new(
                limits,
                ExecutionScheduling::Uninterrupted,
                OnError::RecoverExplicitly,
            )));
            let step =
                compio::time::timeout(std::time::Duration::from_millis(2), recover_fut.as_mut())
                    .await;
            assert!(
                step.is_err(),
                "收到第 2 包前 recover_to_ready_with 必须挂起等待"
            );
            tx_release.send(()).unwrap();
            recover_fut.await.unwrap_err()
        };
        assert!(
            matches!(err, Error::Limit(_)),
            "预期控制预算越限，实际 {err:?}"
        );
        assert_eq!(conn.reuse_state(), ReuseState::DiscardOnly);
        conn.close_local().await.unwrap();
        peer.join();
    });

    // 2. prepare / Portal::bind / Portal::close / Listener 首条非致命 ErrorResponse 豁免控制预算，
    //    且 Portal 排空使用单次覆盖的 max_control_messages（可高于连接默认管理上限）。
    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            let notice = support::backend_frame(b'N', b"VNOTICE\0Mwarn\0\0");

            // 2a. prepare（连接默认管理上限 = 3）：3 条 Notice(3/3) + ErrorResponse(豁免) + Ready -> Database 错误。
            for expected in *b"PDS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            sock.write_all(
                &[
                    notice.clone(),
                    notice.clone(),
                    notice.clone(),
                    msg_error("ERROR", "42601", "syntax error"),
                    msg_ready(b'I'),
                ]
                .concat(),
            )?;

            // 2b. 合法 prepare 供 Portal 测试（ParseComplete + ParameterDescription + RowDescription = 3/3）。
            for expected in *b"PDS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            sock.write_all(
                &[
                    msg_parse_complete(),
                    msg_param_desc(&[]),
                    msg_row_desc(&[("v", Oid::INT4, Format::Binary)]),
                    msg_ready(b'I'),
                ]
                .concat(),
            )?;

            // 2c. Portal::bind_portal_with(max_control_messages=1)：Notice(1/1) + ErrorResponse(豁免) -> 发 Sync -> Ready。
            for expected in *b"BH" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            sock.write_all(&[notice.clone(), msg_error("ERROR", "22P02", "bad bind")].concat())?;
            assert_eq!(read_frontend_msg(sock)?.0, b'S');
            sock.write_all(&msg_ready(b'I'))?;

            // 2d. Portal::bind_portal_with(max_control_messages=6 > 连接默认 3)：fetch 遇本地错误后排空 4 条 Notice + CloseComplete。
            for expected in *b"BH" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            sock.write_all(&msg_bind_complete())?;
            for expected in *b"EH" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            sock.write_all(
                &[
                    msg_data_row(&[Some(&1_i32.to_be_bytes())]),
                    msg_command_complete("SELECT 1"),
                ]
                .concat(),
            )?;
            for expected in *b"CS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            sock.write_all(
                &[
                    notice.clone(),
                    notice.clone(),
                    notice.clone(),
                    notice.clone(),
                    msg_close_complete(),
                    msg_ready(b'I'),
                ]
                .concat(),
            )?;

            // 2e. Portal::close(max_control_messages=1)：Notice(1/1) + ErrorResponse(豁免) + Ready -> 返回 Database 错误并标记 DiscardOnly。
            // 随后在独立连接测试 2f Listener。
            for expected in *b"BH" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            sock.write_all(&msg_bind_complete())?;
            for expected in *b"CS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            sock.write_all(
                &[
                    notice,
                    msg_error("ERROR", "34000", "invalid cursor"),
                    msg_ready(b'I'),
                ]
                .concat(),
            )?;
            Ok(())
        });

        let mut cfg = peer.config();
        cfg.options.query_limits.max_control_messages = 3;
        let mut conn = Connection::connect_tcp(cfg).await.unwrap();

        // 2a. prepare 首条非致命 ErrorResponse 在控制预算打满时仍被豁免，返回 Error::Database 且连接保持空闲。
        let prep_err = conn.prepare("BAD SQL").await.unwrap_err();
        assert!(
            matches!(prep_err, Error::Database(ref d) if d.code() == "42601"),
            "prepare 首条非致命 ErrorResponse 不应被控制预算掩盖，实际 {prep_err:?}"
        );
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

        // 2b. 准备后续游标契约测试共用的合法查询语句。
        let stmt = conn.prepare("SELECT v FROM t").await.unwrap();

        // 2c. bind_portal_with 在单次覆盖 max_control_messages=1 时豁免首条非致命 ErrorResponse。
        let mut lim1 = QueryLimits::short_queries();
        lim1.max_control_messages = 1;
        let opts1 = QueryOptions::new(
            lim1,
            ExecutionScheduling::Uninterrupted,
            OnError::DrainToReady,
        );
        let bind_err = conn.bind_portal_with(&stmt, &[], opts1).await.unwrap_err();
        assert!(
            matches!(bind_err, Error::Database(ref d) if d.code() == "22P02"),
            "Portal::bind 首条非致命 ErrorResponse 必须豁免，实际 {bind_err:?}"
        );
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

        // 2d. Portal 回调报错后排空须遵循单次覆盖的 max_control_messages=6 而非连接默认值 3。
        let mut lim6 = QueryLimits::short_queries();
        lim6.max_control_messages = 6;
        let opts6 = QueryOptions::new(
            lim6,
            ExecutionScheduling::Uninterrupted,
            OnError::DrainToReady,
        );
        let mut portal = conn.bind_portal_with(&stmt, &[], opts6).await.unwrap();
        let fetch_err = portal
            .fetch_for_each(PortalFetchLimits::batch(2), |_| {
                Err(Error::InvalidInput("stop"))
            })
            .await
            .unwrap_err();
        assert!(
            matches!(fetch_err, Error::InvalidInput("stop")),
            "Portal 排空必须遵循单次覆盖的 max_control_messages=6，实际 {fetch_err:?}"
        );
        drop(portal);
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

        // 2e. Portal::close 首条非致命 ErrorResponse 豁免控制预算，连接按契约转入 DiscardOnly。
        let portal = conn.bind_portal_with(&stmt, &[], opts1).await.unwrap();
        let close_err = portal.close().await.unwrap_err();
        assert!(
            matches!(close_err, Error::Database(ref d) if d.code() == "34000"),
            "Portal::close 首条非致命 ErrorResponse 必须豁免，实际 {close_err:?}"
        );
        assert_eq!(conn.reuse_state(), ReuseState::DiscardOnly);
        conn.close_local().await.unwrap();
        peer.join();
    });

    // 2f. Listener::listen（连接默认管理上限=1）：Notice(1/1) + ErrorResponse(豁免) + Ready -> Database 错误。
    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            let notice = support::backend_frame(b'N', b"VNOTICE\0Mwarn\0\0");
            assert_eq!(read_frontend_msg(sock)?.0, b'Q');
            sock.write_all(
                &[
                    notice,
                    msg_error("ERROR", "42501", "listen denied"),
                    msg_ready(b'I'),
                ]
                .concat(),
            )?;
            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });
        let mut cfg = peer.config();
        cfg.options.query_limits.max_control_messages = 1;
        let mut listener = Connection::connect_tcp(cfg)
            .await
            .unwrap()
            .into_listener()
            .unwrap();
        let listen_err = listener.listen("events").await.unwrap_err();
        assert!(
            matches!(listen_err, Error::Database(ref d) if d.code() == "42501"),
            "Listener::listen 首条非致命 ErrorResponse 必须豁免，实际 {listen_err:?}"
        );
        let conn = listener.into_connection();
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);
        conn.close().await.unwrap();
        peer.join();
    });
}

/// 验证 `query_one`/`query_opt` 行数契约、`Portal::fetch_into`、`ScramSha256Auto` 与旧认证拒绝。
#[test]
fn scalar_row_counts_portal_fetch_into_and_auth_policy_contracts() {
    // 1. query_one (0/2 行报错) 与 query_opt (0/1/2 行) + Portal::fetch_into / layout。
    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            for expected in *b"PDS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            sock.write_all(
                &[
                    msg_parse_complete(),
                    msg_param_desc(&[]),
                    msg_row_desc(&[("v", Oid::INT4, Format::Binary)]),
                    msg_ready(b'I'),
                ]
                .concat(),
            )?;

            // (a) query_one 0 行 -> InvalidInput
            for expected in *b"BES" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            sock.write_all(
                &[
                    msg_bind_complete(),
                    msg_command_complete("SELECT 0"),
                    msg_ready(b'I'),
                ]
                .concat(),
            )?;

            // (b) query_one 2 行 -> InvalidInput（排空后连接仍可复用）
            for expected in *b"BES" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            sock.write_all(
                &[
                    msg_bind_complete(),
                    msg_data_row(&[Some(&1_i32.to_be_bytes())]),
                    msg_data_row(&[Some(&2_i32.to_be_bytes())]),
                    msg_command_complete("SELECT 2"),
                    msg_ready(b'I'),
                ]
                .concat(),
            )?;

            // (c) query_opt 0 行 -> Ok(None)
            for expected in *b"BES" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            sock.write_all(
                &[
                    msg_bind_complete(),
                    msg_command_complete("SELECT 0"),
                    msg_ready(b'I'),
                ]
                .concat(),
            )?;

            // (d) query_opt 1 行 -> Ok(Some(7))
            for expected in *b"BES" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            sock.write_all(
                &[
                    msg_bind_complete(),
                    msg_data_row(&[Some(&7_i32.to_be_bytes())]),
                    msg_command_complete("SELECT 1"),
                    msg_ready(b'I'),
                ]
                .concat(),
            )?;

            // (e) query_opt 2 行 -> InvalidInput
            for expected in *b"BES" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            sock.write_all(
                &[
                    msg_bind_complete(),
                    msg_data_row(&[Some(&1_i32.to_be_bytes())]),
                    msg_data_row(&[Some(&2_i32.to_be_bytes())]),
                    msg_command_complete("SELECT 2"),
                    msg_ready(b'I'),
                ]
                .concat(),
            )?;

            // (f) Portal::fetch_into 分批填充 OwnedBatch
            for expected in *b"BH" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            sock.write_all(&msg_bind_complete())?;
            for expected in *b"EH" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            sock.write_all(
                &[
                    msg_data_row(&[Some(&10_i32.to_be_bytes())]),
                    msg_data_row(&[Some(&20_i32.to_be_bytes())]),
                    msg_command_complete("SELECT 2"),
                ]
                .concat(),
            )?;
            for expected in *b"CS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            sock.write_all(&[msg_close_complete(), msg_ready(b'I')].concat())?;

            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let stmt = conn.prepare("SELECT v FROM t").await.unwrap();
        assert!(matches!(
            conn.query_one::<i32>(&stmt, &[]).await,
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            conn.query_one::<i32>(&stmt, &[]).await,
            Err(Error::InvalidInput(_))
        ));
        assert_eq!(conn.query_opt::<i32>(&stmt, &[]).await.unwrap(), None);
        assert_eq!(conn.query_opt::<i32>(&stmt, &[]).await.unwrap(), Some(7));
        assert!(matches!(
            conn.query_opt::<i32>(&stmt, &[]).await,
            Err(Error::InvalidInput(_))
        ));
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

        let mut portal = conn.bind_portal(&stmt, &[]).await.unwrap();
        assert_eq!(portal.layout().len(), 1);
        let mut batch =
            compio_postgres::OwnedBatch::new(1024, compio_postgres::AllocationPolicy::Grow);
        let fetched = portal
            .fetch_into(PortalFetchLimits::batch(4), &mut batch)
            .await
            .unwrap();
        assert!(!fetched.suspended);
        assert_eq!(fetched.rows_returned, 2);
        let got: Vec<i32> = batch.rows().map(|r| r.get::<i32>(0).unwrap()).collect();
        assert_eq!(got, [10, 20]);
        portal.close().await.unwrap();
        conn.close().await.unwrap();
        peer.join();
    });

    // 2. 服务端要求旧式明文密码（code=3）或 MD5（code=5）必须显式返回 Error::Unsupported。
    for auth_code in [3_u32, 5_u32] {
        run_local(async move {
            let peer = MockPeer::start(move |sock| {
                drop(read_startup_packet(sock)?);
                let mut payload = auth_code.to_be_bytes().to_vec();
                if auth_code == 5 {
                    payload.extend_from_slice(&[1, 2, 3, 4]);
                }
                sock.write_all(&support::backend_frame(b'R', &payload))?;
                Ok(())
            });
            let mut cfg = peer.config();
            cfg.auth = AuthenticationPolicy::scram_sha256_auto("secret");
            let err = Connection::connect_tcp(cfg).await.unwrap_err();
            assert!(
                matches!(err, Error::Unsupported(_)),
                "旧认证码 {auth_code} 必须被拒绝为 Unsupported，实际 {err:?}"
            );
            peer.join();
        });
    }
}

#[test]
fn scram_saslprep_all_branches_and_rfc5802_strict_validation() {
    // 1. 验证 SASLprep ASCII、非 ASCII 规范化、控制字符回退以及 ScramSha256Auto 协商契约。
    for (raw_pw, expected_pw, use_auto) in [
        ("Ascii!Pass~42 ", "Ascii!Pass~42 ", false),
        ("café密码", "café密码", false),
        ("bell\u{0007}pw", "bell\u{0007}pw", false),
        ("Auto!Pass42", "Auto!Pass42", true),
    ] {
        let expected_owned = expected_pw.to_owned();
        let raw_owned = raw_pw.to_owned();
        run_local(async move {
            let peer = MockPeer::start(move |sock| {
                let mechs: &[&str] = if use_auto {
                    &["SCRAM-SHA-256-PLUS", "SCRAM-SHA-256"]
                } else {
                    &["SCRAM-SHA-256"]
                };
                complete_scram_sha256_startup(sock, mechs, expected_owned.as_bytes())?;
                assert_eq!(read_frontend_msg(sock)?.0, b'X');
                Ok(())
            });
            let mut cfg = peer.config();
            cfg.auth = if use_auto {
                AuthenticationPolicy::scram_sha256_auto(&raw_owned)
            } else {
                AuthenticationPolicy::scram_sha256(&raw_owned)
            };
            let conn = Connection::connect_tcp(cfg).await.unwrap();
            conn.close().await.unwrap();
            peer.join();
        });
    }

    // 2. RFC 5802 §7 严格语法校验：拒绝前导 '+' / '0' 迭代数、空盐值、以及服务端追加不可打印 nonce。
    for bad_sf in [
        "r={c}srv,s=MDEyMzQ1Njc4OWFiY2RlZg==,i=+4096",
        "r={c}srv,s=MDEyMzQ1Njc4OWFiY2RlZg==,i=04096",
        "r={c}srv,s=,i=4096",
        "r={c} bad,s=MDEyMzQ1Njc4OWFiY2RlZg==,i=4096",
    ] {
        run_local(async move {
            let peer = MockPeer::start(move |sock| {
                drop(read_startup_packet(sock)?);
                sock.write_all(&msg_auth_sasl(&["SCRAM-SHA-256"]))?;
                let (_, c_nonce) = read_scram_client_first(sock)?;
                let sf = bad_sf.replace("{c}", &c_nonce);
                sock.write_all(&msg_auth_sasl_continue(sf.as_bytes()))?;
                Ok(())
            });
            let mut cfg = peer.config();
            cfg.auth = AuthenticationPolicy::scram_sha256("pw");
            let err = Connection::connect_tcp(cfg).await.unwrap_err();
            assert!(
                matches!(err, Error::Authentication(_)),
                "畸形 server-first {bad_sf} 必须拒绝为 Authentication，实际 {err:?}"
            );
            peer.join();
        });
    }
}

#[test]
fn portal_recover_explicitly_preserves_bumped_drain_limits_and_listener_exposes_cancel_handle() {
    // 1. Portal 在 OnError::RecoverExplicitly 回调中止后，close() 必须沿用放大的批次拉取上限排空。
    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            for tag in *b"PDS" {
                assert_eq!(read_frontend_msg(sock)?.0, tag);
            }
            let mut prep = Vec::new();
            prep.extend_from_slice(&msg_parse_complete());
            prep.extend_from_slice(&msg_param_desc(&[]));
            prep.extend_from_slice(&msg_row_desc(&[("v", Oid::INT4, Format::Binary)]));
            prep.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&prep)?;

            assert_eq!(read_frontend_msg(sock)?.0, b'B');
            assert_eq!(read_frontend_msg(sock)?.0, b'H');
            sock.write_all(&msg_bind_complete())?;

            assert_eq!(read_frontend_msg(sock)?.0, b'E');
            assert_eq!(read_frontend_msg(sock)?.0, b'H');
            // 服务端一口气发出 5 行 + PortalSuspended（大于连接默认 max_rows = 2，但在 PortalFetchLimits::batch(8) 内）。
            let mut batch = Vec::new();
            for i in 0_i32..5 {
                batch.extend_from_slice(&msg_data_row(&[Some(&i.to_be_bytes())]));
            }
            batch.extend_from_slice(&support::backend_frame(b's', &[]));
            sock.write_all(&batch)?;

            assert_eq!(read_frontend_msg(sock)?.0, b'C');
            assert_eq!(read_frontend_msg(sock)?.0, b'S');
            let mut done = Vec::new();
            done.extend_from_slice(&support::backend_frame(b'3', &[]));
            done.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&done)?;

            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });

        let mut cfg = peer.config();
        cfg.options.query_limits.max_rows = 2;
        let mut conn = Connection::connect_tcp(cfg).await.unwrap();
        let stmt = conn.prepare("SELECT v").await.unwrap();
        let mut portal = conn
            .bind_portal_with(
                &stmt,
                &[],
                QueryOptions::new(
                    QueryLimits {
                        max_rows: 2,
                        ..QueryLimits::short_queries()
                    },
                    ExecutionScheduling::Uninterrupted,
                    OnError::RecoverExplicitly,
                ),
            )
            .await
            .unwrap();
        let err = portal
            .fetch_for_each(PortalFetchLimits::batch(8), |_| {
                Err(Error::InvalidInput("stop early"))
            })
            .await
            .unwrap_err();
        assert!(matches!(err, Error::InvalidInput("stop early")));
        // 若未继承 PortalFetchLimits::batch(8)，排空其余 4 行会误触发 max_rows=2 超限并毒化连接。
        portal.close().await.unwrap();
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

        // 2. Listener 与 Connection/Transaction 对称暴露 cancel_handle()。
        let listener = conn.into_listener().unwrap();
        assert!(listener.cancel_handle().is_some());
        listener.close().await.unwrap();
        peer.join();
    });
}

/// 验证：
/// 1. `RowStream::finish` 排空未读行时，`QueryCompletion::rows_returned` 仅统计实际交付给调用方的行数，且限额错误遵循 `OnError::RecoverExplicitly`；
/// 2. 服务端在查询或 `Listener::listen` 期间将 `client_encoding` 切换为非 UTF-8 编码时，连接立即进入 `ReuseState::DiscardOnly` 且后续操作返回 `Error::Broken`。
#[test]
fn row_stream_finish_preserves_delivered_rows_and_non_utf8_breaks_transport() {
    // 1. RowStream 仅读取 1 行后调用 finish()：未超限时 QueryCompletion::rows_returned 仅计已交付的 1 行；
    //    排空未读行触发 max_rows=2 超限时按 OnError::RecoverExplicitly 进入 Recoverable 并可通过 recover_to_ready 恢复。
    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            for expected in *b"PDS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            let mut prep = Vec::new();
            prep.extend_from_slice(&msg_parse_complete());
            prep.extend_from_slice(&msg_param_desc(&[]));
            prep.extend_from_slice(&msg_row_desc(&[("v", Oid::INT4, Format::Binary)]));
            prep.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&prep)?;

            for _ in 0..2 {
                for expected in *b"BES" {
                    assert_eq!(read_frontend_msg(sock)?.0, expected);
                }
                let mut reply = Vec::new();
                reply.extend_from_slice(&msg_bind_complete());
                for v in [1_i32, 2, 3] {
                    reply.extend_from_slice(&msg_data_row(&[Some(&v.to_be_bytes())]));
                }
                reply.extend_from_slice(&msg_command_complete("SELECT 3"));
                reply.extend_from_slice(&msg_ready(b'I'));
                sock.write_all(&reply)?;
            }
            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let stmt = conn.prepare("SELECT v FROM t").await.unwrap();

        // 1a. 提前 finish 排空未读行时，rows_returned 仅统计实际交付的 1 行而非全部 3 行。
        let ok_opts = QueryOptions::new(
            QueryLimits {
                max_rows: 10,
                ..QueryLimits::short_queries()
            },
            ExecutionScheduling::Uninterrupted,
            OnError::RecoverExplicitly,
        );
        let mut stream = conn.query_stream_with(&stmt, &[], ok_opts).unwrap();
        let first = stream.next_row().await.unwrap().unwrap();
        assert_eq!(first.get::<i32>(0).unwrap(), 1);
        let completion = stream.finish().await.unwrap();
        assert_eq!(completion.rows_returned, 1);
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

        // 1b. 排空未读第 2、3 行时于第 3 行触发 max_rows=2 超限，且可按 RecoverExplicitly 恢复。
        let limit_opts = QueryOptions::new(
            QueryLimits {
                max_rows: 2,
                ..QueryLimits::short_queries()
            },
            ExecutionScheduling::Uninterrupted,
            OnError::RecoverExplicitly,
        );
        let mut stream = conn.query_stream_with(&stmt, &[], limit_opts).unwrap();
        let first = stream.next_row().await.unwrap().unwrap();
        assert_eq!(first.get::<i32>(0).unwrap(), 1);
        let err = stream.finish().await.unwrap_err();
        assert!(matches!(err, Error::Limit("query exceeded max_rows")));
        assert_eq!(conn.reuse_state(), ReuseState::Recoverable);
        conn.recover_to_ready().await.unwrap();
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);
        conn.close().await.unwrap();
        peer.join();
    });

    // 2. 非 UTF-8 client_encoding 在查询与 Listener::listen 均同步将连接置为 DiscardOnly 且后续调用返回 Broken。
    run_local(async {
        let peer = MockPeer::start_multi(2, |idx, sock| {
            complete_pg19_startup(sock)?;
            if idx == 0 {
                for expected in *b"PDS" {
                    assert_eq!(read_frontend_msg(sock)?.0, expected);
                }
                let mut prep = Vec::new();
                prep.extend_from_slice(&msg_parse_complete());
                prep.extend_from_slice(&msg_param_desc(&[]));
                prep.extend_from_slice(&msg_row_desc(&[("v", Oid::INT4, Format::Binary)]));
                prep.extend_from_slice(&msg_ready(b'I'));
                sock.write_all(&prep)?;
                for expected in *b"BES" {
                    assert_eq!(read_frontend_msg(sock)?.0, expected);
                }
            } else {
                assert_eq!(read_frontend_msg(sock)?.0, b'Q');
            }
            sock.write_all(&msg_param_status("client_encoding", "LATIN1"))?;
            Ok(())
        });

        // 2a. 标量查询路径
        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let stmt = conn.prepare("SELECT 1").await.unwrap();
        let err = conn.query_one::<i32>(&stmt, &[]).await.unwrap_err();
        assert!(matches!(err, Error::Unsupported(_)));
        assert_eq!(conn.reuse_state(), ReuseState::DiscardOnly);
        assert!(matches!(
            conn.query_one::<i32>(&stmt, &[]).await,
            Err(Error::Broken)
        ));
        conn.close_local().await.unwrap();

        // 2b. Listener::listen 路径
        let conn2 = Connection::connect_tcp(peer.config()).await.unwrap();
        let mut listener = conn2.into_listener().unwrap();
        let err = listener.listen("events").await.unwrap_err();
        assert!(matches!(err, Error::Unsupported(_)));
        assert_eq!(listener.reuse_state(), ReuseState::DiscardOnly);
        assert!(matches!(
            listener.listen("events").await,
            Err(Error::Broken)
        ));
        listener.close_local().await.unwrap();
        peer.join();
    });
}

/// 验证：
/// 1. `Listener::listen` 在途被取消后连接立即进入 `ReuseState::DiscardOnly`；
/// 2. `Listener::next_notification` 收到空闲期非致命 `ErrorResponse` 后将连接标为不可复用；
/// 3. 启动握手在 `AuthenticationOk` 之前收到 `NotificationResponse` 时按协议错误拒绝；
/// 4. 多列 `RowLayout`、`Connection::query_stream`、`Executor::pipeline_window` 泛型入口与配置 `with_*` 链式方法契约。
#[test]
fn listener_cancel_idle_error_preauth_notify_and_api_symmetry_contracts() {
    // 1. Listener::listen 取消安全：发送 LISTEN 后未收到 ReadyForQuery 即取消，必须标记 DiscardOnly。
    run_local(async {
        let (tx_read, rx_read) = std::sync::mpsc::sync_channel::<()>(1);
        let (tx, rx) = std::sync::mpsc::sync_channel::<()>(1);
        let peer = MockPeer::start(move |sock| {
            complete_pg19_startup(sock)?;
            assert_eq!(read_frontend_msg(sock)?.0, b'Q');
            tx_read.send(()).map_err(std::io::Error::other)?;
            rx.recv_timeout(support::IO_DEADLINE)
                .map_err(std::io::Error::other)?;
            Ok(())
        });
        let conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let mut listener = conn.into_listener().unwrap();
        {
            let mut fut = std::pin::pin!(listener.listen("cancel_chan"));
            let deadline = std::time::Instant::now() + support::IO_DEADLINE;
            loop {
                let step =
                    compio::time::timeout(std::time::Duration::from_millis(2), fut.as_mut()).await;
                assert!(step.is_err(), "模拟对端未回包前 listen 必须保持 Pending");
                if rx_read.try_recv().is_ok() {
                    break;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "等待模拟对端读取 LISTEN 报文超时"
                );
            }
        }
        tx.send(()).unwrap();
        assert_eq!(listener.reuse_state(), ReuseState::DiscardOnly);
        listener.close_local().await.unwrap();
        peer.join();
    });

    // 2. Listener::next_notification 收到空闲期非致命 ErrorResponse 必须毒化连接。
    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            sock.write_all(&msg_error("ERROR", "XX000", "unexpected idle error"))?;
            Ok(())
        });
        let conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let mut listener = conn.into_listener().unwrap();
        let err = listener.next_notification().await.unwrap_err();
        assert!(matches!(err, Error::Database(_)));
        assert_eq!(listener.reuse_state(), ReuseState::DiscardOnly);
        assert!(matches!(
            listener.next_notification().await,
            Err(Error::Broken)
        ));
        listener.close_local().await.unwrap();
        peer.join();
    });

    // 3. 认证完成前到达 NotificationResponse 必须按协议错误拒绝。
    run_local(async {
        let peer = MockPeer::start(|sock| {
            drop(read_startup_packet(sock)?);
            sock.write_all(&msg_notification(42, "early", "payload"))?;
            Ok(())
        });
        let err = Connection::connect_tcp(peer.config()).await.unwrap_err();
        assert!(matches!(err, Error::Protocol(_)));
        peer.join();
    });

    // 4. 9 列堆布局 RowLayout + query_stream 默认入口 + Executor::pipeline_window 泛型调用 + with_* 构建器对称性。
    use std::num::NonZeroUsize;

    use compio_postgres::{
        ConnectionOptions, PipelineControl, PipelineOptions, PipelineSupply, PrepareSpec,
        PreparedStatement, SendPolicy, StatementLimits, SyncMode,
    };

    async fn run_generic_pipeline<E: Executor>(
        exec: &mut E,
        stmt: &PreparedStatement,
    ) -> Result<Vec<i32>, Error> {
        let mut submitted = false;
        let mut values = Vec::new();
        let opts = PipelineOptions::per_statement(
            NonZeroUsize::new(1).unwrap(),
            ExecutionScheduling::Cooperative {
                max_work_per_turn: NonZeroUsize::new(8).unwrap(),
            },
        )
        .with_sync(SyncMode::PerStatement)
        .with_max_inflight(NonZeroUsize::new(2).unwrap())
        .with_scheduling(ExecutionScheduling::Uninterrupted)
        .with_member_limits(QueryLimits::short_queries())
        .with_on_error(OnError::DrainToReady);
        exec.pipeline_window(
            opts,
            |stage| {
                if !submitted {
                    submitted = true;
                    stage.push(stmt, &[])
                } else {
                    Ok(PipelineSupply::Exhausted)
                }
            },
            |_, row| {
                values.push(row.get::<i32>(0)?);
                values.push(row.get::<i32>(8)?);
                Ok(PipelineControl::Continue)
            },
            |_, _| Ok(PipelineControl::Continue),
        )
        .await?;
        Ok(values)
    }

    run_local(async {
        let cols: Vec<(&str, Oid, Format)> = (0..9)
            .map(|i| {
                (
                    match i {
                        0 => "c0",
                        1 => "c1",
                        2 => "c2",
                        3 => "c3",
                        4 => "c4",
                        5 => "c5",
                        6 => "c6",
                        7 => "c7",
                        _ => "c8",
                    },
                    Oid::INT4,
                    Format::Binary,
                )
            })
            .collect();
        let row_bytes: Vec<[u8; 4]> = (100_i32..109_i32).map(i32::to_be_bytes).collect();
        let cols_peer = cols.clone();
        let row_fields_owned: Vec<Vec<u8>> = row_bytes.iter().map(|b| b.to_vec()).collect();
        let peer = MockPeer::start(move |sock| {
            complete_pg19_startup(sock)?;
            for expected in *b"PDS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            let mut prep = Vec::new();
            prep.extend_from_slice(&msg_parse_complete());
            prep.extend_from_slice(&msg_param_desc(&[]));
            prep.extend_from_slice(&msg_row_desc(&cols_peer));
            prep.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&prep)?;

            let fields: Vec<Option<&[u8]>> = row_fields_owned
                .iter()
                .map(|b| Some(b.as_slice()))
                .collect();
            // 两次执行：1) query_stream 默认入口；2) Executor::pipeline_window 泛型入口。
            for _ in 0..2 {
                for expected in *b"BES" {
                    assert_eq!(read_frontend_msg(sock)?.0, expected);
                }
                let mut resp = Vec::new();
                resp.extend_from_slice(&msg_bind_complete());
                resp.extend_from_slice(&msg_data_row(&fields));
                resp.extend_from_slice(&msg_command_complete("SELECT 1"));
                resp.extend_from_slice(&msg_ready(b'I'));
                sock.write_all(&resp)?;
            }
            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });

        let opts = ConnectionOptions::internet_service()
            .with_wire_limits(WireLimits::standard())
            .with_statement_limits(StatementLimits::standard())
            .with_query_limits(QueryLimits::short_queries())
            .with_scheduling(ExecutionScheduling::Uninterrupted)
            .with_default_on_error(OnError::DrainToReady);
        let qopts = QueryOptions::new(
            QueryLimits::short_queries(),
            ExecutionScheduling::Uninterrupted,
            OnError::DrainToReady,
        )
        .with_limits(QueryLimits::short_queries())
        .with_scheduling(ExecutionScheduling::Uninterrupted)
        .with_on_error(OnError::DrainToReady);
        assert!(qopts.validate().is_ok());

        // 验证 ConnectionOptions::validate 前置拦截非法 startup_parameters 与 PrepareSpec 构建器对称性。
        let mut bad_reserved = opts.clone();
        bad_reserved
            .startup_parameters
            .push(("user".to_owned(), "other".to_owned()));
        assert!(matches!(
            bad_reserved.validate(),
            Err(Error::InvalidInput(_))
        ));
        let mut bad_dup = opts.clone();
        bad_dup
            .startup_parameters
            .push(("application_name".to_owned(), "a".to_owned()));
        bad_dup
            .startup_parameters
            .push(("application_name".to_owned(), "b".to_owned()));
        assert!(matches!(bad_dup.validate(), Err(Error::InvalidInput(_))));
        let spec = PrepareSpec::new("SELECT $1::int4")
            .with_param_types(&[Oid::INT4])
            .with_result_formats(ResultFormats::BINARY);
        assert_eq!(spec.param_types, &[Oid::INT4]);
        // 验证 TcpOptions::with_no_delay 与 encode_range 对文本格式 NULL 边界值的拒绝契约。
        let tcp_opt = compio_postgres::TcpOptions::low_latency()
            .with_no_delay(compio_postgres::TcpNoDelay::Disabled);
        assert_eq!(tcp_opt.no_delay, compio_postgres::TcpNoDelay::Disabled);
        let text_null_bound = Parameter::null_with_format(Oid::INT4, Format::Text);
        let range_err = compio_postgres::types::encode_range(
            compio_postgres::types::RangeLayout {
                oid: Oid::INT4RANGE,
                subtype_oid: Oid::INT4,
            },
            &compio_postgres::types::RangeValue::Bounded {
                lower: std::ops::Bound::Included(text_null_bound),
                upper: std::ops::Bound::Unbounded,
            },
            1024,
        )
        .unwrap_err();
        assert!(matches!(range_err, CodecError::UnexpectedNull));

        let mut cfg = peer.config();
        cfg.options = opts;
        let mut conn = Connection::connect_tcp(cfg).await.unwrap();
        let stmt = conn.prepare("SELECT c0..c8").await.unwrap();

        // 默认 query_stream 入口 + 9 列堆布局验证（首列 0 与末列 8）。
        let mut stream = conn.query_stream(&stmt, &[]).unwrap();
        let row = stream.next_row().await.unwrap().unwrap();
        assert_eq!(row.len(), row_bytes.len());
        assert_eq!(row.get::<i32>(0).unwrap(), 100);
        assert_eq!(row.get::<i32>(8).unwrap(), 108);
        assert!(stream.next_row().await.unwrap().is_none());
        stream.finish().await.unwrap();

        // 通过 &mut impl Executor 调用 pipeline_window，并验证 Listener 对称管理入口。
        let vals = run_generic_pipeline(&mut conn, &stmt).await.unwrap();
        assert_eq!(vals, vec![100, 108]);
        let mut listener = conn.into_listener().unwrap();
        assert_eq!(listener.prepared_statement_count(), 1);
        assert!(listener.prepared_metadata_bytes() > 0);
        listener
            .set_send_policy(SendPolicy::CoalesceBuffered)
            .unwrap();
        assert_eq!(listener.send_policy(), SendPolicy::CoalesceBuffered);
        listener.trim_buffers().unwrap();
        let conn = listener.into_connection();
        conn.close().await.unwrap();
        peer.join();
    });
}

#[test]
fn prepared_transaction_single_roundtrip_commit_rollback_and_recovery() {
    use compio_postgres::PipelineRequest;
    use std::pin::pin;
    use std::sync::mpsc::sync_channel;

    run_local(async {
        let (tx_peer_read, rx_peer_read) = sync_channel::<()>(1);
        let (tx_dropped, rx_dropped) = sync_channel::<()>(1);
        let peer = MockPeer::start(move |sock| {
            complete_pg19_startup(sock)?;

            // 1. prepare_transaction_with: 批量预备 BEGIN REPEATABLE READ、COMMIT 与 ROLLBACK（逐成员独立 Sync）。
            for expected in *b"PDSPDSPDS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            let mut prep_tx = Vec::new();
            for _ in 0..3 {
                prep_tx.extend_from_slice(&msg_parse_complete());
                prep_tx.extend_from_slice(&msg_param_desc(&[]));
                prep_tx.extend_from_slice(&msg_no_data());
                prep_tx.extend_from_slice(&msg_ready(b'I'));
            }
            sock.write_all(&prep_tx)?;

            // 2. 预备 UPDATE ($1, $2) 与 SELECT ($1)。
            for expected in *b"PDS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            let mut prep_upd = Vec::new();
            prep_upd.extend_from_slice(&msg_parse_complete());
            prep_upd.extend_from_slice(&msg_param_desc(&[Oid::INT4, Oid::INT4]));
            prep_upd.extend_from_slice(&msg_no_data());
            prep_upd.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&prep_upd)?;

            for expected in *b"PDS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            let mut prep_sel = Vec::new();
            prep_sel.extend_from_slice(&msg_parse_complete());
            prep_sel.extend_from_slice(&msg_param_desc(&[Oid::INT4]));
            prep_sel.extend_from_slice(&msg_row_desc(&[("v", Oid::INT4, Format::Binary)]));
            prep_sel.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&prep_sel)?;

            // 3. execute_transaction 单语句成功：单批次仅末尾单一 Sync，收到 B, E, B, E, B, E, S。
            for expected in *b"BEBEBES" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            let mut ok_single = Vec::new();
            ok_single.extend_from_slice(&msg_bind_complete());
            ok_single.extend_from_slice(&msg_command_complete("BEGIN"));
            ok_single.extend_from_slice(&msg_bind_complete());
            ok_single.extend_from_slice(&msg_command_complete("UPDATE 1"));
            ok_single.extend_from_slice(&msg_bind_complete());
            ok_single.extend_from_slice(&msg_command_complete("COMMIT"));
            ok_single.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&ok_single)?;

            // 4. pipeline_transaction_collect 双语句成功：B, E (BEGIN), B, E (UPD), B, E (SEL), B, E, S (COMMIT)。
            for expected in *b"BEBEBEBES" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            let mut ok_multi = Vec::new();
            ok_multi.extend_from_slice(&msg_bind_complete());
            ok_multi.extend_from_slice(&msg_command_complete("BEGIN"));
            ok_multi.extend_from_slice(&msg_bind_complete());
            ok_multi.extend_from_slice(&msg_command_complete("UPDATE 1"));
            ok_multi.extend_from_slice(&msg_bind_complete());
            ok_multi.extend_from_slice(&msg_data_row(&[Some(&42_i32.to_be_bytes())]));
            ok_multi.extend_from_slice(&msg_command_complete("SELECT 1"));
            ok_multi.extend_from_slice(&msg_bind_complete());
            ok_multi.extend_from_slice(&msg_command_complete("COMMIT"));
            ok_multi.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&ok_multi)?;

            // 5. 语句 1 发生唯一键冲突 23505：服务端跳过语句 2 与同批 COMMIT 返回 ReadyForQuery('E')，
            // 客户端随即发送已预备 ROLLBACK (B, E, S) 使连接恢复至 Idle ('I')。
            for expected in *b"BEBEBEBES" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            let mut sql_err_rb = Vec::new();
            sql_err_rb.extend_from_slice(&msg_bind_complete());
            sql_err_rb.extend_from_slice(&msg_command_complete("BEGIN"));
            sql_err_rb.extend_from_slice(&msg_bind_complete());
            sql_err_rb.extend_from_slice(&msg_error("ERROR", "23505", "duplicate key"));
            sql_err_rb.extend_from_slice(&msg_ready(b'E'));
            sock.write_all(&sql_err_rb)?;

            for expected in *b"BES" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            let mut rb_reply = Vec::new();
            rb_reply.extend_from_slice(&msg_bind_complete());
            rb_reply.extend_from_slice(&msg_command_complete("ROLLBACK"));
            rb_reply.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&rb_reply)?;

            // 6. COMMIT 阶段延迟外键约束失败 23503：COMMIT 报 ErrorResponse 后直接回到 'I'，无需额外回滚往返。
            for expected in *b"BEBEBES" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            let mut commit_err = Vec::new();
            commit_err.extend_from_slice(&msg_bind_complete());
            commit_err.extend_from_slice(&msg_command_complete("BEGIN"));
            commit_err.extend_from_slice(&msg_bind_complete());
            commit_err.extend_from_slice(&msg_command_complete("UPDATE 1"));
            commit_err.extend_from_slice(&msg_bind_complete());
            commit_err.extend_from_slice(&msg_error("ERROR", "23503", "deferred fk violation"));
            commit_err.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&commit_err)?;

            // 7. Future 在途取消后经 recover_to_ready 完整排空单个 Sync 边界。
            for expected in *b"BEBEBES" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            tx_peer_read.send(()).map_err(std::io::Error::other)?;
            rx_dropped
                .recv_timeout(support::IO_DEADLINE)
                .map_err(std::io::Error::other)?;
            sock.write_all(&ok_single)?;

            // 8. query_transaction_one / query_transaction_opt / query_transaction_collect 单往返标量与收集。
            for reply_val in [Some(77_i32), None, Some(88_i32)] {
                for expected in *b"BEBEBES" {
                    assert_eq!(read_frontend_msg(sock)?.0, expected);
                }
                let mut tx_sel = Vec::new();
                tx_sel.extend_from_slice(&msg_bind_complete());
                tx_sel.extend_from_slice(&msg_command_complete("BEGIN"));
                tx_sel.extend_from_slice(&msg_bind_complete());
                if let Some(v) = reply_val {
                    tx_sel.extend_from_slice(&msg_data_row(&[Some(&v.to_be_bytes())]));
                    tx_sel.extend_from_slice(&msg_command_complete("SELECT 1"));
                } else {
                    tx_sel.extend_from_slice(&msg_command_complete("SELECT 0"));
                }
                tx_sel.extend_from_slice(&msg_bind_complete());
                tx_sel.extend_from_slice(&msg_command_complete("COMMIT"));
                tx_sel.extend_from_slice(&msg_ready(b'I'));
                sock.write_all(&tx_sel)?;
            }

            // 9. close_transaction 关闭三条命名预备语句。
            for expected in *b"CCCS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            let mut close_reply = Vec::new();
            close_reply.extend_from_slice(&msg_close_complete());
            close_reply.extend_from_slice(&msg_close_complete());
            close_reply.extend_from_slice(&msg_close_complete());
            close_reply.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&close_reply)?;

            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let tx_opts =
            TransactionOptions::default_server().with_isolation(IsolationLevel::RepeatableRead);
        let tx = conn.prepare_transaction_with(tx_opts).await.unwrap();
        assert_eq!(tx.options(), tx_opts);
        assert_eq!(
            tx.begin_statement().storage(),
            PreparedStatementStorage::Named
        );
        assert_eq!(
            tx.commit_statement().storage(),
            PreparedStatementStorage::Named
        );
        assert_eq!(
            tx.rollback_statement().storage(),
            PreparedStatementStorage::Named
        );

        let upd = conn
            .prepare("UPDATE bench_kv SET v = $2 WHERE id = $1")
            .await
            .unwrap();
        let sel = conn
            .prepare("SELECT v FROM bench_kv WHERE id = $1")
            .await
            .unwrap();

        let comp = conn
            .execute_transaction(
                &tx,
                &upd,
                &[Parameter::from(1_i32), Parameter::from(10_i32)],
            )
            .await
            .unwrap();
        assert_eq!(comp.rows_affected, Some(1));
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);
        assert_eq!(conn.transaction_status(), TransactionStatus::Idle);

        let p1 = [Parameter::from(1_i32), Parameter::from(20_i32)];
        let p2 = [Parameter::from(1_i32)];
        let reqs = [
            PipelineRequest::new(&upd, &p1),
            PipelineRequest::new(&sel, &p2),
        ];
        let batches = conn
            .pipeline_transaction_collect(&tx, &reqs, 4096)
            .await
            .unwrap();
        assert_eq!(batches.len(), 2);
        assert_eq!(batches[0].1.rows_affected, Some(1));
        assert_eq!(batches[1].1.rows_returned, 1);
        assert_eq!(
            batches[1].0.rows().next().unwrap().get::<i32>(0).unwrap(),
            42
        );
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

        let mut reused_out = batches;
        let err = conn
            .pipeline_transaction_collect_into_with(
                &tx,
                &reqs,
                conn.default_query_options(),
                4096,
                &mut reused_out,
            )
            .await
            .unwrap_err();
        assert!(reused_out.is_empty());
        assert!(matches!(err, Error::Database(ref dbe) if dbe.code() == "23505"));
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);
        assert_eq!(conn.transaction_status(), TransactionStatus::Idle);

        let err_commit = conn.execute_transaction(&tx, &upd, &p1).await.unwrap_err();
        assert!(matches!(err_commit, Error::Database(ref dbe) if dbe.code() == "23503"));
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);
        assert_eq!(conn.transaction_status(), TransactionStatus::Idle);

        {
            let mut fut = pin!(conn.execute_transaction(&tx, &upd, &p1));
            let deadline = std::time::Instant::now() + support::IO_DEADLINE;
            loop {
                let step =
                    compio::time::timeout(std::time::Duration::from_millis(2), fut.as_mut()).await;
                assert!(
                    step.is_err(),
                    "对端放行响应前 execute_transaction 必须保持 Pending"
                );
                if rx_peer_read.try_recv().is_ok() {
                    break;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "等待模拟对端读取单往返事务请求超时"
                );
            }
        }
        assert_eq!(conn.reuse_state(), ReuseState::Recoverable);
        tx_dropped.send(()).unwrap();
        conn.recover_to_ready().await.unwrap();
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

        let got_one: i32 = conn.query_transaction_one(&tx, &sel, &p2).await.unwrap();
        assert_eq!(got_one, 77);
        let got_none: Option<i32> = conn.query_transaction_opt(&tx, &sel, &p2).await.unwrap();
        assert_eq!(got_none, None);
        let (got_batch, got_comp) = conn
            .query_transaction_collect(&tx, &sel, &p2)
            .await
            .unwrap();
        assert_eq!(got_comp.rows_returned, 1);
        assert_eq!(got_batch.rows().next().unwrap().get::<i32>(0).unwrap(), 88);
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

        conn.close_transaction(&tx).await.unwrap();
        conn.close().await.unwrap();
        peer.join();
    });
}

#[test]
fn connection_rollback_and_prepared_tx_local_err_auto_rollback_contracts() {
    use compio_postgres::PipelineRequest;

    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;

            // 1. 预备单往返事务语句：BEGIN、COMMIT 与 ROLLBACK。
            for expected in *b"PDSPDSPDS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            let mut prep_tx = Vec::new();
            for _ in 0..3 {
                prep_tx.extend_from_slice(&msg_parse_complete());
                prep_tx.extend_from_slice(&msg_param_desc(&[]));
                prep_tx.extend_from_slice(&msg_no_data());
                prep_tx.extend_from_slice(&msg_ready(b'I'));
            }
            sock.write_all(&prep_tx)?;

            // 2. 预备单列查询语句 SELECT v。
            for expected in *b"PDS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            let mut prep_sel = Vec::new();
            prep_sel.extend_from_slice(&msg_parse_complete());
            prep_sel.extend_from_slice(&msg_param_desc(&[]));
            prep_sel.extend_from_slice(&msg_row_desc(&[("v", Oid::INT4, Format::Binary)]));
            prep_sel.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&prep_sel)?;

            // 3. begin() 丢弃守卫后使用 conn.rollback() 简单协议回滚。
            assert_eq!(read_frontend_msg(sock)?.0, b'Q');
            sock.write_all(&[msg_command_complete("BEGIN"), msg_ready(b'T')].concat())?;
            assert_eq!(read_frontend_msg(sock)?.0, b'Q');
            sock.write_all(&[msg_command_complete("ROLLBACK"), msg_ready(b'I')].concat())?;

            // 4. begin() 进入失败事务态 ('E') 后丢弃守卫，使用 conn.rollback_transaction(&tx) 扩展协议回滚。
            assert_eq!(read_frontend_msg(sock)?.0, b'Q');
            sock.write_all(&[msg_command_complete("BEGIN"), msg_ready(b'T')].concat())?;
            assert_eq!(read_frontend_msg(sock)?.0, b'Q');
            sock.write_all(
                &[
                    msg_error("ERROR", "22012", "division by zero"),
                    msg_ready(b'E'),
                ]
                .concat(),
            )?;
            for expected in *b"BES" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            sock.write_all(
                &[
                    msg_bind_complete(),
                    msg_command_complete("ROLLBACK"),
                    msg_ready(b'I'),
                ]
                .concat(),
            )?;

            // 5. PreparedTransaction 中 BEGIN 成功后，第 1 条语句超本地 max_rows=1 触发 LocalErr，
            // 第 2 条语句返回服务端错误令 ReadyForQuery 停在 'E'；DrainToReady 必须自动补发已预备 ROLLBACK 恢复至 'I'。
            for expected in *b"BEBEBEBES" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            let mut local_err_tx = Vec::new();
            local_err_tx.extend_from_slice(&msg_bind_complete());
            local_err_tx.extend_from_slice(&msg_command_complete("BEGIN"));
            local_err_tx.extend_from_slice(&msg_bind_complete());
            local_err_tx.extend_from_slice(&msg_data_row(&[Some(&1_i32.to_be_bytes())]));
            local_err_tx.extend_from_slice(&msg_data_row(&[Some(&2_i32.to_be_bytes())]));
            local_err_tx.extend_from_slice(&msg_command_complete("SELECT 2"));
            local_err_tx.extend_from_slice(&msg_bind_complete());
            local_err_tx.extend_from_slice(&msg_error("ERROR", "23505", "dup after local limit"));
            local_err_tx.extend_from_slice(&msg_ready(b'E'));
            sock.write_all(&local_err_tx)?;

            for expected in *b"BES" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            sock.write_all(
                &[
                    msg_bind_complete(),
                    msg_command_complete("ROLLBACK"),
                    msg_ready(b'I'),
                ]
                .concat(),
            )?;

            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let tx = conn.prepare_transaction().await.unwrap();
        let sel = conn.prepare("SELECT v").await.unwrap();

        // 空闲态调用 rollback / rollback_transaction 必须在本地直接拒绝而不发包。
        assert!(matches!(conn.rollback().await, Err(Error::InvalidInput(_))));
        assert!(matches!(
            conn.rollback_transaction(&tx).await,
            Err(Error::InvalidInput(_))
        ));

        // 丢弃未提交的 Transaction 句柄后连接处于 Recoverable 事务态，可通过 Connection::rollback 显式回滚至 ProtocolIdle。
        {
            let guard = conn.begin().await.unwrap();
            assert_eq!(guard.transaction_status(), TransactionStatus::InTransaction);
        }
        assert_eq!(conn.transaction_status(), TransactionStatus::InTransaction);
        assert_eq!(conn.reuse_state(), ReuseState::Recoverable);
        conn.rollback().await.unwrap();
        assert_eq!(conn.transaction_status(), TransactionStatus::Idle);
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

        // 失败事务态 ('E') 丢弃守卫后通过预备 ROLLBACK 单往返恢复。
        {
            let mut guard = conn.begin().await.unwrap();
            assert!(matches!(
                guard.simple_execute("SELECT 1/0").await,
                Err(Error::Database(_))
            ));
            assert_eq!(
                guard.transaction_status(),
                TransactionStatus::FailedTransaction
            );
        }
        assert_eq!(
            conn.transaction_status(),
            TransactionStatus::FailedTransaction
        );
        conn.rollback_transaction(&tx).await.unwrap();
        assert_eq!(conn.transaction_status(), TransactionStatus::Idle);
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

        // PreparedTransaction 本地限额中止 + 排空后停在 'E' -> 自动执行 tx.rollback 恢复 ProtocolIdle。
        let mut small_limits = QueryLimits::short_queries();
        small_limits.max_rows = 1;
        let qopts = QueryOptions::new(
            small_limits,
            ExecutionScheduling::Uninterrupted,
            OnError::DrainToReady,
        );
        let reqs = [
            PipelineRequest::new(&sel, &[]),
            PipelineRequest::new(&sel, &[]),
        ];
        let err = conn
            .pipeline_transaction_collect_with(&tx, &reqs, qopts, 4096)
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Limit(_)));
        assert_eq!(conn.transaction_status(), TransactionStatus::Idle);
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

        conn.close().await.unwrap();
        peer.join();
    });
}

#[test]
fn prepared_tx_recover_explicitly_all_query_variants_owned_rows_rev_and_portal_discard_contracts() {
    let peer = MockPeer::start(|sock| {
        complete_pg19_startup(sock)?;

        // 1. prepare_transaction：3 条命名语句 BEGIN / COMMIT / ROLLBACK。
        for expected in *b"PDSPDSPDS" {
            assert_eq!(read_frontend_msg(sock)?.0, expected);
        }
        let mut prep_tx = Vec::new();
        for _ in 0..3 {
            prep_tx.extend_from_slice(&msg_parse_complete());
            prep_tx.extend_from_slice(&msg_param_desc(&[]));
            prep_tx.extend_from_slice(&msg_no_data());
            prep_tx.extend_from_slice(&msg_ready(b'I'));
        }
        sock.write_all(&prep_tx)?;

        // 2. prepare_batch_with（含超过默认 256 列的 260 列宽表语句 + 无关语句关闭）。
        for expected in *b"PDSPDS" {
            assert_eq!(read_frontend_msg(sock)?.0, expected);
        }
        let mut prep_pair = Vec::new();
        prep_pair.extend_from_slice(&msg_parse_complete());
        prep_pair.extend_from_slice(&msg_param_desc(&[Oid::INT4]));
        prep_pair.extend_from_slice(&msg_row_desc(&[("v", Oid::INT4, Format::Binary)]));
        prep_pair.extend_from_slice(&msg_ready(b'I'));

        let wide_cols: Vec<(&str, Oid, Format)> =
            (0..260).map(|_| ("c", Oid::INT4, Format::Binary)).collect();
        prep_pair.extend_from_slice(&msg_parse_complete());
        prep_pair.extend_from_slice(&msg_param_desc(&[]));
        prep_pair.extend_from_slice(&msg_row_desc(&wide_cols));
        prep_pair.extend_from_slice(&msg_ready(b'I'));
        sock.write_all(&prep_pair)?;

        for expected in *b"CS" {
            assert_eq!(read_frontend_msg(sock)?.0, expected);
        }
        sock.write_all(&[msg_close_complete(), msg_ready(b'I')].concat())?;

        // 3. query_transaction_one_with -> 返回单行 42。
        for expected in *b"BEBEBES" {
            assert_eq!(read_frontend_msg(sock)?.0, expected);
        }
        sock.write_all(
            &[
                msg_bind_complete(),
                msg_command_complete("BEGIN"),
                msg_bind_complete(),
                msg_data_row(&[Some(&42_i32.to_be_bytes())]),
                msg_command_complete("SELECT 1"),
                msg_bind_complete(),
                msg_command_complete("COMMIT"),
                msg_ready(b'I'),
            ]
            .concat(),
        )?;

        // 4. query_transaction_opt_with -> 返回 0 行 None。
        for expected in *b"BEBEBES" {
            assert_eq!(read_frontend_msg(sock)?.0, expected);
        }
        sock.write_all(
            &[
                msg_bind_complete(),
                msg_command_complete("BEGIN"),
                msg_bind_complete(),
                msg_command_complete("SELECT 0"),
                msg_bind_complete(),
                msg_command_complete("COMMIT"),
                msg_ready(b'I'),
            ]
            .concat(),
        )?;

        // 5. query_transaction_collect_into_with -> 返回 4 行 [10, 20, 30, 40]，供验证 OwnedRows 双向迭代。
        for expected in *b"BEBEBES" {
            assert_eq!(read_frontend_msg(sock)?.0, expected);
        }
        sock.write_all(
            &[
                msg_bind_complete(),
                msg_command_complete("BEGIN"),
                msg_bind_complete(),
                msg_data_row(&[Some(&10_i32.to_be_bytes())]),
                msg_data_row(&[Some(&20_i32.to_be_bytes())]),
                msg_data_row(&[Some(&30_i32.to_be_bytes())]),
                msg_data_row(&[Some(&40_i32.to_be_bytes())]),
                msg_command_complete("SELECT 4"),
                msg_bind_complete(),
                msg_command_complete("COMMIT"),
                msg_ready(b'I'),
            ]
            .concat(),
        )?;

        // 6. Executor::pipeline_collect_into 复用外层切片与内层 OwnedBatch。
        for expected in *b"BESBES" {
            assert_eq!(read_frontend_msg(sock)?.0, expected);
        }
        sock.write_all(
            &[
                msg_bind_complete(),
                msg_data_row(&[Some(&7_i32.to_be_bytes())]),
                msg_command_complete("SELECT 1"),
                msg_ready(b'I'),
                msg_bind_complete(),
                msg_data_row(&[Some(&8_i32.to_be_bytes())]),
                msg_command_complete("SELECT 1"),
                msg_ready(b'I'),
            ]
            .concat(),
        )?;

        // 7. OnError::RecoverExplicitly 遇到 SQL 错误：绝不自动发第二轮 ROLLBACK，直接停在 'E'，由调用方显式调用 rollback_transaction。
        for expected in *b"BEBEBES" {
            assert_eq!(read_frontend_msg(sock)?.0, expected);
        }
        sock.write_all(
            &[
                msg_bind_complete(),
                msg_command_complete("BEGIN"),
                msg_bind_complete(),
                msg_error("ERROR", "23505", "unique violation"),
                msg_ready(b'E'),
            ]
            .concat(),
        )?;
        for expected in *b"BES" {
            assert_eq!(read_frontend_msg(sock)?.0, expected);
        }
        sock.write_all(
            &[
                msg_bind_complete(),
                msg_command_complete("ROLLBACK"),
                msg_ready(b'I'),
            ]
            .concat(),
        )?;

        // 8. Portal：fetch_collect 正常拉取 + RecoverExplicitly 丢弃句柄后经 recover_to_ready 继承扩大行预算排空。
        assert_eq!(read_frontend_msg(sock)?.0, b'B');
        assert_eq!(read_frontend_msg(sock)?.0, b'H');
        sock.write_all(&msg_bind_complete())?;
        assert_eq!(read_frontend_msg(sock)?.0, b'E');
        assert_eq!(read_frontend_msg(sock)?.0, b'H');
        sock.write_all(
            &[
                msg_data_row(&[Some(&1_i32.to_be_bytes())]),
                msg_data_row(&[Some(&2_i32.to_be_bytes())]),
                support::backend_frame(b's', &[]),
            ]
            .concat(),
        )?;
        assert_eq!(read_frontend_msg(sock)?.0, b'E');
        assert_eq!(read_frontend_msg(sock)?.0, b'H');
        // 返回 5 行（超出连接默认 max_rows=2，但在 PortalFetchLimits::batch(8) 内）。
        let mut five_rows = Vec::new();
        for v in 1_i32..=5 {
            five_rows.extend_from_slice(&msg_data_row(&[Some(&v.to_be_bytes())]));
        }
        five_rows.extend_from_slice(&support::backend_frame(b's', &[]));
        sock.write_all(&five_rows)?;
        assert_eq!(read_frontend_msg(sock)?.0, b'C');
        assert_eq!(read_frontend_msg(sock)?.0, b'S');
        sock.write_all(&[msg_close_complete(), msg_ready(b'I')].concat())?;
        assert_eq!(read_frontend_msg(sock)?.0, b'X');
        Ok(())
    });

    run_local(async {
        let mut cfg = peer.config();
        cfg.options.query_limits.max_rows = 2;
        let mut conn = Connection::connect_tcp(cfg).await.unwrap();
        let tx = conn.prepare_transaction().await.unwrap();

        let wide_opts = QueryOptions::new(
            QueryLimits {
                max_columns: 300,
                ..QueryLimits::short_queries()
            },
            ExecutionScheduling::Uninterrupted,
            OnError::DrainToReady,
        );
        let stmts = conn
            .prepare_batch_with(
                &[
                    PrepareSpec::new("SELECT $1::int4"),
                    PrepareSpec::new("SELECT * FROM wide_260"),
                ],
                wide_opts,
            )
            .await
            .unwrap();
        let mut iter = stmts.into_iter();
        let sel = iter.next().unwrap();
        let wide = iter.next().unwrap();
        assert_eq!(wide.layout().len(), 260);
        conn.close_statements(&[wide]).await.unwrap();

        let bumped_opts = QueryOptions::new(
            QueryLimits {
                max_rows: 16,
                ..QueryLimits::short_queries()
            },
            ExecutionScheduling::Uninterrupted,
            OnError::DrainToReady,
        );
        let one: i32 = conn
            .query_transaction_one_with(&tx, &sel, &[Parameter::from(42_i32)], bumped_opts)
            .await
            .unwrap();
        assert_eq!(one, 42);
        let opt: Option<i32> = conn
            .query_transaction_opt_with(&tx, &sel, &[Parameter::from(0_i32)], bumped_opts)
            .await
            .unwrap();
        assert_eq!(opt, None);

        let mut batch =
            compio_postgres::OwnedBatch::new(512, compio_postgres::AllocationPolicy::Grow);
        let _: &std::alloc::Global = batch.allocator();
        let comp = conn
            .query_transaction_collect_into_with(
                &tx,
                &sel,
                &[Parameter::from(1_i32)],
                bumped_opts,
                &mut batch,
            )
            .await
            .unwrap();
        assert_eq!(comp.rows_returned, 4);

        // 验证 &OwnedBatch IntoIterator、RowView PartialEq/IntoIterator 与 OwnedRows DoubleEndedIterator（next_back / nth_back / rfold）。
        let via_ref: Vec<i32> = (&batch)
            .into_iter()
            .map(|r| r.get::<i32>(0).unwrap())
            .collect();
        assert_eq!(via_ref, vec![10, 20, 30, 40]);
        assert_eq!(batch.get(0).unwrap(), batch.get(0).unwrap());
        assert_eq!(batch.get(0).unwrap().into_iter().count(), 1);
        let mut rows = batch.rows();
        assert_eq!(rows.next_back().unwrap().get::<i32>(0).unwrap(), 40);
        assert_eq!(rows.next().unwrap().get::<i32>(0).unwrap(), 10);
        assert_eq!(rows.nth_back(1).unwrap().get::<i32>(0).unwrap(), 20);
        assert!(rows.next().is_none() && rows.next_back().is_none());
        let rfold_vec = batch.rows().rfold(Vec::new(), |mut acc, r| {
            acc.push(r.get::<i32>(0).unwrap());
            acc
        });
        assert_eq!(rfold_vec, vec![40, 30, 20, 10]);

        let p7 = [Parameter::from(7_i32)];
        let p8 = [Parameter::from(8_i32)];
        let mut pipe_into = Vec::new();
        conn.pipeline_collect_into(
            &[
                compio_postgres::PipelineRequest::new(&sel, &p7),
                compio_postgres::PipelineRequest::new(&sel, &p8),
            ],
            compio_postgres::PipelineOptions::per_statement(
                std::num::NonZeroUsize::new(4).unwrap(),
                ExecutionScheduling::Uninterrupted,
            ),
            256,
            &mut pipe_into,
        )
        .await
        .unwrap();
        assert_eq!(pipe_into.len(), 2);

        let explicit_opts = QueryOptions::new(
            QueryLimits::short_queries(),
            ExecutionScheduling::Uninterrupted,
            OnError::RecoverExplicitly,
        );
        let err = conn
            .query_transaction_collect_with(&tx, &sel, &[Parameter::from(1_i32)], explicit_opts)
            .await
            .unwrap_err();
        assert_eq!(err.sqlstate(), Some("23505"));
        assert_eq!(
            conn.transaction_status(),
            TransactionStatus::FailedTransaction
        );
        assert_eq!(conn.reuse_state(), ReuseState::Recoverable);
        conn.rollback_transaction(&tx).await.unwrap();
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

        // Portal：fetch_collect + 丢弃 RecoverExplicitly 游标后由 conn.recover_to_ready() 继承 batch(8) 上限恢复。
        {
            let mut portal = conn
                .bind_portal_with(&sel, &[Parameter::from(1_i32)], explicit_opts)
                .await
                .unwrap();
            let (p_batch, step) = portal
                .fetch_collect(PortalFetchLimits::batch(2))
                .await
                .unwrap();
            assert!(step.suspended && p_batch.len() == 2);
            let halt_err = portal
                .fetch_for_each(PortalFetchLimits::batch(8), |_| {
                    Err(Error::InvalidInput("stop and drop portal"))
                })
                .await
                .unwrap_err();
            assert!(matches!(
                halt_err,
                Error::InvalidInput("stop and drop portal")
            ));
        }
        assert_eq!(conn.reuse_state(), ReuseState::Recoverable);
        conn.recover_to_ready().await.unwrap();
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

        conn.close().await.unwrap();
        peer.join();
    });
}

/// 验证：
/// 1. 挂起中的查询 Future 在 `.await` 半途被丢弃时，`OnError::Discard` 立即标记 `DiscardOnly`，
///    而 `OnError::RecoverExplicitly` 保留单次放宽的 `QueryLimits` 供 `conn.recover_to_ready()` 排空；
/// 2. `begin_with_options` / `prepare_transaction_with_options` / `close_transaction_with(&tx, opts)` /
///    `RowStream::is_finished` / `Portal::is_finished` 及 `Listener` 全套对称入口契约。
#[test]
fn mid_await_drop_recovery_limits_and_listener_transaction_symmetry_contracts() {
    use compio_postgres::{
        PortalFetchLimits, PreparedStatementStorage, ResultFormats, TransactionOptions,
    };

    // 1a. query_one_with(OnError::Discard) 在请求已发出且接收挂起后被丢弃 -> 立即标记 DiscardOnly。
    run_local(async {
        let (tx_read, rx_read) = std::sync::mpsc::sync_channel::<()>(1);
        let (tx_drop, rx_drop) = std::sync::mpsc::sync_channel::<()>(1);
        let peer = MockPeer::start(move |sock| {
            complete_pg19_startup(sock)?;
            for expected in *b"PDS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            sock.write_all(
                &[
                    msg_parse_complete(),
                    msg_param_desc(&[]),
                    msg_row_desc(&[("v", Oid::INT4, Format::Binary)]),
                    msg_ready(b'I'),
                ]
                .concat(),
            )?;
            for expected in *b"BES" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            tx_read.send(()).map_err(std::io::Error::other)?;
            rx_drop
                .recv_timeout(support::IO_DEADLINE)
                .map_err(|_| std::io::Error::other("等待客户端丢弃 Future 超时"))?;
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let stmt = conn.prepare("SELECT 1").await.unwrap();
        let discard_opts = QueryOptions::new(
            QueryLimits::short_queries(),
            ExecutionScheduling::Uninterrupted,
            OnError::Discard,
        );
        {
            let mut fut = std::pin::pin!(conn.query_one_with::<i32>(&stmt, &[], discard_opts));
            let deadline = std::time::Instant::now() + support::IO_DEADLINE;
            loop {
                let step =
                    compio::time::timeout(std::time::Duration::from_millis(2), fut.as_mut()).await;
                assert!(
                    step.is_err(),
                    "对端未回包前 query_one_with 必须保持 Pending"
                );
                if rx_read.try_recv().is_ok() {
                    break;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "等待模拟对端读完 BES 请求超时"
                );
            }
        }
        tx_drop.send(()).unwrap();
        assert_eq!(conn.reuse_state(), ReuseState::DiscardOnly);
        conn.close_local().await.unwrap();
        peer.join();
    });

    // 1b. query_one_with(OnError::RecoverExplicitly) 携带放宽的 max_rows/max_control_messages 在 Pending 后被丢弃，
    //     随后 conn.recover_to_ready() 继承放宽限额成功排空高于连接默认上限的行数与 Notice。
    run_local(async {
        let (tx_read, rx_read) = std::sync::mpsc::sync_channel::<()>(1);
        let (tx_release, rx_release) = std::sync::mpsc::sync_channel::<()>(1);
        let peer = MockPeer::start(move |sock| {
            complete_pg19_startup(sock)?;
            for expected in *b"PDS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            sock.write_all(
                &[
                    msg_parse_complete(),
                    msg_param_desc(&[]),
                    msg_row_desc(&[("v", Oid::INT4, Format::Binary)]),
                    msg_ready(b'I'),
                ]
                .concat(),
            )?;
            for expected in *b"BES" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            tx_read.send(()).map_err(std::io::Error::other)?;
            rx_release
                .recv_timeout(support::IO_DEADLINE)
                .map_err(|_| std::io::Error::other("等待客户端进入 recover_to_ready 超时"))?;
            let notice = support::backend_frame(b'N', b"SNOTICE\0VNOTICE\0C00000\0Mn\0\0");
            sock.write_all(
                &[
                    msg_bind_complete(),
                    notice.clone(),
                    notice,
                    msg_data_row(&[Some(&1_i32.to_be_bytes())]),
                    msg_data_row(&[Some(&2_i32.to_be_bytes())]),
                    msg_data_row(&[Some(&3_i32.to_be_bytes())]),
                    msg_command_complete("SELECT 3"),
                    msg_ready(b'I'),
                ]
                .concat(),
            )?;
            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });

        let mut cfg = peer.config();
        cfg.options.query_limits.max_rows = 1;
        cfg.options.query_limits.max_control_messages = 1;
        let mut conn = Connection::connect_tcp(cfg).await.unwrap();
        let stmt = conn
            .prepare_with_options(
                "SELECT v FROM t",
                &[],
                PreparedStatementStorage::Named,
                ResultFormats::BINARY,
                QueryOptions::new(
                    QueryLimits::large_results(),
                    ExecutionScheduling::Uninterrupted,
                    OnError::DrainToReady,
                ),
            )
            .await
            .unwrap();

        let mut wide_limits = QueryLimits::short_queries();
        wide_limits.max_rows = 8;
        wide_limits.max_control_messages = 8;
        let wide_opts = QueryOptions::new(
            wide_limits,
            ExecutionScheduling::Uninterrupted,
            OnError::RecoverExplicitly,
        );
        {
            let mut fut = std::pin::pin!(conn.query_one_with::<i32>(&stmt, &[], wide_opts));
            let deadline = std::time::Instant::now() + support::IO_DEADLINE;
            loop {
                let step =
                    compio::time::timeout(std::time::Duration::from_millis(2), fut.as_mut()).await;
                assert!(
                    step.is_err(),
                    "对端未回包前 query_one_with 必须保持 Pending"
                );
                if rx_read.try_recv().is_ok() {
                    break;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "等待模拟对端读完 BES 请求超时"
                );
            }
        }
        assert_eq!(conn.reuse_state(), ReuseState::Recoverable);
        tx_release.send(()).unwrap();
        conn.recover_to_ready().await.unwrap();
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);
        conn.close().await.unwrap();
        peer.join();
    });

    // 2. begin_with_options / prepare_transaction_with_options / close_transaction_with /
    //    RowStream::is_finished / Portal::is_finished 与 Listener 对称方法。
    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;

            // prepare SELECT 语句
            for expected in *b"PDS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            sock.write_all(
                &[
                    msg_parse_complete(),
                    msg_param_desc(&[]),
                    msg_row_desc(&[("v", Oid::INT4, Format::Binary)]),
                    msg_ready(b'I'),
                ]
                .concat(),
            )?;

            // 验证 begin_with_options 发送串行化事务并正常提交。
            assert_eq!(read_frontend_msg(sock)?.0, b'Q');
            sock.write_all(&[msg_command_complete("BEGIN"), msg_ready(b'T')].concat())?;
            assert_eq!(read_frontend_msg(sock)?.0, b'Q');
            sock.write_all(&[msg_command_complete("COMMIT"), msg_ready(b'I')].concat())?;

            // 验证 prepare_transaction_with_options 与 close_transaction_with 报文往返。
            for _ in 0..3 {
                for expected in *b"PDS" {
                    assert_eq!(read_frontend_msg(sock)?.0, expected);
                }
            }
            let no_data_ready = [
                msg_parse_complete(),
                msg_param_desc(&[]),
                support::backend_frame(b'n', b""),
                msg_ready(b'I'),
            ]
            .concat();
            sock.write_all(
                &[no_data_ready.clone(), no_data_ready.clone(), no_data_ready].concat(),
            )?;
            for _ in 0..3 {
                assert_eq!(read_frontend_msg(sock)?.0, b'C');
            }
            assert_eq!(read_frontend_msg(sock)?.0, b'S');
            let close_complete = support::backend_frame(b'3', b"");
            sock.write_all(
                &[
                    close_complete.clone(),
                    close_complete.clone(),
                    close_complete,
                    msg_ready(b'I'),
                ]
                .concat(),
            )?;

            // 验证 RowStream::is_finished 状态流转。
            for expected in *b"BES" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            sock.write_all(
                &[
                    msg_bind_complete(),
                    msg_data_row(&[Some(&42_i32.to_be_bytes())]),
                    msg_command_complete("SELECT 1"),
                    msg_ready(b'I'),
                ]
                .concat(),
            )?;

            // 验证 Portal::is_finished 状态流转（bind_portal 与 fetch_collect 使用 Flush('H')，close 使用 Sync('S')）。
            for expected in *b"BH" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            sock.write_all(&msg_bind_complete())?;
            for expected in *b"EH" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            sock.write_all(
                &[
                    msg_data_row(&[Some(&42_i32.to_be_bytes())]),
                    msg_command_complete("SELECT 1"),
                ]
                .concat(),
            )?;
            for expected in *b"CS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            sock.write_all(&[support::backend_frame(b'3', b""), msg_ready(b'I')].concat())?;

            // 验证 Listener 带显式选项命令与本地关闭入口。
            for tag_str in ["LISTEN", "UNLISTEN", "UNLISTEN"] {
                let (tag, _) = read_frontend_msg(sock)?;
                assert_eq!(tag, b'Q');
                sock.write_all(&[msg_command_complete(tag_str), msg_ready(b'I')].concat())?;
            }
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let opts = conn.default_query_options();
        let stmt = conn.prepare("SELECT 42").await.unwrap();

        let tx = conn
            .begin_with_options(TransactionOptions::serializable(), opts)
            .await
            .unwrap();
        tx.commit_with(opts).await.unwrap();

        let ptx = conn
            .prepare_transaction_with_options(TransactionOptions::read_only(), opts)
            .await
            .unwrap();
        conn.close_transaction_with(&ptx, opts).await.unwrap();

        {
            let mut stream = conn.query_stream(&stmt, &[]).unwrap();
            assert!(!stream.is_finished());
            assert!(stream.next_row().await.unwrap().is_some());
            assert!(!stream.is_finished());
            assert!(stream.next_row().await.unwrap().is_none());
            assert!(stream.is_finished());
        }

        {
            let mut portal = conn.bind_portal(&stmt, &[]).await.unwrap();
            assert!(!portal.is_finished());
            let (_, step) = portal
                .fetch_collect(PortalFetchLimits::batch(4))
                .await
                .unwrap();
            assert!(!step.suspended);
            assert!(portal.is_finished());
            portal.close().await.unwrap();
        }

        let mut listener = conn.into_listener().unwrap();
        assert_eq!(listener.reuse_state(), ReuseState::ProtocolIdle);
        assert_eq!(listener.default_query_options(), opts);
        assert_eq!(listener.socket_buffer_snapshot(), None);
        listener.listen_with("events_a", opts).await.unwrap();
        listener.unlisten_with("events_a", opts).await.unwrap();
        listener.unlisten_all_with(opts).await.unwrap();
        listener.close_local().await.unwrap();
        peer.join();
    });
}

/// 验证多语句简单查询（`"SELECT ...; SET ..."`、`"SET ...; SELECT ..."` 与连续两条 `"SELECT ...; SELECT ..."`）中
/// `simple_execute` 与 `simple_collect` 的 `rows_returned` 重置与对称契约。
#[test]
fn multi_statement_simple_execute_and_simple_collect_rows_returned_symmetry() {
    run_local(async {
        let select_then_set = [
            msg_row_desc(&[("v", Oid::TEXT, Format::Text)]),
            msg_data_row(&[Some(b"1")]),
            msg_data_row(&[Some(b"2")]),
            msg_command_complete("SELECT 2"),
            msg_command_complete("SET"),
            msg_ready(b'I'),
        ]
        .concat();
        let set_then_select = [
            msg_command_complete("SET"),
            msg_row_desc(&[("v", Oid::TEXT, Format::Text)]),
            msg_data_row(&[Some(b"10")]),
            msg_data_row(&[Some(b"20")]),
            msg_command_complete("SELECT 2"),
            msg_ready(b'I'),
        ]
        .concat();
        let select_3_then_select_1 = [
            msg_row_desc(&[("v", Oid::TEXT, Format::Text)]),
            msg_data_row(&[Some(b"1")]),
            msg_data_row(&[Some(b"2")]),
            msg_data_row(&[Some(b"3")]),
            msg_command_complete("SELECT 3"),
            msg_row_desc(&[("v", Oid::TEXT, Format::Text)]),
            msg_data_row(&[Some(b"99")]),
            msg_command_complete("SELECT 1"),
            msg_ready(b'I'),
        ]
        .concat();

        let peer = MockPeer::start(move |sock| {
            complete_pg19_startup(sock)?;
            for payload in [
                &select_then_set,
                &select_then_set,
                &set_then_select,
                &set_then_select,
                &select_3_then_select_1,
                &select_3_then_select_1,
            ] {
                assert_eq!(read_frontend_msg(sock)?.0, b'Q');
                sock.write_all(payload)?;
            }
            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();

        // 末句为无结果集的 SET 时，两者的完成标签与 rows_returned 均为 ("SET", 0)。
        let exec_done1 = conn
            .simple_execute("SELECT 1 UNION ALL SELECT 2; SET application_name = 'cpg'")
            .await
            .unwrap();
        let (batch1, collect_done1) = conn
            .simple_collect("SELECT 1 UNION ALL SELECT 2; SET application_name = 'cpg'")
            .await
            .unwrap();
        assert_eq!(exec_done1.tag.as_deref(), Some("SET"));
        assert_eq!(exec_done1.rows_returned, 0);
        assert_eq!(exec_done1.rows_affected, None);
        assert_eq!(collect_done1, exec_done1);
        assert!(batch1.is_empty());

        // 末句为返回 2 行的 SELECT 时，两者的完成标签与 rows_returned 均为 ("SELECT 2", 2)。
        let exec_done2 = conn
            .simple_execute("SET application_name = 'cpg'; SELECT 10 UNION ALL SELECT 20")
            .await
            .unwrap();
        let (batch2, collect_done2) = conn
            .simple_collect("SET application_name = 'cpg'; SELECT 10 UNION ALL SELECT 20")
            .await
            .unwrap();
        assert_eq!(exec_done2.tag.as_deref(), Some("SELECT 2"));
        assert_eq!(exec_done2.rows_returned, 2);
        assert_eq!(exec_done2.rows_affected, Some(2));
        assert_eq!(collect_done2, exec_done2);
        assert_eq!(batch2.len(), 2);

        // 连续两条 SELECT（前句 3 行、末句 1 行）时，simple_execute 必须在第 2 句重置行计数而非累加为 4。
        let exec_done3 = conn
            .simple_execute("SELECT 1 UNION ALL SELECT 2 UNION ALL SELECT 3; SELECT 99")
            .await
            .unwrap();
        let (batch3, collect_done3) = conn
            .simple_collect("SELECT 1 UNION ALL SELECT 2 UNION ALL SELECT 3; SELECT 99")
            .await
            .unwrap();
        assert_eq!(exec_done3.tag.as_deref(), Some("SELECT 1"));
        assert_eq!(exec_done3.rows_returned, 1);
        assert_eq!(exec_done3.rows_affected, Some(1));
        assert_eq!(collect_done3, exec_done3);
        assert_eq!(batch3.len(), 1);
        assert_eq!(batch3.get(0).unwrap().get::<&str>(0).unwrap(), "99");

        conn.close().await.unwrap();
        peer.join();
    });
}

/// 验证 `Connection::{query_transaction_for_each, query_transaction_for_each_with, query_transaction_collect_into}` 单往返事务执行契约。
#[test]
fn prepared_transaction_for_each_and_collect_into_variants() {
    use compio_postgres::{AllocationPolicy, OwnedBatch};

    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            // 预备事务模板（BEGIN、COMMIT、ROLLBACK）。
            for expected in *b"PDSPDSPDS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            let mut prep_tx = Vec::new();
            for _ in 0..3 {
                prep_tx.extend_from_slice(&msg_parse_complete());
                prep_tx.extend_from_slice(&msg_param_desc(&[]));
                prep_tx.extend_from_slice(&msg_no_data());
                prep_tx.extend_from_slice(&msg_ready(b'I'));
            }
            sock.write_all(&prep_tx)?;

            // prepare SELECT 语句
            for expected in *b"PDS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            sock.write_all(
                &[
                    msg_parse_complete(),
                    msg_param_desc(&[Oid::INT4]),
                    msg_row_desc(&[("v", Oid::INT4, Format::Binary)]),
                    msg_ready(b'I'),
                ]
                .concat(),
            )?;

            // 1. query_transaction_for_each 单往返流式访问。
            for expected in *b"BEBEBES" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            sock.write_all(
                &[
                    msg_bind_complete(),
                    msg_command_complete("BEGIN"),
                    msg_bind_complete(),
                    msg_data_row(&[Some(&11_i32.to_be_bytes())]),
                    msg_data_row(&[Some(&22_i32.to_be_bytes())]),
                    msg_command_complete("SELECT 2"),
                    msg_bind_complete(),
                    msg_command_complete("COMMIT"),
                    msg_ready(b'I'),
                ]
                .concat(),
            )?;

            // 2. query_transaction_for_each_with 显式选项流式访问。
            for expected in *b"BEBEBES" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            sock.write_all(
                &[
                    msg_bind_complete(),
                    msg_command_complete("BEGIN"),
                    msg_bind_complete(),
                    msg_data_row(&[Some(&33_i32.to_be_bytes())]),
                    msg_command_complete("SELECT 1"),
                    msg_bind_complete(),
                    msg_command_complete("COMMIT"),
                    msg_ready(b'I'),
                ]
                .concat(),
            )?;

            // 3. query_transaction_collect_into 缓冲复用收集。
            for expected in *b"BEBEBES" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            sock.write_all(
                &[
                    msg_bind_complete(),
                    msg_command_complete("BEGIN"),
                    msg_bind_complete(),
                    msg_data_row(&[Some(&44_i32.to_be_bytes())]),
                    msg_data_row(&[Some(&55_i32.to_be_bytes())]),
                    msg_command_complete("SELECT 2"),
                    msg_bind_complete(),
                    msg_command_complete("COMMIT"),
                    msg_ready(b'I'),
                ]
                .concat(),
            )?;

            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let tx = conn.prepare_transaction().await.unwrap();
        let stmt = conn.prepare("SELECT $1::int4").await.unwrap();

        let mut seen = Vec::new();
        let c1 = conn
            .query_transaction_for_each(&tx, &stmt, &[Parameter::from(1_i32)], |row| {
                seen.push(row.get::<i32>(0)?);
                Ok(())
            })
            .await
            .unwrap();
        assert_eq!(c1.rows_returned, 2);
        assert_eq!(seen, vec![11, 22]);

        seen.clear();
        let opts = conn.default_query_options();
        let c2 = conn
            .query_transaction_for_each_with(&tx, &stmt, &[Parameter::from(2_i32)], opts, |row| {
                seen.push(row.get::<i32>(0)?);
                Ok(())
            })
            .await
            .unwrap();
        assert_eq!(c2.rows_returned, 1);
        assert_eq!(seen, vec![33]);

        let mut batch = OwnedBatch::new(1024, AllocationPolicy::Grow);
        let c3 = conn
            .query_transaction_collect_into(&tx, &stmt, &[Parameter::from(3_i32)], &mut batch)
            .await
            .unwrap();
        assert_eq!(c3.rows_returned, 2);
        let collected: Vec<i32> = batch.rows().map(|r| r.get::<i32>(0).unwrap()).collect();
        assert_eq!(collected, vec![44, 55]);

        conn.close().await.unwrap();
        peer.join();
    });
}

/// 验证 `PreparedTransaction` 与 `RowStream` 在 `OnError::Discard` 下的非往返丢弃状态转换。
#[test]
fn prepared_transaction_and_row_stream_under_on_error_discard() {
    run_local(async {
        let peer = MockPeer::start_multi(2, |idx, sock| {
            complete_pg19_startup(sock)?;
            if idx == 0 {
                // 连接 0：PreparedTransaction 在 OnError::Discard 下遇到非致命 SQL 错误，不发 ROLLBACK 直接进入 DiscardOnly。
                for expected in *b"PDSPDSPDS" {
                    assert_eq!(read_frontend_msg(sock)?.0, expected);
                }
                let mut prep_tx = Vec::new();
                for _ in 0..3 {
                    prep_tx.extend_from_slice(&msg_parse_complete());
                    prep_tx.extend_from_slice(&msg_param_desc(&[]));
                    prep_tx.extend_from_slice(&msg_no_data());
                    prep_tx.extend_from_slice(&msg_ready(b'I'));
                }
                sock.write_all(&prep_tx)?;
                for expected in *b"PDS" {
                    assert_eq!(read_frontend_msg(sock)?.0, expected);
                }
                sock.write_all(
                    &[
                        msg_parse_complete(),
                        msg_param_desc(&[]),
                        msg_no_data(),
                        msg_ready(b'I'),
                    ]
                    .concat(),
                )?;
                for expected in *b"BEBEBES" {
                    assert_eq!(read_frontend_msg(sock)?.0, expected);
                }
                sock.write_all(
                    &[
                        msg_bind_complete(),
                        msg_command_complete("BEGIN"),
                        msg_bind_complete(),
                        msg_error("ERROR", "23505", "unique violation"),
                        msg_ready(b'E'),
                    ]
                    .concat(),
                )?;
                Ok(())
            } else {
                // 连接 1：RowStream 在 OnError::Discard 下触发限额错误，不阻塞排空直接进入 DiscardOnly。
                for expected in *b"PDS" {
                    assert_eq!(read_frontend_msg(sock)?.0, expected);
                }
                sock.write_all(
                    &[
                        msg_parse_complete(),
                        msg_param_desc(&[]),
                        msg_row_desc(&[("v", Oid::INT4, Format::Binary)]),
                        msg_ready(b'I'),
                    ]
                    .concat(),
                )?;
                for expected in *b"BES" {
                    assert_eq!(read_frontend_msg(sock)?.0, expected);
                }
                sock.write_all(
                    &[
                        msg_bind_complete(),
                        msg_data_row(&[Some(&1_i32.to_be_bytes())]),
                        msg_data_row(&[Some(&2_i32.to_be_bytes())]),
                        msg_command_complete("SELECT 2"),
                        msg_ready(b'I'),
                    ]
                    .concat(),
                )?;
                Ok(())
            }
        });

        let discard_opts = QueryOptions::new(
            QueryLimits {
                max_rows: 1,
                ..QueryLimits::short_queries()
            },
            ExecutionScheduling::Uninterrupted,
            OnError::Discard,
        );

        // 1. PreparedTransaction 在 OnError::Discard 下的客户端断言。
        let mut conn0 = Connection::connect_tcp(peer.config()).await.unwrap();
        let ptx = conn0.prepare_transaction().await.unwrap();
        let ins = conn0.prepare("INSERT INTO t VALUES (1)").await.unwrap();
        let tx_err = conn0
            .execute_transaction_with(&ptx, &ins, &[], discard_opts)
            .await
            .unwrap_err();
        assert_eq!(tx_err.sqlstate(), Some("23505"));
        assert_eq!(conn0.reuse_state(), ReuseState::DiscardOnly);
        conn0.close_local().await.unwrap();

        // 2. RowStream 在 OnError::Discard 下的客户端断言。
        let mut conn1 = Connection::connect_tcp(peer.config()).await.unwrap();
        let sel = conn1.prepare("SELECT v FROM t").await.unwrap();
        {
            let mut stream = conn1.query_stream_with(&sel, &[], discard_opts).unwrap();
            assert_eq!(
                stream
                    .next_row()
                    .await
                    .unwrap()
                    .unwrap()
                    .get::<i32>(0)
                    .unwrap(),
                1
            );
            let lim_err = stream.next_row().await.unwrap_err();
            assert!(matches!(lim_err, Error::Limit("query exceeded max_rows")));
        }
        assert_eq!(conn1.reuse_state(), ReuseState::DiscardOnly);
        conn1.close_local().await.unwrap();
        peer.join();
    });
}

/// 验证活跃事务上的 `Transaction::{rollback_and_chain, rollback_and_chain_with}` 以及连接级 `Connection::{rollback_with, rollback_transaction_with}`。
#[test]
fn active_transaction_rollback_and_chain_and_connection_rollback_with_variants() {
    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            // 预备事务模板（BEGIN、COMMIT、ROLLBACK）。
            for expected in *b"PDSPDSPDS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            let mut prep_tx = Vec::new();
            for _ in 0..3 {
                prep_tx.extend_from_slice(&msg_parse_complete());
                prep_tx.extend_from_slice(&msg_param_desc(&[]));
                prep_tx.extend_from_slice(&msg_no_data());
                prep_tx.extend_from_slice(&msg_ready(b'I'));
            }
            sock.write_all(&prep_tx)?;

            // 1. 开启事务后连续执行链式回滚，丢弃句柄后再以 Connection::rollback_with 恢复空闲。
            let (t_begin, _) = read_frontend_msg(sock)?;
            assert_eq!(t_begin, b'Q');
            sock.write_all(&[msg_command_complete("BEGIN"), msg_ready(b'T')].concat())?;

            for _ in 0..2 {
                let (tag, payload) = read_frontend_msg(sock)?;
                assert_eq!(tag, b'Q');
                assert_eq!(payload, b"ROLLBACK AND CHAIN\0");
                sock.write_all(&[msg_command_complete("ROLLBACK"), msg_ready(b'T')].concat())?;
            }

            let (tag_rb, payload_rb) = read_frontend_msg(sock)?;
            assert_eq!(tag_rb, b'Q');
            assert_eq!(payload_rb, b"ROLLBACK\0");
            sock.write_all(&[msg_command_complete("ROLLBACK"), msg_ready(b'I')].concat())?;

            // 2. 开启事务并丢弃句柄后，以预备 Connection::rollback_transaction_with 恢复空闲。
            assert_eq!(read_frontend_msg(sock)?.0, b'Q');
            sock.write_all(&[msg_command_complete("BEGIN"), msg_ready(b'T')].concat())?;
            for expected in *b"BES" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            sock.write_all(
                &[
                    msg_bind_complete(),
                    msg_command_complete("ROLLBACK"),
                    msg_ready(b'I'),
                ]
                .concat(),
            )?;

            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let opts = conn.default_query_options();
        let ptx = conn.prepare_transaction().await.unwrap();

        {
            let mut tx = conn.begin().await.unwrap();
            tx.rollback_and_chain().await.unwrap();
            assert_eq!(tx.transaction_status(), TransactionStatus::InTransaction);
            tx.rollback_and_chain_with(opts).await.unwrap();
            assert_eq!(tx.transaction_status(), TransactionStatus::InTransaction);
        }
        assert_eq!(conn.reuse_state(), ReuseState::Recoverable);
        conn.rollback_with(opts).await.unwrap();
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

        {
            let tx = conn.begin().await.unwrap();
            assert_eq!(tx.transaction_status(), TransactionStatus::InTransaction);
        }
        assert_eq!(conn.reuse_state(), ReuseState::Recoverable);
        conn.rollback_transaction_with(&ptx, opts).await.unwrap();
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

        conn.close().await.unwrap();
        peer.join();
    });
}

/// 验证 `Portal::fetch_for_each` 在 `PortalFetchLimits::batch(0)`（协议侧无行上限）下的三条契约：
/// 1. 正常消费时不受 `bind_portal_with` 的 `QueryLimits::max_rows` 排空上限截断（可完整读取 5 行 > `max_rows = 2`）；
/// 2. `OnError::RecoverExplicitly` 下访客报错中止时按契约暂存 `Close + Sync` 并保留 `ReuseState::Recoverable`，可经 `recover_to_ready` 恢复空闲；
/// 3. `OnError::DrainToReady` 下访客报错中止时，排空行数预算严格遵循 `QueryLimits::max_rows`。
#[test]
fn portal_zero_max_rows_visitor_abort_preserves_drain_row_limit() {
    run_local(async {
        let mut five_rows = Vec::new();
        for v in 1_i32..=5 {
            five_rows.extend_from_slice(&msg_data_row(&[Some(&v.to_be_bytes())]));
        }
        five_rows.extend_from_slice(&msg_command_complete("SELECT 5"));

        let peer = MockPeer::start(move |sock| {
            complete_pg19_startup(sock)?;
            for expected in *b"PDS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            sock.write_all(
                &[
                    msg_parse_complete(),
                    msg_param_desc(&[]),
                    msg_row_desc(&[("v", Oid::INT4, Format::Binary)]),
                    msg_ready(b'I'),
                ]
                .concat(),
            )?;

            // 场景 1（正常读尽 5 行）与场景 2（RecoverExplicitly 显式排空）均完整交换 B H -> E(0) H -> C S。
            for _ in 0..2 {
                assert_eq!(read_frontend_msg(sock)?.0, b'B');
                assert_eq!(read_frontend_msg(sock)?.0, b'H');
                sock.write_all(&msg_bind_complete())?;

                let (e_tag, e_payload) = read_frontend_msg(sock)?;
                assert_eq!(e_tag, b'E');
                assert_eq!(&e_payload[e_payload.len() - 4..], &0_i32.to_be_bytes());
                assert_eq!(read_frontend_msg(sock)?.0, b'H');
                sock.write_all(&five_rows)?;

                assert_eq!(read_frontend_msg(sock)?.0, b'C');
                assert_eq!(read_frontend_msg(sock)?.0, b'S');
                sock.write_all(&[msg_close_complete(), msg_ready(b'I')].concat())?;
            }

            // 场景 3（DrainToReady 下残留行超 max_rows = 2）：客户端在第 3 条残留行命中排空上限并本地关闭。
            assert_eq!(read_frontend_msg(sock)?.0, b'B');
            assert_eq!(read_frontend_msg(sock)?.0, b'H');
            sock.write_all(&msg_bind_complete())?;
            let (e_tag, e_payload) = read_frontend_msg(sock)?;
            assert_eq!(e_tag, b'E');
            assert_eq!(&e_payload[e_payload.len() - 4..], &0_i32.to_be_bytes());
            assert_eq!(read_frontend_msg(sock)?.0, b'H');
            sock.write_all(&five_rows)?;
            assert_eq!(read_frontend_msg(sock)?.0, b'C');
            assert_eq!(read_frontend_msg(sock)?.0, b'S');
            if let Err(err) = sock.write_all(&[msg_close_complete(), msg_ready(b'I')].concat()) {
                assert!(
                    matches!(
                        err.kind(),
                        std::io::ErrorKind::BrokenPipe
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::ConnectionAborted
                    ),
                    "未预期的模拟对端写错误：{err:?}"
                );
            }
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let stmt = conn.prepare("SELECT v FROM t").await.unwrap();

        // 1. 正常消费全部 5 行（> drain_limits.max_rows = 2）必须成功。
        let tight_drain_opts = QueryOptions::new(
            QueryLimits {
                max_rows: 2,
                ..QueryLimits::short_queries()
            },
            ExecutionScheduling::Uninterrupted,
            OnError::DrainToReady,
        );
        let mut portal_ok = conn
            .bind_portal_with(&stmt, &[], tight_drain_opts)
            .await
            .unwrap();
        let mut seen = Vec::new();
        let step_ok = portal_ok
            .fetch_for_each(PortalFetchLimits::batch(0), |row| {
                seen.push(row.get::<i32>(0)?);
                Ok(())
            })
            .await
            .unwrap();
        assert!(!step_ok.suspended);
        assert_eq!(step_ok.rows_returned, 5);
        assert_eq!(seen, vec![1, 2, 3, 4, 5]);
        portal_ok.close().await.unwrap();
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

        // 2. OnError::RecoverExplicitly 下首行报错中止后保留 Recoverable，经 recover_to_ready 恢复空闲。
        let explicit_opts = QueryOptions::new(
            QueryLimits {
                max_rows: 10,
                ..QueryLimits::short_queries()
            },
            ExecutionScheduling::Uninterrupted,
            OnError::RecoverExplicitly,
        );
        {
            let mut portal_exp = conn
                .bind_portal_with(&stmt, &[], explicit_opts)
                .await
                .unwrap();
            let exp_err = portal_exp
                .fetch_for_each(PortalFetchLimits::batch(0), |_| {
                    Err(Error::InvalidInput("halt_explicit_portal"))
                })
                .await
                .unwrap_err();
            assert!(matches!(
                exp_err,
                Error::InvalidInput("halt_explicit_portal")
            ));
            assert!(!portal_exp.is_finished());
        }
        assert_eq!(conn.reuse_state(), ReuseState::Recoverable);
        conn.recover_to_ready().await.unwrap();
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

        // 3. OnError::DrainToReady 下残留 4 行超过 max_rows = 2 返回 Error::Cleanup 并标记 DiscardOnly。
        let mut portal = conn
            .bind_portal_with(&stmt, &[], tight_drain_opts)
            .await
            .unwrap();
        let err = portal
            .fetch_for_each(PortalFetchLimits::batch(0), |_| {
                Err(Error::InvalidInput("halt_unlimited_portal"))
            })
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                Error::Cleanup {
                    ref primary,
                    ref cleanup,
                } if matches!(**primary, Error::InvalidInput("halt_unlimited_portal"))
                    && matches!(**cleanup, Error::Limit("recovery exceeded max_rows"))
            ),
            "预期排空阶段受 max_rows=2 约束返回 Error::Cleanup，实际收到 {err:?}"
        );
        drop(portal);
        assert_eq!(conn.reuse_state(), ReuseState::DiscardOnly);
        conn.close_local().await.unwrap();
        peer.join();
    });
}

/// 验证 `AuthenticationPolicy::with_max_iterations` 在启动握手中拒绝超出上限的服务端 SCRAM 迭代数。
#[test]
fn scram_with_max_iterations_rejects_excessive_server_iterations() {
    run_local(async {
        let peer = MockPeer::start(|sock| {
            drop(read_startup_packet(sock)?);
            sock.write_all(&msg_auth_sasl(&["SCRAM-SHA-256"]))?;
            let (_, c_nonce) = read_scram_client_first(sock)?;
            let server_first = format!("r={c_nonce}srv,s=MDEyMzQ1Njc4OWFiY2RlZg==,i=4097");
            sock.write_all(&msg_auth_sasl_continue(server_first.as_bytes()))?;
            Ok(())
        });

        let mut cfg = peer.config();
        cfg.auth = AuthenticationPolicy::scram_sha256("secret").with_max_iterations(4096);
        let err = Connection::connect_tcp(cfg).await.unwrap_err();
        assert!(
            matches!(err, Error::Authentication(_)),
            "服务端迭代次数超出 with_max_iterations 上限时必须返回 Error::Authentication，实际 {err:?}"
        );
        peer.join();
    });
}

/// 验证：
/// 1. `Portal::fetch_into` 跨 runtime 调用返回 `WrongRuntime` 且不清空调用方传入的 `OwnedBatch`；
/// 2. `prepare_batch_with` 多语句 `Parse` 报错在 `OnError::RecoverExplicitly` 下返回首个错误并保持可恢复/空闲契约；
/// 3. `Executor::{recover_to_ready, recover_to_ready_with}` 及连接状态观测方法在泛型 `&mut impl Executor` 下对连接与事务对称可用；
/// 4. `PreparedTransaction` 防御内部语句提前结束事务块（`"PREPARE TRANSACTION"` / `"COMMIT"`）与末尾静默回滚（`"ROLLBACK"`）。
#[test]
fn portal_wrong_rt_preserves_batch_prepare_batch_first_err_executor_recover_and_ptx_guards() {
    use compio_postgres::{AllocationPolicy, NotificationPolicy, OwnedBatch, PipelineRequest};

    // 1. Portal::fetch_into 跨 runtime 保留原 OwnedBatch。
    let rt1 = compio::runtime::Runtime::new().unwrap();
    let rt2 = compio::runtime::Runtime::new().unwrap();
    let (mut conn, mut batch, stmt, peer_rt) = block_on_local(&rt1, async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            for expected in *b"PDS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            sock.write_all(
                &[
                    msg_parse_complete(),
                    msg_param_desc(&[]),
                    msg_row_desc(&[("v", Oid::INT4, Format::Binary)]),
                    msg_ready(b'I'),
                ]
                .concat(),
            )?;
            for expected in *b"BES" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            sock.write_all(
                &[
                    msg_bind_complete(),
                    msg_data_row(&[Some(&99_i32.to_be_bytes())]),
                    msg_command_complete("SELECT 1"),
                    msg_ready(b'I'),
                ]
                .concat(),
            )?;
            for expected in *b"BH" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            sock.write_all(&msg_bind_complete())?;
            for expected in *b"CS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            sock.write_all(&[msg_close_complete(), msg_ready(b'I')].concat())?;
            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let stmt = conn.prepare("SELECT 99::int4").await.unwrap();
        let mut batch = OwnedBatch::new(512, AllocationPolicy::Grow);
        conn.query_collect_into(&stmt, &[], &mut batch)
            .await
            .unwrap();
        assert_eq!(batch.len(), 1);
        (conn, batch, stmt, peer)
    });

    // 在 rt1 绑定 portal 后退出 rt1 上下文，在独立 rt2 上调用 fetch_into 必须立刻报错且保留原 batch，再回 rt1 关闭。
    let mut portal = block_on_local(&rt1, conn.bind_portal(&stmt, &[])).unwrap();
    let err = block_on_local(
        &rt2,
        portal.fetch_into(PortalFetchLimits::batch(4), &mut batch),
    )
    .unwrap_err();
    assert!(matches!(err, Error::WrongRuntime));
    assert_eq!(batch.len(), 1, "WrongRuntime 不得清空已有 OwnedBatch");
    assert_eq!(batch.get(0).unwrap().get::<i32>(0).unwrap(), 99);
    block_on_local(&rt1, portal.close()).unwrap();
    block_on_local(&rt1, conn.close()).unwrap();
    peer_rt.join();
    drop(rt2);
    drop(rt1);

    // 2 & 3 & 4. prepare_batch_with(RecoverExplicitly) 首个错误、Executor::recover_to_ready 泛型调用与 PreparedTransaction 边界防呆。
    async fn exercise_executor_recovery(
        db: &mut impl Executor,
        stmt: &compio_postgres::PreparedStatement,
        explicit_opts: QueryOptions,
        expected_note: Option<(&str, &str)>,
    ) {
        assert!(db.options().wire_limits.max_frame_len > 0);
        assert!(db.prepared_statement_count() >= 1);
        assert!(db.prepared_metadata_bytes() > 0);
        assert!(db.cancel_handle().is_some());
        assert_eq!(db.socket_buffer_snapshot(), None);
        let got_note = db.try_next_notification();
        assert_eq!(
            got_note
                .as_ref()
                .map(|n| (n.channel.as_str(), n.payload.as_str())),
            expected_note
        );

        let e1 = db
            .query_for_each_with(stmt, &[], explicit_opts, |_| {
                Err(Error::InvalidInput("exec_halt_1"))
            })
            .await
            .unwrap_err();
        assert!(matches!(e1, Error::InvalidInput("exec_halt_1")));
        assert_eq!(db.reuse_state(), ReuseState::Recoverable);
        assert!(matches!(
            db.set_send_policy(db.send_policy()),
            Err(Error::Busy)
        ));
        db.recover_to_ready().await.unwrap();
        db.set_send_policy(db.send_policy()).unwrap();

        let e2 = db
            .query_for_each_with(stmt, &[], explicit_opts, |_| {
                Err(Error::InvalidInput("exec_halt_2"))
            })
            .await
            .unwrap_err();
        assert!(matches!(e2, Error::InvalidInput("exec_halt_2")));
        assert_eq!(db.reuse_state(), ReuseState::Recoverable);
        assert!(matches!(
            db.set_send_policy(db.send_policy()),
            Err(Error::Busy)
        ));
        db.recover_to_ready_with(explicit_opts).await.unwrap();
        db.set_send_policy(db.send_policy()).unwrap();
    }

    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;

            // (2a) prepare_batch_with 2 条语句均在 Parse 报错（42601 与 42P01）：返回首个 42601 且连接直接处于 ProtocolIdle。
            for _ in 0..2 {
                for expected in *b"PDS" {
                    assert_eq!(read_frontend_msg(sock)?.0, expected);
                }
            }
            sock.write_all(
                &[
                    msg_error("ERROR", "42601", "first syntax err"),
                    msg_ready(b'I'),
                    msg_error("ERROR", "42P01", "second missing rel"),
                    msg_ready(b'I'),
                ]
                .concat(),
            )?;

            // (2b) prepare_batch_with 第 1 条 Parse 报 42601，第 2 条成功 ParseComplete：
            // RecoverExplicitly 返回 42601 并暂存第 2 条的 Close('S') + Sync，recover_to_ready 排空后恢复空闲。
            let mut second_stmt_name = Vec::new();
            for batch_idx in 0..2 {
                for expected in *b"PDS" {
                    let (tag, payload) = read_frontend_msg(sock)?;
                    assert_eq!(tag, expected);
                    if batch_idx == 1 && tag == b'P' {
                        let nul = payload.iter().position(|&b| b == 0).unwrap();
                        second_stmt_name.extend_from_slice(&payload[..=nul]);
                    }
                }
            }
            sock.write_all(
                &[
                    msg_error("ERROR", "42601", "first err"),
                    msg_ready(b'I'),
                    msg_parse_complete(),
                    msg_param_desc(&[]),
                    msg_no_data(),
                    msg_ready(b'I'),
                ]
                .concat(),
            )?;
            let (c_tag, c_payload) = read_frontend_msg(sock)?;
            assert_eq!(c_tag, b'C');
            assert!(!second_stmt_name.is_empty());
            assert_eq!(
                c_payload,
                [b"S".as_slice(), second_stmt_name.as_slice()].concat()
            );
            assert_eq!(read_frontend_msg(sock)?.0, b'S');
            sock.write_all(&[msg_close_complete(), msg_ready(b'I')].concat())?;

            // (3) 预备 SELECT 语句，并在连接（2 次）与显式事务（2 次）上通过泛型 Executor 触发 RecoverExplicitly + recover_to_ready[_with]。
            for expected in *b"PDS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            sock.write_all(
                &[
                    msg_parse_complete(),
                    msg_param_desc(&[]),
                    msg_row_desc(&[("v", Oid::INT4, Format::Binary)]),
                    msg_ready(b'I'),
                ]
                .concat(),
            )?;
            let one_row_idle = [
                msg_bind_complete(),
                msg_data_row(&[Some(&7_i32.to_be_bytes())]),
                msg_command_complete("SELECT 1"),
                msg_ready(b'I'),
            ]
            .concat();
            for _ in 0..2 {
                for expected in *b"BES" {
                    assert_eq!(read_frontend_msg(sock)?.0, expected);
                }
                sock.write_all(&one_row_idle)?;
            }
            assert_eq!(read_frontend_msg(sock)?.0, b'Q');
            sock.write_all(
                &[
                    msg_notification(42, "ch", "note"),
                    msg_command_complete("BEGIN"),
                    msg_ready(b'T'),
                ]
                .concat(),
            )?;
            let one_row_tx = [
                msg_bind_complete(),
                msg_data_row(&[Some(&7_i32.to_be_bytes())]),
                msg_command_complete("SELECT 1"),
                msg_ready(b'T'),
            ]
            .concat();
            for _ in 0..2 {
                for expected in *b"BES" {
                    assert_eq!(read_frontend_msg(sock)?.0, expected);
                }
                sock.write_all(&one_row_tx)?;
            }
            assert_eq!(read_frontend_msg(sock)?.0, b'Q');
            sock.write_all(&[msg_command_complete("COMMIT"), msg_ready(b'I')].concat())?;

            // (4) PreparedTransaction 防呆：预备事务三元组 + 1 条返回单列 INT4 的语句。
            for idx in 0..4 {
                for expected in *b"PDS" {
                    assert_eq!(read_frontend_msg(sock)?.0, expected);
                }
                let desc = if idx < 3 {
                    msg_no_data()
                } else {
                    msg_row_desc(&[("v", Oid::INT4, Format::Binary)])
                };
                sock.write_all(
                    &[
                        msg_parse_complete(),
                        msg_param_desc(&[]),
                        desc,
                        msg_ready(b'I'),
                    ]
                    .concat(),
                )?;
            }
            // 依次验证单语句、流水线与标量快路径事务中：业务语句返回 "PREPARE TRANSACTION"、"COMMIT"，以及末尾 COMMIT 返回 "ROLLBACK"。
            for (body_tag, final_tag) in [
                ("PREPARE TRANSACTION", "COMMIT"),
                ("COMMIT", "COMMIT"),
                ("UPDATE 1", "ROLLBACK"),
            ] {
                for _ in 0..3 {
                    for expected in *b"BEBEBES" {
                        assert_eq!(read_frontend_msg(sock)?.0, expected);
                    }
                    sock.write_all(
                        &[
                            msg_bind_complete(),
                            msg_command_complete("BEGIN"),
                            msg_bind_complete(),
                            msg_command_complete(body_tag),
                            msg_bind_complete(),
                            msg_command_complete(final_tag),
                            msg_ready(b'I'),
                        ]
                        .concat(),
                    )?;
                }
            }

            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });

        let mut cfg = peer.config();
        cfg.options.notification_policy =
            NotificationPolicy::KeepLatest(std::num::NonZeroUsize::new(4).unwrap());
        let mut conn = Connection::connect_tcp(cfg).await.unwrap();
        let explicit_opts = QueryOptions::new(
            QueryLimits::short_queries(),
            ExecutionScheduling::Uninterrupted,
            OnError::RecoverExplicitly,
        );

        let batch_err1 = conn
            .prepare_batch_with(
                &[PrepareSpec::new("BAD 1"), PrepareSpec::new("BAD 2")],
                explicit_opts,
            )
            .await
            .unwrap_err();
        assert_eq!(batch_err1.sqlstate(), Some("42601"));
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

        let batch_err2 = conn
            .prepare_batch_with(
                &[PrepareSpec::new("BAD 1"), PrepareSpec::new("SELECT 1")],
                explicit_opts,
            )
            .await
            .unwrap_err();
        assert_eq!(batch_err2.sqlstate(), Some("42601"));
        assert_eq!(conn.reuse_state(), ReuseState::Recoverable);
        conn.recover_to_ready().await.unwrap();
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

        let stmt_sel = conn.prepare("SELECT 7::int4").await.unwrap();
        exercise_executor_recovery(&mut conn, &stmt_sel, explicit_opts, None).await;
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

        let mut tx = conn.begin().await.unwrap();
        exercise_executor_recovery(&mut tx, &stmt_sel, explicit_opts, Some(("ch", "note"))).await;
        assert_eq!(tx.reuse_state(), ReuseState::Recoverable);
        tx.commit().await.unwrap();
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

        let ptx = conn.prepare_transaction().await.unwrap();
        let stmt_cmd = conn.prepare("SELECT 1::int4 AS v").await.unwrap();
        let reqs = [PipelineRequest::new(&stmt_cmd, &[])];

        for (case_label, expected_msg) in [
            (
                "PREPARE TRANSACTION",
                "statement inside pipelined transaction ended the transaction block",
            ),
            (
                "COMMIT",
                "statement inside pipelined transaction ended the transaction block",
            ),
            (
                "ROLLBACK on commit",
                "transaction was in failed state and rolled back instead of committing",
            ),
        ] {
            let err_single = conn
                .execute_transaction(&ptx, &stmt_cmd, &[])
                .await
                .unwrap_err();
            assert!(
                matches!(err_single, Error::InvalidInput(msg) if msg == expected_msg),
                "[{case_label}] execute_transaction 预期 {expected_msg:?}，实际收到 {err_single:?}"
            );
            assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

            let err_pipe = conn
                .pipeline_transaction_collect(&ptx, &reqs, 512)
                .await
                .unwrap_err();
            assert!(
                matches!(err_pipe, Error::InvalidInput(msg) if msg == expected_msg),
                "[{case_label}] pipeline_transaction_collect 预期 {expected_msg:?}，实际收到 {err_pipe:?}"
            );
            assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

            let err_scalar = conn
                .query_transaction_opt::<i32>(&ptx, &stmt_cmd, &[])
                .await
                .unwrap_err();
            assert!(
                matches!(err_scalar, Error::InvalidInput(msg) if msg == expected_msg),
                "[{case_label}] query_transaction_opt 预期 {expected_msg:?}，实际收到 {err_scalar:?}"
            );
            assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);
        }

        conn.close().await.unwrap();
        peer.join();
    });
}

/// 验证：
/// 1. `Portal::fetch_for_each` 在 `OnError::RecoverExplicitly` 且 `max_control_messages = 1` 下本地回调报错中止后，
///    直接丢弃 `Portal` 并调用 `conn.recover_to_ready()` 可正常排空 `PortalSuspended + CloseComplete + ReadyForQuery` 恢复 `ProtocolIdle`；
/// 2. `Portal::fetch_into` 在收到首行后挂起等待后续帧期间被取消丢弃 Future 时，调用方复用的 `OwnedBatch` 自动清空（行与列布局均为空）；
/// 3. `PreparedTransaction` 在 `execute_transaction` 内语句返回 `DEALLOCATE ALL` 后同批 `COMMIT` 报 `26000` 进入 `FailedTransaction` 时，
///    `OnError::DrainToReady` 自动回退发送简单查询 `"ROLLBACK"` 恢复 `ReuseState::ProtocolIdle`。
#[test]
fn portal_recover_explicitly_drop_fetch_into_cancel_clear_and_ptx_deallocate_rollback_fallback() {
    use compio_postgres::{AllocationPolicy, OwnedBatch};

    // 1. Portal::fetch_for_each(RecoverExplicitly, max_control_messages = 1) 中止后直接 drop(portal) + recover_to_ready()。
    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            for expected in *b"PDS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            sock.write_all(
                &[
                    msg_parse_complete(),
                    msg_param_desc(&[]),
                    msg_row_desc(&[("v", Oid::INT4, Format::Binary)]),
                    msg_ready(b'I'),
                ]
                .concat(),
            )?;

            assert_eq!(read_frontend_msg(sock)?.0, b'B');
            assert_eq!(read_frontend_msg(sock)?.0, b'H');
            sock.write_all(&msg_bind_complete())?;

            assert_eq!(read_frontend_msg(sock)?.0, b'E');
            assert_eq!(read_frontend_msg(sock)?.0, b'H');
            sock.write_all(
                &[
                    msg_data_row(&[Some(&11_i32.to_be_bytes())]),
                    msg_portal_suspended(),
                ]
                .concat(),
            )?;

            assert_eq!(read_frontend_msg(sock)?.0, b'C');
            assert_eq!(read_frontend_msg(sock)?.0, b'S');
            sock.write_all(&[msg_close_complete(), msg_ready(b'I')].concat())?;

            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let stmt = conn.prepare("SELECT 11::int4 AS v").await.unwrap();
        let tight_opts = QueryOptions::new(
            QueryLimits {
                max_control_messages: 1,
                ..QueryLimits::short_queries()
            },
            ExecutionScheduling::Uninterrupted,
            OnError::RecoverExplicitly,
        );
        {
            let mut portal = conn.bind_portal_with(&stmt, &[], tight_opts).await.unwrap();
            let err = portal
                .fetch_for_each(PortalFetchLimits::batch(2), |_| {
                    Err(Error::InvalidInput("halt_portal"))
                })
                .await
                .unwrap_err();
            assert!(matches!(err, Error::InvalidInput("halt_portal")));
        }
        assert_eq!(conn.reuse_state(), ReuseState::Recoverable);
        conn.recover_to_ready().await.unwrap();
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);
        conn.close().await.unwrap();
        peer.join();
    });

    // 2. Portal::fetch_into 收到首行后等待后续包挂起期间取消丢弃 Future，复用的 OwnedBatch 自动清空。
    run_local(async {
        let (tx_row, rx_row) = std::sync::mpsc::sync_channel::<()>(1);
        let (tx_done, rx_done) = std::sync::mpsc::sync_channel::<()>(1);
        let peer = MockPeer::start(move |sock| {
            complete_pg19_startup(sock)?;
            for expected in *b"PDS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            sock.write_all(
                &[
                    msg_parse_complete(),
                    msg_param_desc(&[]),
                    msg_row_desc(&[("v", Oid::INT4, Format::Binary)]),
                    msg_ready(b'I'),
                ]
                .concat(),
            )?;

            assert_eq!(read_frontend_msg(sock)?.0, b'B');
            assert_eq!(read_frontend_msg(sock)?.0, b'H');
            sock.write_all(&msg_bind_complete())?;

            assert_eq!(read_frontend_msg(sock)?.0, b'E');
            assert_eq!(read_frontend_msg(sock)?.0, b'H');
            // 仅下发首行 DataRow 而不发结束帧，使 fetch_into 在写入首行后挂起等待下一帧。
            sock.write_all(&msg_data_row(&[Some(&42_i32.to_be_bytes())]))?;
            sock.flush()?;
            tx_row.send(()).map_err(std::io::Error::other)?;
            rx_done
                .recv_timeout(support::IO_DEADLINE)
                .map_err(std::io::Error::other)?;
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let stmt = conn.prepare("SELECT 42::int4 AS v").await.unwrap();
        let mut batch = OwnedBatch::with_capacity(256, 4, 8, AllocationPolicy::Grow).unwrap();
        {
            let mut portal = conn.bind_portal(&stmt, &[]).await.unwrap();
            {
                let mut fut =
                    std::pin::pin!(portal.fetch_into(PortalFetchLimits::batch(4), &mut batch));
                let deadline = std::time::Instant::now() + support::IO_DEADLINE;
                loop {
                    let step =
                        compio::time::timeout(std::time::Duration::from_millis(2), fut.as_mut())
                            .await;
                    assert!(step.is_err(), "未发结束帧前 fetch_into 必须保持 Pending");
                    if rx_row.try_recv().is_ok() {
                        // 再推进一轮确保首行 DataRow 已被接收并推入 batch。
                        let post = compio::time::timeout(
                            std::time::Duration::from_millis(5),
                            fut.as_mut(),
                        )
                        .await;
                        assert!(post.is_err());
                        break;
                    }
                    assert!(
                        std::time::Instant::now() < deadline,
                        "等待模拟对端发送首行 DataRow 超时"
                    );
                }
            }
        }
        assert!(batch.is_empty(), "中途取消 fetch_into 后 batch 行必须清空");
        assert!(
            batch.layout().is_empty(),
            "中途取消 fetch_into 后 batch 列布局必须清空"
        );
        assert_eq!(conn.reuse_state(), ReuseState::DiscardOnly);
        tx_done.send(()).unwrap();
        conn.close_local().await.unwrap();
        peer.join();
    });

    // 3. PreparedTransaction 内部语句返回 DEALLOCATE ALL 且同批 COMMIT 报 26000 进入 FailedTransaction 时，
    //    OnError::DrainToReady 自动回退简单查询 "ROLLBACK" 恢复 ProtocolIdle。
    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            for _ in 0..4 {
                for expected in *b"PDS" {
                    assert_eq!(read_frontend_msg(sock)?.0, expected);
                }
                sock.write_all(
                    &[
                        msg_parse_complete(),
                        msg_param_desc(&[]),
                        msg_no_data(),
                        msg_ready(b'I'),
                    ]
                    .concat(),
                )?;
            }

            for expected in *b"BEBEBES" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            sock.write_all(
                &[
                    msg_bind_complete(),
                    msg_command_complete("BEGIN"),
                    msg_bind_complete(),
                    msg_command_complete("DEALLOCATE ALL"),
                    msg_error("ERROR", "26000", "prepared statement does not exist"),
                    msg_ready(b'E'),
                ]
                .concat(),
            )?;

            let (rb_tag, rb_sql) = read_frontend_msg(sock)?;
            assert_eq!(rb_tag, b'Q');
            assert_eq!(rb_sql, b"ROLLBACK\0");
            sock.write_all(&[msg_command_complete("ROLLBACK"), msg_ready(b'I')].concat())?;

            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let ptx = conn.prepare_transaction().await.unwrap();
        let stmt_dealloc = conn.prepare("DEALLOCATE ALL").await.unwrap();

        let err = conn
            .execute_transaction(&ptx, &stmt_dealloc, &[])
            .await
            .unwrap_err();
        assert_eq!(err.sqlstate(), Some("26000"));
        assert_eq!(conn.transaction_status(), TransactionStatus::Idle);
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);
        assert_eq!(conn.prepared_statement_count(), 0);

        conn.close().await.unwrap();
        peer.join();
    });
}
