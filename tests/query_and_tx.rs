//! 连接启动握手、认证（SCRAM/SASLprep）、共享 `Executor`、查询、事务、游标与监听测试。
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
            let mut cfg = compio_postgres::TcpConfig::plaintext(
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
                compio_postgres::SendPolicy::BeforeBufferedRead,
                test_connection_options(WireLimits::standard()),
            );
            assert!(matches!(cfg.validate(), Err(Error::InvalidInput(_))));
        }
        let cfg = compio_postgres::TcpConfig::plaintext(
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
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::{Digest, Sha256};

    fn sign(key: &[u8], message: &[u8]) -> [u8; 32] {
        let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
        mac.update(message);
        mac.finalize().into_bytes().into()
    }

    run_local(async {
        let peer = MockPeer::start(|sock| {
            drop(read_startup_packet(sock)?);
            sock.write_all(&msg_auth_sasl(&["SCRAM-SHA-256"]))?;
            let (tag1, init) = read_frontend_msg(sock)?;
            assert_eq!(tag1, b'p');
            let nul = init.iter().position(|&b| b == 0).unwrap();
            assert_eq!(&init[..nul], b"SCRAM-SHA-256");
            let len = usize::try_from(i32::from_be_bytes(
                init[nul + 1..nul + 5].try_into().unwrap(),
            ))
            .unwrap();
            let client_first = std::str::from_utf8(&init[nul + 5..nul + 5 + len]).unwrap();
            let bare = client_first.strip_prefix("n,,").unwrap();
            let c_nonce = bare.split("r=").nth(1).unwrap();

            // 用 SASLprep 规范化密码 "p\u{00A0}w" -> "p w" 推导服务端验证值。
            let salt = b"0123456789abcdef";
            let salt_b64 = "MDEyMzQ1Njc4OWFiY2RlZg==";
            let combined_nonce = format!("{c_nonce}srvnonce");
            let server_first = format!("r={combined_nonce},s={salt_b64},i=4096");
            sock.write_all(&msg_auth_sasl_continue(server_first.as_bytes()))?;

            let (tag2, client_final_bytes) = read_frontend_msg(sock)?;
            assert_eq!(tag2, b'p');
            let client_final = std::str::from_utf8(&client_final_bytes).unwrap();
            let (without_proof, proof) = client_final.rsplit_once(",p=").unwrap();
            assert_eq!(without_proof, format!("c=biws,r={combined_nonce}"));

            // 计算预期 ServerSignature（HMAC-SHA-256(ServerKey, AuthMessage)）。
            let auth_msg = format!("{bare},{server_first},{without_proof}");
            let salted = pbkdf2::pbkdf2_hmac_array::<Sha256, 32>(b"p w", salt, 4096);
            let client_key = sign(&salted, b"Client Key");
            let signature = sign(&Sha256::digest(client_key), auth_msg.as_bytes());
            let expected: [u8; 32] = std::array::from_fn(|i| client_key[i] ^ signature[i]);
            let mut b64_buf = [0_u8; 44];
            let n = STANDARD.encode_slice(expected, &mut b64_buf).unwrap();
            assert_eq!(proof.as_bytes(), &b64_buf[..n]);
            let server_key = sign(&salted, b"Server Key");
            let n = STANDARD
                .encode_slice(sign(&server_key, auth_msg.as_bytes()), &mut b64_buf)
                .unwrap();
            let server_final = format!("v={}", std::str::from_utf8(&b64_buf[..n]).unwrap());

            let mut done = Vec::new();
            done.extend_from_slice(&msg_auth_sasl_final(server_final.as_bytes()));
            done.extend_from_slice(&msg_auth_ok());
            done.extend_from_slice(&msg_param_status("server_version", "19.0"));
            done.extend_from_slice(&msg_param_status("server_encoding", "UTF8"));
            done.extend_from_slice(&msg_param_status("client_encoding", "UTF8"));
            done.extend_from_slice(&msg_param_status("integer_datetimes", "on"));
            done.extend_from_slice(&msg_param_status("standard_conforming_strings", "on"));
            done.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&done)?;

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
    use std::{
        future::{Future, poll_fn},
        task::Poll,
    };
    for batch in [false, true] {
        run_local(async move {
            let peer = MockPeer::start(|socket| {
                complete_pg19_startup(socket)?;
                std::io::copy(socket, &mut std::io::sink())?;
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
                poll_fn(|cx| {
                    assert!(prepare.as_mut().poll(cx).is_pending());
                    Poll::Ready(())
                })
                .await;
            }
            assert_eq!(db.reuse_state(), ReuseState::DiscardOnly);
            assert!(matches!(db.recover_to_ready().await, Err(Error::Broken)));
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

        let cfg = compio_postgres::TcpConfig::plaintext(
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

/// 验证标量查询发包前置单列校验（0-RTT 拦截）与 `prepare_batch` 中途失败自动回收已建命名语句。
#[test]
fn query_scalar_pre_send_column_check_and_prepare_batch_partial_cleanup() {
    // 1. 两列语句调用 query_one 必须在发包前拒绝，绝不向服务端发送 Bind/Execute/Sync。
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

    // 2. prepare_batch 第 2 条失败时必须发送 Close('S')+Sync 回收第 1 条命名语句且本地注册表清零。
    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            // 收到 2 组 Parse + Describe + Sync。
            for _ in 0..2 {
                for expected in *b"PDS" {
                    assert_eq!(read_frontend_msg(sock)?.0, expected);
                }
            }
            let mut resp = Vec::new();
            // 第 1 条成功。
            resp.extend_from_slice(&msg_parse_complete());
            resp.extend_from_slice(&msg_param_desc(&[]));
            resp.extend_from_slice(&msg_no_data());
            resp.extend_from_slice(&msg_ready(b'I'));
            // 第 2 条触发语法错误。
            resp.extend_from_slice(&msg_error("ERROR", "42601", "syntax error"));
            resp.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&resp)?;

            // 客户端必须主动关闭第 1 条已创建的命名语句（Close('S') + Sync）。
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
        let specs = [
            PrepareSpec {
                sql: "DO $$ BEGIN END $$",
                param_types: &[],
                result_formats: ResultFormats::BINARY,
            },
            PrepareSpec {
                sql: "SELECT FROM",
                param_types: &[],
                result_formats: ResultFormats::BINARY,
            },
        ];
        let err = conn.prepare_batch(&specs).await.unwrap_err();
        assert!(matches!(err, Error::Database(ref db) if db.code() == "42601"));
        assert_eq!(
            conn.prepared_statement_count(),
            0,
            "失败批次已创建的命名语句必须被全部回收"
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
            let (finished, release) = std::sync::mpsc::channel();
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
                if !pending_bind {
                    for tag in *b"BH" {
                        assert_eq!(read_frontend_msg(sock)?.0, tag);
                    }
                    sock.write_all(&msg_bind_complete())?;
                }
                release
                    .recv_timeout(support::IO_DEADLINE)
                    .map_err(std::io::Error::other)
            });
            let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
            let stmt = conn.prepare("SELECT 1").await.unwrap();
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            if pending_bind {
                let mut bind = Box::pin(conn.bind_portal(&stmt, &[]));
                assert!(bind.as_mut().poll(&mut cx).is_pending());
                let _future = std::mem::ManuallyDrop::new(bind);
            } else {
                let mut portal = conn.bind_portal(&stmt, &[]).await.unwrap();
                let limits = PortalFetchLimits::batch(1);
                let mut fetch = Box::pin(portal.fetch_for_each(limits, |_| Ok(())));
                assert!(fetch.as_mut().poll(&mut cx).is_pending());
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

    // 2. fetch_for_each 在途被取消必须由 DropGuard 标记 DiscardOnly（且在丢弃 Portal 前即生效）。
    run_local(async {
        let (tx_done, rx_done) = std::sync::mpsc::channel::<()>();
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

            // 等客户端取消 fetch Future 后再退出，不回复数据以保证其挂起在读等待中。
            let _ = rx_done.recv_timeout(support::IO_DEADLINE);
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let stmt = conn.prepare("SELECT n FROM t").await.unwrap();
        {
            let mut portal = conn.bind_portal(&stmt, &[]).await.unwrap();
            {
                let mut fut =
                    std::pin::pin!(portal.fetch_for_each(PortalFetchLimits::batch(2), |_| Ok(())));
                std::future::poll_fn(|cx| {
                    assert!(fut.as_mut().poll(cx).is_pending());
                    std::task::Poll::Ready(())
                })
                .await;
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
        let _ = tx_done.send(());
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
/// 1. 返回 `Error::Limit` 且不把被拒超限行计入 `rows_returned()`；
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
        let cfg = compio_postgres::TcpConfig::plaintext(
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
        let cfg = compio_postgres::TcpConfig::plaintext(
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
            let (_, init) = read_frontend_msg(sock)?;
            let nul = init.iter().position(|&b| b == 0).unwrap();
            let len = usize::try_from(i32::from_be_bytes(
                init[nul + 1..nul + 5].try_into().unwrap(),
            ))
            .unwrap();
            let client_first = std::str::from_utf8(&init[nul + 5..nul + 5 + len]).unwrap();
            let c_nonce = client_first.split("r=").nth(1).unwrap();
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
            let (_, init) = read_frontend_msg(sock)?;
            let nul = init.iter().position(|&b| b == 0).unwrap();
            let len = usize::try_from(i32::from_be_bytes(
                init[nul + 1..nul + 5].try_into().unwrap(),
            ))
            .unwrap();
            let client_first = std::str::from_utf8(&init[nul + 5..nul + 5 + len]).unwrap();
            let c_nonce = client_first.split("r=").nth(1).unwrap();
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
            let (go, wait) = std::sync::mpsc::channel();
            let desc = msg_row_desc(&[
                ("a", Oid::TEXT, Format::Text),
                ("b", Oid::TEXT, Format::Text),
            ]);
            let peer = MockPeer::start(move |sock| {
                complete_pg19_startup(sock)?;
                if scenario == "description" {
                    assert_eq!(read_frontend_msg(sock)?.0, b'Q');
                    wait.recv_timeout(support::IO_DEADLINE).unwrap();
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
                    std::future::poll_fn(|cx| {
                        assert!(query.as_mut().poll(cx).is_pending());
                        std::task::Poll::Ready(())
                    })
                    .await;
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
            let result = db.recover_to_ready_with(limits).await;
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
        ended!(tx.close_statements(&[]).await);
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
        ended!(tx.rollback_to_savepoint("s").await);
        ended!(tx.release_savepoint("s").await);
        ended!(tx.commit_and_chain().await);
        ended!(tx.rollback_and_chain().await);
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
        let cfg = compio_postgres::TcpConfig::plaintext(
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

    // DatabaseError::fields 与 RowView::iter_raw 均实现 ExactSizeIterator + FusedIterator + Clone。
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

    // 3b. Portal 遇非致命服务端 SQL 错误（如 22012）时，与 query 系列对称：
    //     无论 OnError::Discard / RecoverExplicitly / DrainToReady，均自动关闭游标并同步至 ProtocolIdle，绝不毒化健康连接。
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
                for expected in *b"CS" {
                    assert_eq!(read_frontend_msg(sock)?.0, expected);
                }
                sock.write_all(&msg_ready(b'I'))?;
                assert_eq!(read_frontend_msg(sock)?.0, b'X');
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
            assert!(portal.is_exhausted());
            drop(portal);
            assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);
            conn.close().await.unwrap();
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
            tx.recover_to_ready_with(zero_ctrl).await,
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

        let copy = tx
            .copy_in_with(
                "COPY t FROM STDIN",
                CopyInLimits::standard(),
                ExecutionScheduling::Uninterrupted,
            )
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
///    `ErrorResponse` 豁免控制预算，且 `Portal` 排空严格遵循单次覆盖的 `max_control_messages`；
/// 3. 声明为 `NoData` 的预备语句在 `query_for_each`/`query_collect_into`/`RowStream` 中收到 0 列 `DataRow` 必须报 `Error::Protocol`。
#[test]
fn control_budget_exempts_first_error_persists_across_drain_packets_and_rejects_no_data_rows() {
    // 1. 多分包排空期间重复非致命 ErrorResponse 必须触发 Error::Limit，不会在分包间重置豁免状态。
    run_local(async {
        let (tx_release, rx_release) = std::sync::mpsc::channel::<()>();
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
            // 先发 BindComplete + 超限行触发 RecoverExplicitly，再分两批发送三条非致命 ErrorResponse。
            sock.write_all(
                &[
                    msg_bind_complete(),
                    msg_data_row(&[Some(&1_i32.to_be_bytes())]),
                    msg_data_row(&[Some(&2_i32.to_be_bytes())]),
                    msg_error("ERROR", "22012", "first"),
                ]
                .concat(),
            )?;
            sock.flush()?;
            // 确定性等待客户端进入 recover_to_ready_with 并挂起在下一包读等待，杜绝 TCP 合包误判。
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
            assert!(matches!(stream.next_row().await, Err(Error::Limit(_))));
        }
        assert_eq!(conn.reuse_state(), ReuseState::Recoverable);
        // 首条 ErrorResponse 豁免，跨包到达的第 2 条计 1、第 3 条计 2 > max_control_messages(1) 必须报 Limit。
        let err = {
            let mut recover_fut = std::pin::pin!(conn.recover_to_ready_with(limits));
            std::future::poll_fn(|cx| {
                assert!(recover_fut.as_mut().poll(cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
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

    // 3. NoData 语句在 query_for_each / query_collect_into / RowStream 中收到 0 列 DataRow 必须报 Protocol 并毒化。
    for mode in ["for_each", "collect_into", "stream"] {
        run_local(async move {
            let peer = MockPeer::start(|sock| {
                complete_pg19_startup(sock)?;
                for expected in *b"PDS" {
                    assert_eq!(read_frontend_msg(sock)?.0, expected);
                }
                sock.write_all(
                    &[
                        msg_parse_complete(),
                        msg_param_desc(&[]),
                        support::backend_frame(b'n', &[]),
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
                        msg_data_row(&[]),
                        msg_command_complete("INSERT 0 1"),
                        msg_ready(b'I'),
                    ]
                    .concat(),
                )?;
                Ok(())
            });
            let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
            let stmt = conn.prepare("INSERT INTO t VALUES (1)").await.unwrap();
            let err = match mode {
                "for_each" => conn
                    .query_for_each(&stmt, &[], |_| Ok(()))
                    .await
                    .unwrap_err(),
                "collect_into" => {
                    let mut batch = compio_postgres::OwnedBatch::new(
                        1024,
                        compio_postgres::AllocationPolicy::Grow,
                    );
                    conn.query_collect_into(&stmt, &[], &mut batch)
                        .await
                        .unwrap_err()
                }
                _ => {
                    let mut stream = conn.query_stream(&stmt, &[]).unwrap();
                    stream.next_row().await.unwrap_err()
                }
            };
            assert!(
                matches!(err, Error::Protocol(_)),
                "NoData 语句在 {mode} 收到 0 列 DataRow 必须报 Protocol，实际 {err:?}"
            );
            assert_eq!(conn.reuse_state(), ReuseState::DiscardOnly);
            conn.close_local().await.unwrap();
            peer.join();
        });
    }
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
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::{Digest, Sha256};

    fn sign(key: &[u8], message: &[u8]) -> [u8; 32] {
        let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
        mac.update(message);
        mac.finalize().into_bytes().into()
    }

    // 1. 覆盖 SASLprep 全部三条剩余分支及 ScramSha256Auto 正常协商路径。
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
                drop(read_startup_packet(sock)?);
                let mechs: &[&str] = if use_auto {
                    &["SCRAM-SHA-256-PLUS", "SCRAM-SHA-256"]
                } else {
                    &["SCRAM-SHA-256"]
                };
                sock.write_all(&msg_auth_sasl(mechs))?;
                let (_, init) = read_frontend_msg(sock)?;
                let nul = init.iter().position(|&b| b == 0).unwrap();
                assert_eq!(&init[..nul], b"SCRAM-SHA-256");
                let len = usize::try_from(i32::from_be_bytes(
                    init[nul + 1..nul + 5].try_into().unwrap(),
                ))
                .unwrap();
                let client_first = std::str::from_utf8(&init[nul + 5..nul + 5 + len]).unwrap();
                let bare = client_first.strip_prefix("n,,").unwrap();
                let c_nonce = bare.split("r=").nth(1).unwrap();

                let salt = b"0123456789abcdef";
                let salt_b64 = "MDEyMzQ1Njc4OWFiY2RlZg==";
                let combined_nonce = format!("{c_nonce}srvnonce");
                let server_first = format!("r={combined_nonce},s={salt_b64},i=4096");
                sock.write_all(&msg_auth_sasl_continue(server_first.as_bytes()))?;

                let (_, client_final_bytes) = read_frontend_msg(sock)?;
                let client_final = std::str::from_utf8(&client_final_bytes).unwrap();
                let (without_proof, proof) = client_final.rsplit_once(",p=").unwrap();
                let auth_msg = format!("{bare},{server_first},{without_proof}");
                let salted =
                    pbkdf2::pbkdf2_hmac_array::<Sha256, 32>(expected_owned.as_bytes(), salt, 4096);
                let client_key = sign(&salted, b"Client Key");
                let signature = sign(&Sha256::digest(client_key), auth_msg.as_bytes());
                let expected: [u8; 32] = std::array::from_fn(|i| client_key[i] ^ signature[i]);
                let mut b64_buf = [0_u8; 44];
                let n = STANDARD.encode_slice(expected, &mut b64_buf).unwrap();
                assert_eq!(proof.as_bytes(), &b64_buf[..n]);

                let server_key = sign(&salted, b"Server Key");
                let n = STANDARD
                    .encode_slice(sign(&server_key, auth_msg.as_bytes()), &mut b64_buf)
                    .unwrap();
                let server_final = format!("v={}", std::str::from_utf8(&b64_buf[..n]).unwrap());
                let mut done = Vec::new();
                done.extend_from_slice(&msg_auth_sasl_final(server_final.as_bytes()));
                done.extend_from_slice(&msg_auth_ok());
                done.extend_from_slice(&msg_param_status("server_version", "19.0"));
                done.extend_from_slice(&msg_param_status("server_encoding", "UTF8"));
                done.extend_from_slice(&msg_param_status("client_encoding", "UTF8"));
                done.extend_from_slice(&msg_param_status("integer_datetimes", "on"));
                done.extend_from_slice(&msg_param_status("standard_conforming_strings", "on"));
                done.extend_from_slice(&msg_ready(b'I'));
                sock.write_all(&done)?;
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
                let (_, init) = read_frontend_msg(sock)?;
                let nul = init.iter().position(|&b| b == 0).unwrap();
                let len = usize::try_from(i32::from_be_bytes(
                    init[nul + 1..nul + 5].try_into().unwrap(),
                ))
                .unwrap();
                let client_first = std::str::from_utf8(&init[nul + 5..nul + 5 + len]).unwrap();
                let c_nonce = client_first.split("r=").nth(1).unwrap();
                let sf = bad_sf.replace("{c}", c_nonce);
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

/// 回归验证：
/// 1. `RowStream::finish` 排空未读行触发 `OnError::RecoverExplicitly` 限额时，不会把未交付行计入 `delivered_rows`；
/// 2. 服务端在查询或 `Listener::listen` 期间将 `client_encoding` 切离 UTF-8 时，协议状态与传输层同步毒化为 `Broken`。
#[test]
fn row_stream_finish_preserves_delivered_rows_and_non_utf8_breaks_transport() {
    // 1. RowStream 仅读取 1 行后调用 finish，排空第 3 行触发 max_rows=2 超限；
    //    随后再对连接调用 recover_to_ready，或中断后重试不应污染已交付行数。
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

/// 回归验证：
/// 1. `Listener::listen` 在途被取消后立即转入 `ReuseState::DiscardOnly`，防止未确认订阅的连接回流池中；
/// 2. `Listener::next_notification` 收到空闲期非致命 `ErrorResponse` 后毒化连接；
/// 3. 启动阶段 `AuthenticationOk` 之前到达 `NotificationResponse` 立即按协议错误拒绝；
/// 4. 超过 8 列的 `RowLayout` 堆路径、`Connection::query_stream` 默认入口、`Executor::pipeline_window` 泛型入口与配置 `with_*` 构建器。
#[test]
fn listener_cancel_idle_error_preauth_notify_and_api_symmetry_contracts() {
    use std::task::{Context, Poll, Waker};

    // 1. Listener::listen 取消安全：发送 LISTEN 后未收到 ReadyForQuery 即取消，必须标记 DiscardOnly。
    run_local(async {
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let peer = MockPeer::start(move |sock| {
            complete_pg19_startup(sock)?;
            assert_eq!(read_frontend_msg(sock)?.0, b'Q');
            let _ = rx.recv();
            Ok(())
        });
        let conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let mut listener = conn.into_listener().unwrap();
        {
            let mut fut = std::pin::pin!(listener.listen("cancel_chan"));
            let mut cx = Context::from_waker(Waker::noop());
            assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));
        }
        assert_eq!(listener.reuse_state(), ReuseState::DiscardOnly);
        let _ = tx.send(());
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
        // 验证 TcpOptions::with_no_delay 与 range_encoded_len 文本 NULL 顺序对称。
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
