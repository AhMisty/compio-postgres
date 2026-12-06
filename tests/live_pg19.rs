//! 真实 PostgreSQL 19 端到端集成测试矩阵（全部用例标记 `#[ignore]`，统一 30 秒超时）。
//!
//! 运行方式（使用本机 Docker 或原生 PG 19）：
//!
//! ```sh
//! bash scripts/test-postgres.sh
//! ```
#![forbid(unsafe_code)]
#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "真库集成测试断言允许直接解包"
)]

mod support;

use std::num::NonZeroUsize;

use compio_postgres::{
    Connection, CopyInLimits, CopyOutLimits, ExecutionScheduling, Executor, PipelineControl,
    PipelineItemOutcome, PipelineMemberEvent, PipelineOptions, PipelineRequest, PipelineSupply,
    PortalFetchLimits, ReuseState, TransactionStatus,
    types::{
        ArrayLayout, ArrayView, JsonText, NumericView, Oid8, Parameter, RegClass, RegDatabase,
        TsQuery, TsVector, Xid8, encode_numeric_str,
    },
};
use support::live;

#[test]
#[ignore = "需要 CPG_* 配置的真实 PostgreSQL 19 实例"]
fn live_transaction_options_inherit_and_override_session_defaults() {
    use compio_postgres::{
        IsolationLevel, TransactionAccess, TransactionDeferrability, TransactionOptions,
    };

    live::run(async {
        let mut conn = Connection::connect_tcp(live::tcp_config()).await.unwrap();
        conn.simple_execute("SET SESSION CHARACTERISTICS AS TRANSACTION ISOLATION LEVEL SERIALIZABLE, READ ONLY, DEFERRABLE")
            .await.unwrap();
        let inherit = TransactionOptions::default_server();
        for (options, expected) in [
            (inherit, ("serializable", "on", "on")),
            (
                inherit.with_deferrability(TransactionDeferrability::NotDeferrable),
                ("serializable", "on", "off"),
            ),
            (
                inherit.with_access(TransactionAccess::ReadWrite),
                ("serializable", "off", "on"),
            ),
            (
                inherit
                    .with_isolation(IsolationLevel::ReadCommitted)
                    .with_deferrability(TransactionDeferrability::Deferrable),
                ("read committed", "on", "on"),
            ),
        ] {
            let mut tx = conn.begin_with(options).await.unwrap();
            let (rows, _) = tx.simple_collect(
                "SELECT current_setting('transaction_isolation'), current_setting('transaction_read_only'), current_setting('transaction_deferrable')"
            ).await.unwrap();
            let row = rows.get(0).unwrap();
            assert_eq!(
                (
                    row.get::<&str>(0).unwrap(),
                    row.get::<&str>(1).unwrap(),
                    row.get::<&str>(2).unwrap()
                ),
                expected
            );
            tx.rollback().await.unwrap();
        }
        conn.close().await.unwrap();
    });
}

#[test]
#[ignore = "需要 CPG_* 配置的真实 PostgreSQL 19 实例"]
fn live_cancel_after_first_copy_out_chunk_returns_server_error_and_reuses_connection() {
    live::run(async {
        let mut db = Connection::connect_tcp(live::tcp_config()).await.unwrap();
        let cancel = db.cancel_handle().cloned().unwrap();
        // 第一行超过服务端发送缓冲，客户端可在第二行执行 pg_sleep 时发起取消。
        let mut copy = db.copy_out(
            "COPY (SELECT CASE WHEN i = 1 THEN repeat('x', 32768) ELSE pg_sleep(20)::text END FROM generate_series(1, 2) AS g(i)) TO STDOUT",
            CopyOutLimits::standard(),
        ).await.unwrap();
        let first = copy.next_chunk().await.unwrap().unwrap();
        assert_eq!(first.len(), 32769);
        assert_eq!(first.last(), Some(&b'\n'));
        cancel.cancel_tcp(live::endpoint()).await.unwrap();
        assert!(
            matches!(copy.next_chunk().await, Err(compio_postgres::Error::Database(error)) if error.code() == "57014")
        );
        drop(copy);
        assert_eq!(db.reuse_state(), ReuseState::ProtocolIdle);
        let probe = db.prepare("SELECT 1::int4").await.unwrap();
        assert_eq!(db.query_one::<i32>(&probe, &[]).await.unwrap(), 1);
        db.close().await.unwrap();
    });
}

#[test]
#[ignore = "需要 CPG_* 配置的真实 PostgreSQL 19 实例"]
fn live_tcp_types_tx_pipeline_portal_copy_listen_and_cancel() {
    live::run(async {
        let mut conn = Connection::connect_tcp(live::tcp_config()).await.unwrap();
        assert!(conn.server_info().server_major_version >= 19);
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

        let (rows, done) = conn
            .simple_collect("SELECT 1; SELECT 'last'::text AS value")
            .await
            .unwrap();
        assert_eq!(done.rows_returned, 1);
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows.get(0).unwrap().get_by_name::<&str>("value").unwrap(),
            "last"
        );

        let (rows, done) = conn
            .simple_collect("SELECT 1; SET application_name TO DEFAULT")
            .await
            .unwrap();
        assert!(rows.is_empty() && rows.layout().is_empty());
        assert_eq!(done.rows_returned, 0);
        assert_eq!(done.tag.unwrap().as_str(), "SET");

        // 即便参数为 NULL，服务端也会先查找 Bind 所选格式的输入函数。
        let acl_is_null = conn.prepare("SELECT $1::aclitem IS NULL").await.unwrap();
        for (item, expected) in [
            (Some(support::TextAclItem("=r/pg_read_all_data")), false),
            (None, true),
        ] {
            assert_eq!(
                conn.query_one::<bool>(&acl_is_null, &[Parameter::from(item)])
                    .await
                    .unwrap(),
                expected
            );
        }

        // 1. PostgreSQL 19 扩展类型往返（oid8、xid8、regdatabase、regclass、tsvector、tsquery、numeric、1D 数组、jsonb）。
        let stmt_types = conn
            .prepare(
                "SELECT \
                    $1::int4, \
                    $2::text, \
                    $3::int4[], \
                    $4::numeric, \
                    $5::jsonb, \
                    pg_current_xact_id(), \
                    'pg_class'::regclass, \
                    current_database()::regdatabase, \
                    to_tsvector('english', 'compio postgres nineteen'), \
                    to_tsquery('english', 'compio & postgres'), \
                    42::oid8",
            )
            .await
            .unwrap();
        let num = encode_numeric_str("12345.67", 64).unwrap();
        let (batch, done) = conn
            .query_collect(
                &stmt_types,
                &[
                    Parameter::from(2026_i32),
                    Parameter::from("你好PG19"),
                    Parameter::int4_array(&[10, 20, 30]),
                    num.parameter(),
                    JsonText(r#"{"engine":"io_uring"}"#).as_jsonb_parameter(),
                ],
            )
            .await
            .unwrap();
        assert_eq!(done.rows_returned, 1);
        let row = batch.rows().next().unwrap();
        assert_eq!(row.get::<i32>(0).unwrap(), 2026);
        assert_eq!(row.get::<&str>(1).unwrap(), "你好PG19");
        let arr = ArrayView::parse(ArrayLayout::INT4, row.raw(2).unwrap()).unwrap();
        let elems: Vec<i32> = arr.values().map(|v| v.decode().unwrap()).collect();
        assert_eq!(elems, vec![10, 20, 30]);
        assert_eq!(
            row.get::<NumericView<'_>>(3).unwrap().to_string(),
            "12345.67"
        );
        assert!(row.get::<JsonText<'_>>(4).unwrap().0.contains("io_uring"));
        assert!(row.get::<Xid8>(5).unwrap().0 > 0);
        assert!(row.get::<RegClass>(6).unwrap().0 > 0);
        assert!(row.get::<RegDatabase>(7).unwrap().0 > 0);
        assert!(
            row.get::<TsVector<'_>>(8)
                .unwrap()
                .binary_lexemes()
                .is_some()
        );
        match row.get::<TsQuery<'_>>(9).unwrap() {
            TsQuery::Binary(query) => {
                assert_eq!(query.item_count(), 3);
                assert!(query.as_bytes().windows(6).any(|w| w == b"compio"));
            }
            TsQuery::Text(text) => {
                assert!(text.contains("compio"));
            }
        }
        assert_eq!(row.get::<Oid8>(10).unwrap(), Oid8(42));

        // 2. 事务 + 共享 Executor + 保存点 + COPY IN/OUT + Portal。
        let mut tx = conn.begin().await.unwrap();
        tx.simple_execute("CREATE TEMP TABLE cpg_live_t (id int4 PRIMARY KEY, name text)")
            .await
            .unwrap();

        // 保留字与大小写不同的同名保存点必须能独立回退，外层标记覆盖之后创建的内层标记。
        tx.savepoint("Select").await.unwrap();
        tx.simple_execute("INSERT INTO cpg_live_t VALUES (91, 'outside')")
            .await
            .unwrap();
        tx.savepoint("select").await.unwrap();
        tx.simple_execute("INSERT INTO cpg_live_t VALUES (92, 'inside')")
            .await
            .unwrap();
        tx.rollback_to_savepoint("Select").await.unwrap();
        tx.release_savepoint("Select").await.unwrap();
        let count = tx.prepare("SELECT count(*) FROM cpg_live_t").await.unwrap();
        assert_eq!(tx.query_one::<i64>(&count, &[]).await.unwrap(), 0);

        // PostgreSQL 19 PgInterval 无穷大、JsonPath 二进制参数（含 JsonPath[] 数组）与 BitString 排序真库往返。
        let stmt_pg19_extra = tx
            .prepare(
                "SELECT \
                    $1::interval, \
                    $2::interval, \
                    jsonb_path_exists('{\"items\":[1,2,3]}'::jsonb, $3::jsonpath), \
                    cardinality($4::jsonpath[]), \
                    ($5::varbit > $6::varbit)",
            )
            .await
            .unwrap();
        let jp = compio_postgres::types::JsonPath("$.items[*] ? (@ > 1)");
        let jp_arr = compio_postgres::types::encode_array(
            ArrayLayout::JSONPATH,
            &[compio_postgres::types::ArrayDimension {
                len: 2,
                lower_bound: 1,
            }],
            &[Parameter::from(jp), Parameter::from(jp)],
            256,
        )
        .unwrap();
        let b1 = compio_postgres::types::BitString::new(1, b"\x80").unwrap();
        let b01 = compio_postgres::types::BitString::new(2, b"\x40").unwrap();
        let enc_b1 = compio_postgres::types::encode_bits(
            compio_postgres::types::Oid::VARBIT,
            1,
            b"\x80",
            64,
        )
        .unwrap();
        let enc_b01 = compio_postgres::types::encode_bits(
            compio_postgres::types::Oid::VARBIT,
            2,
            b"\x40",
            64,
        )
        .unwrap();
        let (extra_rows, _) = tx
            .query_collect(
                &stmt_pg19_extra,
                &[
                    Parameter::try_from(compio_postgres::types::PgInterval::PositiveInfinity)
                        .unwrap(),
                    Parameter::try_from(compio_postgres::types::PgInterval::NegativeInfinity)
                        .unwrap(),
                    Parameter::from(jp),
                    Parameter::from(&jp_arr),
                    Parameter::from(&enc_b1),
                    Parameter::from(&enc_b01),
                ],
            )
            .await
            .unwrap();
        let extra_row = extra_rows.get(0).unwrap();
        assert_eq!(
            extra_row
                .get::<compio_postgres::types::PgInterval>(0)
                .unwrap(),
            compio_postgres::types::PgInterval::PositiveInfinity
        );
        assert_eq!(
            extra_row
                .get::<compio_postgres::types::PgInterval>(1)
                .unwrap(),
            compio_postgres::types::PgInterval::NegativeInfinity
        );
        assert!(extra_row.get::<bool>(2).unwrap());
        assert_eq!(extra_row.get::<i32>(3).unwrap(), 2);
        assert_eq!(extra_row.get::<bool>(4).unwrap(), b1 > b01);

        let mut copy_in = tx
            .copy_in("COPY cpg_live_t FROM STDIN", CopyInLimits::standard())
            .await
            .unwrap();
        copy_in
            .send(b"1\talpha\n2\tbeta\n3\tgamma\n")
            .await
            .unwrap();
        let copy_in_done = copy_in.finish().await.unwrap();
        assert_eq!(copy_in_done.rows, 3);

        let copy_options = tx.default_query_options();
        let copy_out = tx
            .copy_out_with(
                "COPY cpg_live_t TO STDOUT",
                CopyOutLimits::standard(),
                copy_options,
            )
            .await
            .unwrap();
        let (exported, copy_out_done) = copy_out.collect().await.unwrap();
        assert_eq!(copy_out_done.rows, 3);
        assert!(std::str::from_utf8(&exported).unwrap().contains("beta"));

        // 预备语句 COPY IN / COPY OUT（包含保存点内的 abort 恢复、send_buffer 循环复用与 send_and_finish 合包导入）。
        let stmt_copy_in = tx
            .prepare_with(
                "COPY cpg_live_t FROM STDIN",
                &[],
                compio_postgres::PreparedStatementStorage::Named,
                compio_postgres::ResultFormats::TEXT,
            )
            .await
            .unwrap();
        let stmt_copy_out = tx
            .prepare_with(
                "COPY (SELECT * FROM cpg_live_t ORDER BY id) TO STDOUT",
                &[],
                compio_postgres::PreparedStatementStorage::Named,
                compio_postgres::ResultFormats::TEXT,
            )
            .await
            .unwrap();
        tx.savepoint("sp_copy_abort").await.unwrap();
        let copy_in_abort = tx
            .copy_in_prepared(&stmt_copy_in, CopyInLimits::standard())
            .await
            .unwrap();
        copy_in_abort.abort("abort prepared copy").await.unwrap();
        tx.rollback_to_savepoint("sp_copy_abort").await.unwrap();
        tx.release_savepoint("sp_copy_abort").await.unwrap();

        tx.savepoint("sp_copy_ok").await.unwrap();
        let mut copy_buf = compio_postgres::CopyDataBuffer::with_capacity(64, 1024).unwrap();
        let copy_opts = tx
            .default_query_options()
            .with_scheduling(ExecutionScheduling::Uninterrupted);
        let mut copy_in_buf_mode = tx
            .copy_in_prepared_with(&stmt_copy_in, CopyInLimits::standard(), copy_opts)
            .await
            .unwrap();
        copy_buf.extend_from_slice(b"98\tbuf_row\n").unwrap();
        assert_eq!(
            copy_in_buf_mode.send_buffer(&mut copy_buf).await.unwrap(),
            11
        );
        assert_eq!(copy_in_buf_mode.finish().await.unwrap().rows, 1);

        let copy_in_prep = tx
            .copy_in_prepared(&stmt_copy_in, CopyInLimits::standard())
            .await
            .unwrap();
        let prep_in_done = copy_in_prep
            .send_and_finish(b"99\tprep_row\n")
            .await
            .unwrap();
        assert_eq!(prep_in_done.rows, 1);
        let copy_out_prep = tx
            .copy_out_prepared_with(
                &stmt_copy_out,
                CopyOutLimits::standard(),
                tx.default_query_options(),
            )
            .await
            .unwrap();
        let mut prep_exported = Vec::new();
        let prep_out_done = copy_out_prep
            .collect_into(&mut prep_exported)
            .await
            .unwrap();
        assert_eq!(prep_out_done.rows, 5);
        assert!(
            std::str::from_utf8(&prep_exported)
                .unwrap()
                .contains("99\tprep_row")
        );
        tx.rollback_to_savepoint("sp_copy_ok").await.unwrap();
        tx.release_savepoint("sp_copy_ok").await.unwrap();

        // Portal 分批拉取（验证显式 QueryOptions 的 bind_portal_with）。
        let stmt_all = tx
            .prepare("SELECT id FROM cpg_live_t ORDER BY id")
            .await
            .unwrap();
        let portal_opts = tx.default_query_options();
        let mut portal = tx
            .bind_portal_with(&stmt_all, &[], portal_opts)
            .await
            .unwrap();
        let mut ids = Vec::new();
        let f1 = portal
            .fetch_for_each(PortalFetchLimits::batch(2), |r| {
                ids.push(r.get::<i32>(0)?);
                Ok(())
            })
            .await
            .unwrap();
        assert!(f1.suspended);
        let f2 = portal
            .fetch_for_each(PortalFetchLimits::batch(2), |r| {
                ids.push(r.get::<i32>(0)?);
                Ok(())
            })
            .await
            .unwrap();
        assert!(!f2.suspended);
        portal.close().await.unwrap();
        assert_eq!(ids, vec![1, 2, 3]);

        // Portal::fetch_collect 分批收集拥有型批次。
        let mut portal_collect = tx.bind_portal(&stmt_all, &[]).await.unwrap();
        let (p_batch1, p_step1) = portal_collect
            .fetch_collect(PortalFetchLimits::batch(2))
            .await
            .unwrap();
        assert!(p_step1.suspended);
        assert_eq!(p_step1.rows_returned, 2);
        let (p_batch2, p_step2) = portal_collect
            .fetch_collect(PortalFetchLimits::batch(2))
            .await
            .unwrap();
        assert!(!p_step2.suspended);
        assert_eq!(p_step2.rows_returned, 1);
        portal_collect.close().await.unwrap();
        let collected_ids: Vec<i32> = p_batch1
            .rows()
            .chain(p_batch2.rows())
            .map(|r| r.get::<i32>(0).unwrap())
            .collect();
        assert_eq!(collected_ids, vec![1, 2, 3]);

        // GroupStream 连续流式多组批执行（6 条请求按 max_inflight=2 切分为 3 组）。
        let stmt_echo = tx.prepare("SELECT $1::int4").await.unwrap();
        let mut next_val = 1_i32;
        let mut stream_got = Vec::new();
        tx.pipeline_window(
            PipelineOptions::group_stream(
                NonZeroUsize::new(2).unwrap(),
                ExecutionScheduling::Uninterrupted,
            ),
            |stage| {
                if next_val > 6 {
                    return Ok(PipelineSupply::Exhausted);
                }
                let v = next_val;
                next_val += 1;
                stage.push(&stmt_echo, &[Parameter::from(v)])
            },
            |_idx, row| {
                stream_got.push(row.get::<i32>(0)?);
                Ok(PipelineControl::Continue)
            },
            |_idx, ev| {
                assert!(matches!(ev, PipelineMemberEvent::Completed(_)));
                Ok(PipelineControl::Continue)
            },
        )
        .await
        .unwrap();
        assert_eq!(stream_got, vec![1, 2, 3, 4, 5, 6]);

        // Group 流水线 + 保存点回滚。
        tx.savepoint("before_pipe").await.unwrap();
        let stmt_ins = tx
            .prepare("INSERT INTO cpg_live_t VALUES ($1::int4, $2::text)")
            .await
            .unwrap();
        let p_ok = [Parameter::from(4_i32), Parameter::from("delta")];
        let p_dup = [Parameter::from(1_i32), Parameter::from("dup")];
        let p_skip = [Parameter::from(5_i32), Parameter::from("eps")];
        let outcomes = tx
            .pipeline_collect(
                &[
                    PipelineRequest::new(&stmt_ins, &p_ok),
                    PipelineRequest::new(&stmt_ins, &p_dup),
                    PipelineRequest::new(&stmt_ins, &p_skip),
                ],
                PipelineOptions::group(
                    NonZeroUsize::new(8).unwrap(),
                    ExecutionScheduling::Uninterrupted,
                ),
                1024 * 1024,
            )
            .await
            .unwrap();
        assert!(matches!(
            outcomes.as_slice(),
            [
                PipelineItemOutcome::Success { .. },
                PipelineItemOutcome::DatabaseError(e),
                PipelineItemOutcome::Skipped,
            ] if e.code() == "23505"
        ));
        tx.rollback_to_savepoint("before_pipe").await.unwrap();
        // 独立 Sync 允许读取下一条语句的错误，显式事务仍须回到保存点才能继续执行。
        let outcomes = tx
            .pipeline_collect(
                &[
                    PipelineRequest::new(&stmt_ins, &p_ok),
                    PipelineRequest::new(&stmt_ins, &p_dup),
                    PipelineRequest::new(&stmt_ins, &p_skip),
                ],
                PipelineOptions::per_statement(
                    NonZeroUsize::new(8).unwrap(),
                    ExecutionScheduling::Uninterrupted,
                ),
                1024 * 1024,
            )
            .await
            .unwrap();
        assert!(matches!(outcomes.as_slice(), [
            PipelineItemOutcome::Success { .. },
            PipelineItemOutcome::DatabaseError(first),
            PipelineItemOutcome::DatabaseError(second),
        ] if first.code() == "23505" && second.code() == "25P02"));
        assert_eq!(
            tx.transaction_status(),
            TransactionStatus::FailedTransaction
        );
        tx.rollback_to_savepoint("before_pipe").await.unwrap();
        assert_eq!(tx.query_one::<i64>(&count, &[]).await.unwrap(), 3);
        tx.commit().await.unwrap();
        assert_eq!(conn.transaction_status(), TransactionStatus::Idle);

        // Connection::query_stream 零拷贝流式读取与 Executor::pipeline_collect_into 原地复用。
        {
            let mut row_stream = conn.query_stream(&stmt_all, &[]).unwrap();
            assert!(!row_stream.is_finished());
            let mut streamed_ids = Vec::new();
            while let Some(row) = row_stream.next_row().await.unwrap() {
                streamed_ids.push(row.get::<i32>(0).unwrap());
            }
            assert!(row_stream.is_finished());
            let stream_done = row_stream.finish().await.unwrap();
            assert_eq!(stream_done.rows_returned, 3);
            assert_eq!(streamed_ids, vec![1, 2, 3]);
        }
        async fn collect_into_generic(
            db: &mut impl Executor,
            stmt: &compio_postgres::PreparedStatement,
            a: i32,
            b: i32,
            out: &mut Vec<PipelineItemOutcome>,
        ) {
            let pa = [Parameter::from(a)];
            let pb = [Parameter::from(b)];
            db.pipeline_collect_into(
                &[
                    PipelineRequest::new(stmt, &pa),
                    PipelineRequest::new(stmt, &pb),
                ],
                PipelineOptions::per_statement(
                    NonZeroUsize::new(4).unwrap(),
                    ExecutionScheduling::Uninterrupted,
                ),
                4096,
                out,
            )
            .await
            .unwrap();
        }
        let mut reused_pipe_out = Vec::new();
        for (a, b) in [(10_i32, 20_i32), (30, 40)] {
            collect_into_generic(&mut conn, &stmt_echo, a, b, &mut reused_pipe_out).await;
            assert!(matches!(
                reused_pipe_out.as_slice(),
                [
                    PipelineItemOutcome::Success { rows: r0, .. },
                    PipelineItemOutcome::Success { rows: r1, .. },
                ] if r0.rows().next().unwrap().get::<i32>(0).unwrap() == a
                    && r1.rows().next().unwrap().get::<i32>(0).unwrap() == b
            ));
        }

        // 订阅通知、接收消息（含 next_notification_with）并取消全部订阅。
        let mut notifier = Connection::connect_tcp(live::tcp_config()).await.unwrap();
        let mut listener = conn.into_listener().unwrap();
        listener.listen("cpg_live_ch").await.unwrap();
        notifier
            .simple_execute("NOTIFY cpg_live_ch, 'ping19'")
            .await
            .unwrap();
        let note = listener.next_notification().await.unwrap();
        assert_eq!(note.channel, "cpg_live_ch");
        assert_eq!(note.payload, "ping19");
        notifier
            .simple_execute("NOTIFY cpg_live_ch, 'ping19_with'")
            .await
            .unwrap();
        let note_with = listener
            .next_notification_with(listener.default_query_options())
            .await
            .unwrap();
        assert_eq!(note_with.channel, "cpg_live_ch");
        assert_eq!(note_with.payload, "ping19_with");
        listener.unlisten_all().await.unwrap();
        let mut conn = listener.into_connection();

        // 等另一会话从 pg_stat_activity 观察到目标查询，确保取消请求命中在途操作。
        const TARGET_QUERY: &str = "SELECT pg_sleep(20)";
        let pid = conn.server_info().backend_pid;
        let cancel = conn
            .cancel_handle()
            .cloned()
            .expect("PG 19 必须签发取消密钥");
        let activity = notifier.prepare(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE pid = $1::int4 AND state = 'active' AND query = $2::text)"
        ).await.unwrap();
        let observer = compio::runtime::spawn(async move {
            loop {
                let active = notifier
                    .query_one::<bool>(
                        &activity,
                        &[Parameter::from(pid), Parameter::from(TARGET_QUERY)],
                    )
                    .await
                    .unwrap();
                if active {
                    break;
                }
                compio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            cancel.cancel_tcp(live::endpoint()).await.unwrap();
            notifier.close().await.unwrap();
        });
        let query = conn.simple_execute(TARGET_QUERY).await;
        observer.await.unwrap();
        assert!(
            matches!(query, Err(compio_postgres::Error::Database(err)) if err.code() == "57014")
        );
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);
        let probe = conn.prepare("SELECT 1::int4").await.unwrap();
        assert_eq!(conn.query_one::<i32>(&probe, &[]).await.unwrap(), 1);

        // 3. 单往返流水线事务 PreparedTransaction（含标量、集合、错误自动回滚、显式恢复及未提交守卫丢弃回滚）。
        let prep_tx = conn.prepare_transaction().await.unwrap();
        let stmt_tx_ins = conn
            .prepare("INSERT INTO cpg_live_t VALUES ($1::int4, $2::text)")
            .await
            .unwrap();
        let stmt_tx_sel = conn
            .prepare("SELECT name FROM cpg_live_t WHERE id = $1::int4")
            .await
            .unwrap();
        let tx_ins_done = conn
            .execute_transaction(
                &prep_tx,
                &stmt_tx_ins,
                &[Parameter::from(10_i32), Parameter::from("single_rtt")],
            )
            .await
            .unwrap();
        assert_eq!(tx_ins_done.rows_affected, Some(1));
        let fetched_name: String = conn
            .query_transaction_one(&prep_tx, &stmt_tx_sel, &[Parameter::from(10_i32)])
            .await
            .unwrap();
        assert_eq!(fetched_name, "single_rtt");
        let missing_name: Option<String> = conn
            .query_transaction_opt(&prep_tx, &stmt_tx_sel, &[Parameter::from(999_i32)])
            .await
            .unwrap();
        assert_eq!(missing_name, None);

        let mut pipe_tx_out = Vec::new();
        let p_ten = [Parameter::from(10_i32)];
        conn.pipeline_transaction_collect_into(
            &prep_tx,
            &[PipelineRequest::new(&stmt_tx_sel, &p_ten)],
            4096,
            &mut pipe_tx_out,
        )
        .await
        .unwrap();
        assert_eq!(pipe_tx_out.len(), 1);
        assert_eq!(
            pipe_tx_out
                .first()
                .unwrap()
                .0
                .get(0)
                .unwrap()
                .get::<&str>(0)
                .unwrap(),
            "single_rtt"
        );

        // DrainToReady 下主键冲突自动执行预备 ROLLBACK 回到 ProtocolIdle。
        let dup_err = conn
            .execute_transaction(
                &prep_tx,
                &stmt_tx_ins,
                &[Parameter::from(10_i32), Parameter::from("dup")],
            )
            .await
            .unwrap_err();
        assert_eq!(dup_err.sqlstate(), Some("23505"));
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

        // RecoverExplicitly 下主键冲突不发第二次隐式往返，保留 FailedTransaction 供调用方显式 rollback_transaction。
        let mut explicit_opts = conn.default_query_options();
        explicit_opts.on_error = compio_postgres::OnError::RecoverExplicitly;
        let dup_explicit = conn
            .execute_transaction_with(
                &prep_tx,
                &stmt_tx_ins,
                &[Parameter::from(10_i32), Parameter::from("dup2")],
                explicit_opts,
            )
            .await
            .unwrap_err();
        assert_eq!(dup_explicit.sqlstate(), Some("23505"));
        assert_eq!(
            conn.transaction_status(),
            TransactionStatus::FailedTransaction
        );
        conn.rollback_transaction(&prep_tx).await.unwrap();
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

        // 丢弃未提交显式事务守卫后调用 conn.rollback() 恢复空闲。
        {
            let mut dropped_tx = conn.begin().await.unwrap();
            dropped_tx
                .execute(
                    &stmt_tx_ins,
                    &[Parameter::from(11_i32), Parameter::from("dropped")],
                )
                .await
                .unwrap();
        }
        assert_eq!(conn.reuse_state(), ReuseState::Recoverable);
        conn.rollback().await.unwrap();
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

        conn.close_statements(&[stmt_tx_ins, stmt_tx_sel])
            .await
            .unwrap();
        conn.close_transaction(&prep_tx).await.unwrap();

        conn.close().await.unwrap();
    });
}

#[cfg(feature = "tls")]
#[test]
#[ignore = "需要 CPG_* 与 CPG_TLS_* 配置的真实 PostgreSQL 19 后量子 TLS 1.3 实例"]
fn live_tls_post_quantum_roundtrip() {
    live::run(async {
        let mut conn = Connection::connect_tls(live::tls_config()).await.unwrap();
        let info = conn.tls_info().expect("TLS 连接必须返回 TlsInfo");
        assert_eq!(
            info.key_exchange_group,
            compio_postgres::NamedGroup::MLKEM1024
        );
        assert_eq!(
            info.cipher_suite,
            compio_postgres::CipherSuite::TLS13_AES_256_GCM_SHA384
        );
        assert!(info.channel_binding_available);
        let stmt = conn.prepare("SELECT $1::int4").await.unwrap();
        let v: i32 = conn
            .query_one(&stmt, &[Parameter::from(19_i32)])
            .await
            .unwrap();
        assert_eq!(v, 19);

        // CancelHandle::cancel_tls 真库闭环取消与原连接复用验证。
        const TLS_TARGET_QUERY: &str = "SELECT pg_sleep(20)";
        let tls_cfg = live::tls_config();
        let tls_pid = conn.server_info().backend_pid;
        let tls_cancel = conn
            .cancel_handle()
            .cloned()
            .expect("PG 19 必须签发取消密钥");
        let mut tls_observer_conn = Connection::connect_tls(tls_cfg.clone()).await.unwrap();
        let tls_activity = tls_observer_conn
            .prepare(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE pid = $1::int4 AND state = 'active' AND query = $2::text)",
            )
            .await
            .unwrap();
        let tls_observer = compio::runtime::spawn(async move {
            loop {
                let active = tls_observer_conn
                    .query_one::<bool>(
                        &tls_activity,
                        &[Parameter::from(tls_pid), Parameter::from(TLS_TARGET_QUERY)],
                    )
                    .await
                    .unwrap();
                if active {
                    break;
                }
                compio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            tls_cancel
                .cancel_tls(tls_cfg.endpoint, &tls_cfg.tls)
                .await
                .unwrap();
            tls_observer_conn.close().await.unwrap();
        });
        let tls_cancelled = conn.simple_execute(TLS_TARGET_QUERY).await;
        tls_observer.await.unwrap();
        assert!(
            matches!(tls_cancelled, Err(compio_postgres::Error::Database(err)) if err.code() == "57014")
        );
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);
        assert_eq!(
            conn.query_one::<i32>(&stmt, &[Parameter::from(20_i32)])
                .await
                .unwrap(),
            20
        );
        conn.close().await.unwrap();

        let mut auto_scram = live::tls_config();
        auto_scram.auth = compio_postgres::AuthenticationPolicy::scram_sha256_auto(live::required(
            "CPG_PASSWORD",
        ));
        Connection::connect_tls(auto_scram)
            .await
            .unwrap()
            .close()
            .await
            .unwrap();

        let mut plain_scram = live::tls_config();
        plain_scram.auth = live::scram_auth();
        Connection::connect_tls(plain_scram)
            .await
            .unwrap()
            .close()
            .await
            .unwrap();

        // PostgreSQL 19 直连 TLS 1.3 ALPN "postgresql"（跳过 SSLRequest 往返）。
        let mut direct_conn = Connection::connect_tls(live::tls_config_with_options(
            compio_postgres::TlsOptions::direct(),
        ))
        .await
        .unwrap();
        let dinfo = direct_conn.tls_info().expect("直连 TLS 必须返回 TlsInfo");
        assert_eq!(dinfo.negotiation, compio_postgres::TlsNegotiation::Direct);
        assert_eq!(
            dinfo.key_exchange_group,
            compio_postgres::NamedGroup::MLKEM1024
        );
        assert!(dinfo.channel_binding_available);
        let dstmt = direct_conn.prepare("SELECT $1::int4").await.unwrap();
        let dv: i32 = direct_conn
            .query_one(&dstmt, &[Parameter::from(21_i32)])
            .await
            .unwrap();
        assert_eq!(dv, 21);
        direct_conn.close().await.unwrap();

        #[cfg(target_os = "linux")]
        {
            let mut multi_tls = live::tls_config();
            multi_tls.tcp = multi_tls
                .tcp
                .with_receive_mode(compio_postgres::ReceiveMode::PreferMultishot);
            let mut mconn = Connection::connect_tls(multi_tls).await.unwrap();
            let mstmt = mconn.prepare("SELECT $1::int4").await.unwrap();
            assert_eq!(
                mconn
                    .query_one::<i32>(&mstmt, &[Parameter::from(22_i32)])
                    .await
                    .unwrap(),
                22
            );
            mconn.close().await.unwrap();
        }
    });
}

#[cfg(unix)]
#[test]
#[ignore = "需要 CPG_UNIX_PATH 与 CPG_* 配置的真实 PostgreSQL 19 Unix 实例"]
fn live_unix_transport_roundtrip() {
    live::run(async {
        let cfg = live::unix_config();
        let mut c1 = Connection::connect_unix(cfg.clone()).await.unwrap();
        let s1 = c1.prepare("SELECT 1::int4").await.unwrap();
        assert_eq!(c1.query_one::<i32>(&s1, &[]).await.unwrap(), 1);

        // CancelHandle::cancel_unix 真库闭环取消与原连接复用验证。
        const UNIX_TARGET_QUERY: &str = "SELECT pg_sleep(20)";
        let unix_pid = c1.server_info().backend_pid;
        let unix_cancel = c1.cancel_handle().cloned().expect("PG 19 必须签发取消密钥");
        let unix_path = cfg.path.clone();
        let mut unix_observer_conn = Connection::connect_unix(cfg).await.unwrap();
        let unix_activity = unix_observer_conn
            .prepare(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE pid = $1::int4 AND state = 'active' AND query = $2::text)",
            )
            .await
            .unwrap();
        let unix_observer = compio::runtime::spawn(async move {
            loop {
                let active = unix_observer_conn
                    .query_one::<bool>(
                        &unix_activity,
                        &[
                            Parameter::from(unix_pid),
                            Parameter::from(UNIX_TARGET_QUERY),
                        ],
                    )
                    .await
                    .unwrap();
                if active {
                    break;
                }
                compio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            unix_cancel.cancel_unix(&unix_path).await.unwrap();
            unix_observer_conn.close().await.unwrap();
        });
        let unix_cancelled = c1.simple_execute(UNIX_TARGET_QUERY).await;
        unix_observer.await.unwrap();
        assert!(
            matches!(unix_cancelled, Err(compio_postgres::Error::Database(err)) if err.code() == "57014")
        );
        assert_eq!(c1.reuse_state(), ReuseState::ProtocolIdle);
        assert_eq!(c1.query_one::<i32>(&s1, &[]).await.unwrap(), 1);
        c1.close().await.unwrap();

        // Linux io_uring 多发射接收（TCP 与 Unix 域套接字）真库往返验证。
        #[cfg(target_os = "linux")]
        {
            let mut tcp_multi = live::tcp_config();
            tcp_multi.tcp = tcp_multi
                .tcp
                .with_receive_mode(compio_postgres::ReceiveMode::PreferMultishot);
            let mut c4 = Connection::connect_tcp(tcp_multi).await.unwrap();
            let s4 = c4.prepare("SELECT 4::int4").await.unwrap();
            assert_eq!(c4.query_one::<i32>(&s4, &[]).await.unwrap(), 4);
            c4.close().await.unwrap();

            let unix_multi = live::unix_config()
                .with_receive_mode(compio_postgres::ReceiveMode::PreferMultishot);
            let mut c5 = Connection::connect_unix(unix_multi).await.unwrap();
            let s5 = c5.prepare("SELECT 5::int4").await.unwrap();
            assert_eq!(c5.query_one::<i32>(&s5, &[]).await.unwrap(), 5);
            c5.close().await.unwrap();
        }
    });
}

#[cfg(feature = "service")]
#[test]
#[ignore = "需要 CPG_* 配置的真实 PostgreSQL 19 实例"]
fn live_service_pool_dispatcher_and_batch_ring() {
    use std::cell::Cell;

    use compio_postgres::{
        Error, PipelineControl, PipelineMemberEvent, PipelineSupply, PreparedStatement,
        TcpTransport,
        service::{
            BatchDeliverer, BatchDispatcher, BatchOperation, BatchRing, BatchRingCompleter,
            BatchRingLimits, BatchRingOp, DispatchLimits, LocalPool, PoolEntry, PoolReuse,
            PrewarmFailure, SessionHygiene, SqBatch,
        },
    };

    #[derive(Debug, Clone)]
    struct LiveScalarOp;
    impl BatchOperation<TcpTransport, PreparedStatement> for LiveScalarOp {
        type Request = i32;
        type Response = i32;
        type Error = Error;

        fn request_bytes(&self, _request: &Self::Request) -> usize {
            4
        }

        async fn execute_batch(
            &self,
            connection: &mut Connection<TcpTransport>,
            stmt: &mut PreparedStatement,
            deliverer: &BatchDeliverer<Self::Request, Self::Response, Self::Error>,
        ) -> SessionHygiene {
            let opts = PipelineOptions::per_statement(
                deliverer.max_batch_size(),
                ExecutionScheduling::Uninterrupted,
            );
            let last = Cell::new(None::<i32>);
            let res = connection
                .pipeline_window(
                    opts,
                    |stage| match deliverer.try_pull() {
                        Some(v) => stage.push(stmt, &[Parameter::from(v)]),
                        None => Ok(PipelineSupply::Pending),
                    },
                    |_i, row| {
                        last.set(Some(row.get::<i32>(0)?));
                        Ok(PipelineControl::Continue)
                    },
                    |i, ev| {
                        match ev {
                            PipelineMemberEvent::Completed(_) => {
                                assert!(deliverer.deliver(i, Ok(last.take().unwrap_or(-1))));
                            }
                            PipelineMemberEvent::DatabaseError(err) => {
                                let _ = last.take();
                                assert!(deliverer.deliver(i, Err(Error::Database(err))));
                            }
                            PipelineMemberEvent::Skipped => {
                                let _ = last.take();
                                assert!(deliverer.deliver(
                                    i,
                                    Err(Error::InvalidInput("unexpected skipped pipeline member"))
                                ));
                            }
                        }
                        Ok(PipelineControl::Continue)
                    },
                )
                .await;
            if res.is_ok() && connection.reuse_state() == ReuseState::ProtocolIdle {
                SessionHygiene::Verified
            } else {
                SessionHygiene::Quarantine
            }
        }
    }

    struct LiveRingOp;
    impl BatchRingOp<TcpTransport, PreparedStatement> for LiveRingOp {
        type Request = i32;
        type Response = i32;
        type Error = Error;

        async fn execute_ring_batch(
            &mut self,
            connection: &mut Connection<TcpTransport>,
            stmt: &mut PreparedStatement,
            batch: &mut SqBatch<'_, Self::Request>,
            completer: &mut BatchRingCompleter<'_, Self::Response, Self::Error>,
        ) -> Result<(), Error> {
            let mut next = 0_usize;
            let opts = PipelineOptions::per_statement(
                NonZeroUsize::new(batch.len().max(1)).unwrap(),
                ExecutionScheduling::Uninterrupted,
            );
            let last = Cell::new(None::<i32>);
            connection
                .pipeline_window(
                    opts,
                    |stage| {
                        if let Some(&request) = batch.request(next) {
                            next += 1;
                            stage.push(stmt, &[Parameter::from(request)])
                        } else {
                            Ok(PipelineSupply::Exhausted)
                        }
                    },
                    |_i, row| {
                        last.set(Some(row.get::<i32>(0)?));
                        Ok(PipelineControl::Continue)
                    },
                    |i, ev| {
                        match ev {
                            PipelineMemberEvent::Completed(_) => {
                                assert!(completer.complete(i, Ok(last.take().unwrap_or(-1))));
                            }
                            PipelineMemberEvent::DatabaseError(err) => {
                                let _ = last.take();
                                assert!(completer.complete(i, Err(Error::Database(err))));
                            }
                            PipelineMemberEvent::Skipped => {
                                let _ = last.take();
                                assert!(completer.complete(
                                    i,
                                    Err(Error::InvalidInput("unexpected skipped ring member"))
                                ));
                            }
                        }
                        Ok(PipelineControl::Continue)
                    },
                )
                .await
        }
    }

    live::run(async {
        let cfg = live::tcp_config();
        let pool: LocalPool<TcpTransport, PreparedStatement> =
            LocalPool::try_new(NonZeroUsize::new(2).unwrap(), 2, PoolReuse::VerifyOnRelease)
                .unwrap();
        pool.prewarm(|| {
            let cfg = cfg.clone();
            async move {
                let mut conn = Connection::connect_tcp(cfg)
                    .await
                    .map_err(PrewarmFailure::NotConnected)?;
                let stmt = conn
                    .prepare("SELECT $1::int4")
                    .await
                    .map_err(PrewarmFailure::Uncertain)?;
                Ok::<_, PrewarmFailure<Error>>(PoolEntry::new(conn, stmt))
            }
        })
        .await
        .unwrap();

        let limits = DispatchLimits::pipelined(
            NonZeroUsize::new(2).unwrap(),
            NonZeroUsize::new(8).unwrap(),
            NonZeroUsize::new(32).unwrap(),
            NonZeroUsize::new(64 * 1024).unwrap(),
        )
        .unwrap();
        let dispatcher = BatchDispatcher::try_new(pool.clone(), LiveScalarOp, limits).unwrap();
        let mut futs = Vec::new();
        for i in 1_i32..=16 {
            futs.push(dispatcher.try_submit(i).unwrap());
        }
        for (idx, fut) in futs.into_iter().enumerate() {
            assert_eq!(fut.await.unwrap(), i32::try_from(idx + 1).unwrap());
        }
        // 借用式 BatchDispatcher::submit 单次与并发批提交验证。
        assert_eq!(dispatcher.submit(99).await.unwrap(), 99);
        let mut submit_tasks = Vec::new();
        for i in 101_i32..=116 {
            let d = dispatcher.clone();
            submit_tasks.push(compio::runtime::spawn(
                async move { d.submit(i).await.unwrap() },
            ));
        }
        for (offset, task) in submit_tasks.into_iter().enumerate() {
            assert_eq!(task.await.unwrap(), i32::try_from(101 + offset).unwrap());
        }
        dispatcher.close().unwrap();

        // 在从池借出的热连接上运行 BatchRing。
        let mut lease = pool.try_acquire().unwrap().unwrap();
        let (conn, stmt) = lease.connection_and_state();
        let mut ring: BatchRing<i32, i32, Error> = BatchRing::try_new(
            BatchRingLimits::new(
                NonZeroUsize::new(16).unwrap(),
                NonZeroUsize::new(16).unwrap(),
                NonZeroUsize::new(8).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        for i in 1_i32..=8 {
            ring.try_push(u64::try_from(i).unwrap(), i * 100).unwrap();
        }
        let mut op = LiveRingOp;
        ring.drive_once(conn, stmt, &mut op).await.unwrap();
        let mut completions = Vec::new();
        assert_eq!(ring.drain_completions(&mut completions).unwrap(), 8);
        for (idx, item) in completions.iter().enumerate() {
            let expected_id = u64::try_from(idx + 1).unwrap();
            let expected_val = i32::try_from(idx + 1).unwrap() * 100;
            assert_eq!(item.user_data, expected_id);
            assert_eq!(item.result.as_ref().ok(), Some(&expected_val));
        }

        // BatchRing::push_batch + 零分配双向迭代器 drain() 验证。
        let mut batch_iter = (1_i32..=4).map(|i| compio_postgres::service::SqEntry {
            user_data: u64::try_from(i).unwrap(),
            request: i * 7,
        });
        assert_eq!(ring.push_batch(&mut batch_iter), 4);
        ring.drive_once(conn, stmt, &mut op).await.unwrap();
        {
            let mut drain = ring.drain();
            let back = drain.next_back().unwrap();
            assert_eq!((back.user_data, back.result.unwrap()), (4, 28));
            let front = drain.next().unwrap();
            assert_eq!((front.user_data, front.result.unwrap()), (1, 7));
        }
        assert!(ring.cq_is_empty());

        // 持续流式双环驱动（drive_streaming）：边收边补推 32 条。
        for i in 1_i32..=8 {
            ring.try_push(u64::try_from(i).unwrap(), i * 10).unwrap();
        }
        let mut next_push = 9_i32;
        let last_stream = Cell::new(None::<i32>);
        let mut stream_sum = 0_i64;
        let streamed = ring
            .drive_streaming(
                conn,
                stmt,
                PipelineOptions::per_statement(
                    NonZeroUsize::new(8).unwrap(),
                    ExecutionScheduling::Uninterrupted,
                ),
                |s, &req, stage| stage.push(s, &[Parameter::from(req)]),
                |_s, _i, row| {
                    last_stream.set(Some(row.get::<i32>(0)?));
                    Ok(PipelineControl::Continue)
                },
                |_s, _i, ev| match ev {
                    PipelineMemberEvent::Completed(_) => Ok(Ok(last_stream.take().unwrap())),
                    PipelineMemberEvent::DatabaseError(err) => Ok(Err(Error::Database(err))),
                    PipelineMemberEvent::Skipped => Ok(Err(Error::Broken)),
                },
                |sub, cq| {
                    stream_sum += i64::from(cq.result.unwrap());
                    if next_push <= 32 {
                        sub.try_push(u64::try_from(next_push).unwrap(), next_push * 10)
                            .unwrap();
                        next_push += 1;
                    }
                    PipelineControl::Continue
                },
            )
            .await
            .unwrap();
        assert_eq!(streamed, 32);
        assert_eq!(stream_sum, (1_i64..=32).map(|v| v * 10).sum::<i64>());
        lease.release(SessionHygiene::Verified);

        pool.close().await.unwrap();
    });
}
