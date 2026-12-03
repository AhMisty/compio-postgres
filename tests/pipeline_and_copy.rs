//! 双环流水线引擎（合并暂存、停止接纳与组模式错误恢复）、`OwnedBatch` 复用与 `COPY IN/OUT` 契约测试。
#![expect(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "集成测试断言允许直接解包与索引"
)]

mod support;

use std::{
    io::Write,
    num::NonZeroUsize,
    panic::{AssertUnwindSafe, catch_unwind},
};

use compio_postgres::{
    AllocationPolicy, Connection, CopyDataBuffer, CopyInLimits, CopyOutLimits, Error,
    ExecutionScheduling, Executor, OnError, OwnedBatch, PipelineControl, PipelineItemOutcome,
    PipelineMemberEvent, PipelineOptions, PipelineRequest, PipelineSupply, ReuseState, SendPolicy,
    SyncMode, TcpNoDelay, TcpOptions, TransactionStatus, WireLimits,
    types::{Format, Oid, Parameter},
};
use support::{
    MockPeer, backend_frame, block_on_local, complete_pg19_startup, msg_bind_complete,
    msg_command_complete, msg_copy_data, msg_copy_done, msg_copy_in_response,
    msg_copy_out_response, msg_data_row, msg_error, msg_param_desc, msg_parse_complete, msg_ready,
    msg_row_desc, read_frontend_msg, run_local,
};

/// 验证合并暂存与中止接纳契约：
/// - `max_inflight = 8`（合并阈值 = 2）下，首包仅返回第 1 条响应，客户端消费后将第 9 条拉入私有暂存区
///   （`staged = 1 < coalesce_target = 2` 且 `inflight = 7 > 0`，不会提前发布到网络）；
/// - 服务端随即回写第 2..=8 条响应，访客回调在处理第 2 条时返回 `PipelineControl::StopAdmission`，
///   立即丢弃私有暂存区中的第 9 条，绝不向服务端发送未发布 SQL 或残缺字节。
#[test]
fn pipeline_window_coalesce_and_stop_admission_discards_staged() {
    run_local(async {
        let (tx_staged, rx_staged) = std::sync::mpsc::channel::<()>();
        let peer = MockPeer::start(move |sock| {
            complete_pg19_startup(sock)?;

            // 预备测试语句。
            for expected in *b"PDS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            let mut prep = Vec::new();
            prep.extend_from_slice(&msg_parse_complete());
            prep.extend_from_slice(&msg_param_desc(&[Oid::INT4]));
            prep.extend_from_slice(&msg_row_desc(&[("v", Oid::INT4, Format::Binary)]));
            prep.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&prep)?;

            // 客户端首批满窗发布 8 条；先只回写第 1 条，迫使客户端排空后回到外层循环拉取第 9 条进入私有暂存区。
            for _ in 0..8 {
                assert_eq!(read_frontend_msg(sock)?.0, b'B');
                assert_eq!(read_frontend_msg(sock)?.0, b'E');
                assert_eq!(read_frontend_msg(sock)?.0, b'S');
            }
            let first_reply = [
                msg_bind_complete(),
                msg_data_row(&[Some(&1_i32.to_be_bytes())]),
                msg_command_complete("SELECT 1"),
                msg_ready(b'I'),
            ]
            .concat();
            sock.write_all(&first_reply)?;

            // 等待客户端把第 9 条拉入私有暂存区（未发布）后再回写剩余 7 条响应。
            rx_staged.recv_timeout(support::IO_DEADLINE).unwrap();
            let mut rest_reply = Vec::new();
            for i in 2_i32..=8 {
                rest_reply.extend_from_slice(&msg_bind_complete());
                rest_reply.extend_from_slice(&msg_data_row(&[Some(&i.to_be_bytes())]));
                rest_reply.extend_from_slice(&msg_command_complete("SELECT 1"));
                rest_reply.extend_from_slice(&msg_ready(b'I'));
            }
            sock.write_all(&rest_reply)?;

            let (term, _) = read_frontend_msg(sock)?;
            assert_eq!(
                term, b'X',
                "StopAdmission 丢弃私有暂存后服务端绝不可再收到第 9 条请求，必须紧接 Terminate"
            );
            Ok(())
        });

        let cfg = peer.config_with(
            WireLimits::standard(),
            TcpOptions::new(TcpNoDelay::Enabled, SendPolicy::CoalesceBuffered),
        );
        let mut conn = Connection::connect_tcp(cfg).await.unwrap();
        let stmt = conn.prepare("SELECT $1::int4 AS v").await.unwrap();

        let vals = [1_i32, 2, 3, 4, 5, 6, 7, 8, 9, 10];
        let mut next_idx = 0_usize;
        let mut delivered = Vec::new();
        let mut completed = 0_usize;
        let mut tx_staged = Some(tx_staged);

        let opts = PipelineOptions::per_statement(
            NonZeroUsize::new(8).unwrap(),
            ExecutionScheduling::Uninterrupted,
        );
        conn.pipeline_window(
            opts,
            |stage| {
                if let Some(&v) = vals.get(next_idx) {
                    next_idx += 1;
                    let supply = stage.push(&stmt, &[Parameter::from(v)])?;
                    if next_idx == 9
                        && let Some(tx) = tx_staged.take()
                    {
                        tx.send(()).unwrap();
                    }
                    Ok(supply)
                } else {
                    Ok(PipelineSupply::Exhausted)
                }
            },
            |idx, row| {
                delivered.push((idx, row.get::<i32>(0)?));
                if idx == 1 {
                    Ok(PipelineControl::StopAdmission)
                } else {
                    Ok(PipelineControl::Continue)
                }
            },
            |_idx, event| {
                assert!(matches!(event, PipelineMemberEvent::Completed(_)));
                completed += 1;
                Ok(PipelineControl::Continue)
            },
        )
        .await
        .unwrap();

        assert_eq!(
            next_idx, 9,
            "第 9 条请求必须已被拉取至私有暂存区并在 StopAdmission 时丢弃"
        );
        assert_eq!(
            delivered,
            (0..8)
                .map(|i| (i, i32::try_from(i + 1).unwrap()))
                .collect::<Vec<_>>()
        );
        assert_eq!(completed, 8);
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);
        conn.close().await.unwrap();
        peer.join();
    });
}

/// 验证 `SyncMode::Group` 遇到常规 SQL 错误（如 23505）时跳过组内剩余成员并恢复连接健康，
/// 同时允许组尾返回 `Ready(Idle)` 而不误报协议错误。
#[test]
fn pipeline_group_mode_skips_after_sql_error_and_keeps_connection_reusable() {
    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;

            // 预备测试语句。
            for expected in *b"PDS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            let mut prep = Vec::new();
            prep.extend_from_slice(&msg_parse_complete());
            prep.extend_from_slice(&msg_param_desc(&[Oid::INT4]));
            prep.extend_from_slice(&msg_row_desc(&[("v", Oid::INT4, Format::Binary)]));
            prep.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&prep)?;

            // 3 条 Group 请求：3×(Bind + Execute) + 1×Sync。
            for _ in 0..3 {
                assert_eq!(read_frontend_msg(sock)?.0, b'B');
                assert_eq!(read_frontend_msg(sock)?.0, b'E');
            }
            assert_eq!(
                read_frontend_msg(sock)?.0,
                b'S',
                "Group 模式整组仅发 1 条 Sync"
            );

            // 第 1 条成功，第 2 条触发 23505 唯一键冲突，第 3 条被服务端跳过直到组尾 ReadyForQuery。
            let mut resp = Vec::new();
            resp.extend_from_slice(&msg_bind_complete());
            resp.extend_from_slice(&msg_data_row(&[Some(&100_i32.to_be_bytes())]));
            resp.extend_from_slice(&msg_command_complete("SELECT 1"));
            resp.extend_from_slice(&msg_error("ERROR", "23505", "duplicate key value"));
            resp.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&resp)?;

            // 紧接着验证连接完全可复用（再做一次单查）。
            for expected in *b"BES" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            let mut after = Vec::new();
            after.extend_from_slice(&msg_bind_complete());
            after.extend_from_slice(&msg_data_row(&[Some(&777_i32.to_be_bytes())]));
            after.extend_from_slice(&msg_command_complete("SELECT 1"));
            after.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&after)?;

            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let stmt = conn.prepare("SELECT $1::int4 AS v").await.unwrap();
        let p1 = [Parameter::from(1_i32)];
        let p2 = [Parameter::from(2_i32)];
        let p3 = [Parameter::from(3_i32)];
        let reqs = [
            PipelineRequest::new(&stmt, &p1),
            PipelineRequest::new(&stmt, &p2),
            PipelineRequest::new(&stmt, &p3),
        ];

        let opts = PipelineOptions::group(
            NonZeroUsize::new(8).unwrap(),
            ExecutionScheduling::Uninterrupted,
        );
        assert_eq!(opts.sync, SyncMode::Group);
        let outcomes = conn
            .pipeline_collect(&reqs, opts, 1024 * 1024)
            .await
            .unwrap();
        assert_eq!(outcomes.len(), 3);
        match &outcomes[0] {
            PipelineItemOutcome::Success { rows, completion } => {
                assert_eq!(completion.rows_returned, 1);
                let row = rows.rows().next().unwrap();
                assert_eq!(row.get::<i32>(0).unwrap(), 100);
            }
            other => panic!("第 1 项应成功，实际为 {other:?}"),
        }
        assert!(
            matches!(&outcomes[1], PipelineItemOutcome::DatabaseError(e) if e.code() == "23505"),
            "第 2 项应报告 23505"
        );
        assert!(
            matches!(outcomes[2], PipelineItemOutcome::Skipped),
            "组内出错后的后续成员应标记为 Skipped"
        );
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);
        assert_eq!(conn.transaction_status(), TransactionStatus::Idle);

        // 复用同一连接继续查询（使用显式预分配容量搭配 Fixed 策略）。
        let mut reused =
            OwnedBatch::with_capacity(4096, 1024, 16, AllocationPolicy::Fixed).unwrap();
        let comp = conn
            .query_collect_into(&stmt, &p1, &mut reused)
            .await
            .unwrap();
        assert_eq!(comp.rows_returned, 1);
        assert_eq!(reused.rows().next().unwrap().get::<i32>(0).unwrap(), 777);

        conn.close().await.unwrap();
        peer.join();
    });
}

#[test]
fn copy_in_send_batch_owned_stream_abort_and_copy_out_unwind_guard() {
    // 1. COPY IN 正常写入流程：send、send_batch、CopyDataBuffer（io::Write + send_owned）与 finish。
    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;

            let (t, _) = read_frontend_msg(sock)?;
            assert_eq!(t, b'Q');
            sock.write_all(&msg_copy_in_response(0, &[0, 0]))?;

            let mut received = Vec::new();
            loop {
                let (tag, payload) = read_frontend_msg(sock)?;
                match tag {
                    b'd' => received.extend_from_slice(&payload),
                    b'c' => break,
                    other => panic!("COPY IN 收到意外前端标签 {}", char::from(other)),
                }
            }
            assert_eq!(received, b"line1\nline2\nline3\nline4\n");

            let mut done = Vec::new();
            done.extend_from_slice(&msg_command_complete("COPY 4"));
            done.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&done)?;

            // 第二轮 COPY IN + abort（发送 CopyFail）。
            let (t2, _) = read_frontend_msg(sock)?;
            assert_eq!(t2, b'Q');
            sock.write_all(&msg_copy_in_response(0, &[0]))?;
            let (fail_tag, fail_msg) = read_frontend_msg(sock)?;
            assert_eq!(fail_tag, b'f', "abort 必须发出 CopyFail ('f')");
            assert_eq!(fail_msg, b"client cancelled\0");
            let mut fail_reply = Vec::new();
            fail_reply.extend_from_slice(&msg_error("ERROR", "57014", "COPY from stdin failed"));
            fail_reply.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&fail_reply)?;

            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let mut copy = conn
            .copy_in("COPY t FROM STDIN", CopyInLimits::standard())
            .await
            .unwrap();
        assert_eq!(copy.info().overall_format, Format::Text);
        copy.send(b"line1\n").await.unwrap();
        copy.send_batch(&[b"line2\n".as_slice(), b"line3\n".as_slice()])
            .await
            .unwrap();

        let mut owned = CopyDataBuffer::new(64).unwrap();
        owned.write_all(b"line4\n").unwrap();
        copy.send_owned(owned).await.unwrap();

        let comp = copy.finish().await.unwrap();
        assert_eq!(comp.rows, 4);
        assert_eq!(comp.bytes, 24);
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

        // COPY IN abort 后连接仍健康可复用。
        let copy2 = conn
            .copy_in("COPY t FROM STDIN", CopyInLimits::standard())
            .await
            .unwrap();
        copy2.abort("client cancelled").await.unwrap();
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

        conn.close().await.unwrap();
        peer.join();
    });

    // 2. COPY OUT：collect + 回调 panic 展开保护（DropGuard 必须将连接标记为 DiscardOnly）。
    run_local(async {
        let (allow_data, first_poll) = std::sync::mpsc::channel();
        let peer = MockPeer::start(move |sock| {
            complete_pg19_startup(sock)?;

            // 第 1 次 COPY OUT 正常 collect。
            assert_eq!(read_frontend_msg(sock)?.0, b'Q');
            let mut out1 = Vec::new();
            out1.extend_from_slice(&msg_copy_out_response(0, &[0]));
            out1.extend_from_slice(&msg_copy_data(b"alpha\n"));
            out1.extend_from_slice(&msg_copy_data(b"beta\n"));
            out1.extend_from_slice(&msg_copy_done());
            out1.extend_from_slice(&msg_command_complete("COPY 2"));
            out1.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&out1)?;

            // 第 2 次 COPY OUT 回调触发 panic。
            assert_eq!(read_frontend_msg(sock)?.0, b'Q');
            let mut out2 = Vec::new();
            sock.write_all(&msg_copy_out_response(0, &[0]))?;
            first_poll.recv_timeout(support::IO_DEADLINE).unwrap();
            out2.extend_from_slice(&msg_copy_data(b"boom\n"));
            out2.extend_from_slice(&msg_copy_done());
            out2.extend_from_slice(&msg_command_complete("COPY 1"));
            out2.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&out2)?;
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let copy_out = conn
            .copy_out("COPY t TO STDOUT", CopyOutLimits::standard())
            .await
            .unwrap();
        let (bytes, done) = copy_out.collect().await.unwrap();
        assert_eq!(bytes, b"alpha\nbeta\n");
        assert_eq!(done.rows, 2);
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

        #[cfg(panic = "unwind")]
        {
            let panicked = {
                let copy_panic = conn
                    .copy_out("COPY t TO STDOUT", CopyOutLimits::standard())
                    .await
                    .unwrap();
                let mut future =
                    std::pin::pin!(copy_panic.for_each_chunk(|_| -> Result<(), Error> {
                        panic!("模拟调用方写入槽位 panic");
                    }));
                let mut allow_data = Some(allow_data);
                std::future::poll_fn(|cx| {
                    use std::task::Poll;
                    match catch_unwind(AssertUnwindSafe(|| future.as_mut().poll(cx))) {
                        Ok(Poll::Pending) => {
                            if let Some(sender) = allow_data.take() {
                                sender.send(()).unwrap();
                            }
                            Poll::Pending
                        }
                        Ok(Poll::Ready(_)) => Poll::Ready(false),
                        Err(_) => Poll::Ready(true),
                    }
                })
                .await
            };
            assert!(panicked, "回调 panic 必须正常向外展开");
            assert_eq!(
                conn.reuse_state(),
                ReuseState::DiscardOnly,
                "COPY OUT 回调 panic 后 DropGuard 必须标记连接不可复用，防止重放同一块"
            );
            conn.close_local().await.unwrap();
        }
        #[cfg(not(panic = "unwind"))]
        {
            let _ = allow_data.send(());
            conn.close_local().await.unwrap();
        }
        peer.join();
    });
}

/// 验证 `COPY OUT` 期间穿插异步 `NoticeResponse` 不丢后续 `CopyData`，
/// 且 `for_each_chunk` 在访客出错时严格遵循 `OnError`（`DrainToReady` / `RecoverExplicitly` / `Discard`）。
#[test]
fn copy_out_for_each_chunk_honors_on_error_and_async_notice() {
    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;

            // 1. COPY OUT 中间夹杂异步 NoticeResponse，后续 CopyData 必须完整交付。
            assert_eq!(read_frontend_msg(sock)?.0, b'Q');
            let mut out1 = Vec::new();
            out1.extend_from_slice(&msg_copy_out_response(0, &[0]));
            out1.extend_from_slice(&msg_copy_data(b"part1\n"));
            out1.extend_from_slice(&backend_frame(
                b'N',
                b"SNOTICE\0VNOTICE\0C00000\0Mmid-copy notice\0\0",
            ));
            out1.extend_from_slice(&msg_copy_data(b"part2\n"));
            out1.extend_from_slice(&msg_copy_done());
            out1.extend_from_slice(&msg_command_complete("COPY 2"));
            out1.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&out1)?;

            // 2. DrainToReady：访客报错后连接必须排空至 ReadyForQuery 并保持 ProtocolIdle。
            assert_eq!(read_frontend_msg(sock)?.0, b'Q');
            let mut out2 = Vec::new();
            out2.extend_from_slice(&msg_copy_out_response(0, &[0]));
            out2.extend_from_slice(&msg_copy_data(b"fail1\n"));
            out2.extend_from_slice(&msg_copy_data(b"rest\n"));
            out2.extend_from_slice(&msg_copy_done());
            out2.extend_from_slice(&msg_command_complete("COPY 2"));
            out2.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&out2)?;

            // 3. RecoverExplicitly：访客报错后标记 Recoverable，调用 recover_to_ready 后恢复可复用。
            assert_eq!(read_frontend_msg(sock)?.0, b'Q');
            sock.write_all(&out2)?;

            // 4. Discard：访客报错后直接标记 DiscardOnly。
            assert_eq!(read_frontend_msg(sock)?.0, b'Q');
            sock.write_all(&out2)?;
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();

        let c1 = conn
            .copy_out("COPY t TO STDOUT", CopyOutLimits::standard())
            .await
            .unwrap();
        let mut received = Vec::new();
        let done1 = c1
            .for_each_chunk(|chunk| {
                received.extend_from_slice(chunk);
                Ok(())
            })
            .await
            .unwrap();
        assert_eq!(received, b"part1\npart2\n");
        assert_eq!(done1.rows, 2);
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

        let c2 = conn
            .copy_out("COPY t TO STDOUT", CopyOutLimits::standard())
            .await
            .unwrap();
        let err2 = c2
            .for_each_chunk(|_| Err(Error::InvalidInput("stop-drain")))
            .await
            .unwrap_err();
        assert!(matches!(err2, Error::InvalidInput("stop-drain")));
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

        let recover_opts = conn
            .default_query_options()
            .with_on_error(OnError::RecoverExplicitly);
        let c3 = conn
            .copy_out_with("COPY t TO STDOUT", CopyOutLimits::standard(), recover_opts)
            .await
            .unwrap();
        let err3 = c3
            .for_each_chunk(|_| Err(Error::InvalidInput("stop-recover")))
            .await
            .unwrap_err();
        assert!(matches!(err3, Error::InvalidInput("stop-recover")));
        assert_eq!(conn.reuse_state(), ReuseState::Recoverable);
        conn.recover_to_ready().await.unwrap();
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

        let discard_opts = conn.default_query_options().with_on_error(OnError::Discard);
        let c4 = conn
            .copy_out_with("COPY t TO STDOUT", CopyOutLimits::standard(), discard_opts)
            .await
            .unwrap();
        let err4 = c4
            .for_each_chunk(|_| Err(Error::InvalidInput("stop-discard")))
            .await
            .unwrap_err();
        assert!(matches!(err4, Error::InvalidInput("stop-discard")));
        assert_eq!(conn.reuse_state(), ReuseState::DiscardOnly);

        conn.close_local().await.unwrap();
        peer.join();
    });
}

/// 验证 `RxBuffer` 在服务端按极小碎片分包回写跨窗口大帧时能够正确拼帧并零错误解码。
#[test]
fn rx_buffer_split_partial_frames_decode_cleanly() {
    run_local(async {
        let large_text = "x".repeat(12_000);
        let expected_text = large_text.clone();
        let peer = MockPeer::start(move |sock| {
            complete_pg19_startup(sock)?;

            for expected in *b"PDS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            let mut prep = Vec::new();
            prep.extend_from_slice(&msg_parse_complete());
            prep.extend_from_slice(&msg_param_desc(&[]));
            prep.extend_from_slice(&msg_row_desc(&[("v", Oid::TEXT, Format::Binary)]));
            prep.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&prep)?;

            for expected in *b"BES" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            let mut reply = Vec::new();
            reply.extend_from_slice(&msg_bind_complete());
            reply.extend_from_slice(&msg_data_row(&[Some(large_text.as_bytes())]));
            reply.extend_from_slice(&msg_command_complete("SELECT 1"));
            reply.extend_from_slice(&msg_ready(b'I'));

            // 每次写入 317 字节，整行超过客户端的初始接收窗口，须跨窗口重组。
            for chunk in reply.chunks(317) {
                sock.write_all(chunk)?;
                sock.flush()?;
            }
            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });

        let mut limits = WireLimits::standard();
        limits.receive_capacity = 4096;
        let cfg = peer.config_with(
            limits,
            TcpOptions::new(TcpNoDelay::Enabled, SendPolicy::BeforeBufferedRead),
        );
        let mut conn = Connection::connect_tcp(cfg).await.unwrap();
        let stmt = conn.prepare("SELECT repeat('x', 12000)").await.unwrap();
        let got: String = conn.query_one(&stmt, &[]).await.unwrap();
        assert_eq!(got, expected_text);
        conn.close().await.unwrap();
        peer.join();
    });
}

#[test]
fn empty_upload_chunks_spend_the_cooperative_budget() {
    use futures_core::Stream;
    use std::{
        cell::Cell,
        future::{Future, poll_fn},
        pin::Pin,
        task::{Context, Poll},
    };
    struct EmptyChunks<'a>(&'a Cell<u8>);
    impl Stream for EmptyChunks<'_> {
        type Item = Result<&'static [u8], Error>;
        fn poll_next(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            let previous = self.0.replace(self.0.get() + 1);
            Poll::Ready((previous < 8).then_some(Ok(&[])))
        }
    }
    run_local(async {
        let peer = MockPeer::start(|socket| {
            complete_pg19_startup(socket)?;
            assert_eq!(read_frontend_msg(socket)?.0, b'Q');
            socket.write_all(&msg_copy_in_response(0, &[0]))?;
            assert_eq!(read_frontend_msg(socket)?.0, b'c');
            socket.write_all(&[msg_command_complete("COPY 0"), msg_ready(b'I')].concat())?;
            assert_eq!(read_frontend_msg(socket)?.0, b'X');
            Ok(())
        });
        let mut config = peer.config();
        config.options.scheduling = ExecutionScheduling::Cooperative {
            max_work_per_turn: NonZeroUsize::MIN,
        };
        let mut conn = Connection::connect_tcp(config).await.unwrap();
        let mut copy = conn
            .copy_in("COPY t FROM STDIN", CopyInLimits::standard())
            .await
            .unwrap();
        let polls = Cell::new(0);
        let stream = std::pin::pin!(EmptyChunks(&polls));
        {
            let mut send = std::pin::pin!(copy.send_stream(stream));
            poll_fn(|cx| {
                assert!(send.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            assert_eq!(polls.get(), 1);
            assert_eq!(send.await.unwrap(), 0);
        }
        assert_eq!(copy.finish().await.unwrap().bytes, 0);
        conn.close().await.unwrap();
        peer.join();
    });
}

#[test]
fn buffered_streams_require_the_owner_and_early_copy_finish_reports_server_outcome() {
    use compio_postgres::{QueryLimits, QueryOptions};
    let peer = MockPeer::start(|socket| {
        complete_pg19_startup(socket)?;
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
        for tag in *b"BES" {
            assert_eq!(read_frontend_msg(socket)?.0, tag);
        }
        socket.write_all(
            &[
                msg_bind_complete(),
                msg_data_row(&[Some(&1_i32.to_be_bytes())]),
                msg_data_row(&[Some(&2_i32.to_be_bytes())]),
                msg_command_complete("SELECT 2"),
                msg_ready(b'I'),
            ]
            .concat(),
        )?;
        for success in [true, false] {
            assert_eq!(read_frontend_msg(socket)?.0, b'Q');
            let finish = if success {
                [msg_copy_done(), msg_command_complete("COPY 2")].concat()
            } else {
                msg_error("ERROR", "22012", "division by zero")
            };
            socket.write_all(
                &[
                    msg_copy_out_response(0, &[0]),
                    msg_copy_data(b"a"),
                    msg_copy_data(b"b"),
                    finish,
                    msg_ready(b'I'),
                ]
                .concat(),
            )?;
        }
        assert_eq!(read_frontend_msg(socket)?.0, b'X');
        Ok(())
    });
    let owner = compio::runtime::Runtime::new().unwrap();
    let other = compio::runtime::Runtime::new().unwrap();
    let mut db = block_on_local(&owner, Connection::connect_tcp(peer.config())).unwrap();
    let stmt = block_on_local(&owner, db.prepare("SELECT 1")).unwrap();
    let options = QueryOptions::new(
        QueryLimits::short_queries(),
        ExecutionScheduling::Uninterrupted,
        OnError::DrainToReady,
    );
    let mut rows = block_on_local(&owner, async {
        db.query_stream_with(&stmt, &[], options).unwrap()
    });
    assert_eq!(
        block_on_local(&owner, rows.next_row())
            .unwrap()
            .unwrap()
            .get::<i32>(0)
            .unwrap(),
        1
    );
    assert!(matches!(
        block_on_local(&other, rows.next_row()),
        Err(Error::WrongRuntime)
    ));
    assert_eq!(
        block_on_local(&owner, rows.next_row())
            .unwrap()
            .unwrap()
            .get::<i32>(0)
            .unwrap(),
        2
    );
    block_on_local(&owner, rows.finish()).unwrap();
    for success in [true, false] {
        let mut copy = block_on_local(
            &owner,
            db.copy_out("COPY t TO STDOUT", CopyOutLimits::standard()),
        )
        .unwrap();
        assert_eq!(
            block_on_local(&owner, copy.next_chunk()).unwrap(),
            Some(b"a".as_slice())
        );
        assert!(matches!(
            block_on_local(&other, copy.next_chunk()),
            Err(Error::WrongRuntime)
        ));
        let result = block_on_local(&owner, copy.finish());
        if success {
            let completion = result.unwrap();
            assert_eq!((completion.rows, completion.bytes), (2, 1));
        } else {
            assert!(matches!(result, Err(Error::Database(e)) if e.code() == "22012"));
        }
        assert_eq!(db.reuse_state(), ReuseState::ProtocolIdle);
    }
    block_on_local(&owner, db.close()).unwrap();
    peer.join();
}

#[test]
fn copy_in_send_stream_coalesces_ready_chunks_and_flushes_on_pending() {
    use std::{
        pin::pin,
        task::{Context, Poll},
    };

    use futures_core::Stream;

    enum Step {
        Ready(&'static [u8]),
        PendingOnce,
    }

    struct ScriptedStream {
        steps: std::collections::VecDeque<Step>,
    }

    impl Stream for ScriptedStream {
        type Item = Result<&'static [u8], Error>;

        fn poll_next(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Self::Item>> {
            match self.steps.pop_front() {
                None => Poll::Ready(None),
                Some(Step::Ready(bytes)) => Poll::Ready(Some(Ok(bytes))),
                Some(Step::PendingOnce) => {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
            }
        }
    }

    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            assert_eq!(read_frontend_msg(sock)?.0, b'Q');
            sock.write_all(&msg_copy_in_response(0, &[0]))?;

            let mut received = Vec::new();
            let mut frames = 0_usize;
            loop {
                let (tag, payload) = read_frontend_msg(sock)?;
                match tag {
                    b'd' => {
                        frames += 1;
                        received.extend_from_slice(&payload);
                    }
                    b'c' => break,
                    other => panic!("意外的 COPY IN 前端标签 {}", char::from(other)),
                }
            }
            assert_eq!(frames, 5);
            assert_eq!(received, b"aaabbbcccdddeee");

            let mut done = Vec::new();
            done.extend_from_slice(&msg_command_complete("COPY 5"));
            done.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&done)?;

            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let mut limits = CopyInLimits::standard();
        // 单包仅容 2 条 8 字节 CopyData 帧（每条 5+3=8 字节），验证超限自动刷发与 Pending 刷发。
        limits.max_packet_bytes = 20;
        let mut copy = conn.copy_in("COPY t FROM STDIN", limits).await.unwrap();

        let stream = pin!(ScriptedStream {
            steps: std::collections::VecDeque::from([
                Step::Ready(b"aaa"),
                Step::Ready(b""),
                Step::Ready(b"bbb"),
                Step::Ready(b"ccc"),
                Step::PendingOnce,
                Step::PendingOnce,
                Step::Ready(b"ddd"),
                Step::Ready(b"eee"),
            ]),
        });
        let sent = copy.send_stream(stream).await.unwrap();
        assert_eq!(sent, 15);

        let comp = copy.finish().await.unwrap();
        assert_eq!(comp.rows, 5);
        assert_eq!(comp.bytes, 15);
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

        conn.close().await.unwrap();
        peer.join();
    });
}

/// 组流水线错误停收与过早空闲检查：
/// 1. `SyncMode::GroupStream` 遇到组内错误时，`DatabaseError` 回调返回的 `StopAdmission` 必须立即阻止下一组接纳；
/// 2. 组内尚有在途成员未完成时收到过早 `ReadyForQuery` 必须报错 `Error::Protocol` 并立即毒化连接。
#[test]
fn group_pipeline_honors_stop_admission_after_group_failed_and_rejects_premature_ready() {
    // 1. GroupStream 下 DatabaseError 回调返回 StopAdmission 阻止第二组发出。
    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            for expected in *b"PDS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            let mut prep = Vec::new();
            prep.extend_from_slice(&msg_parse_complete());
            prep.extend_from_slice(&msg_param_desc(&[Oid::INT4]));
            prep.extend_from_slice(&msg_row_desc(&[("v", Oid::INT4, Format::Binary)]));
            prep.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&prep)?;

            // 仅应收到第一组（2 条 Bind/Execute + 1 条组尾 Sync），绝不应收到第二组。
            for _ in 0..2 {
                assert_eq!(read_frontend_msg(sock)?.0, b'B');
                assert_eq!(read_frontend_msg(sock)?.0, b'E');
            }
            assert_eq!(read_frontend_msg(sock)?.0, b'S');

            let mut reply = Vec::new();
            reply.extend_from_slice(&msg_error("ERROR", "23505", "duplicate key"));
            reply.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&reply)?;

            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let stmt = conn.prepare("SELECT $1::int4").await.unwrap();
        let opts = PipelineOptions::group_stream(
            NonZeroUsize::new(2).unwrap(),
            ExecutionScheduling::Uninterrupted,
        );
        let mut supplied = 0_usize;
        let mut events = Vec::new();
        conn.pipeline_window(
            opts,
            |stage| {
                if supplied >= 4 {
                    return Ok(PipelineSupply::Exhausted);
                }
                let v = i32::try_from(supplied).unwrap();
                supplied += 1;
                stage.push(&stmt, &[Parameter::from(v)])
            },
            |_idx, _row| Ok(PipelineControl::Continue),
            |idx, ev| match ev {
                PipelineMemberEvent::DatabaseError(_) => {
                    events.push((idx, "err"));
                    Ok(PipelineControl::StopAdmission)
                }
                PipelineMemberEvent::Skipped => {
                    events.push((idx, "skip"));
                    Ok(PipelineControl::Continue)
                }
                PipelineMemberEvent::Completed(_) => {
                    events.push((idx, "ok"));
                    Ok(PipelineControl::Continue)
                }
            },
        )
        .await
        .unwrap();

        assert_eq!(supplied, 2, "StopAdmission 后绝不能再拉取第二组");
        assert_eq!(events, vec![(0, "err"), (1, "skip")]);
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);
        conn.close().await.unwrap();
        peer.join();
    });

    // 2. 组内仅完成 1/2 成员即收到过早 ReadyForQuery 必须判定协议违约并标记 DiscardOnly。
    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            for expected in *b"PDS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            let mut prep = Vec::new();
            prep.extend_from_slice(&msg_parse_complete());
            prep.extend_from_slice(&msg_param_desc(&[Oid::INT4]));
            prep.extend_from_slice(&msg_row_desc(&[("v", Oid::INT4, Format::Binary)]));
            prep.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&prep)?;

            for _ in 0..2 {
                assert_eq!(read_frontend_msg(sock)?.0, b'B');
                assert_eq!(read_frontend_msg(sock)?.0, b'E');
            }
            assert_eq!(read_frontend_msg(sock)?.0, b'S');

            let mut reply = Vec::new();
            reply.extend_from_slice(&msg_bind_complete());
            reply.extend_from_slice(&msg_command_complete("SELECT 0"));
            // 故意缺少第 2 条成员响应，直接发送 ReadyForQuery。
            reply.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&reply)?;
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let stmt = conn.prepare("SELECT $1::int4").await.unwrap();
        let opts = PipelineOptions::group(
            NonZeroUsize::new(2).unwrap(),
            ExecutionScheduling::Uninterrupted,
        );
        let mut supplied = 0_usize;
        let err = conn
            .pipeline_window(
                opts,
                |stage| {
                    if supplied >= 2 {
                        return Ok(PipelineSupply::Exhausted);
                    }
                    let v = i32::try_from(supplied).unwrap();
                    supplied += 1;
                    stage.push(&stmt, &[Parameter::from(v)])
                },
                |_idx, _row| Ok(PipelineControl::Continue),
                |_idx, _ev| Ok(PipelineControl::Continue),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Protocol(_)));
        assert_eq!(conn.reuse_state(), ReuseState::DiscardOnly);
        conn.close_local().await.unwrap();
        peer.join();
    });
}

/// `CopyIn::send_owned` 必须严格校验 `max_packet_bytes`，拒绝超限帧且不破坏后续发送。
#[test]
fn copy_in_send_owned_enforces_max_packet_bytes() {
    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            assert_eq!(read_frontend_msg(sock)?.0, b'Q');
            sock.write_all(&msg_copy_in_response(0, &[0]))?;

            let (tag, payload) = read_frontend_msg(sock)?;
            assert_eq!(tag, b'd');
            assert_eq!(payload, b"ok\n");
            assert_eq!(read_frontend_msg(sock)?.0, b'c');

            let mut done = Vec::new();
            done.extend_from_slice(&msg_command_complete("COPY 1"));
            done.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&done)?;
            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let mut limits = CopyInLimits::standard();
        limits.max_packet_bytes = 16;
        let mut copy = conn.copy_in("COPY t FROM STDIN", limits).await.unwrap();

        let mut big = CopyDataBuffer::new(64).unwrap();
        big.extend_from_slice(&[b'x'; 64]).unwrap();
        assert!(matches!(copy.send_owned(big).await, Err(Error::Limit(_))));

        copy.send(b"ok\n").await.unwrap();
        let comp = copy.finish().await.unwrap();
        assert_eq!(comp.rows, 1);
        assert_eq!(comp.bytes, 3);
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);
        conn.close().await.unwrap();
        peer.join();
    });
}

#[test]
fn copy_out_chunk_budget_agrees_for_borrow_callback_and_early_finish() {
    #[derive(Clone, Copy)]
    enum Read {
        Borrow,
        Callback,
        Finish,
    }
    run_local(async {
        let cases = [
            (b"12345".as_slice(), 10, 6, None),
            (
                b"123456".as_slice(),
                10,
                16,
                Some("COPY OUT exceeded max_packet_bytes"),
            ),
            (
                b"12345".as_slice(),
                10,
                5,
                Some("COPY OUT exceeded max_total_bytes"),
            ),
        ];
        let peer = MockPeer::start(move |sock| {
            complete_pg19_startup(sock)?;
            for (last, ..) in cases {
                for _ in 0..3 {
                    assert_eq!(read_frontend_msg(sock)?.0, b'Q');
                    let mut reply = msg_copy_out_response(0, &[0]);
                    for chunk in [b"a".as_slice(), last] {
                        reply.extend_from_slice(&msg_copy_data(chunk));
                    }
                    reply.extend_from_slice(&msg_copy_done());
                    reply.extend_from_slice(&msg_command_complete("COPY 2"));
                    reply.extend_from_slice(&msg_ready(b'I'));
                    sock.write_all(&reply)?;
                }
            }
            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });
        let mut db = Connection::connect_tcp(peer.config()).await.unwrap();
        for (_, max_packet_bytes, max_total_bytes, expected_error) in cases {
            for mode in [Read::Borrow, Read::Callback, Read::Finish] {
                let limits = CopyOutLimits {
                    max_packet_bytes,
                    max_total_bytes,
                };
                let mut copy = db.copy_out("COPY t TO STDOUT", limits).await.unwrap();
                assert_eq!(copy.next_chunk().await.unwrap().unwrap(), b"a");
                let result = match mode {
                    Read::Borrow => match copy.next_chunk().await {
                        Err(error) => {
                            drop(copy);
                            Err(error)
                        }
                        Ok(_) => copy.finish().await,
                    },
                    Read::Callback => copy.for_each_chunk(|_| Ok(())).await,
                    Read::Finish => copy.finish().await,
                };
                if let Some(message) = expected_error {
                    assert!(matches!(result, Err(Error::Limit(actual)) if actual == message));
                } else {
                    let done = result.unwrap();
                    assert_eq!(done.rows, 2);
                    assert_eq!(done.bytes, if matches!(mode, Read::Finish) { 1 } else { 6 });
                }
                assert_eq!(db.reuse_state(), ReuseState::ProtocolIdle);
            }
        }
        db.close().await.unwrap();
        peer.join();
    });
}

#[test]
fn copy_out_finish_accepts_many_small_frames_within_byte_budget() {
    const PAYLOAD_BYTES: usize = 1_000_001;
    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            assert_eq!(read_frontend_msg(sock)?.0, b'Q');
            sock.write_all(&msg_copy_out_response(0, &[0]))?;
            let data = msg_copy_data(b"x");
            let block = data.repeat(10_000);
            for _ in 0..100 {
                sock.write_all(&block)?;
            }
            sock.write_all(&data)?;
            sock.write_all(
                &[
                    msg_copy_done(),
                    msg_command_complete("COPY 1000001"),
                    msg_ready(b'I'),
                ]
                .concat(),
            )?;
            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });
        let mut db = Connection::connect_tcp(peer.config()).await.unwrap();
        let limits = CopyOutLimits {
            max_packet_bytes: 6,
            max_total_bytes: PAYLOAD_BYTES,
        };
        let copy = db.copy_out("COPY t TO STDOUT", limits).await.unwrap();
        let done = copy.finish().await.unwrap();
        assert_eq!((done.rows, done.bytes), (1_000_001, 0));
        assert_eq!(db.reuse_state(), ReuseState::ProtocolIdle);
        db.close().await.unwrap();
        peer.join();
    });
}

#[test]
fn halted_copy_finish_enforces_recovery_budget_and_preserves_fatal_errors() {
    let budget = compio_postgres::QueryLimits {
        max_rows: 2,
        max_control_messages: 2,
        ..compio_postgres::QueryLimits::short_queries()
    };
    for fatal in [false, true] {
        run_local(async move {
            let peer = MockPeer::start(move |sock| {
                complete_pg19_startup(sock)?;
                assert_eq!(read_frontend_msg(sock)?.0, b'Q');
                sock.write_all(&msg_copy_out_response(0, &[0]))?;
                sock.write_all(&msg_copy_data(b"xx"))?;
                if fatal {
                    let notice = backend_frame(b'N', b"VNOTICE\0C00000\0Mprogress\0\0");
                    sock.write_all(&notice.repeat(budget.max_control_messages))?;
                    sock.write_all(&msg_error("FATAL", "57P01", "server shutdown"))?;
                } else {
                    sock.write_all(&msg_copy_data(b"x").repeat(budget.max_rows + 1))?;
                }
                Ok(())
            });
            let mut config = peer.config();
            config.options.query_limits = budget;
            let mut db = Connection::connect_tcp(config).await.unwrap();
            let limits = CopyOutLimits {
                max_packet_bytes: 6,
                ..CopyOutLimits::standard()
            };
            let recover_opts = db
                .default_query_options()
                .with_on_error(OnError::RecoverExplicitly);
            let mut copy = db
                .copy_out_with("COPY t TO STDOUT", limits, recover_opts)
                .await
                .unwrap();
            assert!(matches!(
                copy.next_chunk().await,
                Err(Error::Limit("COPY OUT exceeded max_packet_bytes"))
            ));
            let error = copy.finish().await.unwrap_err();
            if fatal {
                assert!(matches!(error, Error::Database(error) if error.code() == "57P01"));
            } else {
                assert!(matches!(error, Error::Limit("recovery exceeded max_rows")));
            }
            assert_eq!(db.reuse_state(), ReuseState::DiscardOnly);
            db.close_local().await.unwrap();
            peer.join();
        });
    }
}

/// `CopyOut` 在显式恢复与大批量排空下的契约：
/// 1. `CopyOut::next_chunk` 在 `OnError::RecoverExplicitly` 触发 `max_total_bytes` 越界时，
///    不得虚增已接收字节计数，且后续 `next_chunk()` 不得误返回 `Ok(None)`；
/// 2. `CopyOut::finish()` 排空超过 1,500 条剩余 `CopyData` 帧时，不受 `max_control_messages = 1024`
///    限制误报（`CopyData` 归入数据帧预算而非控制帧预算），连接恢复至 `ProtocolIdle`。
#[test]
fn copy_out_recover_explicitly_limit_and_large_copy_data_drain() {
    run_local(async {
        const EXTRA_CHUNKS: usize = 1_500;
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            assert_eq!(read_frontend_msg(sock)?.0, b'Q');
            let mut reply = Vec::new();
            reply.extend_from_slice(&msg_copy_out_response(0, &[0]));
            reply.extend_from_slice(&msg_copy_data(b"123456"));
            reply.extend_from_slice(&msg_copy_data(b"abcdefgh"));
            for _ in 0..EXTRA_CHUNKS {
                reply.extend_from_slice(&msg_copy_data(b"xxxx"));
            }
            reply.extend_from_slice(&msg_copy_done());
            reply.extend_from_slice(&msg_command_complete("COPY 1502"));
            reply.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&reply)?;

            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let mut limits = CopyOutLimits::standard();
        limits.max_total_bytes = 10;
        let recover_opts = conn
            .default_query_options()
            .with_on_error(OnError::RecoverExplicitly);
        let mut copy = conn
            .copy_out_with("COPY t TO STDOUT", limits, recover_opts)
            .await
            .unwrap();

        assert_eq!(copy.next_chunk().await.unwrap(), Some(&b"123456"[..]));

        // 第 2 块 8 字节会使累计超 10 字节，必须报错 Limit 且不计入最终 bytes。
        assert!(matches!(copy.next_chunk().await, Err(Error::Limit(_))));

        // 停机后再次调用 next_chunk() 绝不能伪造流结束 Ok(None)。
        assert!(matches!(copy.next_chunk().await, Err(Error::Busy)));

        // 调用 finish() 必须完整排空剩余 1,500 条 CopyData 帧并让连接恢复空闲，且仅统计首块 6 字节。
        let comp = copy.finish().await.unwrap();
        assert_eq!(comp.bytes, 6);
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

        conn.close().await.unwrap();
        peer.join();
    });
}

/// 流水线接纳、排空与流式 COPY 的边界条件。
/// 1. `PipelineStage::push` 单条请求独立超过 `max_request_len` 时，不得先发布此前已暂存的合法请求；
/// 2. 供应方调用 `stage.push()` 后返回 `Pending`/`Exhausted` 必须拒绝为 `Error::InvalidInput`（双模式）；
/// 3. 流水线中止排空多在途成员时按在途成员数缩放排空行/字节预算，避免合法大窗误毒化；
/// 4. 协作自让出后 `pipeline_window` 立即补满窗口深度；
/// 5. `CopyIn::send_stream` 正确处理 `Pending` 后已提交尾部、`abort()`/`finish()` 尾清理以及协作调度刷新。
#[test]
fn pipeline_and_copy_in_stream_boundaries() {
    use std::{
        pin::Pin,
        task::{Context, Poll},
    };

    // 1. 组模式下第 1 条合法暂存后，第 2 条单独超 max_request_len 报错 Limit 且绝不发送第 1 条。
    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            for expected in *b"PDS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            let mut prep = Vec::new();
            prep.extend_from_slice(&msg_parse_complete());
            prep.extend_from_slice(&msg_param_desc(&[Oid::TEXT]));
            prep.extend_from_slice(&msg_row_desc(&[("v", Oid::TEXT, Format::Text)]));
            prep.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&prep)?;

            // 服务端绝不能收到任何 Bind/Execute，直接收到 Terminate。
            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });

        let mut limits = WireLimits::standard();
        limits.max_request_len = 128;
        let mut conn =
            Connection::connect_tcp(peer.config_with(limits, support::test_tcp_options()))
                .await
                .unwrap();
        let stmt = conn.prepare("SELECT $1::text").await.unwrap();

        let opts = PipelineOptions::group(
            NonZeroUsize::new(4).unwrap(),
            ExecutionScheduling::Uninterrupted,
        );
        let huge_param = "A".repeat(200);
        let mut call = 0_usize;
        let err = conn
            .pipeline_window(
                opts,
                |stage| {
                    call += 1;
                    if call == 1 {
                        stage.push(&stmt, &[Parameter::from("ok")])
                    } else {
                        stage.push(&stmt, &[Parameter::from(huge_param.as_str())])
                    }
                },
                |_i, _r| Ok(PipelineControl::Continue),
                |_i, _e| Ok(PipelineControl::Continue),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Limit(_)));
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);
        conn.close().await.unwrap();
        peer.join();
    });

    // 2. 供应方调用 stage.push() 后误返回 Pending/Exhausted 必须在 PerStatement 与 Group 两种模式下拒绝。
    for use_group in [false, true] {
        run_local(async move {
            let peer = MockPeer::start(|sock| {
                complete_pg19_startup(sock)?;
                for expected in *b"PDS" {
                    assert_eq!(read_frontend_msg(sock)?.0, expected);
                }
                let mut prep = Vec::new();
                prep.extend_from_slice(&msg_parse_complete());
                prep.extend_from_slice(&msg_param_desc(&[Oid::INT4]));
                prep.extend_from_slice(&msg_row_desc(&[("v", Oid::INT4, Format::Binary)]));
                prep.extend_from_slice(&msg_ready(b'I'));
                sock.write_all(&prep)?;
                assert_eq!(read_frontend_msg(sock)?.0, b'X');
                Ok(())
            });

            let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
            let stmt = conn.prepare("SELECT $1::int4").await.unwrap();
            let opts = if use_group {
                PipelineOptions::group(
                    NonZeroUsize::new(2).unwrap(),
                    ExecutionScheduling::Uninterrupted,
                )
            } else {
                PipelineOptions::per_statement(
                    NonZeroUsize::new(2).unwrap(),
                    ExecutionScheduling::Uninterrupted,
                )
            };
            let err = conn
                .pipeline_window(
                    opts,
                    |stage| {
                        let _ = stage.push(&stmt, &[Parameter::from(1_i32)])?;
                        Ok(PipelineSupply::Pending)
                    },
                    |_i, _r| Ok(PipelineControl::Continue),
                    |_i, _e| Ok(PipelineControl::Continue),
                )
                .await
                .unwrap_err();
            assert!(matches!(err, Error::InvalidInput(_)));
            assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);
            conn.close().await.unwrap();
            peer.join();
        });
    }

    // 3. 多在途成员异常中止排空（4 成员 × 每成员 2 行 = 8 行 > 单成员 max_rows=2）应顺利排空恢复空闲。
    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            for expected in *b"PDS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            let mut prep = Vec::new();
            prep.extend_from_slice(&msg_parse_complete());
            prep.extend_from_slice(&msg_param_desc(&[Oid::INT4]));
            prep.extend_from_slice(&msg_row_desc(&[("v", Oid::INT4, Format::Binary)]));
            prep.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&prep)?;

            // 读取 4 条 B E S，每条返回 2 行（总计 8 行）。
            for _ in 0..4 {
                for expected in *b"BES" {
                    assert_eq!(read_frontend_msg(sock)?.0, expected);
                }
            }
            let mut reply = Vec::new();
            for m in 0_i32..4 {
                reply.extend_from_slice(&msg_bind_complete());
                reply.extend_from_slice(&msg_data_row(&[Some(&(m * 2).to_be_bytes())]));
                reply.extend_from_slice(&msg_data_row(&[Some(&(m * 2 + 1).to_be_bytes())]));
                reply.extend_from_slice(&msg_command_complete("SELECT 2"));
                reply.extend_from_slice(&msg_ready(b'I'));
            }
            sock.write_all(&reply)?;

            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let stmt = conn.prepare("SELECT $1::int4").await.unwrap();
        let mut opts = PipelineOptions::per_statement(
            NonZeroUsize::new(4).unwrap(),
            ExecutionScheduling::Uninterrupted,
        );
        opts.member_limits.max_rows = 2;
        opts.on_error = OnError::DrainToReady;

        let mut sent = 0_i32;
        let err = conn
            .pipeline_window(
                opts,
                |stage| {
                    if sent >= 4 {
                        return Ok(PipelineSupply::Exhausted);
                    }
                    let v = sent;
                    sent += 1;
                    stage.push(&stmt, &[Parameter::from(v)])
                },
                |_idx, _row| Err(Error::InvalidInput("首行中止测试")),
                |_idx, _ev| Ok(PipelineControl::Continue),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, Error::InvalidInput(_)));
        assert_eq!(
            conn.reuse_state(),
            ReuseState::ProtocolIdle,
            "4 成员共 8 行排空必须受缩放预算保护恢复至 ProtocolIdle"
        );
        conn.close().await.unwrap();
        peer.join();
    });

    // 4. 协作自让出后 pipeline_window 持续补满窗口深度并完成全部 8 条语句。
    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            for expected in *b"PDS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            let mut prep = Vec::new();
            prep.extend_from_slice(&msg_parse_complete());
            prep.extend_from_slice(&msg_param_desc(&[Oid::INT4]));
            prep.extend_from_slice(&msg_row_desc(&[("v", Oid::INT4, Format::Binary)]));
            prep.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&prep)?;

            for i in 0_i32..8 {
                for expected in *b"BES" {
                    assert_eq!(read_frontend_msg(sock)?.0, expected);
                }
                let mut reply = Vec::new();
                reply.extend_from_slice(&msg_bind_complete());
                reply.extend_from_slice(&msg_data_row(&[Some(&i.to_be_bytes())]));
                reply.extend_from_slice(&msg_command_complete("SELECT 1"));
                reply.extend_from_slice(&msg_ready(b'I'));
                sock.write_all(&reply)?;
            }
            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let stmt = conn.prepare("SELECT $1::int4").await.unwrap();
        let opts = PipelineOptions::per_statement(
            NonZeroUsize::new(4).unwrap(),
            ExecutionScheduling::cooperative(NonZeroUsize::new(1).unwrap()),
        );
        let mut supplied = 0_i32;
        let mut got = Vec::new();
        conn.pipeline_window(
            opts,
            |stage| {
                if supplied >= 8 {
                    return Ok(PipelineSupply::Exhausted);
                }
                let v = supplied;
                supplied += 1;
                stage.push(&stmt, &[Parameter::from(v)])
            },
            |_idx, row| {
                got.push(row.get::<i32>(0)?);
                Ok(PipelineControl::Continue)
            },
            |_idx, _ev| Ok(PipelineControl::Continue),
        )
        .await
        .unwrap();
        assert_eq!(got, vec![0, 1, 2, 3, 4, 5, 6, 7]);
        conn.close().await.unwrap();
        peer.join();
    });

    // 5. CopyIn::send_stream：Pending 提交尾部后接合法第二块 + 协作让出刷新 + 出错后 abort() 尾清理。
    struct ScriptedCopyStream {
        step: usize,
    }

    impl futures_core::Stream for ScriptedCopyStream {
        type Item = Result<Vec<u8>, Error>;

        fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            let cur = self.step;
            self.step += 1;
            match cur {
                // 第 1 块 10 B（加 5 B 头 = 15 B <= 16 B）。
                0 => Poll::Ready(Some(Ok(vec![b'a'; 10]))),
                // 触发 Pending 促使第 1 块提交到尾缓冲（同时立即唤醒继续）。
                1 => {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
                // 第 2 块 10 B（单块合法 15 B <= 16 B，但与已提交尾部叠加 30 B > 16 B）。
                2 => Poll::Ready(Some(Ok(vec![b'b'; 10]))),
                // 第 3 步触发业务错误，保留已提交尾部交给 abort() 清理。
                3 => Poll::Ready(Some(Err(Error::InvalidInput("上游 COPY 流错误")))),
                _ => Poll::Ready(None),
            }
        }
    }

    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            assert_eq!(read_frontend_msg(sock)?.0, b'Q');
            sock.write_all(&msg_copy_in_response(0, &[0]))?;

            let mut received = Vec::new();
            loop {
                let (tag, payload) = read_frontend_msg(sock)?;
                match tag {
                    b'd' => received.extend_from_slice(&payload),
                    b'f' => {
                        let mut fail_reply = Vec::new();
                        fail_reply.extend_from_slice(&msg_error("ERROR", "57014", "copy aborted"));
                        fail_reply.extend_from_slice(&msg_ready(b'I'));
                        sock.write_all(&fail_reply)?;
                        break;
                    }
                    other => panic!("意外 COPY IN 前端帧 {other}"),
                }
            }
            assert_eq!(
                received.len(),
                20,
                "两块合法数据总长度必须精确为 20 字节，实际 {:?}",
                received.len()
            );
            assert!(
                received.starts_with(&[b'a'; 10]) && received.ends_with(&[b'b'; 10]),
                "两块合法数据必须完整送达"
            );
            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });

        let mut conn_opts = support::test_connection_options(WireLimits::standard());
        conn_opts.scheduling = ExecutionScheduling::cooperative(NonZeroUsize::new(1).unwrap());
        let cfg = compio_postgres::TcpConfig::plaintext(
            peer.endpoint,
            "test_user",
            "test_db",
            compio_postgres::AuthenticationPolicy::AllowAuthenticationOk,
            support::test_tcp_options(),
            conn_opts,
        );
        let mut conn = Connection::connect_tcp(cfg).await.unwrap();
        let mut copy_limits = CopyInLimits::standard();
        copy_limits.max_packet_bytes = 16;
        let mut copy = conn
            .copy_in("COPY t FROM STDIN", copy_limits)
            .await
            .unwrap();

        let stream = std::pin::pin!(ScriptedCopyStream { step: 0 });
        let err = copy.send_stream(stream).await.unwrap_err();
        assert!(matches!(err, Error::InvalidInput("上游 COPY 流错误")));

        // 上游出错时尾缓冲中可能存在已提交字节，abort() 必须先封存尾部再写出 CopyFail。
        copy.abort("cancelled").await.unwrap();
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);
        conn.close().await.unwrap();
        peer.join();
    });
}

/// 延迟约束在共享 Sync 的隐式提交阶段失败，正常的 SQLSTATE 必须保留。
#[test]
fn group_reports_deferred_commit_error_after_command_completions() {
    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            for expected in *b"PDS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            let mut prep = msg_parse_complete();
            prep.extend(msg_param_desc(&[]));
            prep.extend(backend_frame(b'n', &[]));
            prep.extend(msg_ready(b'I'));
            sock.write_all(&prep)?;
            for expected in *b"BEBES" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            let mut response = Vec::new();
            for _ in 0..2 {
                response.extend(msg_bind_complete());
                response.extend(msg_command_complete("INSERT 0 1"));
            }
            response.extend(msg_error(
                "ERROR",
                "23503",
                "deferred foreign key violation",
            ));
            response.extend(msg_ready(b'I'));
            sock.write_all(&response)?;
            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });
        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let stmt = conn.prepare("INSERT INTO child VALUES (1)").await.unwrap();
        let opts = PipelineOptions::group(
            NonZeroUsize::new(2).unwrap(),
            ExecutionScheduling::Uninterrupted,
        );
        let mut sent = 0;
        let mut completed = 0;
        let err = conn
            .pipeline_window(
                opts,
                |stage| {
                    if sent == 2 {
                        return Ok(PipelineSupply::Exhausted);
                    }
                    sent += 1;
                    stage.push(&stmt, &[])
                },
                |_, _| panic!("写入命令没有返回行"),
                |_, event| {
                    assert!(matches!(event, PipelineMemberEvent::Completed(_)));
                    completed += 1;
                    Ok(PipelineControl::Continue)
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Database(err) if err.code() == "23503"));
        assert_eq!(completed, 2);
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);
        conn.close().await.unwrap();
        peer.join();
    });
}

#[test]
fn fixed_pipeline_caps_the_ring_and_distinguishes_no_data_from_zero_columns() {
    for sync in [SyncMode::PerStatement, SyncMode::Group] {
        run_local(async move {
            let peer = MockPeer::start(move |sock| {
                complete_pg19_startup(sock)?;
                for description in [support::msg_no_data(), msg_row_desc(&[])] {
                    for tag in *b"PDS" {
                        assert_eq!(read_frontend_msg(sock)?.0, tag);
                    }
                    sock.write_all(
                        &[
                            msg_parse_complete(),
                            msg_param_desc(&[]),
                            description,
                            msg_ready(b'I'),
                        ]
                        .concat(),
                    )?;
                }
                for wrong in [false, true] {
                    let mut replies = Vec::new();
                    for index in 0..2 {
                        for tag in *b"BE" {
                            assert_eq!(read_frontend_msg(sock)?.0, tag);
                        }
                        replies.extend(msg_bind_complete());
                        if index == 1 || wrong {
                            replies.extend(msg_data_row(&[]));
                        }
                        replies.extend(msg_command_complete(if index == 0 {
                            "SET"
                        } else {
                            "SELECT 1"
                        }));
                        if sync == SyncMode::PerStatement {
                            assert_eq!(read_frontend_msg(sock)?.0, b'S');
                            replies.extend(msg_ready(b'I'));
                        }
                    }
                    if sync == SyncMode::Group {
                        assert_eq!(read_frontend_msg(sock)?.0, b'S');
                        replies.extend(msg_ready(b'I'));
                    }
                    sock.write_all(&replies)?;
                }
                Ok(())
            });
            let mut db = Connection::connect_tcp(peer.config()).await.unwrap();
            let command = db.prepare("SET work_mem TO DEFAULT").await.unwrap();
            let query = db
                .prepare("SELECT FROM generate_series(1,1)")
                .await
                .unwrap();
            assert!(!command.has_rows() && query.has_rows());
            assert_eq!(command.layout().len(), query.layout().len());
            let mut opts = PipelineOptions::per_statement(
                NonZeroUsize::MAX,
                ExecutionScheduling::Uninterrupted,
            );
            opts.sync = sync;
            let requests = [
                PipelineRequest::new(&command, &[]),
                PipelineRequest::new(&query, &[]),
            ];
            let good = db
                .pipeline_collect(&requests, opts, 1024 * 1024)
                .await
                .unwrap();
            assert!(matches!(&good[0],PipelineItemOutcome::Success{rows,..} if rows.is_empty()));
            assert!(
                matches!(&good[1],PipelineItemOutcome::Success{rows,..} if rows.len()==1 && rows.layout().is_empty())
            );
            assert!(matches!(
                db.pipeline_collect(&requests, opts, 1024 * 1024).await,
                Err(Error::Protocol(_))
            ));
            assert_eq!(db.reuse_state(), ReuseState::DiscardOnly);
            peer.join();
        });
    }
}

#[test]
fn zero_column_rows_require_a_server_row_description_in_each_delivery_path() {
    use compio_postgres::PortalFetchLimits;
    for method in ["execute", "visitor", "owned", "stream", "portal", "recover"] {
        for no_data in [false, true] {
            run_local(async move {
                let peer = MockPeer::start(move |sock| {
                    complete_pg19_startup(sock)?;
                    for tag in *b"PDS" {
                        assert_eq!(read_frontend_msg(sock)?.0, tag);
                    }
                    sock.write_all(
                        &[
                            msg_parse_complete(),
                            msg_param_desc(&[]),
                            if no_data {
                                support::msg_no_data()
                            } else {
                                msg_row_desc(&[])
                            },
                            msg_ready(b'I'),
                        ]
                        .concat(),
                    )?;
                    let mut reply = Vec::new();
                    if method == "portal" {
                        for tag in *b"BH" {
                            assert_eq!(read_frontend_msg(sock)?.0, tag);
                        }
                        sock.write_all(&msg_bind_complete())?;
                        for tag in *b"EH" {
                            assert_eq!(read_frontend_msg(sock)?.0, tag);
                        }
                    } else {
                        for tag in *b"BES" {
                            assert_eq!(read_frontend_msg(sock)?.0, tag);
                        }
                        reply.extend(msg_bind_complete());
                    }
                    reply.extend(msg_data_row(&[]));
                    reply.extend(msg_command_complete("SELECT 1"));
                    if method != "portal" {
                        reply.extend(msg_ready(b'I'));
                    }
                    sock.write_all(&reply)?;
                    if !no_data {
                        if method == "portal" {
                            for tag in *b"CS" {
                                assert_eq!(read_frontend_msg(sock)?.0, tag);
                            }
                            sock.write_all(
                                &[support::msg_close_complete(), msg_ready(b'I')].concat(),
                            )?;
                        }
                        assert_eq!(read_frontend_msg(sock)?.0, b'X');
                    }
                    Ok(())
                });
                let mut db = Connection::connect_tcp(peer.config()).await.unwrap();
                let stmt = db
                    .prepare(if no_data {
                        "SET work_mem TO DEFAULT"
                    } else {
                        "SELECT FROM generate_series(1,1)"
                    })
                    .await
                    .unwrap();
                let mut callbacks = 0;
                let options = compio_postgres::QueryOptions::new(
                    compio_postgres::QueryLimits::short_queries(),
                    ExecutionScheduling::Uninterrupted,
                    OnError::RecoverExplicitly,
                );
                let res = match method {
                    "execute" => db.execute(&stmt, &[]).await.map(|done| done.rows_returned),
                    "visitor" => db
                        .query_for_each(&stmt, &[], |_| {
                            callbacks += 1;
                            Ok(())
                        })
                        .await
                        .map(|_| callbacks),
                    "owned" => db
                        .query_collect(&stmt, &[])
                        .await
                        .map(|(rows, _)| rows.len()),
                    "stream" => {
                        let mut rows = db.query_stream_with(&stmt, &[], options).unwrap();
                        match rows.next_row().await {
                            Ok(Some(row)) => {
                                assert!(row.layout().is_empty());
                                rows.finish().await.map(|done| done.rows_returned)
                            }
                            Ok(None) => Ok(0),
                            Err(e) => Err(e),
                        }
                    }
                    "portal" => {
                        let mut portal = db.bind_portal(&stmt, &[]).await.unwrap();
                        match portal
                            .fetch_for_each(PortalFetchLimits::batch(1), |_| {
                                callbacks += 1;
                                Ok(())
                            })
                            .await
                        {
                            Ok(_) => portal.close().await.map(|_| callbacks),
                            Err(e) => Err(e),
                        }
                    }
                    _ => {
                        drop(db.query_stream_with(&stmt, &[], options).unwrap());
                        db.recover_to_ready().await.map(|_| 1)
                    }
                };
                if no_data {
                    assert!(matches!(res, Err(Error::Protocol(_))), "{method}");
                    assert_eq!(callbacks, 0);
                    assert_eq!(db.reuse_state(), ReuseState::DiscardOnly);
                } else {
                    assert_eq!(res.unwrap(), 1, "{method}");
                    db.close().await.unwrap();
                }
                peer.join();
            });
        }
    }
}

#[test]
fn both_pipeline_modes_apply_control_budget_per_member() {
    for sync in [SyncMode::Group, SyncMode::PerStatement] {
        for max_controls in [1_usize, 2] {
            run_local(async move {
                let peer = MockPeer::start(move |sock| {
                    complete_pg19_startup(sock)?;
                    for expected in *b"PDS" {
                        assert_eq!(read_frontend_msg(sock)?.0, expected);
                    }
                    let mut reply = msg_parse_complete();
                    reply.extend(msg_param_desc(&[]));
                    reply.extend(backend_frame(b'n', &[]));
                    reply.extend(msg_ready(b'I'));
                    sock.write_all(&reply)?;
                    let mut response = Vec::new();
                    for _ in 0..2 {
                        for expected in *b"BE" {
                            assert_eq!(read_frontend_msg(sock)?.0, expected);
                        }
                        response.extend(msg_bind_complete());
                        response.extend(msg_command_complete("UPDATE 1"));
                        if sync == SyncMode::PerStatement {
                            assert_eq!(read_frontend_msg(sock)?.0, b'S');
                            response.extend(msg_ready(b'I'));
                        }
                    }
                    if sync == SyncMode::Group {
                        assert_eq!(read_frontend_msg(sock)?.0, b'S');
                        response.extend(msg_ready(b'I'));
                    }
                    sock.write_all(&response)?;
                    assert_eq!(read_frontend_msg(sock)?.0, b'X');
                    Ok(())
                });
                let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
                let stmt = conn.prepare("UPDATE items SET x = 1").await.unwrap();
                let mut opts = PipelineOptions::per_statement(
                    NonZeroUsize::new(2).unwrap(),
                    ExecutionScheduling::Uninterrupted,
                );
                opts.sync = sync;
                opts.member_limits.max_control_messages = max_controls;
                opts.on_error = OnError::RecoverExplicitly;
                let req = PipelineRequest::new(&stmt, &[]);
                let res = conn.pipeline_collect(&[req; 2], opts, 1024 * 1024).await;
                if max_controls == 1 {
                    assert!(matches!(res, Err(Error::Limit(_))));
                    conn.recover_to_ready().await.unwrap();
                } else {
                    // 2 个成员共 4 条控制帧（BindComplete + CommandComplete × 2），按成员重置时上限 2 必须全部通过。
                    assert_eq!(res.unwrap().len(), 2);
                }
                conn.close().await.unwrap();
                peer.join();
            });
        }
    }
}

#[test]
fn copy_control_budget_spans_handshake_stream_calls_and_completion() {
    for direction in ["out", "in", "abort"] {
        for excess in [false, true] {
            run_local(async move {
                let peer = MockPeer::start(move |sock| {
                    complete_pg19_startup(sock)?;
                    assert_eq!(read_frontend_msg(sock)?.0, b'Q');
                    let notice = backend_frame(b'N', b"VNOTICE\0Mprogress\0\0");
                    if direction == "out" {
                        sock.write_all(
                            &[
                                msg_copy_out_response(0, &[0]),
                                msg_copy_data(b"a"),
                                msg_copy_data(b"b"),
                                msg_copy_done(),
                            ]
                            .concat(),
                        )?;
                        if excess {
                            sock.write_all(&notice)?;
                        }
                        sock.write_all(
                            &[msg_command_complete("COPY 2"), msg_ready(b'I')].concat(),
                        )?;
                    } else {
                        sock.write_all(&msg_copy_in_response(0, &[0]))?;
                        let (tag, tail) = if direction == "abort" {
                            (b'f', msg_error("ERROR", "57014", "stopped"))
                        } else {
                            (b'c', msg_command_complete("COPY 2"))
                        };
                        loop {
                            let received = read_frontend_msg(sock)?.0;
                            if received != b'd' {
                                assert_eq!(received, tag);
                                break;
                            }
                        }
                        if excess {
                            sock.write_all(&notice)?;
                        }
                        sock.write_all(&[tail, msg_ready(b'I')].concat())?;
                    }
                    if !excess {
                        assert_eq!(read_frontend_msg(sock)?.0, b'X');
                    }
                    Ok(())
                });
                let mut cfg = peer.config();
                cfg.options.query_limits.max_control_messages =
                    if direction == "out" { 3 } else { 2 };
                let mut db = Connection::connect_tcp(cfg).await.unwrap();
                let result = if direction == "out" {
                    let mut output = db
                        .copy_out("COPY t TO STDOUT", CopyOutLimits::standard())
                        .await
                        .unwrap();
                    assert_eq!(output.next_chunk().await.unwrap(), Some(b"a".as_slice()));
                    output.finish().await.map(|_| ())
                } else {
                    let mut input = db
                        .copy_in("COPY t FROM STDIN", CopyInLimits::standard())
                        .await
                        .unwrap();
                    input.send(b"a\n").await.unwrap();
                    input.send(b"b\n").await.unwrap();
                    if direction == "abort" {
                        input.abort("stop").await
                    } else {
                        input.finish().await.map(|_| ())
                    }
                };
                if excess {
                    assert!(matches!(result, Err(Error::Limit(_))));
                    assert_eq!(db.reuse_state(), ReuseState::DiscardOnly);
                } else {
                    result.unwrap();
                    db.close().await.unwrap();
                }
                peer.join();
            });
        }
    }
}

#[test]
fn halted_copy_out_keeps_protocol_obligations_after_returning_the_connection() {
    let outcomes = [
        (
            vec![
                msg_copy_done(),
                msg_command_complete("COPY 1"),
                msg_ready(b'I'),
            ],
            false,
            false,
        ),
        (
            vec![msg_error("ERROR", "22012", "cancelled"), msg_ready(b'I')],
            false,
            true,
        ),
        (vec![msg_ready(b'I')], true, false),
        (vec![msg_copy_done(), msg_ready(b'I')], true, false),
        (
            vec![msg_command_complete("COPY 1"), msg_ready(b'I')],
            true,
            false,
        ),
        (
            vec![
                msg_copy_done(),
                msg_command_complete("SELECT 1"),
                msg_ready(b'I'),
            ],
            true,
            false,
        ),
        (
            vec![msg_copy_done(), msg_copy_data(b"x"), msg_ready(b'I')],
            true,
            false,
        ),
    ];
    for (tail, broken, sql_error) in outcomes {
        for return_connection in [false, true] {
            let tail = tail.concat();
            run_local(async move {
                let peer = MockPeer::start(move |sock| {
                    complete_pg19_startup(sock)?;
                    assert_eq!(read_frontend_msg(sock)?.0, b'Q');
                    sock.write_all(
                        &[msg_copy_out_response(0, &[0]), msg_copy_data(b"xx"), tail].concat(),
                    )?;
                    if !broken {
                        assert_eq!(read_frontend_msg(sock)?.0, b'X');
                    }
                    Ok(())
                });
                let mut db = Connection::connect_tcp(peer.config()).await.unwrap();
                let recover_opts = db
                    .default_query_options()
                    .with_on_error(OnError::RecoverExplicitly);
                let mut copy = db
                    .copy_out_with(
                        "COPY t TO STDOUT",
                        CopyOutLimits {
                            max_packet_bytes: 6,
                            ..CopyOutLimits::standard()
                        },
                        recover_opts,
                    )
                    .await
                    .unwrap();
                assert!(matches!(copy.next_chunk().await, Err(Error::Limit(_))));
                let result = if return_connection {
                    drop(copy);
                    db.recover_to_ready().await
                } else {
                    copy.finish().await.map(|_| ())
                };
                if broken {
                    assert!(matches!(result, Err(Error::Protocol(_))));
                    assert_eq!(db.reuse_state(), ReuseState::DiscardOnly);
                } else {
                    if sql_error && !return_connection {
                        assert!(matches!(result, Err(Error::Database(e)) if e.code() == "22012"));
                    } else {
                        result.unwrap();
                    }
                    assert_eq!(db.reuse_state(), ReuseState::ProtocolIdle);
                    db.close().await.unwrap();
                }
                peer.join();
            });
        }
    }
}

#[cfg(feature = "diagnostics")]
#[test]
fn cancelled_copy_out_error_drain_keeps_inherited_or_overridden_budget() {
    use compio_postgres::{QueryLimits, QueryOptions, diagnostics};
    use std::{future::poll_fn, task::Poll};

    for (override_budget, max_rows, max_row_bytes, max_control_messages, expected) in [
        (false, 1, 9, 9, Some("recovery exceeded max_rows")),
        (true, 9, 1, 9, Some("recovery exceeded max_row_bytes")),
        (true, 9, 9, 2, Some("query exceeded max_control_messages")),
        (true, 2, 2, 3, None),
    ] {
        run_local(async move {
            let (release, gate) = std::sync::mpsc::channel();
            let peer = MockPeer::start(move |sock| {
                complete_pg19_startup(sock)?;
                assert_eq!(read_frontend_msg(sock)?.0, b'Q');
                sock.write_all(
                    &[
                        msg_copy_out_response(0, &[0]),
                        msg_copy_data(b"xx"),
                        msg_copy_data(b"a"),
                        backend_frame(b'N', b"VNOTICE\0C00000\0Mprogress\0\0"),
                    ]
                    .concat(),
                )?;
                gate.recv_timeout(support::IO_DEADLINE).unwrap();
                sock.write_all(
                    &[
                        msg_copy_data(b"b"),
                        msg_copy_done(),
                        msg_command_complete("COPY 3"),
                        msg_ready(b'I'),
                    ]
                    .concat(),
                )?;
                if expected.is_none() {
                    assert_eq!(read_frontend_msg(sock)?.0, b'X');
                }
                Ok(())
            });
            let mut config = peer.config();
            let budget = QueryLimits {
                max_rows,
                max_row_bytes,
                max_control_messages,
                ..QueryLimits::short_queries()
            };
            config.options.query_limits = if override_budget {
                // 下载握手允许一条控制帧。若错误恢复仍使用连接预算，所有覆盖用例均会在首个分片失败。
                QueryLimits {
                    max_rows: 0,
                    max_row_bytes: 0,
                    max_control_messages: 1,
                    ..budget
                }
            } else {
                budget
            };
            let mut db = Connection::connect_tcp(config).await.unwrap();
            let limits = CopyOutLimits {
                max_packet_bytes: 6,
                ..CopyOutLimits::standard()
            };
            let mut copy = if override_budget {
                db.copy_out_with(
                    "COPY t TO STDOUT",
                    limits,
                    QueryOptions::new(
                        budget,
                        ExecutionScheduling::Uninterrupted,
                        OnError::DrainToReady,
                    ),
                )
                .await
                .unwrap()
            } else {
                db.copy_out("COPY t TO STDOUT", limits).await.unwrap()
            };
            let baseline = diagnostics::snapshot().backend_frames;
            {
                let mut read = std::pin::pin!(copy.next_chunk());
                poll_fn(|cx| {
                    assert!(read.as_mut().poll(cx).is_pending());
                    if diagnostics::snapshot().backend_frames - baseline == 3 {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                })
                .await;
            }
            release.send(()).unwrap();
            let finished = copy.finish().await;
            if let Some(message) = expected {
                assert!(matches!(finished, Err(Error::Limit(actual)) if actual == message));
                assert_eq!(db.reuse_state(), ReuseState::DiscardOnly);
                db.close_local().await.unwrap();
            } else {
                let done = finished.unwrap();
                assert_eq!((done.rows, done.bytes), (3, 0));
                assert_eq!(db.reuse_state(), ReuseState::ProtocolIdle);
                db.close().await.unwrap();
            }
            peer.join();
        });
    }
}

#[cfg(feature = "diagnostics")]
#[test]
fn cancelled_copy_drain_resumes_between_copy_done_and_command_complete() {
    use std::{future::poll_fn, task::Poll};
    for command_present in [true, false] {
        run_local(async move {
            let (release, gate) = std::sync::mpsc::channel();
            let peer = MockPeer::start(move |sock| {
                complete_pg19_startup(sock)?;
                assert_eq!(read_frontend_msg(sock)?.0, b'Q');
                sock.write_all(
                    &[
                        msg_copy_out_response(0, &[0]),
                        msg_copy_data(b"xx"),
                        msg_copy_done(),
                    ]
                    .concat(),
                )?;
                gate.recv_timeout(support::IO_DEADLINE).unwrap();
                if command_present {
                    sock.write_all(&msg_command_complete("COPY 1"))?;
                }
                sock.write_all(&msg_ready(b'I'))?;
                if command_present {
                    assert_eq!(read_frontend_msg(sock)?.0, b'X');
                }
                Ok(())
            });
            let mut db = Connection::connect_tcp(peer.config()).await.unwrap();
            let recover_opts = db
                .default_query_options()
                .with_on_error(OnError::RecoverExplicitly);
            let mut copy = db
                .copy_out_with(
                    "COPY t TO STDOUT",
                    CopyOutLimits {
                        max_packet_bytes: 6,
                        ..CopyOutLimits::standard()
                    },
                    recover_opts,
                )
                .await
                .unwrap();
            assert!(matches!(copy.next_chunk().await, Err(Error::Limit(_))));
            drop(copy);
            let before = compio_postgres::diagnostics::snapshot().backend_frames;
            {
                let mut drain = std::pin::pin!(db.recover_to_ready());
                poll_fn(|cx| {
                    assert!(drain.as_mut().poll(cx).is_pending());
                    if compio_postgres::diagnostics::snapshot().backend_frames == before + 1 {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                })
                .await;
            }
            release.send(()).unwrap();
            let result = db.recover_to_ready().await;
            if command_present {
                result.unwrap();
                db.close().await.unwrap();
            } else {
                assert!(matches!(result, Err(Error::Protocol(_))));
                assert_eq!(db.reuse_state(), ReuseState::DiscardOnly);
            }
            peer.join();
        });
    }
}

#[test]
fn copy_fail_requires_backend_error_and_ready() {
    for (tail, valid) in [
        (
            vec![msg_error("ERROR", "57014", "copy stopped"), msg_ready(b'I')],
            true,
        ),
        (vec![msg_ready(b'I')], false),
        (vec![msg_command_complete("COPY 0"), msg_ready(b'I')], false),
    ] {
        run_local(async move {
            let peer = MockPeer::start(move |sock| {
                complete_pg19_startup(sock)?;
                assert_eq!(read_frontend_msg(sock)?.0, b'Q');
                sock.write_all(&msg_copy_in_response(0, &[0]))?;
                assert_eq!(read_frontend_msg(sock)?.0, b'f');
                sock.write_all(&tail.concat())?;
                if valid {
                    assert_eq!(read_frontend_msg(sock)?.0, b'X');
                }
                Ok(())
            });
            let mut db = Connection::connect_tcp(peer.config()).await.unwrap();
            let upload = db
                .copy_in("COPY t FROM STDIN", CopyInLimits::standard())
                .await
                .unwrap();
            let result = upload.abort("stop").await;
            if valid {
                result.unwrap();
                db.close().await.unwrap();
            } else {
                assert!(matches!(result, Err(Error::Protocol(_))));
                assert_eq!(db.reuse_state(), ReuseState::DiscardOnly);
            }
            peer.join();
        });
    }
}

#[test]
fn copy_completion_requires_direction_specific_messages() {
    for input in [false, true] {
        run_local(async move {
            let peer = MockPeer::start(move |sock| {
                complete_pg19_startup(sock)?;
                assert_eq!(read_frontend_msg(sock)?.0, b'Q');
                if input {
                    sock.write_all(&msg_copy_in_response(0, &[0]))?;
                    assert_eq!(read_frontend_msg(sock)?.0, b'c');
                } else {
                    sock.write_all(&msg_copy_out_response(0, &[0]))?;
                    sock.write_all(&msg_command_complete("COPY 0"))?;
                }
                sock.write_all(&msg_ready(b'I'))
            });
            let mut db = Connection::connect_tcp(peer.config()).await.unwrap();
            let result = if input {
                db.copy_in("COPY t FROM STDIN", CopyInLimits::standard())
                    .await
                    .unwrap()
                    .finish()
                    .await
            } else {
                db.copy_out("COPY t TO STDOUT", CopyOutLimits::standard())
                    .await
                    .unwrap()
                    .finish()
                    .await
            };
            assert!(matches!(result, Err(Error::Protocol(_))));
            assert_eq!(db.reuse_state(), ReuseState::DiscardOnly);
            db.close_local().await.unwrap();
            peer.join();
        });
    }
}

#[test]
fn copy_in_stream_observes_server_rejection_while_waiting_for_source() {
    use futures_core::Stream;
    use std::{
        pin::Pin,
        task::{Context, Poll},
    };

    struct WaitingSource(bool);

    impl Stream for WaitingSource {
        type Item = Result<&'static [u8], Error>;

        fn poll_next(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            if std::mem::take(&mut self.0) {
                Poll::Ready(Some(Ok(b"1\n")))
            } else {
                Poll::Pending
            }
        }
    }

    run_local(async {
        let peer = MockPeer::start(|socket| {
            complete_pg19_startup(socket)?;
            assert_eq!(read_frontend_msg(socket)?.0, b'Q');
            socket.write_all(&msg_copy_in_response(0, &[0]))?;
            assert_eq!(read_frontend_msg(socket)?.0, b'd');
            socket.write_all(
                &[
                    msg_error("ERROR", "23505", "duplicate key"),
                    msg_ready(b'I'),
                ]
                .concat(),
            )?;
            assert_eq!(read_frontend_msg(socket)?.0, b'X');
            Ok(())
        });
        let mut db = Connection::connect_tcp(peer.config()).await.unwrap();
        let mut upload = db
            .copy_in("COPY t FROM STDIN", CopyInLimits::standard())
            .await
            .unwrap();
        let error = upload
            .send_stream(Pin::new(&mut WaitingSource(true)))
            .await
            .unwrap_err();
        assert!(matches!(error, Error::Database(ref error) if error.code() == "23505"));
        drop(upload);
        assert_eq!(db.reuse_state(), ReuseState::ProtocolIdle);
        db.close().await.unwrap();
        peer.join();
    });
}

#[test]
fn empty_pipeline_results_share_the_single_query_layout() {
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
                    msg_row_desc(&[("absent", Oid::INT4, Format::Binary)]),
                    msg_ready(b'I'),
                ]
                .concat(),
            )?;
            for _ in 0..3 {
                for tag in *b"BES" {
                    assert_eq!(read_frontend_msg(sock)?.0, tag);
                }
                sock.write_all(
                    &[
                        msg_bind_complete(),
                        msg_command_complete("SELECT 0"),
                        msg_ready(b'I'),
                    ]
                    .concat(),
                )?;
            }
            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });
        let mut db = Connection::connect_tcp(peer.config()).await.unwrap();
        let stmt = db
            .prepare("SELECT 1::int4 AS absent WHERE false")
            .await
            .unwrap();
        let (expected, single) = db.query_collect(&stmt, &[]).await.unwrap();
        assert!(expected.is_empty());
        assert_eq!(expected.layout().column_index("absent"), Some(0));
        for mode in [SyncMode::PerStatement, SyncMode::Group] {
            let mut options = PipelineOptions::per_statement(
                NonZeroUsize::MIN,
                ExecutionScheduling::Uninterrupted,
            );
            options.sync = mode;
            let results = db
                .pipeline_collect(&[PipelineRequest::new(&stmt, &[])], options, 1024 * 1024)
                .await
                .unwrap();
            let [PipelineItemOutcome::Success { rows, completion }] = results.as_slice() else {
                panic!("预期一个成功的空结果")
            };
            assert!(rows.is_empty());
            assert_eq!(rows.layout().columns(), expected.layout().columns());
            assert_eq!(*completion, single);
        }
        db.close().await.unwrap();
        peer.join();
    });
}

#[cfg(feature = "diagnostics")]
#[test]
fn cancelled_error_drain_keeps_row_and_copy_streams_halted_until_ready() {
    use compio_postgres::{QueryLimits, QueryOptions, diagnostics};
    use std::{
        future::{Future, poll_fn},
        pin::pin,
        sync::mpsc,
        task::Poll,
    };

    async fn cancel_after_frames(future: impl Future, count: u64) {
        let baseline = diagnostics::snapshot().backend_frames;
        let mut read = pin!(future);
        poll_fn(|cx| {
            assert!(read.as_mut().poll(cx).is_pending());
            if diagnostics::snapshot().backend_frames - baseline == count {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
    }

    async fn require_busy<T>(future: impl Future<Output = Result<T, Error>>) {
        let mut read = pin!(future);
        poll_fn(|cx| {
            assert!(matches!(
                read.as_mut().poll(cx),
                Poll::Ready(Err(Error::Busy))
            ));
            Poll::Ready(())
        })
        .await;
    }

    async fn finish_after_ready<F: Future>(future: F, release: mpsc::Sender<()>) -> F::Output {
        let mut finish = pin!(future);
        poll_fn(|cx| {
            assert!(finish.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        release.send(()).unwrap();
        finish.await
    }

    for copy in [false, true] {
        for failed in [false, true] {
            run_local(async move {
                let (release, gate) = mpsc::channel();
                let peer = MockPeer::start(move |sock| {
                    complete_pg19_startup(sock)?;
                    let mut reply = if copy {
                        assert_eq!(read_frontend_msg(sock)?.0, b'Q');
                        [msg_copy_out_response(0, &[0]), msg_copy_data(b"xx")].concat()
                    } else {
                        for tag in *b"PDS" {
                            assert_eq!(read_frontend_msg(sock)?.0, tag);
                        }
                        sock.write_all(
                            &[
                                msg_parse_complete(),
                                msg_param_desc(&[]),
                                msg_row_desc(&[("v", Oid::TEXT, Format::Binary)]),
                                msg_ready(b'I'),
                            ]
                            .concat(),
                        )?;
                        for tag in *b"BES" {
                            assert_eq!(read_frontend_msg(sock)?.0, tag);
                        }
                        [msg_bind_complete(), msg_data_row(&[Some(b"xx")])].concat()
                    };
                    if failed {
                        reply.extend(msg_error("ERROR", "22012", "division by zero"));
                    } else {
                        if copy {
                            reply.extend(msg_copy_done());
                        }
                        reply.extend(msg_command_complete(if copy {
                            "COPY 1"
                        } else {
                            "SELECT 1"
                        }));
                    }
                    sock.write_all(&reply)?;
                    gate.recv_timeout(support::IO_DEADLINE).unwrap();
                    sock.write_all(&msg_ready(b'I'))?;
                    assert_eq!(read_frontend_msg(sock)?.0, b'X');
                    Ok(())
                });
                let mut db = Connection::connect_tcp(peer.config()).await.unwrap();
                if copy {
                    let mut stream = db
                        .copy_out(
                            "COPY t TO STDOUT",
                            CopyOutLimits {
                                max_packet_bytes: 6,
                                ..CopyOutLimits::standard()
                            },
                        )
                        .await
                        .unwrap();
                    cancel_after_frames(stream.next_chunk(), if failed { 2 } else { 3 }).await;
                    require_busy(stream.next_chunk()).await;
                    let done = finish_after_ready(stream.finish(), release).await;
                    if failed {
                        assert!(matches!(done,Err(Error::Database(err)) if err.code()=="22012"));
                    } else {
                        let done = done.unwrap();
                        assert_eq!((done.rows, done.bytes), (1, 0));
                    }
                } else {
                    let stmt = db.prepare("SELECT v FROM t").await.unwrap();
                    let opts = QueryOptions::new(
                        QueryLimits {
                            max_row_bytes: 6,
                            ..QueryLimits::short_queries()
                        },
                        ExecutionScheduling::Uninterrupted,
                        OnError::DrainToReady,
                    );
                    let mut stream = db.query_stream_with(&stmt, &[], opts).unwrap();
                    cancel_after_frames(stream.next_row(), 3).await;
                    require_busy(stream.next_row()).await;
                    let done = finish_after_ready(stream.finish(), release).await;
                    if failed {
                        assert!(matches!(done,Err(Error::Database(err)) if err.code()=="22012"));
                    } else {
                        let done = done.unwrap();
                        assert_eq!(
                            (done.tag.as_deref(), done.rows_affected, done.rows_returned),
                            (Some("SELECT 1"), Some(1), 0)
                        );
                    }
                }
                assert_eq!(db.reuse_state(), ReuseState::ProtocolIdle);
                db.close().await.unwrap();
                peer.join();
            });
        }
    }
}

/// `SyncMode::Group` 严格单组语义（`pipeline_collect` 拒绝超窗、`pipeline_window` 至多执行一组），
/// 而 `SyncMode::GroupStream` 显式按 `max_inflight` 持续流式分多组执行；同时验证 `CopyOut::drop` 在
/// `OnError::RecoverExplicitly` 与 `OnError::Discard` 下的状态对称性。
#[test]
fn sync_mode_group_single_group_vs_group_stream_and_copy_out_drop_policy() {
    use compio_postgres::SyncMode;

    // 1. SyncMode::Group 与 SyncMode::GroupStream 严格区分单组与连续多组。
    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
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

            // Group 模式 pipeline_window（max_inflight=2，供给 4 条）：严格仅收到 1 组（B E B E S）。
            for expected in *b"BEBES" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            sock.write_all(
                &[
                    msg_bind_complete(),
                    msg_data_row(&[Some(&10_i32.to_be_bytes())]),
                    msg_command_complete("SELECT 1"),
                    msg_bind_complete(),
                    msg_data_row(&[Some(&20_i32.to_be_bytes())]),
                    msg_command_complete("SELECT 1"),
                    msg_ready(b'I'),
                ]
                .concat(),
            )?;

            // GroupStream 模式 pipeline_collect（max_inflight=2，3 条）：分 2 组（B E B E S + B E S）。
            for expected in *b"BEBES" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            sock.write_all(
                &[
                    msg_bind_complete(),
                    msg_data_row(&[Some(&1_i32.to_be_bytes())]),
                    msg_command_complete("SELECT 1"),
                    msg_bind_complete(),
                    msg_data_row(&[Some(&2_i32.to_be_bytes())]),
                    msg_command_complete("SELECT 1"),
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
                    msg_data_row(&[Some(&3_i32.to_be_bytes())]),
                    msg_command_complete("SELECT 1"),
                    msg_ready(b'I'),
                ]
                .concat(),
            )?;

            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let stmt = conn.prepare("SELECT $1::int4").await.unwrap();
        let p1 = [Parameter::from(1_i32)];
        let p2 = [Parameter::from(2_i32)];
        let p3 = [Parameter::from(3_i32)];
        let depth = NonZeroUsize::new(2).unwrap();

        // SyncMode::Group 在 pipeline_collect 中超过 max_inflight 必须在发包前拒绝。
        let group_opts = PipelineOptions::group(depth, ExecutionScheduling::Uninterrupted);
        assert_eq!(group_opts.sync, SyncMode::Group);
        let rejected = conn
            .pipeline_collect(
                &[
                    PipelineRequest::new(&stmt, &p1),
                    PipelineRequest::new(&stmt, &p2),
                    PipelineRequest::new(&stmt, &p3),
                ],
                group_opts,
                4096,
            )
            .await;
        assert!(matches!(rejected, Err(Error::InvalidInput(_))));
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

        // SyncMode::Group 在 pipeline_window 中至多执行一组，剩余供给保持原样不消费。
        let mut supplied = 0_i32;
        let mut delivered = Vec::new();
        conn.pipeline_window(
            group_opts,
            |stage| {
                if supplied >= 4 {
                    return Ok(PipelineSupply::Exhausted);
                }
                supplied += 1;
                stage.push(&stmt, &[Parameter::from(supplied * 10)])
            },
            |_idx, row| {
                delivered.push(row.get::<i32>(0)?);
                Ok(PipelineControl::Continue)
            },
            |_idx, _ev| Ok(PipelineControl::Continue),
        )
        .await
        .unwrap();
        assert_eq!(
            supplied, 2,
            "SyncMode::Group 严格单组不得拉取超出单组的请求"
        );
        assert_eq!(delivered, vec![10, 20]);
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

        // SyncMode::GroupStream 显式分多组持续推进 3 条请求。
        let stream_opts = PipelineOptions::group_stream(depth, ExecutionScheduling::Uninterrupted);
        assert_eq!(stream_opts.sync, SyncMode::GroupStream);
        let outcomes = conn
            .pipeline_collect(
                &[
                    PipelineRequest::new(&stmt, &p1),
                    PipelineRequest::new(&stmt, &p2),
                    PipelineRequest::new(&stmt, &p3),
                ],
                stream_opts,
                4096,
            )
            .await
            .unwrap();
        assert_eq!(outcomes.len(), 3);
        let vals: Vec<i32> = outcomes
            .iter()
            .map(|o| match o {
                PipelineItemOutcome::Success { rows, .. } => {
                    rows.rows().next().unwrap().get::<i32>(0).unwrap()
                }
                other => panic!("预期成功结果，实际 {other:?}"),
            })
            .collect();
        assert_eq!(vals, vec![1, 2, 3]);
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

        conn.close().await.unwrap();
        peer.join();
    });

    // 2. CopyOut::drop 在 OnError::RecoverExplicitly 下保留 Recoverable，在 OnError::Discard 下标记 DiscardOnly。
    for on_error in [OnError::RecoverExplicitly, OnError::Discard] {
        run_local(async move {
            let peer = MockPeer::start(move |sock| {
                complete_pg19_startup(sock)?;
                assert_eq!(read_frontend_msg(sock)?.0, b'Q');
                sock.write_all(
                    &[
                        msg_copy_out_response(0, &[0]),
                        msg_copy_data(b"row1\n"),
                        msg_copy_data(b"row2\n"),
                        msg_copy_done(),
                        msg_command_complete("COPY 2"),
                        msg_ready(b'I'),
                    ]
                    .concat(),
                )?;
                if on_error == OnError::RecoverExplicitly {
                    assert_eq!(read_frontend_msg(sock)?.0, b'X');
                }
                Ok(())
            });

            let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
            {
                let copy_opts = conn.default_query_options().with_on_error(on_error);
                let mut copy = conn
                    .copy_out_with("COPY t TO STDOUT", CopyOutLimits::standard(), copy_opts)
                    .await
                    .unwrap();
                assert_eq!(copy.next_chunk().await.unwrap(), Some(&b"row1\n"[..]));
            }
            if on_error == OnError::RecoverExplicitly {
                assert_eq!(conn.reuse_state(), ReuseState::Recoverable);
                conn.recover_to_ready().await.unwrap();
                assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);
                conn.close().await.unwrap();
            } else {
                assert_eq!(conn.reuse_state(), ReuseState::DiscardOnly);
                conn.close_local().await.unwrap();
            }
            peer.join();
        });
    }
}

/// 契约验证：
/// 1. `SyncMode::Group` 成员失败（`GroupFailed`）后若服务端再发第二条意外 `ErrorResponse`，必须报 `Error::Protocol` 并毒化；
/// 2. `CopyIn`（收尾期）及 `CopyOut`（流消费期）满控制预算时首条非致命 `ErrorResponse` 豁免，返回数据库错误而非 `Error::Limit`。
#[test]
fn group_rejects_second_error_after_group_failure_and_copy_exempts_first_error() {
    // 1. SyncMode::Group 成员报错后出现第二条 ErrorResponse 必须报 Protocol 并毒化连接。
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
                    backend_frame(b'n', &[]),
                    msg_ready(b'I'),
                ]
                .concat(),
            )?;
            for _ in 0..2 {
                assert_eq!(read_frontend_msg(sock)?.0, b'B');
                assert_eq!(read_frontend_msg(sock)?.0, b'E');
            }
            assert_eq!(read_frontend_msg(sock)?.0, b'S');
            sock.write_all(
                &[
                    msg_error("ERROR", "23505", "first member failed"),
                    msg_error("ERROR", "23503", "unexpected second error"),
                    msg_ready(b'I'),
                ]
                .concat(),
            )?;
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let stmt = conn.prepare("INSERT INTO t VALUES (1)").await.unwrap();
        let opts = PipelineOptions::group(
            NonZeroUsize::new(2).unwrap(),
            ExecutionScheduling::Uninterrupted,
        );
        let req = PipelineRequest::new(&stmt, &[]);
        let err = conn
            .pipeline_collect(&[req; 2], opts, 1024)
            .await
            .unwrap_err();
        assert!(
            matches!(err, Error::Protocol(_)),
            "GroupFailed 后重复 ErrorResponse 必须报 Protocol，实际 {err:?}"
        );
        assert_eq!(conn.reuse_state(), ReuseState::DiscardOnly);
        conn.close_local().await.unwrap();
        peer.join();
    });

    // 2. CopyIn finish 与 CopyOut 流消费在控制预算满额时首条非致命 ErrorResponse 必须豁免。
    for direction in ["copy_in_finish", "copy_out_stream"] {
        run_local(async move {
            let peer = MockPeer::start(move |sock| {
                complete_pg19_startup(sock)?;
                assert_eq!(read_frontend_msg(sock)?.0, b'Q');
                if direction == "copy_in_finish" {
                    sock.write_all(&msg_copy_in_response(0, &[0]))?;
                    assert_eq!(read_frontend_msg(sock)?.0, b'c');
                    sock.write_all(
                        &[
                            msg_error("ERROR", "22P04", "bad copy data"),
                            msg_ready(b'I'),
                        ]
                        .concat(),
                    )?;
                } else {
                    sock.write_all(
                        &[
                            msg_copy_out_response(0, &[0]),
                            msg_copy_data(b"ok\n"),
                            msg_error("ERROR", "57014", "copy out cancelled"),
                            msg_ready(b'I'),
                        ]
                        .concat(),
                    )?;
                }
                assert_eq!(read_frontend_msg(sock)?.0, b'X');
                Ok(())
            });
            let mut cfg = peer.config();
            // CopyInResponse / CopyOutResponse 消耗 1/1，紧随其后的首条非致命 ErrorResponse 必须豁免。
            cfg.options.query_limits.max_control_messages = 1;
            let mut conn = Connection::connect_tcp(cfg).await.unwrap();
            if direction == "copy_in_finish" {
                let copy = conn
                    .copy_in("COPY t FROM STDIN", CopyInLimits::standard())
                    .await
                    .unwrap();
                let err = copy.finish().await.unwrap_err();
                assert!(
                    matches!(err, Error::Database(ref d) if d.code() == "22P04"),
                    "CopyIn::finish 首条非致命 ErrorResponse 必须豁免，实际 {err:?}"
                );
            } else {
                let mut copy = conn
                    .copy_out("COPY t TO STDOUT", CopyOutLimits::standard())
                    .await
                    .unwrap();
                assert_eq!(copy.next_chunk().await.unwrap(), Some(&b"ok\n"[..]));
                let err = copy.next_chunk().await.unwrap_err();
                assert!(
                    matches!(err, Error::Database(ref d) if d.code() == "57014"),
                    "CopyOut 首条非致命 ErrorResponse 必须豁免，实际 {err:?}"
                );
            }
            assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);
            conn.close().await.unwrap();
            peer.join();
        });
    }
}

/// 验证 `CopyDataBuffer` 方法/限额、`CopyIn::drop`、`CopyOut::drop(DrainToReady)` 与 `PipelineStage` 协议倒置校验。
#[test]
fn copy_buffer_drop_cleanup_and_pipeline_stage_inversion_contracts() {
    // 1. CopyDataBuffer 公开方法与溢出/限额契约。
    let mut buf = CopyDataBuffer::new(8).unwrap();
    assert!(buf.is_empty());
    assert_eq!(buf.len(), 0);
    assert_eq!(buf.max_payload_bytes(), 8);
    buf.extend_from_slice(b"abcd").unwrap();
    assert!(!buf.is_empty());
    assert_eq!(buf.len(), 4);
    use std::io::Write as _;
    assert_eq!(buf.write(b"efgh").unwrap(), 4);
    assert_eq!(buf.len(), 8);
    assert!(matches!(buf.extend_from_slice(b"!"), Err(Error::Limit(_))));
    assert!(buf.write(b"!").is_err());
    buf.clear();
    assert!(buf.is_empty());
    assert!(matches!(
        CopyDataBuffer::new(usize::MAX),
        Err(Error::Limit(_))
    ));

    // 2. 活跃 CopyIn 句柄未经 finish/fail 直接 drop 必须标记 DiscardOnly。
    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            assert_eq!(read_frontend_msg(sock)?.0, b'Q');
            sock.write_all(&msg_copy_in_response(0, &[0]))?;
            Ok(())
        });
        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        {
            let _copy_in = conn
                .copy_in("COPY t FROM STDIN", CopyInLimits::standard())
                .await
                .unwrap();
        }
        assert_eq!(conn.reuse_state(), ReuseState::DiscardOnly);
        conn.close_local().await.unwrap();
        peer.join();
    });

    // 3. 活跃 CopyOut 句柄在 OnError::DrainToReady 下直接 drop 保留剩余边界（Recoverable），
    //    显式调用 recover_to_ready 后排空剩余 CopyData/CopyDone/CommandComplete/ReadyForQuery 回归 ProtocolIdle。
    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            assert_eq!(read_frontend_msg(sock)?.0, b'Q');
            sock.write_all(
                &[
                    msg_copy_out_response(0, &[0]),
                    msg_copy_data(b"row1\n"),
                    msg_copy_done(),
                    msg_command_complete("COPY 1"),
                    msg_ready(b'I'),
                ]
                .concat(),
            )?;
            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });
        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        {
            let _copy_out = conn
                .copy_out("COPY t TO STDOUT", CopyOutLimits::standard())
                .await
                .unwrap();
        }
        assert_eq!(conn.reuse_state(), ReuseState::Recoverable);
        conn.recover_to_ready().await.unwrap();
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);
        conn.close().await.unwrap();
        peer.join();
    });

    // 4. PipelineStage::push 协议倒置：未调用 push 却返回 Submitted，以及调用 push 后却返回 Exhausted。
    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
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
            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });
        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let stmt = conn.prepare("SELECT $1::int4 AS v").await.unwrap();
        let opts = PipelineOptions::per_statement(
            NonZeroUsize::new(4).unwrap(),
            ExecutionScheduling::Uninterrupted,
        );
        let err1 = conn
            .pipeline_window(
                opts,
                |_stage| Ok(PipelineSupply::Submitted),
                |_, _| Ok(PipelineControl::Continue),
                |_, _| Ok(PipelineControl::Continue),
            )
            .await
            .unwrap_err();
        assert!(matches!(err1, Error::InvalidInput(_)));
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

        let err2 = conn
            .pipeline_window(
                opts,
                |stage| {
                    let _ = stage.push(&stmt, &[Parameter::from(1_i32)])?;
                    Ok(PipelineSupply::Exhausted)
                },
                |_, _| Ok(PipelineControl::Continue),
                |_, _| Ok(PipelineControl::Continue),
            )
            .await
            .unwrap_err();
        assert!(matches!(err2, Error::InvalidInput(_)));
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);
        conn.close().await.unwrap();
        peer.join();
    });
}

/// 校验 `SendPolicy::BeforeBufferedRead` 下，当暂存区存在未达合并阈值的续投请求且接收缓冲无完整帧时，
/// 流水线在进入阻塞读前会先发布这些暂存请求，消除稳态气泡而不死等服务端回包。
#[test]
fn pipeline_window_before_buffered_read_publishes_partial_staged_before_blocking() {
    run_local(async {
        let peer = MockPeer::start(move |sock| {
            complete_pg19_startup(sock)?;
            for expected in *b"PDS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            let prep = [
                msg_parse_complete(),
                msg_param_desc(&[Oid::INT4]),
                msg_row_desc(&[("v", Oid::INT4, Format::Binary)]),
                msg_ready(b'I'),
            ]
            .concat();
            sock.write_all(&prep)?;

            // 接收首批满窗 8 条，仅回写第 1 条响应，迫使客户端拉取第 9 条（1 < coalesce_target=2）。
            for _ in 0..8 {
                for expected in *b"BES" {
                    assert_eq!(read_frontend_msg(sock)?.0, expected);
                }
            }
            let reply1 = [
                msg_bind_complete(),
                msg_data_row(&[Some(&1_i32.to_be_bytes())]),
                msg_command_complete("SELECT 1"),
                msg_ready(b'I'),
            ]
            .concat();
            sock.write_all(&reply1)?;

            // 在服务端回写第 2..=8 条之前，客户端必须在阻塞读前主动发布第 9 条（源仍未暂停）。
            for expected in *b"BES" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            let mut rest = Vec::new();
            for i in 2_i32..=9 {
                rest.extend_from_slice(&msg_bind_complete());
                rest.extend_from_slice(&msg_data_row(&[Some(&i.to_be_bytes())]));
                rest.extend_from_slice(&msg_command_complete("SELECT 1"));
                rest.extend_from_slice(&msg_ready(b'I'));
            }
            sock.write_all(&rest)?;
            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });

        let cfg = peer.config_with(
            WireLimits::standard(),
            TcpOptions::new(TcpNoDelay::Enabled, SendPolicy::BeforeBufferedRead),
        );
        let mut conn = Connection::connect_tcp(cfg).await.unwrap();
        let stmt = conn.prepare("SELECT $1::int4 AS v").await.unwrap();

        let mut next_id = 1_i32;
        let mut received = Vec::new();
        let opts = PipelineOptions::per_statement(
            NonZeroUsize::new(8).unwrap(),
            ExecutionScheduling::Uninterrupted,
        );
        conn.pipeline_window(
            opts,
            |stage| {
                // 总共 10 项但第 9 项入窗后即填满 8 在途；第 10 项将在收到第 2 条后由控制停止接纳。
                if next_id <= 10 {
                    let v = next_id;
                    next_id += 1;
                    stage.push(&stmt, &[Parameter::from(v)])
                } else {
                    Ok(PipelineSupply::Exhausted)
                }
            },
            |idx, row| {
                received.push((idx, row.get::<i32>(0)?));
                if idx == 1 {
                    Ok(PipelineControl::StopAdmission)
                } else {
                    Ok(PipelineControl::Continue)
                }
            },
            |_idx, event| {
                assert!(matches!(event, PipelineMemberEvent::Completed(_)));
                Ok(PipelineControl::Continue)
            },
        )
        .await
        .unwrap();

        assert_eq!(received.len(), 9);
        assert_eq!(received[8], (8, 9));
        conn.close().await.unwrap();
        peer.join();
    });
}

#[test]
fn copy_in_finish_flushes_unsent_copy_done_after_early_server_rejection() {
    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            let (tag, _) = read_frontend_msg(sock)?;
            assert_eq!(tag, b'Q');
            // 服务端先下发 CopyInResponse，随后模拟在收到 CopyData 后立刻拒绝并提前返回 ErrorResponse + ReadyForQuery。
            sock.write_all(&msg_copy_in_response(0, &[0]))?;
            let (tag, _) = read_frontend_msg(sock)?;
            assert_eq!(tag, b'd');
            sock.write_all(
                &[
                    msg_error("ERROR", "23505", "duplicate key during copy"),
                    msg_ready(b'I'),
                ]
                .concat(),
            )?;
            // 客户端在 CoalesceBuffered 下先读到 ErrorResponse+ReadyForQuery，但 finish() 必须刷出尾部 CopyDone。
            let (tag, _) = read_frontend_msg(sock)?;
            assert_eq!(tag, b'c');
            // 紧随其后的正常查询与优雅关闭必须成功。
            let (tag, _) = read_frontend_msg(sock)?;
            assert_eq!(tag, b'Q');
            sock.write_all(&[msg_command_complete("SELECT 1"), msg_ready(b'I')].concat())?;
            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });

        let cfg = peer.config_with(
            WireLimits::standard(),
            TcpOptions::new(TcpNoDelay::Enabled, SendPolicy::CoalesceBuffered),
        );
        let mut conn = Connection::connect_tcp(cfg).await.unwrap();
        let mut upload = conn
            .copy_in("COPY items FROM STDIN", CopyInLimits::standard())
            .await
            .unwrap();
        upload.send(b"1\n").await.unwrap();
        // 给服务端回发 ErrorResponse + ReadyForQuery 留出短暂入缓冲机会，再提交 CopyDone 并调用 finish()。
        compio::time::sleep(std::time::Duration::from_millis(20)).await;
        let err = upload.finish().await.unwrap_err();
        assert!(matches!(err, Error::Database(ref dbe) if dbe.code() == "23505"));
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);
        conn.trim_buffers().unwrap();
        let done = conn.simple_execute("SELECT 1").await.unwrap();
        assert_eq!(done.rows_affected, Some(1));
        conn.close().await.unwrap();
        peer.join();
    });
}

#[test]
fn coalesce_buffered_pipeline_pushes_refill_batch_before_draining_remaining_rx() {
    run_local(async {
        let (tx_pushed, rx_pushed) = std::sync::mpsc::channel();
        let peer = MockPeer::start(move |sock| {
            complete_pg19_startup(sock)?;

            for expected in *b"PDS" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            let mut prep_resp = Vec::new();
            prep_resp.extend_from_slice(&msg_parse_complete());
            prep_resp.extend_from_slice(&msg_param_desc(&[Oid::INT4]));
            prep_resp.extend_from_slice(&msg_row_desc(&[("v", Oid::INT4, Format::Binary)]));
            prep_resp.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&prep_resp)?;

            // 首窗 depth = 8（coalesce_target = 2）：客户端一次性发出 8 组 BES。
            for _ in 0..8 {
                for expected in *b"BES" {
                    assert_eq!(read_frontend_msg(sock)?.0, expected);
                }
            }
            // 一次性回发全部 8 条响应，令客户端 RxBuffer 在排空前 2 条后仍保留 6 条未消费响应。
            let mut batch1 = Vec::new();
            for i in 0..8_i32 {
                batch1.extend_from_slice(&msg_bind_complete());
                batch1.extend_from_slice(&msg_data_row(&[Some(&i.to_be_bytes())]));
                batch1.extend_from_slice(&msg_command_complete("SELECT 1"));
                batch1.extend_from_slice(&msg_ready(b'I'));
            }
            sock.write_all(&batch1)?;

            // 严格验证：客户端排空第 0、1 条后补齐第 8、9 条时，必须不等第 2..7 条排空即把新子批推上套接字。
            for _ in 8..10 {
                for expected in *b"BES" {
                    assert_eq!(read_frontend_msg(sock)?.0, expected);
                }
            }
            tx_pushed.send(()).unwrap();
            for i in 8..10_i32 {
                let mut one = Vec::new();
                one.extend_from_slice(&msg_bind_complete());
                one.extend_from_slice(&msg_data_row(&[Some(&i.to_be_bytes())]));
                one.extend_from_slice(&msg_command_complete("SELECT 1"));
                one.extend_from_slice(&msg_ready(b'I'));
                sock.write_all(&one)?;
            }

            for i in 10..12_i32 {
                for expected in *b"BES" {
                    assert_eq!(read_frontend_msg(sock)?.0, expected);
                }
                let mut one = Vec::new();
                one.extend_from_slice(&msg_bind_complete());
                one.extend_from_slice(&msg_data_row(&[Some(&i.to_be_bytes())]));
                one.extend_from_slice(&msg_command_complete("SELECT 1"));
                one.extend_from_slice(&msg_ready(b'I'));
                sock.write_all(&one)?;
            }

            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });

        let cfg = peer.config_with(WireLimits::standard(), TcpOptions::high_throughput());
        let mut conn = Connection::connect_tcp(cfg).await.unwrap();
        let stmt = conn.prepare("SELECT $1::int4").await.unwrap();
        let opts = PipelineOptions::per_statement(
            NonZeroUsize::new(8).unwrap(),
            ExecutionScheduling::Uninterrupted,
        );
        let mut next_in = 0_i32;
        let mut completed = Vec::new();
        conn.pipeline_window(
            opts,
            |stage| {
                if next_in >= 12 {
                    return Ok(PipelineSupply::Exhausted);
                }
                let v = next_in;
                next_in += 1;
                stage.push(&stmt, &[Parameter::from(v)])
            },
            |idx, row| {
                completed.push((idx, row.get::<i32>(0).unwrap()));
                Ok(PipelineControl::Continue)
            },
            |idx, ev| {
                assert!(matches!(ev, PipelineMemberEvent::Completed(_)));
                if idx == 2 {
                    // 在排空第 2 条响应（第 3 个成员）时，对端必须已在线路上收到补位子批（第 8、9 条）！
                    assert!(
                        rx_pushed.recv_timeout(support::IO_DEADLINE).is_ok(),
                        "CoalesceBuffered 补位满子批应在继续排空剩余缓冲前立即推上套接字"
                    );
                }
                Ok(PipelineControl::Continue)
            },
        )
        .await
        .unwrap();

        assert_eq!(completed.len(), 12);
        for (i, &(idx, val)) in completed.iter().enumerate() {
            assert_eq!(idx, i);
            assert_eq!(val, i32::try_from(i).unwrap());
        }
        conn.close().await.unwrap();
        peer.join();
    });
}

#[test]
fn copy_in_send_all_and_finish_with_auto_chunks_and_coalesces_copy_done() {
    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            assert_eq!(read_frontend_msg(sock)?.0, b'Q');
            sock.write_all(&msg_copy_in_response(0, &[0]))?;

            let mut received = Vec::new();
            let mut frames = 0_usize;
            loop {
                let (tag, payload) = read_frontend_msg(sock)?;
                match tag {
                    b'd' => {
                        frames += 1;
                        assert!(payload.len() <= 11);
                        received.extend_from_slice(&payload);
                    }
                    b'c' => break,
                    other => panic!("unexpected COPY IN tag: {}", char::from(other)),
                }
            }
            assert_eq!(received, b"0123456789abcdefghijXYZ\n");
            assert_eq!(frames, 3);
            sock.write_all(&[msg_command_complete("COPY 3"), msg_ready(b'I')].concat())?;
            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let limits = CopyInLimits {
            max_packet_bytes: 16,
            ..CopyInLimits::standard()
        };
        let mut copy = conn.copy_in("COPY items FROM STDIN", limits).await.unwrap();
        let n = copy.send_all(b"0123456789a").await.unwrap();
        assert_eq!(n, 11);
        let done = copy.finish_with(b"bcdefghijXYZ\n").await.unwrap();
        assert_eq!(done.rows, 3);
        assert_eq!(done.bytes, 24);
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);
        conn.close().await.unwrap();
        peer.join();
    });
}
