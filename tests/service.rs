//! 服务层组件契约测试：索引槽 `LocalPool`、Slab FIFO `BatchDispatcher` 与双环 `BatchRing`。
#![cfg(feature = "service")]
#![forbid(unsafe_code)]
#![expect(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "集成测试断言允许直接解包与索引"
)]

mod support;

use std::{
    cell::Cell,
    io::Write,
    num::NonZeroUsize,
    rc::Rc,
    task::{Context, Poll, Waker},
};

use compio_postgres::{
    Connection, Error, ExecutionScheduling, Executor, PipelineControl, PipelineMemberEvent,
    PipelineOptions, PipelineSupply, PreparedStatement, ReuseState, TcpTransport,
    service::{
        BatchDeliverer, BatchDispatcher, BatchOperation, BatchRing, BatchRingCompleter,
        BatchRingLimits, BatchRingOp, DispatchError, DispatchLimits, LocalPool, PoolEntry,
        PoolReuse, PrewarmFailure, QueueLimits, RejectReason, SessionHygiene, SqBatch, SqEntry,
    },
    types::{Format, Oid, Parameter},
};
use support::{
    MockPeer, block_on_local, complete_pg19_startup, msg_bind_complete, msg_command_complete,
    msg_data_row, msg_param_desc, msg_parse_complete, msg_ready, msg_row_desc, read_frontend_msg,
    run_local,
};

/// 带超时上限的对端线程同步屏障，避免单侧异常提前退出时永久阻塞测试进程。
struct TimedBarrier {
    target: usize,
    arrived: std::sync::Mutex<usize>,
    cv: std::sync::Condvar,
}

impl TimedBarrier {
    const fn new(target: usize) -> Self {
        Self {
            target,
            arrived: std::sync::Mutex::new(0),
            cv: std::sync::Condvar::new(),
        }
    }

    fn wait(&self) -> std::io::Result<()> {
        let timed_out = {
            let mut guard = self
                .arrived
                .lock()
                .map_err(|_| std::io::Error::other("同步屏障互斥锁已中毒"))?;
            *guard += 1;
            if *guard >= self.target {
                drop(guard);
                self.cv.notify_all();
                return Ok(());
            }
            let timeout_res;
            (guard, timeout_res) = self
                .cv
                .wait_timeout_while(guard, support::IO_DEADLINE, |count| *count < self.target)
                .map_err(|_| std::io::Error::other("同步屏障条件等待期间锁已中毒"))?;
            drop(guard);
            timeout_res.timed_out()
        };
        if timed_out {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "等待并发模拟对端线程到达同步屏障超时",
            ));
        }
        Ok(())
    }
}

fn serve_scalar_connection(sock: &mut std::net::TcpStream) -> std::io::Result<()> {
    complete_pg19_startup(sock)?;
    // 准备参数化查询。
    for expected in *b"PDS" {
        if read_frontend_msg(sock)?.0 != expected {
            return Ok(());
        }
    }
    let mut prep = Vec::new();
    prep.extend_from_slice(&msg_parse_complete());
    prep.extend_from_slice(&msg_param_desc(&[Oid::INT4]));
    prep.extend_from_slice(&msg_row_desc(&[("v", Oid::INT4, Format::Binary)]));
    prep.extend_from_slice(&msg_ready(b'I'));
    sock.write_all(&prep)?;

    // 持续响应 Bind + Execute + Sync 直到 Terminate 或 EOF。
    let mut last_param = 0_i32;
    loop {
        let Ok((tag, payload)) = read_frontend_msg(sock) else {
            return Ok(());
        };
        match tag {
            b'B' => {
                // 提取首个 int4 二进制参数（末尾 4 字节前还有结果格式码）。
                // Bind 格式: portal\0 stmt\0 num_pfmt(2) pfmt(2) num_p(2) plen(4) pval(4) num_rfmt(2) rfmt(2)
                if payload.len() >= 12 {
                    let start = payload.len() - 8;
                    if let Ok(bytes) = payload[start..start + 4].try_into() {
                        last_param = i32::from_be_bytes(bytes);
                    }
                }
            }
            b'E' => {}
            b'S' => {
                let mut reply = Vec::new();
                reply.extend_from_slice(&msg_bind_complete());
                reply.extend_from_slice(&msg_data_row(&[Some(&last_param.to_be_bytes())]));
                reply.extend_from_slice(&msg_command_complete("SELECT 1"));
                reply.extend_from_slice(&msg_ready(b'I'));
                sock.write_all(&reply)?;
            }
            b'X' => return Ok(()),
            _ => return Ok(()),
        }
    }
}

#[test]
fn local_pool_concurrent_prewarm_acquire_cancel_and_quarantine() {
    run_local(async {
        let peer = MockPeer::start_multi(3, |_idx, sock| serve_scalar_connection(sock));
        let cfg = peer.config();

        let pool: LocalPool<TcpTransport, PreparedStatement> =
            LocalPool::try_new(NonZeroUsize::new(2).unwrap(), 1, PoolReuse::VerifyOnRelease)
                .unwrap();

        // 并发预热 2 条连接。
        let built = pool
            .prewarm(|| {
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
        assert_eq!(built, 2);
        assert_eq!(pool.occupancy().ready, 2);

        // 占满全部 2 条连接。
        let lease1 = pool.try_acquire().unwrap().unwrap();
        let lease2 = pool.try_acquire().unwrap().unwrap();
        assert!(pool.try_acquire().unwrap().is_none());

        // 原生异步 acquire() 在排队期间被 drop 取消不得泄漏槽位或唤醒状态。
        {
            let mut cancelled = Box::pin(pool.acquire());
            let waker = Waker::noop();
            let mut cx = Context::from_waker(waker);
            assert!(matches!(cancelled.as_mut().poll(&mut cx), Poll::Pending));
        }

        // 发起真正的等待者，归还 lease1 后应立刻获得连接。
        let pool_waiter = pool.clone();
        let waiter = compio::runtime::spawn(async move {
            let mut l = pool_waiter.acquire().await.unwrap();
            let (conn, stmt) = l.connection_and_state();
            let v: i32 = conn
                .query_one(stmt, &[Parameter::from(88_i32)])
                .await
                .unwrap();
            assert_eq!(v, 88);
            l.release(SessionHygiene::Verified);
        });
        compio::runtime::Runtime::with_current(compio::runtime::Runtime::run);
        assert_eq!(pool.occupancy().waiters, 1);
        lease1.release(SessionHygiene::Verified);
        waiter.await.unwrap();

        // 隔离一条连接并通过维护路径退役替换（第 3 条连接）。
        let _ = lease2.release(SessionHygiene::Quarantine);
        assert_eq!(pool.occupancy().quarantined, 1);
        let maint = pool.try_acquire_quarantined().unwrap().unwrap();
        let replacement = maint.retire_for_replacement().await.unwrap();

        assert_eq!(pool.occupancy().connecting, 1);
        let mut replacement_conn = Connection::connect_tcp(cfg.clone()).await.unwrap();
        let replacement_stmt = replacement_conn.prepare("SELECT $1::int4").await.unwrap();
        replacement
            .install(PoolEntry::new(replacement_conn, replacement_stmt))
            .unwrap();
        assert_eq!(pool.occupancy().ready, 2);
        assert_eq!(pool.occupancy().connecting, 0);

        pool.close().await.unwrap();
        peer.join();
    });
}

#[test]
fn release_policy_distinguishes_explicit_verification_from_abandonment() {
    use compio_postgres::service::ReleaseOutcome;

    for reuse in [PoolReuse::VerifyOnRelease, PoolReuse::IdleOnly] {
        run_local(async {
            let peer = MockPeer::start(|socket| {
                complete_pg19_startup(socket)?;
                drop(read_frontend_msg(socket));
                Ok(())
            });
            let pool = LocalPool::try_new(NonZeroUsize::MIN, 0, reuse).unwrap();
            pool.install(PoolEntry::new(
                Connection::connect_tcp(peer.config()).await.unwrap(),
                (),
            ))
            .unwrap();

            let lease = pool.acquire().await.unwrap();
            assert_eq!(
                lease.release(SessionHygiene::Quarantine),
                ReleaseOutcome::Quarantined
            );
            assert!(pool.try_acquire().unwrap().is_none());
            assert_eq!(
                pool.try_acquire_quarantined()
                    .unwrap()
                    .unwrap()
                    .return_repaired()
                    .unwrap(),
                ReleaseOutcome::Returned
            );

            // 租约已经借出，调用方在给出洁净结论前取消业务 Future。
            let mut operation = Box::pin(async {
                let _lease = pool.acquire().await.unwrap();
                std::future::pending::<()>().await;
            });
            assert!(
                operation
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            assert_eq!(pool.occupancy().leased, 1);
            drop(operation);
            assert_eq!(pool.occupancy().leased, 0);
            if reuse == PoolReuse::VerifyOnRelease {
                assert_eq!(pool.occupancy().quarantined, 1);
                assert!(pool.try_acquire().unwrap().is_none());
                pool.try_acquire_quarantined()
                    .unwrap()
                    .unwrap()
                    .return_repaired()
                    .unwrap();
            } else {
                assert_eq!(pool.occupancy().quarantined, 0);
                assert_eq!(pool.occupancy().ready, 1);
            }
            let lease = pool.acquire().await.unwrap();
            assert_eq!(
                lease.release(SessionHygiene::Verified),
                ReleaseOutcome::Returned
            );
            let held = pool.acquire().await.unwrap();
            pool.close().await.unwrap();
            assert_eq!(
                held.release(SessionHygiene::Quarantine),
                ReleaseOutcome::Retired
            );
            assert_eq!(pool.occupancy().quarantined, 0);
            peer.join();
        });
    }
}

#[test]
fn local_pool_close_blocks_quarantined_acquire_and_reports_closed_prewarm() {
    run_local(async {
        let peer = MockPeer::start_multi(2, |_idx, socket| {
            complete_pg19_startup(socket)?;
            drop(read_frontend_msg(socket));
            Ok(())
        });
        let cfg = peer.config();

        // 已关闭的池不得继续借出隔离连接。
        let pool_q: LocalPool<TcpTransport, ()> =
            LocalPool::try_new(NonZeroUsize::MIN, 0, PoolReuse::VerifyOnRelease).unwrap();
        pool_q
            .install(PoolEntry::new(
                Connection::connect_tcp(cfg.clone()).await.unwrap(),
                (),
            ))
            .unwrap();
        let lease = pool_q.acquire().await.unwrap();
        let _ = lease.release(SessionHygiene::Quarantine);
        pool_q.close().await.unwrap();
        assert!(matches!(
            pool_q.try_acquire_quarantined(),
            Err(Error::Broken)
        ));

        // 预热进行中池被重入关闭时，即使工厂返回 Ok 也必须返回 PrewarmFailure::Closed 而非静默成功。
        let pool_p: LocalPool<TcpTransport, ()> =
            LocalPool::try_new(NonZeroUsize::MIN, 0, PoolReuse::VerifyOnRelease).unwrap();
        let pool_closer = pool_p.clone();
        let err = pool_p
            .prewarm(move || {
                let cfg = cfg.clone();
                let closer = pool_closer.clone();
                async move {
                    let conn = Connection::connect_tcp(cfg)
                        .await
                        .map_err(PrewarmFailure::NotConnected)?;
                    closer.close().await.map_err(PrewarmFailure::Uncertain)?;
                    Ok::<_, PrewarmFailure<Error>>(PoolEntry::new(conn, ()))
                }
            })
            .await
            .unwrap_err();
        assert_eq!(err.installed, 0);
        assert!(matches!(err.first_error, PrewarmFailure::Closed));
        peer.join();
    });
}

#[test]
fn exchanged_foreign_connection_is_never_handed_to_a_waiter() {
    use compio_postgres::service::ReleaseOutcome;

    #[derive(Clone, Copy)]
    enum Return {
        Lease,
        DropLease,
        Repair,
        DropMaintenance,
        RetireMaintenance,
    }
    let owner = compio::runtime::Runtime::new().unwrap();
    let other = compio::runtime::Runtime::new().unwrap();
    for (path, reuse) in [
        (Return::Lease, PoolReuse::VerifyOnRelease),
        (Return::Lease, PoolReuse::IdleOnly),
        (Return::DropLease, PoolReuse::IdleOnly),
        (Return::DropLease, PoolReuse::VerifyOnRelease),
        (Return::Repair, PoolReuse::VerifyOnRelease),
        (Return::DropMaintenance, PoolReuse::VerifyOnRelease),
        (Return::RetireMaintenance, PoolReuse::VerifyOnRelease),
    ] {
        let remote_peer = MockPeer::start(complete_pg19_startup);
        let mut foreign =
            block_on_local(&other, Connection::connect_tcp(remote_peer.config())).unwrap();
        remote_peer.join();
        let local_peer = MockPeer::start(|socket| {
            complete_pg19_startup(socket)?;
            assert_eq!(read_frontend_msg(socket)?.0, b'Q');
            socket.write_all(&[msg_command_complete("SELECT 0"), msg_ready(b'I')].concat())?;
            assert_eq!(read_frontend_msg(socket)?.0, b'X');
            Ok(())
        });
        block_on_local(&owner, async {
            let pool = LocalPool::try_new(NonZeroUsize::MIN, 1, reuse).unwrap();
            pool.install(PoolEntry::new(
                Connection::connect_tcp(local_peer.config()).await.unwrap(),
                (),
            ))
            .unwrap();
            let mut lease = pool.acquire().await.unwrap();
            let mut waiting = std::pin::pin!(pool.acquire());
            let mut cx = Context::from_waker(Waker::noop());
            assert!(waiting.as_mut().poll(&mut cx).is_pending());
            match path {
                Return::Lease | Return::DropLease => {
                    std::mem::swap(lease.connection_mut(), &mut foreign);
                    if matches!(path, Return::Lease) {
                        assert_eq!(
                            lease.release(SessionHygiene::Verified),
                            ReleaseOutcome::Retired
                        );
                    } else {
                        drop(lease);
                    }
                }
                Return::Repair | Return::DropMaintenance | Return::RetireMaintenance => {
                    lease.release(SessionHygiene::Quarantine);
                    let mut maintenance = pool.try_acquire_quarantined().unwrap().unwrap();
                    assert!(maintenance.is_recoverable());
                    std::mem::swap(&mut maintenance.entry_mut().connection, &mut foreign);
                    assert!(!maintenance.is_recoverable());
                    match path {
                        Return::Repair => assert_eq!(
                            maintenance.return_repaired().unwrap(),
                            ReleaseOutcome::Retired
                        ),
                        Return::RetireMaintenance => assert!(matches!(
                            maintenance.retire_for_replacement().await,
                            Err(Error::WrongRuntime)
                        )),
                        _ => drop(maintenance),
                    }
                }
            }
            let occ = pool.occupancy();
            assert_eq!(
                (
                    occ.ready,
                    occ.leased,
                    occ.quarantined,
                    occ.connecting,
                    occ.waiters
                ),
                (0, 0, 0, 0, 1)
            );
            assert!(waiting.as_mut().poll(&mut cx).is_pending());
            // 把交换时取出的本地连接重新装入同一槽位，已有等待者应当得到可执行查询的连接。
            pool.install(PoolEntry::new(foreign, ())).unwrap();
            let mut local = waiting.await.unwrap();
            local
                .connection_mut()
                .simple_execute("SELECT 1 WHERE false")
                .await
                .unwrap();
            local.release(SessionHygiene::Verified);
            pool.close().await.unwrap();
        });
        local_peer.join();
    }
}

#[test]
fn replacement_reservation_ends_on_cancel_drop_or_rejected_install() {
    let owner = compio::runtime::Runtime::new().unwrap();
    let other = compio::runtime::Runtime::new().unwrap();
    let remote_peer = MockPeer::start(complete_pg19_startup);
    let foreign = block_on_local(&other, Connection::connect_tcp(remote_peer.config())).unwrap();
    remote_peer.join();
    let peer = MockPeer::start_multi(4, |_, socket| {
        complete_pg19_startup(socket)?;
        drop(read_frontend_msg(socket));
        Ok(())
    });
    block_on_local(&owner, async {
        let pool = LocalPool::try_new(NonZeroUsize::MIN, 0, PoolReuse::VerifyOnRelease).unwrap();
        // 每次重新安装成功同时验证上一次取消、丢弃或错误没有泄漏空槽位。
        let reserve = async || {
            pool.install(PoolEntry::new(
                Connection::connect_tcp(peer.config()).await.unwrap(),
                (),
            ))
            .unwrap();
            pool.acquire()
                .await
                .unwrap()
                .release(SessionHygiene::Quarantine);
            let maintenance = pool.try_acquire_quarantined().unwrap().unwrap();
            let reservation = maintenance.retire_for_replacement().await.unwrap();
            assert_eq!(pool.occupancy().connecting, 1);
            reservation
        };
        reserve().await.cancel();
        assert_eq!(pool.occupancy().connecting, 0);
        drop(reserve().await);
        assert_eq!(pool.occupancy().connecting, 0);
        assert!(matches!(
            reserve().await.install(PoolEntry::new(foreign, ())),
            Err(Error::WrongRuntime)
        ));
        assert_eq!(pool.occupancy().connecting, 0);
        pool.install(PoolEntry::new(
            Connection::connect_tcp(peer.config()).await.unwrap(),
            (),
        ))
        .unwrap();
        assert_eq!(pool.occupancy().ready, 1);
        pool.close().await.unwrap();
    });
    peer.join();
}

#[derive(Debug, Clone, Default)]
struct ScalarBatchOp {
    batches_run: Rc<Cell<usize>>,
    sized: Rc<Cell<usize>>,
}

impl BatchOperation<TcpTransport, PreparedStatement> for ScalarBatchOp {
    type Request = i32;
    type Response = i32;
    type Error = Error;

    fn request_bytes(&self, _request: &Self::Request) -> usize {
        self.sized.set(self.sized.get() + 1);
        4
    }

    async fn execute_batch(
        &self,
        connection: &mut Connection<TcpTransport>,
        stmt: &mut PreparedStatement,
        deliverer: &BatchDeliverer<Self::Request, Self::Response, Self::Error>,
    ) -> SessionHygiene {
        self.batches_run.set(self.batches_run.get() + 1);
        let opts = PipelineOptions::per_statement(
            deliverer.max_batch_size(),
            ExecutionScheduling::Uninterrupted,
        );
        let last_val = Cell::new(None::<i32>);
        let res = connection
            .pipeline_window(
                opts,
                |stage| match deliverer.try_pull() {
                    Some(v) => stage.push(stmt, &[Parameter::from(v)]),
                    None => Ok(PipelineSupply::Pending),
                },
                |_idx, row| {
                    last_val.set(Some(row.get::<i32>(0)?));
                    Ok(PipelineControl::Continue)
                },
                |idx, event| {
                    match event {
                        PipelineMemberEvent::Completed(_) => {
                            let v = last_val.take().unwrap_or(-1);
                            // 收到 ReadyForQuery 立刻逐项交付，避免批尾队头阻塞。
                            assert!(deliverer.deliver(idx, Ok(v)));
                        }
                        PipelineMemberEvent::DatabaseError(e) => {
                            assert!(deliverer.deliver(idx, Err(Error::Database(e))));
                        }
                        PipelineMemberEvent::Skipped => {
                            assert!(deliverer.deliver(idx, Err(Error::Broken)));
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

/// 覆盖 `BatchDispatcher` 的侵入式 Slab FIFO 取消、worker 上限、回复槽背压与重入安全析构契约。
#[test]
fn batch_dispatcher_slab_o1_cancel_backpressure_and_drop_reentrancy() {
    run_local(async {
        let peer = MockPeer::start_multi(2, |_idx, sock| serve_scalar_connection(sock));
        let cfg = peer.config();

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
            NonZeroUsize::new(16).unwrap(),
            NonZeroUsize::new(64 * 1024).unwrap(),
        )
        .unwrap();
        let op = ScalarBatchOp::default();
        let dispatcher = BatchDispatcher::try_new(pool.clone(), op.clone(), limits).unwrap();

        // 并发提交 12 条请求，同时中途取消第 5 条（验证 Slab FIFO 中段 O(1) 撤回）。
        let mut futs = Vec::new();
        for i in 0_i32..12 {
            futs.push(Box::pin(dispatcher.try_submit(i * 10).unwrap()));
        }
        // 在队列中段直接 drop 第 5 条请求。
        let dropped = futs.remove(5);
        drop(dropped);

        let mut results = Vec::new();
        for fut in futs {
            results.push(fut.await.unwrap());
        }
        assert_eq!(results, vec![0, 10, 20, 30, 40, 60, 70, 80, 90, 100, 110]);
        assert!(
            dispatcher.occupancy().spawned_workers <= 2,
            "worker 数绝不可超过 min(max_workers, pool.capacity())"
        );

        dispatcher.close().unwrap();
        pool.close().await.unwrap();
        peer.join();
    });

    // 验证小 max_reply_slots 触发 CompletionBackpressure，且被拒载荷在 Drop 中重入读取 dispatcher.occupancy() 零 panic。
    run_local(async {
        let pool: LocalPool<TcpTransport, ()> =
            LocalPool::try_new(NonZeroUsize::new(1).unwrap(), 1, PoolReuse::VerifyOnRelease)
                .unwrap();

        struct ReentrantReq {
            bytes: usize,
            on_drop: Rc<Cell<Option<usize>>>,
            observer: Box<dyn Fn() -> usize>,
        }
        impl Drop for ReentrantReq {
            fn drop(&mut self) {
                // 在析构时立刻调用 dispatcher.occupancy()，校验 Drop 发生在 RefCell 借用释放之后。
                self.on_drop.set(Some((self.observer)()));
            }
        }

        #[derive(Debug, Clone)]
        struct DummyOp;
        impl BatchOperation<TcpTransport, ()> for DummyOp {
            type Request = ReentrantReq;
            type Response = ();
            type Error = Error;

            fn request_bytes(&self, request: &Self::Request) -> usize {
                request.bytes
            }

            async fn execute_batch(
                &self,
                _connection: &mut Connection<TcpTransport>,
                _state: &mut (),
                _deliverer: &BatchDeliverer<Self::Request, Self::Response, Self::Error>,
            ) -> SessionHygiene {
                SessionHygiene::Verified
            }
        }

        let limits = DispatchLimits {
            queue: QueueLimits {
                max_items: 4,
                max_bytes: 1024,
            },
            max_reply_slots: NonZeroUsize::new(1).unwrap(),
            max_batch_size: NonZeroUsize::new(1).unwrap(),
            max_workers: NonZeroUsize::new(1).unwrap(),
        };
        let disp = BatchDispatcher::try_new(pool.clone(), DummyOp, limits).unwrap();
        let observed = Rc::new(Cell::new(None));
        let make_request = |bytes| {
            let dispatcher = disp.clone();
            ReentrantReq {
                bytes,
                on_drop: Rc::clone(&observed),
                observer: Box::new(move || dispatcher.occupancy().used_reply_slots),
            }
        };
        let mut rejected = disp.try_submit(make_request(1025)).unwrap_err();
        assert_eq!(rejected.reason, RejectReason::BytesExceeded);
        rejected.item.bytes = 1;
        let other = compio::runtime::Runtime::new().unwrap();
        let rejected = other.enter(|| disp.try_submit(rejected.item)).unwrap_err();
        assert_eq!(rejected.reason, RejectReason::WrongRuntime);
        let hold = disp.try_submit(make_request(1)).unwrap();
        let rejected = disp.try_submit(rejected.item).unwrap_err();
        assert_eq!(rejected.reason, RejectReason::CompletionBackpressure);
        assert!(observed.get().is_none());
        drop(hold);
        assert_eq!(observed.take(), Some(0));

        let queue = BatchDispatcher::try_new(
            pool.clone(),
            DummyOp,
            DispatchLimits {
                queue: QueueLimits {
                    max_items: 1,
                    max_bytes: 1024,
                },
                ..limits
            },
        )
        .unwrap();
        let hold = queue.try_submit(make_request(1)).unwrap();
        let rejected = queue.try_submit(rejected.item).unwrap_err();
        assert_eq!(rejected.reason, RejectReason::QueueFull);
        assert!(observed.get().is_none());
        queue.close().unwrap();
        assert!(matches!(hold.await, Err(DispatchError::Closed)));
        observed.take();
        let rejected = queue.try_submit(rejected.item).unwrap_err();
        assert_eq!(rejected.reason, RejectReason::Closed);
        assert!(observed.get().is_none());
        // 所有接纳失败均退回同一不可复制请求，可改投原派发器。取消后在借用之外析构它。
        let accepted = disp.try_submit(rejected.item).unwrap();
        assert!(observed.get().is_none());
        drop(accepted);
        assert_eq!(observed.get(), Some(0));
        disp.close().unwrap();
    });
}

/// 零 `Future`、零 `Waker` 双环形（SQ/CQ）批处理队列 `BatchRing` 端到端测试。
#[test]
fn batch_ring_sq_cq_bounded_backpressure_and_pipelined_drive() {
    struct RingScalarOp;

    impl BatchRingOp<TcpTransport, PreparedStatement> for RingScalarOp {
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
            let mut idx = 0_usize;
            let opts = PipelineOptions::per_statement(
                NonZeroUsize::new(batch.len().max(1)).unwrap(),
                ExecutionScheduling::Uninterrupted,
            );
            let val = Cell::new(None::<i32>);
            connection
                .pipeline_window(
                    opts,
                    |stage| {
                        if let Some(&request) = batch.request(idx) {
                            idx += 1;
                            stage.push(stmt, &[Parameter::from(request)])
                        } else {
                            Ok(PipelineSupply::Exhausted)
                        }
                    },
                    |_i, row| {
                        val.set(Some(row.get::<i32>(0)?));
                        Ok(PipelineControl::Continue)
                    },
                    |i, ev| {
                        match ev {
                            PipelineMemberEvent::Completed(_) => {
                                completer.complete(i, Ok(val.take().unwrap_or(-1)));
                            }
                            PipelineMemberEvent::DatabaseError(e) => {
                                completer.complete(i, Err(Error::Database(e)));
                            }
                            PipelineMemberEvent::Skipped => {
                                completer.complete(i, Err(Error::Broken));
                            }
                        }
                        Ok(PipelineControl::Continue)
                    },
                )
                .await
        }
    }

    run_local(async {
        let peer = MockPeer::start(serve_scalar_connection);
        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let mut stmt = conn.prepare("SELECT $1::int4").await.unwrap();

        let limits = BatchRingLimits::new(
            NonZeroUsize::new(5).unwrap(),
            NonZeroUsize::new(7).unwrap(),
            NonZeroUsize::new(4).unwrap(),
        )
        .unwrap();
        let mut ring: BatchRing<i32, i32, Error> = BatchRing::try_new(limits).unwrap();
        assert_eq!((ring.sq_capacity(), ring.cq_capacity()), (5, 7));
        let mut entries = (0_i32..9).map(|i| SqEntry {
            user_data: 1000 + u64::try_from(i).unwrap(),
            request: i * 11,
        });

        // 五个待发项填满 SQ，余项留给下次提交。
        assert_eq!(ring.push_batch(&mut entries), 5);
        assert_eq!(ring.push_batch(&mut entries), 0);
        assert_eq!(entries.len(), 4);
        let rejected = ring.try_push(9999, 777).unwrap_err();
        assert_eq!(rejected.reason, RejectReason::QueueFull);
        assert_eq!(rejected.item.request, 777);

        let mut op = RingScalarOp;
        assert_eq!(
            ring.drive_once(&mut conn, &mut stmt, &mut op)
                .await
                .unwrap(),
            4
        );
        assert_eq!(
            (ring.sq_len(), ring.cq_len(), ring.sq_available()),
            (1, 4, 2)
        );
        assert_eq!(ring.push_batch(&mut entries), 2);
        assert_eq!(ring.push_batch(&mut entries), 0);
        assert_eq!(entries.len(), 2);
        let rejected = ring.try_push(2000, 1).unwrap_err();
        assert_eq!(rejected.reason, RejectReason::CompletionBackpressure);
        assert_eq!(
            ring.drive_once(&mut conn, &mut stmt, &mut op)
                .await
                .unwrap(),
            3
        );
        assert_eq!(
            (ring.sq_len(), ring.cq_len(), ring.sq_available()),
            (0, 7, 0)
        );

        // 收割一部分后补交尾部，跨越非二次幂队列末尾仍按原顺序对应。
        let mut all = Vec::new();
        for _ in 0..3 {
            all.push(ring.try_pop().unwrap());
        }
        assert_eq!(ring.push_batch(&mut entries), 2);
        assert!(entries.next().is_none());
        assert_eq!(
            ring.drive_once(&mut conn, &mut stmt, &mut op)
                .await
                .unwrap(),
            2
        );
        assert_eq!(ring.drain_completions(&mut all).unwrap(), 6);
        let results: Vec<_> = all
            .into_iter()
            .map(|c| (c.user_data, c.result.unwrap()))
            .collect();
        let expected: Vec<_> = (0_i32..9)
            .map(|i| (1000 + u64::try_from(i).unwrap(), i * 11))
            .collect();
        assert_eq!(results, expected);
        assert_eq!(ring.sq_available(), 5);

        conn.close().await.unwrap();
        peer.join();
    });
}

/// 验证 `LocalPool` 维护修复（`return_repaired`）与替换安装（`install`）立即唤醒排队等待者，
/// 以及跨 runtime 调用 `prewarm` 返回 `PrewarmFailure::WrongRuntime`。
#[test]
fn local_pool_maintenance_wake_waiters_and_wrong_runtime_prewarm() {
    // 1. return_repaired 与 Replacement::install 必须立即唤醒挂起中的 acquire() 等待者。
    run_local(async {
        let peer = MockPeer::start_multi(2, |_idx, sock| serve_scalar_connection(sock));
        let cfg = peer.config();
        let pool: LocalPool<TcpTransport, PreparedStatement> =
            LocalPool::try_new(NonZeroUsize::new(1).unwrap(), 1, PoolReuse::VerifyOnRelease)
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

        // 路径 A：Quarantine -> 等待者排队 -> return_repaired() -> 等待者必须立刻苏醒完成查询。
        let lease1 = pool.try_acquire().unwrap().unwrap();
        let _ = lease1.release(SessionHygiene::Quarantine);
        let pool_a = pool.clone();
        let waiter_a = compio::runtime::spawn(async move {
            let mut l = pool_a.acquire().await.unwrap();
            let (conn, stmt) = l.connection_and_state();
            let value = conn
                .query_one::<i32>(stmt, &[Parameter::from(101_i32)])
                .await
                .unwrap();
            l.release(SessionHygiene::Verified);
            value
        });
        compio::runtime::Runtime::with_current(compio::runtime::Runtime::run);
        assert_eq!(pool.occupancy().waiters, 1);
        let maint_a = pool.try_acquire_quarantined().unwrap().unwrap();
        maint_a.return_repaired().unwrap();
        assert_eq!(waiter_a.await.unwrap(), 101);

        // 路径 B：Quarantine -> 等待者排队 -> retire_for_replacement + install -> 等待者必须立刻苏醒。
        let lease2 = pool.try_acquire().unwrap().unwrap();
        let _ = lease2.release(SessionHygiene::Quarantine);
        let pool_b = pool.clone();
        let waiter_b = compio::runtime::spawn(async move {
            let mut l = pool_b.acquire().await.unwrap();
            let (conn, stmt) = l.connection_and_state();
            let value = conn
                .query_one::<i32>(stmt, &[Parameter::from(202_i32)])
                .await
                .unwrap();
            l.release(SessionHygiene::Verified);
            value
        });
        compio::runtime::Runtime::with_current(compio::runtime::Runtime::run);
        assert_eq!(pool.occupancy().waiters, 1);
        let maint_b = pool.try_acquire_quarantined().unwrap().unwrap();
        let replacement = maint_b.retire_for_replacement().await.unwrap();
        let mut conn2 = Connection::connect_tcp(cfg.clone()).await.unwrap();
        let stmt2 = conn2.prepare("SELECT $1::int4").await.unwrap();
        replacement.install(PoolEntry::new(conn2, stmt2)).unwrap();
        assert_eq!(waiter_b.await.unwrap(), 202);

        pool.close().await.unwrap();
        peer.join();
    });

    // 2. 跨 Compio runtime 调用 prewarm 必须返回 PrewarmFailure::WrongRuntime。
    let rt1 = compio::runtime::Runtime::new().unwrap();
    let rt2 = compio::runtime::Runtime::new().unwrap();
    let pool: LocalPool<TcpTransport, ()> = block_on_local(&rt1, async {
        LocalPool::try_new(NonZeroUsize::new(1).unwrap(), 0, PoolReuse::VerifyOnRelease).unwrap()
    });
    let err = block_on_local(&rt2, async {
        pool.prewarm(|| async {
            Err::<PoolEntry<TcpTransport, ()>, PrewarmFailure<Error>>(PrewarmFailure::NotConnected(
                Error::Broken,
            ))
        })
        .await
        .unwrap_err()
    });
    assert!(
        matches!(err.first_error, PrewarmFailure::WrongRuntime),
        "跨 runtime 调用 prewarm 必须返回 WrongRuntime，实际为 {err:?}"
    );
    block_on_local(&rt1, async { pool.close().await.unwrap() });
}

/// 验证 `BatchDispatcher` 公平多连接均衡拉取与已取消在途槽交付时的重入安全析构。
#[test]
fn batch_dispatcher_fair_multi_worker_and_cancelled_deliver_reentrant_drop() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    // 1. 2 条连接并发服务 16 条请求，公平切分策略确保两条连接均参与工作（杜绝单连接独占饥饿）。
    run_local(async {
        let per_conn = Arc::new([AtomicUsize::new(0), AtomicUsize::new(0)]);
        let counters = Arc::clone(&per_conn);
        let both_active = Arc::new(TimedBarrier::new(2));
        let peer = MockPeer::start_multi(2, move |idx, sock| {
            complete_pg19_startup(sock)?;
            for expected in *b"PDS" {
                if read_frontend_msg(sock)?.0 != expected {
                    return Ok(());
                }
            }
            let mut prep = Vec::new();
            prep.extend_from_slice(&msg_parse_complete());
            prep.extend_from_slice(&msg_param_desc(&[Oid::INT4]));
            prep.extend_from_slice(&msg_row_desc(&[("v", Oid::INT4, Format::Binary)]));
            prep.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&prep)?;

            let mut last_param = 0_i32;
            let mut synced_first = false;
            loop {
                let Ok((tag, payload)) = read_frontend_msg(sock) else {
                    return Ok(());
                };
                match tag {
                    b'B' => {
                        if payload.len() >= 12 {
                            let start = payload.len() - 8;
                            if let Ok(bytes) = payload[start..start + 4].try_into() {
                                last_param = i32::from_be_bytes(bytes);
                            }
                        }
                    }
                    b'E' => {}
                    b'S' => {
                        counters[idx].fetch_add(1, Ordering::Relaxed);
                        if !synced_first {
                            both_active.wait()?;
                            synced_first = true;
                        }
                        let mut reply = Vec::new();
                        reply.extend_from_slice(&msg_bind_complete());
                        reply.extend_from_slice(&msg_data_row(&[Some(&last_param.to_be_bytes())]));
                        reply.extend_from_slice(&msg_command_complete("SELECT 1"));
                        reply.extend_from_slice(&msg_ready(b'I'));
                        sock.write_all(&reply)?;
                    }
                    b'X' => return Ok(()),
                    _ => return Ok(()),
                }
            }
        });
        let cfg = peer.config();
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
        let dispatcher =
            BatchDispatcher::try_new(pool.clone(), ScalarBatchOp::default(), limits).unwrap();

        let mut futs = Vec::new();
        for i in 1_i32..=16 {
            futs.push(dispatcher.try_submit(i).unwrap());
        }
        for (idx, fut) in futs.into_iter().enumerate() {
            assert_eq!(fut.await.unwrap(), i32::try_from(idx + 1).unwrap());
        }
        let c0 = per_conn[0].load(Ordering::Relaxed);
        let c1 = per_conn[1].load(Ordering::Relaxed);
        assert_eq!(c0 + c1, 16);
        assert!(
            c0 > 0 && c1 > 0,
            "公平多连接策略必须让两条连接共同分担 16 条请求，实际分布 ({c0}, {c1})"
        );

        dispatcher.close().unwrap();
        pool.close().await.unwrap();
        peer.join();
    });

    // 2. 在途取消后 worker 写回已取消槽位时，响应析构器重入读取 occupancy() 绝不触发 RefCell 借用冲突。
    run_local(async {
        let (resume, cancelled) = std::sync::mpsc::channel();
        let peer = MockPeer::start(move |sock| {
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

            for expected in *b"BES" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            cancelled
                .recv_timeout(support::IO_DEADLINE)
                .map_err(std::io::Error::other)?;
            let mut reply = Vec::new();
            reply.extend_from_slice(&msg_bind_complete());
            reply.extend_from_slice(&msg_data_row(&[Some(&55_i32.to_be_bytes())]));
            reply.extend_from_slice(&msg_command_complete("SELECT 1"));
            reply.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&reply)?;
            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });

        let pool: LocalPool<TcpTransport, PreparedStatement> =
            LocalPool::try_new(NonZeroUsize::new(1).unwrap(), 1, PoolReuse::VerifyOnRelease)
                .unwrap();
        let cfg = peer.config();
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

        struct ReentrantResp {
            observed: Rc<Cell<Option<usize>>>,
            probe: Rc<dyn Fn() -> usize>,
        }
        impl Drop for ReentrantResp {
            fn drop(&mut self) {
                self.observed.set(Some((self.probe)()));
            }
        }

        type ProbeCell = Rc<std::cell::RefCell<Option<Rc<dyn Fn() -> usize>>>>;

        #[derive(Clone)]
        struct CancelRespOp {
            observed: Rc<Cell<Option<usize>>>,
            probe: ProbeCell,
        }
        impl std::fmt::Debug for CancelRespOp {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("CancelRespOp")
            }
        }
        impl BatchOperation<TcpTransport, PreparedStatement> for CancelRespOp {
            type Request = i32;
            type Response = ReentrantResp;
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
                let res = connection
                    .pipeline_window(
                        opts,
                        |stage| match deliverer.try_pull() {
                            Some(v) => stage.push(stmt, &[Parameter::from(v)]),
                            None => Ok(PipelineSupply::Pending),
                        },
                        |_i, _row| Ok(PipelineControl::Continue),
                        |i, _ev| {
                            let probe = self.probe.borrow().as_ref().unwrap().clone();
                            assert!(deliverer.deliver(
                                i,
                                Ok(ReentrantResp {
                                    observed: Rc::clone(&self.observed),
                                    probe,
                                }),
                            ));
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

        let observed = Rc::new(Cell::new(None));
        let probe_slot: ProbeCell = Rc::new(std::cell::RefCell::new(None));
        let op = CancelRespOp {
            observed: Rc::clone(&observed),
            probe: Rc::clone(&probe_slot),
        };
        let limits = DispatchLimits::pipelined(
            NonZeroUsize::new(1).unwrap(),
            NonZeroUsize::new(4).unwrap(),
            NonZeroUsize::new(8).unwrap(),
            NonZeroUsize::new(64 * 1024).unwrap(),
        )
        .unwrap();
        let disp = BatchDispatcher::try_new(pool.clone(), op, limits).unwrap();
        let disp_probe = disp.clone();
        *probe_slot.borrow_mut() = Some(Rc::new(move || disp_probe.occupancy().used_reply_slots));

        let fut = disp.try_submit(55).unwrap();
        compio::runtime::Runtime::with_current(|rt| rt.run());
        assert_eq!(disp.occupancy().queued_items, 0);
        assert_eq!(disp.occupancy().used_reply_slots, 1);
        drop(fut);
        resume.send(()).unwrap();
        let deadline = std::time::Instant::now() + support::IO_DEADLINE;
        while observed.get().is_none() {
            assert!(
                std::time::Instant::now() < deadline,
                "等待已取消槽位回复析构超时"
            );
            compio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        assert_eq!(
            observed.get(),
            Some(0),
            "已取消槽位响应必须在释放 RefCell 后析构且回复槽已归零"
        );

        probe_slot.borrow_mut().take();
        disp.close().unwrap();
        pool.close().await.unwrap();
        peer.join();
    });
}

/// 验证 `BatchRing::drive_streaming` 在 `on_cq` 内实时补推 SQ，跨越大于环容量的连续请求流且零批间停顿。
#[test]
fn batch_ring_drive_streaming_continuous_refill() {
    run_local(async {
        let peer = MockPeer::start(serve_scalar_connection);
        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let mut stmt = conn.prepare("SELECT $1::int4").await.unwrap();

        let limits = BatchRingLimits::new(
            NonZeroUsize::new(5).unwrap(),
            NonZeroUsize::new(7).unwrap(),
            NonZeroUsize::new(4).unwrap(),
        )
        .unwrap();
        let mut ring: BatchRing<i32, i32, Error> = BatchRing::try_new(limits).unwrap();
        for i in 0_i32..5 {
            ring.try_push(u64::try_from(i).unwrap(), i * 7).unwrap();
        }
        let mut next_to_push = 5_i32;
        let total_target = 20_i32;
        let last_val = Cell::new(0_i32);
        let mut completed_pairs = Vec::new();
        let opts =
            PipelineOptions::per_statement(NonZeroUsize::MAX, ExecutionScheduling::Uninterrupted);

        let completed = ring
            .drive_streaming(
                &mut conn,
                &mut stmt,
                opts,
                |stmt, &req, stage| stage.push(stmt, &[Parameter::from(req)]),
                |_stmt, _idx, row| {
                    last_val.set(row.get::<i32>(0)?);
                    Ok(PipelineControl::Continue)
                },
                |_stmt, _idx, ev| match ev {
                    PipelineMemberEvent::Completed(_) => Ok(Ok(last_val.get())),
                    PipelineMemberEvent::DatabaseError(e) => Ok(Err(Error::Database(e))),
                    PipelineMemberEvent::Skipped => Ok(Err(Error::Broken)),
                },
                |submitter, cq| {
                    completed_pairs.push((cq.user_data, cq.result.unwrap()));
                    if next_to_push < total_target {
                        submitter
                            .try_push(u64::try_from(next_to_push).unwrap(), next_to_push * 7)
                            .unwrap();
                        next_to_push += 1;
                    }
                    PipelineControl::Continue
                },
            )
            .await
            .unwrap();

        assert_eq!(completed, 20);
        assert_eq!(ring.sq_len(), 0);

        let expected: Vec<(u64, i32)> = (0_i32..20)
            .map(|i| (u64::try_from(i).unwrap(), i * 7))
            .collect();
        assert_eq!(completed_pairs, expected);

        conn.close().await.unwrap();
        peer.join();
    });
}

/// `BatchRing::drive_streaming` 在 `encode` 返回 `PipelineSupply::Pending` 时，
/// 必须保留队首请求且不丢弃或错位 `user_data`，待在途响应推进后重新拉取并全部成功交付。
#[test]
fn batch_ring_drive_streaming_preserves_request_on_pending() {
    run_local(async {
        let peer = MockPeer::start(serve_scalar_connection);
        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let mut stmt = conn.prepare("SELECT $1::int4").await.unwrap();

        let limits = BatchRingLimits::new(
            NonZeroUsize::new(8).unwrap(),
            NonZeroUsize::new(8).unwrap(),
            NonZeroUsize::new(4).unwrap(),
        )
        .unwrap();
        let mut ring: BatchRing<i32, i32, Error> = BatchRing::try_new(limits).unwrap();
        for i in 1_i32..=4 {
            ring.try_push(u64::try_from(i * 100).unwrap(), i * 11)
                .unwrap();
        }

        let mut paused_once = false;
        let last_val = Cell::new(0_i32);
        let mut completed_pairs = Vec::new();
        let opts = PipelineOptions::per_statement(
            NonZeroUsize::new(4).unwrap(),
            ExecutionScheduling::Uninterrupted,
        );

        let completed = ring
            .drive_streaming(
                &mut conn,
                &mut stmt,
                opts,
                |stmt, &req, stage| {
                    // 在第 3 条请求（req == 33）首次编码前故意返回 Pending，
                    // 验证请求绝不会被提前出队丢弃。
                    if req == 33 && !paused_once {
                        paused_once = true;
                        return Ok(PipelineSupply::Pending);
                    }
                    stage.push(stmt, &[Parameter::from(req)])
                },
                |_stmt, _idx, row| {
                    last_val.set(row.get::<i32>(0)?);
                    Ok(PipelineControl::Continue)
                },
                |_stmt, _idx, ev| match ev {
                    PipelineMemberEvent::Completed(_) => Ok(Ok(last_val.get())),
                    PipelineMemberEvent::DatabaseError(e) => Ok(Err(Error::Database(e))),
                    PipelineMemberEvent::Skipped => Ok(Err(Error::Broken)),
                },
                |_submitter, cq| {
                    completed_pairs.push((cq.user_data, cq.result.unwrap()));
                    PipelineControl::Continue
                },
            )
            .await
            .unwrap();

        assert!(paused_once);
        assert_eq!(completed, 4);
        assert_eq!(ring.sq_len(), 0);

        assert_eq!(
            completed_pairs,
            vec![(100, 11), (200, 22), (300, 33), (400, 44)]
        );

        conn.close().await.unwrap();
        peer.join();
    });
}

/// `BatchRing::drive_once` 同时覆盖 > 64 项的位图溢出路径、连续切片零拷贝与回绕批次。
#[test]
fn batch_ring_drive_once_large_bitmap_and_wraparound() {
    enum BatchEnd {
        Complete,
        OmitLast,
        FailAfter64,
        WaitAfter64,
    }
    struct EchoRingOp(BatchEnd);

    impl BatchRingOp<TcpTransport, ()> for EchoRingOp {
        type Request = i32;
        type Response = i32;
        type Error = Error;

        async fn execute_ring_batch(
            &mut self,
            _connection: &mut Connection<TcpTransport>,
            _state: &mut (),
            batch: &mut SqBatch<'_, Self::Request>,
            completer: &mut BatchRingCompleter<'_, Self::Response, Self::Error>,
        ) -> Result<(), Error> {
            assert_eq!(completer.len(), batch.len());
            assert!(!completer.complete(batch.len(), Ok(-1)));
            let count = batch.len() - usize::from(matches!(self.0, BatchEnd::OmitLast));
            for (idx, (_id, request)) in batch.iter_mut().take(count).enumerate() {
                // 业务操作原地修改请求载荷，交付使用接纳时的原始关联标识。
                *request += 1;
                assert!(completer.complete(idx, Ok(*request)));
                // 重复交付同一项必须被位图拦截返回 false（覆盖 <64 与 >=64 两种位图）。
                assert!(!completer.complete(idx, Ok(-1)));
                if idx == 64 {
                    match self.0 {
                        BatchEnd::FailAfter64 => {
                            return Err(Error::InvalidInput("夹具批次被人为中断"));
                        }
                        BatchEnd::WaitAfter64 => std::future::pending::<()>().await,
                        BatchEnd::Complete | BatchEnd::OmitLast => {}
                    }
                }
            }
            Ok(())
        }
    }

    async fn stream_one(
        ring: &mut BatchRing<i32, i32, Error>,
        conn: &mut Connection<TcpTransport>,
        stmt: &mut PreparedStatement,
        id: u64,
    ) {
        ring.try_push(id, 37).unwrap();
        let result = Cell::new(None);
        let mut observed = None;
        let options = PipelineOptions::per_statement(
            NonZeroUsize::new(128).unwrap(),
            ExecutionScheduling::Uninterrupted,
        );
        let count = ring
            .drive_streaming(
                conn,
                stmt,
                options,
                |s, &v, stage| stage.push(s, &[Parameter::from(v)]),
                |_, _, row| {
                    result.set(Some(row.get::<i32>(0)?));
                    Ok(PipelineControl::Continue)
                },
                |_, _, event| {
                    assert!(matches!(event, PipelineMemberEvent::Completed(_)));
                    Ok(Ok(result.take().unwrap()))
                },
                |_, cq| {
                    observed = Some((cq.user_data, cq.result.unwrap()));
                    PipelineControl::Continue
                },
            )
            .await
            .unwrap();
        assert_eq!(count, 1);
        assert_eq!(observed, Some((id, 37)));
    }

    let owner = compio::runtime::Runtime::new().unwrap();
    let other = compio::runtime::Runtime::new().unwrap();
    let peer = MockPeer::start(serve_scalar_connection);
    let mut conn = block_on_local(&owner, Connection::connect_tcp(peer.config())).unwrap();
    let mut ring = BatchRing::try_new(
        BatchRingLimits::new(NonZeroUsize::MIN, NonZeroUsize::MIN, NonZeroUsize::MIN).unwrap(),
    )
    .unwrap();
    let mut op = EchoRingOp(BatchEnd::Complete);
    ring.try_push(15, 41).unwrap();
    assert!(matches!(
        block_on_local(&other, ring.drive_once(&mut conn, &mut (), &mut op)),
        Err(Error::WrongRuntime)
    ));
    assert_eq!((ring.sq_len(), ring.cq_len()), (1, 0));
    block_on_local(&owner, async {
        assert_eq!(
            ring.drive_once(&mut conn, &mut (), &mut op).await.unwrap(),
            1
        );
        let result = ring.try_pop().unwrap();
        assert_eq!((result.user_data, result.result.unwrap()), (15, 42));
        let mut stmt = conn.prepare("SELECT $1::int4").await.unwrap();
        let limits = BatchRingLimits::new(
            NonZeroUsize::new(97).unwrap(),
            NonZeroUsize::new(111).unwrap(),
            NonZeroUsize::new(80).unwrap(),
        )
        .unwrap();
        let mut ring: BatchRing<i32, i32, Error> = BatchRing::try_new(limits).unwrap();
        let mut op = EchoRingOp(BatchEnd::Complete);
        let mut out = Vec::new();
        // 全部置位的流式 ID 不能污染第 65 项起的单批去重位图。
        stream_one(&mut ring, &mut conn, &mut stmt, u64::MAX).await;
        for mode in [BatchEnd::FailAfter64, BatchEnd::WaitAfter64] {
            let cancel = matches!(mode, BatchEnd::WaitAfter64);
            op.0 = BatchEnd::Complete;
            assert_eq!(
                ring.push_batch(&mut (0..97).map(|n| SqEntry {
                    user_data: n,
                    request: i32::try_from(n).unwrap()
                })),
                97
            );
            assert_eq!(
                ring.drive_once(&mut conn, &mut (), &mut op).await.unwrap(),
                80
            );
            out.clear();
            assert_eq!(ring.drain_completions(&mut out).unwrap(), 80);
            for (index, result) in out.iter().enumerate() {
                assert_eq!(result.user_data, u64::try_from(index).unwrap());
            }
            // 留下原队尾的 17 项再补 53 项；错误和取消均须回收这个跨环尾批次。
            assert_eq!(
                ring.push_batch(&mut (97..150).map(|n| SqEntry {
                    user_data: n,
                    request: i32::try_from(n).unwrap()
                })),
                53
            );
            op.0 = mode;
            let mut state = ();
            let mut drive = Box::pin(ring.drive_once(&mut conn, &mut state, &mut op));
            if cancel {
                assert!(
                    drive
                        .as_mut()
                        .poll(&mut Context::from_waker(Waker::noop()))
                        .is_pending()
                );
            } else {
                assert!(matches!(
                    drive.as_mut().await,
                    Err(Error::InvalidInput("夹具批次被人为中断"))
                ));
            }
            drop(drive);
            assert_eq!(ring.sq_len(), 0);
            for n in 80..145 {
                let cq = ring.try_pop().unwrap();
                assert_eq!(
                    (cq.user_data, cq.result.unwrap()),
                    (n, i32::try_from(n + 1).unwrap())
                );
            }
            assert!(ring.try_pop().is_none());
        }
        op.0 = BatchEnd::Complete;

        // 连续三轮跨过非二次幂队列边界，每轮还需一份额外的去重位图。
        for round in 0_i32..3 {
            let base = round * 100;
            let pushed = ring.push_batch(&mut (0_i32..70).map(|i| SqEntry {
                user_data: u64::try_from(base + i).unwrap(),
                request: base + i,
            }));
            assert_eq!(pushed, 70);
            let driven = ring.drive_once(&mut conn, &mut (), &mut op).await.unwrap();
            assert_eq!(driven, 70);
            assert_eq!(ring.sq_len(), 0);

            out.clear();
            let drained = ring.drain_completions(&mut out).unwrap();
            assert_eq!(drained, 70);
            for (i, cq) in out.iter().enumerate() {
                let expected = base + i32::try_from(i).unwrap();
                assert_eq!(cq.user_data, u64::try_from(expected).unwrap());
                assert_eq!(*cq.result.as_ref().unwrap(), expected + 1);
            }
        }

        stream_one(&mut ring, &mut conn, &mut stmt, u64::MAX - 7).await;
        op.0 = BatchEnd::OmitLast;
        ring.try_push(1, 10).unwrap();
        ring.try_push(2, 20).unwrap();
        assert!(matches!(
            ring.drive_once(&mut conn, &mut (), &mut op).await,
            Err(Error::InvalidInput(_))
        ));
        assert_eq!(ring.sq_len(), 0);
        assert_eq!(ring.try_pop().unwrap().user_data, 1);
        assert!(ring.try_pop().is_none());
        conn.close().await.unwrap();
        peer.join();
    });
}

/// `BatchDispatcher` 在池容量大于 1 但其余连接已被外部租借（池中仅余 1 条就绪连接）时，
/// 唯一活跃 worker 不得被公平单批限额误限流，必须在单次 `execute_batch` 中完整拉满 6 条请求。
#[test]
fn batch_dispatcher_does_not_throttle_sole_active_worker_when_peers_leased() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    #[derive(Debug, Clone)]
    struct MaxPulledOp {
        batch_calls: Arc<AtomicUsize>,
        max_pulled_in_one_batch: Arc<AtomicUsize>,
    }

    impl BatchOperation<TcpTransport, PreparedStatement> for MaxPulledOp {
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
            self.batch_calls.fetch_add(1, Ordering::Relaxed);
            let opts = PipelineOptions::per_statement(
                deliverer.max_batch_size(),
                ExecutionScheduling::Uninterrupted,
            );
            let last_val = Cell::new(0_i32);
            let res = connection
                .pipeline_window(
                    opts,
                    |stage| match deliverer.try_pull() {
                        Some(v) => stage.push(stmt, &[Parameter::from(v)]),
                        None => Ok(PipelineSupply::Pending),
                    },
                    |_i, row| {
                        last_val.set(row.get::<i32>(0)?);
                        Ok(PipelineControl::Continue)
                    },
                    |i, ev| {
                        let out = match ev {
                            PipelineMemberEvent::Completed(_) => Ok(last_val.get()),
                            PipelineMemberEvent::DatabaseError(e) => Err(Error::Database(e)),
                            PipelineMemberEvent::Skipped => Err(Error::Broken),
                        };
                        assert!(deliverer.deliver(i, out));
                        Ok(PipelineControl::Continue)
                    },
                )
                .await;
            let pulled = deliverer.pulled_count();
            self.max_pulled_in_one_batch
                .fetch_max(pulled, Ordering::Relaxed);
            if res.is_ok() && connection.reuse_state() == ReuseState::ProtocolIdle {
                SessionHygiene::Verified
            } else {
                SessionHygiene::Quarantine
            }
        }
    }

    run_local(async {
        let peer1 = MockPeer::start(serve_scalar_connection);
        let peer2 = MockPeer::start(serve_scalar_connection);

        // 池容量为 4，仅安装 2 条连接，并由外部长期租借其中 1 条，使池中仅剩 1 条就绪连接。
        let pool: LocalPool<TcpTransport, PreparedStatement> =
            LocalPool::try_new(NonZeroUsize::new(4).unwrap(), 3, PoolReuse::VerifyOnRelease)
                .unwrap();
        for cfg in [peer1.config(), peer2.config()] {
            let mut conn = Connection::connect_tcp(cfg).await.unwrap();
            let stmt = conn.prepare("SELECT $1::int4").await.unwrap();
            pool.install(PoolEntry::new(conn, stmt)).unwrap();
        }
        let external_lease = pool.try_acquire().unwrap().unwrap();
        assert_eq!(pool.occupancy().ready, 1);

        let batch_calls = Arc::new(AtomicUsize::new(0));
        let max_pulled = Arc::new(AtomicUsize::new(0));
        let op = MaxPulledOp {
            batch_calls: Arc::clone(&batch_calls),
            max_pulled_in_one_batch: Arc::clone(&max_pulled),
        };
        let limits = DispatchLimits::pipelined(
            NonZeroUsize::new(4).unwrap(),
            NonZeroUsize::new(8).unwrap(),
            NonZeroUsize::new(16).unwrap(),
            NonZeroUsize::new(64 * 1024).unwrap(),
        )
        .unwrap();
        let disp = BatchDispatcher::try_new(pool.clone(), op, limits).unwrap();

        let mut futs = Vec::new();
        for i in 1_i32..=6 {
            futs.push(disp.try_submit(i * 10).unwrap());
        }
        for (idx, fut) in futs.into_iter().enumerate() {
            let val = fut.await.unwrap();
            assert_eq!(val, (i32::try_from(idx).unwrap() + 1) * 10);
        }

        // 其余连接已出租，唯一可用的 worker 可以在同一批中拉取全部六项。
        assert_eq!(max_pulled.load(Ordering::Relaxed), 6);
        assert_eq!(batch_calls.load(Ordering::Relaxed), 1);

        external_lease.release(SessionHygiene::Verified);
        disp.close().unwrap();
        pool.close().await.unwrap();
        peer1.join();
        peer2.join();
    });
}

/// 验证公开再导出 `AcquireFuture` / `MaintenanceId` 与容量溢出防护。
#[test]
fn service_public_exports_and_capacity_overflow_limits() {
    use compio_postgres::service::{AcquireFuture, MaintenanceId};

    fn _assert_types(
        pool: &LocalPool<TcpTransport, ()>,
        id: MaintenanceId,
    ) -> (AcquireFuture<TcpTransport, ()>, MaintenanceId) {
        (pool.acquire(), id)
    }

    assert!(matches!(
        BatchRingLimits::new(NonZeroUsize::MAX, NonZeroUsize::MAX, NonZeroUsize::MIN),
        Err(Error::Limit(_))
    ));
    assert!(matches!(
        BatchRingLimits::new(
            NonZeroUsize::new(8).unwrap(),
            NonZeroUsize::new(5).unwrap(),
            NonZeroUsize::MIN
        ),
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        BatchRingLimits::new(
            NonZeroUsize::new(4).unwrap(),
            NonZeroUsize::new(4).unwrap(),
            NonZeroUsize::new(8).unwrap()
        ),
        Err(Error::InvalidInput(_))
    ));
    let bad_dispatch = DispatchLimits {
        queue: QueueLimits {
            max_items: 4,
            max_bytes: 1024,
        },
        max_reply_slots: NonZeroUsize::new(8).unwrap(),
        max_batch_size: NonZeroUsize::MAX,
        max_workers: NonZeroUsize::MIN,
    };
    assert!(matches!(bad_dispatch.validate(), Err(Error::Limit(_))));
}

/// `BatchRing::drive_streaming` 在 `on_cq` 返回 `StopAdmission` 且已有未发布暂存项时，
/// 必须完整保留所有未发布 SQ 项（含已暂存但未发布项）且顺序零错位、`in_flight == 0`。
#[test]
fn batch_ring_drive_streaming_stop_admission_preserves_staged_requests() {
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

            // 首轮发布 4 条请求，一次回传 4 条响应，使第 5 条暂存时接收缓冲里已有完整帧而不触发发布。
            let mut batch_reply = Vec::new();
            for expected_val in [10_i32, 20, 30, 40] {
                for expected in *b"BES" {
                    assert_eq!(read_frontend_msg(sock)?.0, expected);
                }
                batch_reply.extend_from_slice(&msg_bind_complete());
                batch_reply.extend_from_slice(&msg_data_row(&[Some(&expected_val.to_be_bytes())]));
                batch_reply.extend_from_slice(&msg_command_complete("SELECT 1"));
                batch_reply.extend_from_slice(&msg_ready(b'I'));
            }
            sock.write_all(&batch_reply)?;

            // 第二轮驱动剩余 6 条请求（含之前被丢弃暂存的第 5 条 50）。
            for expected_val in [50_i32, 60, 70, 80, 90, 100] {
                for expected in *b"BES" {
                    assert_eq!(read_frontend_msg(sock)?.0, expected);
                }
                let mut r = Vec::new();
                r.extend_from_slice(&msg_bind_complete());
                r.extend_from_slice(&msg_data_row(&[Some(&expected_val.to_be_bytes())]));
                r.extend_from_slice(&msg_command_complete("SELECT 1"));
                r.extend_from_slice(&msg_ready(b'I'));
                sock.write_all(&r)?;
            }
            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let mut stmt = conn.prepare("SELECT $1::int4").await.unwrap();
        let limits = BatchRingLimits::new(
            NonZeroUsize::new(16).unwrap(),
            NonZeroUsize::new(16).unwrap(),
            NonZeroUsize::new(4).unwrap(),
        )
        .unwrap();
        let mut ring: BatchRing<i32, i32, Error> = BatchRing::try_new(limits).unwrap();
        for i in 1_i32..=10 {
            ring.try_push(u64::try_from(i).unwrap(), i * 10).unwrap();
        }

        let opts = PipelineOptions::per_statement(
            NonZeroUsize::new(4).unwrap(),
            ExecutionScheduling::Uninterrupted,
        );
        let last_val = Cell::new(0_i32);
        let mut paused_on_50 = false;
        let mut round1 = Vec::new();

        let done1 = ring
            .drive_streaming(
                &mut conn,
                &mut stmt,
                opts,
                |stmt, &req, stage| {
                    // 第 5 条（50）暂存后，第 6 条（60）首次返回 Pending，使 50 确定停留在私有暂存区。
                    if req == 60 && !paused_on_50 {
                        paused_on_50 = true;
                        return Ok(PipelineSupply::Pending);
                    }
                    stage.push(stmt, &[Parameter::from(req)])
                },
                |_stmt, _idx, row| {
                    last_val.set(row.get::<i32>(0)?);
                    Ok(PipelineControl::Continue)
                },
                |_stmt, _idx, ev| match ev {
                    PipelineMemberEvent::Completed(_) => Ok(Ok(last_val.get())),
                    PipelineMemberEvent::DatabaseError(e) => Ok(Err(Error::Database(e))),
                    PipelineMemberEvent::Skipped => Ok(Err(Error::Broken)),
                },
                |_submitter, cq| {
                    let ud = cq.user_data;
                    round1.push((ud, cq.result.unwrap()));
                    // 第 3 条完成后（此时第 5 条已暂存未发布）触发 StopAdmission。
                    if ud == 3 {
                        PipelineControl::StopAdmission
                    } else {
                        PipelineControl::Continue
                    }
                },
            )
            .await
            .unwrap();

        assert!(paused_on_50);
        assert_eq!(done1, 4);
        assert_eq!(round1, vec![(1, 10), (2, 20), (3, 30), (4, 40)]);

        assert_eq!(
            ring.sq_len(),
            6,
            "StopAdmission 丢弃的已暂存项 50 及后续 5 项必须全部完好留在 SQ 中"
        );

        let mut round2 = Vec::new();
        let done2 = ring
            .drive_streaming(
                &mut conn,
                &mut stmt,
                opts,
                |stmt, &req, stage| stage.push(stmt, &[Parameter::from(req)]),
                |_stmt, _idx, row| {
                    last_val.set(row.get::<i32>(0)?);
                    Ok(PipelineControl::Continue)
                },
                |_stmt, _idx, ev| match ev {
                    PipelineMemberEvent::Completed(_) => Ok(Ok(last_val.get())),
                    PipelineMemberEvent::DatabaseError(e) => Ok(Err(Error::Database(e))),
                    PipelineMemberEvent::Skipped => Ok(Err(Error::Broken)),
                },
                |_submitter, cq| {
                    round2.push((cq.user_data, cq.result.unwrap()));
                    PipelineControl::Continue
                },
            )
            .await
            .unwrap();

        assert_eq!(done2, 6);
        assert_eq!(
            round2,
            vec![(5, 50), (6, 60), (7, 70), (8, 80), (9, 90), (10, 100)]
        );
        assert_eq!(ring.sq_len(), 0);

        conn.close().await.unwrap();
        peer.join();
    });
}

/// 连接池维护与预热异常路径：
/// 1. `PendingMaintenance::retire_for_replacement` 被中途取消后不泄漏空槽位；
/// 2. `PendingMaintenance::return_repaired` 跨 runtime 失败后不泄漏槽位（连接安全归回隔离栈）；
/// 3. `LocalPool::prewarm` 中途取消时，若用户 Future 在 `Drop` 中回调 `pool.occupancy()` 不得触发 `RefCell` 重入 panic。
#[test]
fn pool_maintenance_and_prewarm_cancel_slot_safety() {
    // 1. retire_for_replacement 取消后自动释放槽位。
    run_local(async {
        let peer1 = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            Ok(())
        });
        let peer2 = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });

        let pool: LocalPool<TcpTransport, ()> =
            LocalPool::try_new(NonZeroUsize::new(1).unwrap(), 0, PoolReuse::VerifyOnRelease)
                .unwrap();
        let conn1 = Connection::connect_tcp(peer1.config()).await.unwrap();
        pool.install(PoolEntry::new(conn1, ())).unwrap();

        let lease = pool.try_acquire().unwrap().unwrap();
        assert_eq!(
            lease.release(SessionHygiene::Quarantine),
            compio_postgres::service::ReleaseOutcome::Quarantined
        );
        let maint = pool.try_acquire_quarantined().unwrap().unwrap();
        let maint_id = maint.id();
        assert_eq!(maint_id, maint.id());
        assert!(format!("{maint_id:?}").contains("MaintenanceId"));
        {
            let mut fut = Box::pin(maint.retire_for_replacement());
            let mut cx = Context::from_waker(Waker::noop());
            drop(fut.as_mut().poll(&mut cx));
            // 立即丢弃（无论刚完成还是挂起），Replacement::drop 都必须归还空槽。
        }
        let occ = pool.occupancy();
        assert_eq!(occ.quarantined, 0);
        assert_eq!(occ.leased, 0);
        assert_eq!(occ.ready, 0);
        assert_eq!(occ.connecting, 0);

        // 槽位未泄漏：立即安装替代连接必须成功。
        let conn2 = Connection::connect_tcp(peer2.config()).await.unwrap();
        pool.install(PoolEntry::new(conn2, ())).unwrap();
        assert_eq!(pool.occupancy().ready, 1);

        pool.close().await.unwrap();
        peer1.join();
        peer2.join();
    });

    // 2. return_repaired 跨 runtime 失败不泄漏槽位。
    let rt1 = compio::runtime::Runtime::new().unwrap();
    let (pool, maint, peer) = block_on_local(&rt1, async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });
        let pool: LocalPool<TcpTransport, ()> =
            LocalPool::try_new(NonZeroUsize::new(1).unwrap(), 0, PoolReuse::VerifyOnRelease)
                .unwrap();
        let conn = Connection::connect_tcp(peer.config()).await.unwrap();
        pool.install(PoolEntry::new(conn, ())).unwrap();
        let lease = pool.try_acquire().unwrap().unwrap();
        let _ = lease.release(SessionHygiene::Quarantine);
        let maint = pool.try_acquire_quarantined().unwrap().unwrap();
        (pool, maint, peer)
    });

    let rt2 = compio::runtime::Runtime::new().unwrap();
    block_on_local(&rt2, async {
        assert!(matches!(maint.return_repaired(), Err(Error::WrongRuntime)));
    });
    drop(rt2);

    block_on_local(&rt1, async {
        assert_eq!(
            pool.occupancy().quarantined,
            1,
            "return_repaired 跨 runtime 失败后连接必须完好退回隔离区"
        );
        pool.close().await.unwrap();
        peer.join();
    });

    // 3. prewarm 中途取消且用户 Future::drop 访问 pool.occupancy() 不得重入 panic。
    run_local(async {
        struct ReentrantPending {
            pool: LocalPool<TcpTransport, ()>,
            observed: Rc<Cell<Option<usize>>>,
        }
        impl Future for ReentrantPending {
            type Output = Result<PoolEntry<TcpTransport, ()>, PrewarmFailure<Error>>;
            fn poll(self: std::pin::Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
                Poll::Pending
            }
        }
        impl Drop for ReentrantPending {
            fn drop(&mut self) {
                self.observed.set(Some(self.pool.occupancy().connecting));
            }
        }

        let pool: LocalPool<TcpTransport, ()> =
            LocalPool::try_new(NonZeroUsize::new(2).unwrap(), 0, PoolReuse::VerifyOnRelease)
                .unwrap();
        let observed = Rc::new(Cell::new(None));
        {
            let mut fut = Box::pin(pool.prewarm(|| ReentrantPending {
                pool: pool.clone(),
                observed: Rc::clone(&observed),
            }));
            let mut cx = Context::from_waker(Waker::noop());
            assert!(fut.as_mut().poll(&mut cx).is_pending());
            assert_eq!(pool.occupancy().connecting, 2);
            drop(fut);
        }
        assert_eq!(observed.get(), Some(0));
        assert_eq!(pool.occupancy().connecting, 0);
        pool.close().await.unwrap();
    });
}

/// 测试用批处理操作：当连接随附标志位为 `true` 时零拉取直接请求隔离，否则正常执行流水线点查。
#[derive(Debug, Clone)]
struct QuarantineFlaggedOp;

impl BatchOperation<TcpTransport, (bool, PreparedStatement)> for QuarantineFlaggedOp {
    type Request = i32;
    type Response = i32;
    type Error = Error;

    fn request_bytes(&self, _request: &Self::Request) -> usize {
        4
    }

    async fn execute_batch(
        &self,
        connection: &mut Connection<TcpTransport>,
        state: &mut (bool, PreparedStatement),
        deliverer: &BatchDeliverer<Self::Request, Self::Response, Self::Error>,
    ) -> SessionHygiene {
        if state.0 {
            // 模拟空闲期间已损坏的连接：零拉取直接要求隔离。
            return SessionHygiene::Quarantine;
        }
        let stmt = &state.1;
        let opts = PipelineOptions::per_statement(
            deliverer.max_batch_size(),
            ExecutionScheduling::Uninterrupted,
        );
        let last_val = Cell::new(0_i32);
        let res = connection
            .pipeline_window(
                opts,
                |stage| match deliverer.try_pull() {
                    Some(v) => stage.push(stmt, &[Parameter::from(v)]),
                    None => Ok(PipelineSupply::Pending),
                },
                |_i, row| {
                    last_val.set(row.get::<i32>(0)?);
                    Ok(PipelineControl::Continue)
                },
                |i, ev| {
                    let out = match ev {
                        PipelineMemberEvent::Completed(_) => Ok(last_val.get()),
                        PipelineMemberEvent::DatabaseError(e) => Err(Error::Database(e)),
                        PipelineMemberEvent::Skipped => Err(Error::Broken),
                    };
                    assert!(deliverer.deliver(i, out));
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

/// `BatchDispatcher` 的故障恢复与运行期校验：
/// 1. 队首租到已损坏/需隔离的空闲连接（`pulled == 0` 且返回 `SessionHygiene::Quarantine`）时，
///    worker 必须隔离该连接并继续租借健康兄弟连接消化积压队列，不得死锁；
/// 2. `ReplyFuture` 首次轮询即跨 runtime 时，必须立刻返回 `DispatchError::WrongRuntime` 且析构释放回复槽。
#[test]
fn batch_dispatcher_quarantined_idle_recovery_and_first_poll_wrong_runtime() {
    // 1. 坏连接零拉取隔离后自动切至健康兄弟连接完成队列。
    run_local(async {
        let healthy_peer = MockPeer::start(serve_scalar_connection);
        let bad_peer = MockPeer::start(|sock| {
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

        let pool: LocalPool<TcpTransport, (bool, PreparedStatement)> =
            LocalPool::try_new(NonZeroUsize::new(2).unwrap(), 1, PoolReuse::VerifyOnRelease)
                .unwrap();
        // 先压入健康连接，后压入坏连接（LIFO 栈保证 worker 首次必然租到坏连接）。
        let mut c_good = Connection::connect_tcp(healthy_peer.config())
            .await
            .unwrap();
        let s_good = c_good.prepare("SELECT $1::int4").await.unwrap();
        pool.install(PoolEntry::new(c_good, (false, s_good)))
            .unwrap();

        let mut c_bad = Connection::connect_tcp(bad_peer.config()).await.unwrap();
        let s_bad = c_bad.prepare("SELECT $1::int4").await.unwrap();
        pool.install(PoolEntry::new(c_bad, (true, s_bad))).unwrap();

        let limits = DispatchLimits::pipelined(
            NonZeroUsize::new(1).unwrap(),
            NonZeroUsize::new(4).unwrap(),
            NonZeroUsize::new(8).unwrap(),
            NonZeroUsize::new(4096).unwrap(),
        )
        .unwrap();
        let disp = BatchDispatcher::try_new(pool.clone(), QuarantineFlaggedOp, limits).unwrap();

        let mut futs = Vec::new();
        for v in [11_i32, 22, 33, 44] {
            futs.push(disp.try_submit(v).unwrap());
        }
        let mut got = Vec::new();
        for f in futs {
            got.push(f.await.unwrap());
        }
        assert_eq!(got, vec![11, 22, 33, 44]);
        assert_eq!(pool.occupancy().quarantined, 1);

        disp.close().unwrap();
        pool.close().await.unwrap();
        healthy_peer.join();
        bad_peer.join();
    });

    // 2. ReplyFuture 首次轮询跨 runtime 立即返回 WrongRuntime，且析构归还回复槽。
    let rt1 = compio::runtime::Runtime::new().unwrap();
    let (disp, fut, pool) = block_on_local(&rt1, async {
        let pool: LocalPool<TcpTransport, (bool, PreparedStatement)> =
            LocalPool::try_new(NonZeroUsize::new(1).unwrap(), 1, PoolReuse::VerifyOnRelease)
                .unwrap();
        let limits = DispatchLimits::pipelined(
            NonZeroUsize::new(1).unwrap(),
            NonZeroUsize::new(4).unwrap(),
            NonZeroUsize::new(8).unwrap(),
            NonZeroUsize::new(4096).unwrap(),
        )
        .unwrap();
        let disp = BatchDispatcher::try_new(pool.clone(), QuarantineFlaggedOp, limits).unwrap();
        let fut = disp.try_submit(99).unwrap();
        assert_eq!(disp.occupancy().used_reply_slots, 1);
        (disp, fut, pool)
    });

    let rt2 = compio::runtime::Runtime::new().unwrap();
    block_on_local(&rt2, async {
        let res = fut.await;
        assert!(matches!(res, Err(DispatchError::WrongRuntime)));
    });
    drop(rt2);

    block_on_local(&rt1, async {
        assert_eq!(
            disp.occupancy().used_reply_slots,
            0,
            "跨 runtime 失败后析构 ReplyFuture 必须释放回复槽"
        );
        disp.close().unwrap();
        pool.close().await.unwrap();
    });
}

/// 连接池与派发器的归属、故障恢复及槽位回收契约。
/// 1. `ReplyFuture` 在 `Ready` 状态跨 runtime 轮询必须拒绝为 `WrongRuntime` 且在 `Drop` 前立刻释放回复槽；
/// 2. `AcquireFuture` 在排队态跨 runtime 轮询（含 `Waker::noop()`）必须拒绝为 `WrongRuntime` 且在 `Drop` 前立刻退队；
/// 3. 连续两条连接失效后，`BatchDispatcher` 可用第三条健康连接继续处理队列；
/// 4. `BatchDispatcher::try_new` 拒绝 `capacity() == 0` 的自定义池；
/// 5. `LocalPool::prewarm` 中 `factory()` 发生 panic 时零槽位泄漏；
/// 6. 池关闭后调用 `Replacement::install` 必须返回 `Err(Error::Broken)`。
#[test]
fn service_wrong_runtime_quarantine_and_prewarm() {
    use std::{
        future::Future,
        panic::{AssertUnwindSafe, catch_unwind},
        pin::pin,
    };

    use compio_postgres::service::{Lease, LocalPoolBackend};

    // 1. ReplyFuture 在 Ready 状态跨 runtime 轮询，必须立刻返回 WrongRuntime 并在 Drop 前释放槽位。
    {
        let rt1 = compio::runtime::Runtime::new().unwrap();
        let (disp, fut, pool, peer) = block_on_local(&rt1, async {
            let peer = MockPeer::start(serve_scalar_connection);
            let pool: LocalPool<TcpTransport, (bool, PreparedStatement)> =
                LocalPool::try_new(NonZeroUsize::new(1).unwrap(), 1, PoolReuse::VerifyOnRelease)
                    .unwrap();
            let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
            let stmt = conn.prepare("SELECT $1::int4").await.unwrap();
            pool.install(PoolEntry::new(conn, (false, stmt))).unwrap();

            let limits = DispatchLimits::pipelined(
                NonZeroUsize::new(1).unwrap(),
                NonZeroUsize::new(4).unwrap(),
                NonZeroUsize::new(8).unwrap(),
                NonZeroUsize::new(4096).unwrap(),
            )
            .unwrap();
            let disp = BatchDispatcher::try_new(pool.clone(), QuarantineFlaggedOp, limits).unwrap();
            let fut = disp.try_submit(77).unwrap();
            // 推进 rt1 使 worker 执行完毕并将结果投递至槽位 Ready 状态（不轮询 fut）。
            let probe = disp.try_submit(88).unwrap().await.unwrap();
            assert_eq!(probe, 88);
            assert_eq!(disp.occupancy().used_reply_slots, 1);
            (disp, fut, pool, peer)
        });

        let mut pinned_fut = Box::pin(fut);
        let rt2 = compio::runtime::Runtime::new().unwrap();
        block_on_local(&rt2, async {
            let res = std::future::poll_fn(|cx| pinned_fut.as_mut().poll(cx)).await;
            assert!(matches!(res, Err(DispatchError::WrongRuntime)));
        });
        drop(rt2);

        // 此时 pinned_fut 仍存活，但回复槽必须在 poll 返回 WrongRuntime 时即已释放！
        block_on_local(&rt1, async {
            assert_eq!(
                disp.occupancy().used_reply_slots,
                0,
                "ReplyFuture 跨 runtime 返回错误时必须在 Drop 前立即释放回复槽"
            );
            drop(pinned_fut);
            disp.close().unwrap();
            pool.close().await.unwrap();
            peer.join();
        });
    }

    // 2. AcquireFuture 排队态跨 runtime（含 Waker::noop()）返回 WrongRuntime 并在 Drop 前立刻退队。
    {
        let rt1 = compio::runtime::Runtime::new().unwrap();
        let (pool, held_lease, fut, peer) = block_on_local(&rt1, async {
            let peer = MockPeer::start(serve_scalar_connection);
            let pool: LocalPool<TcpTransport, ()> =
                LocalPool::try_new(NonZeroUsize::new(1).unwrap(), 1, PoolReuse::VerifyOnRelease)
                    .unwrap();
            let conn = Connection::connect_tcp(peer.config()).await.unwrap();
            pool.install(PoolEntry::new(conn, ())).unwrap();
            let lease = pool.try_acquire().unwrap().unwrap();
            let fut = pool.acquire();
            (pool, lease, fut, peer)
        });

        let mut pinned_acq = Box::pin(fut);
        // 在 rt1 上先完成 Poll #1，挂入等待队列（使用 Waker::noop() 覆盖伪唤醒防绕过分支）。
        block_on_local(&rt1, async {
            let mut cx = Context::from_waker(Waker::noop());
            assert!(pinned_acq.as_mut().poll(&mut cx).is_pending());
            assert_eq!(pool.occupancy().waiters, 1);
        });

        // 在 rt2 上分别用 Waker::noop() 再次轮询，必须立刻报 WrongRuntime 且不等 Drop 就清空 waiters。
        let rt2 = compio::runtime::Runtime::new().unwrap();
        block_on_local(&rt2, async {
            let mut cx = Context::from_waker(Waker::noop());
            assert!(matches!(
                pinned_acq.as_mut().poll(&mut cx),
                Poll::Ready(Err(Error::WrongRuntime))
            ));
        });
        drop(rt2);

        block_on_local(&rt1, async {
            assert_eq!(
                pool.occupancy().waiters,
                0,
                "AcquireFuture 跨 runtime 失败后必须在 Drop 前立即退队"
            );
            drop(pinned_acq);
            held_lease.release(SessionHygiene::Verified);
            pool.close().await.unwrap();
            peer.join();
        });
    }

    // 3. 连续 2 条坏连接压在 1 条健康连接上方，单 worker 隔离全部 2 条后在健康连接上完成队列。
    run_local(async {
        let healthy_peer = MockPeer::start(serve_scalar_connection);
        let bad_peers: Vec<MockPeer> = (0..2)
            .map(|_| {
                MockPeer::start(|sock| {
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
                })
            })
            .collect();

        let pool: LocalPool<TcpTransport, (bool, PreparedStatement)> =
            LocalPool::try_new(NonZeroUsize::new(3).unwrap(), 1, PoolReuse::VerifyOnRelease)
                .unwrap();
        let mut c_good = Connection::connect_tcp(healthy_peer.config())
            .await
            .unwrap();
        let s_good = c_good.prepare("SELECT $1::int4").await.unwrap();
        pool.install(PoolEntry::new(c_good, (false, s_good)))
            .unwrap();

        for bp in &bad_peers {
            let mut c_bad = Connection::connect_tcp(bp.config()).await.unwrap();
            let s_bad = c_bad.prepare("SELECT $1::int4").await.unwrap();
            pool.install(PoolEntry::new(c_bad, (true, s_bad))).unwrap();
        }

        let limits = DispatchLimits::pipelined(
            NonZeroUsize::new(1).unwrap(),
            NonZeroUsize::new(4).unwrap(),
            NonZeroUsize::new(8).unwrap(),
            NonZeroUsize::new(4096).unwrap(),
        )
        .unwrap();
        let disp = BatchDispatcher::try_new(pool.clone(), QuarantineFlaggedOp, limits).unwrap();
        let f1 = disp.try_submit(101).unwrap();
        let f2 = disp.try_submit(202).unwrap();
        assert_eq!(f1.await.unwrap(), 101);
        assert_eq!(f2.await.unwrap(), 202);
        assert_eq!(pool.occupancy().quarantined, 2);

        disp.close().unwrap();
        pool.close().await.unwrap();
        healthy_peer.join();
        for bp in bad_peers {
            bp.join();
        }
    });

    // 4. BatchDispatcher::try_new 必须拒绝零容量自定义池。
    #[derive(Debug, Clone)]
    struct ZeroCapPool;

    impl LocalPoolBackend<TcpTransport, (bool, PreparedStatement)> for ZeroCapPool {
        type Lease = Lease<TcpTransport, (bool, PreparedStatement)>;

        fn capacity(&self) -> usize {
            0
        }

        fn try_acquire(
            &self,
        ) -> Result<Option<Lease<TcpTransport, (bool, PreparedStatement)>>, Error> {
            Ok(None)
        }

        async fn acquire(&self) -> Result<Self::Lease, Error> {
            panic!("零容量池不会进入 acquire")
        }

        fn ready_connections(&self) -> usize {
            0
        }

        fn check_owner(&self) -> Result<(), Error> {
            Ok(())
        }
    }

    run_local(async {
        let limits = DispatchLimits::pipelined(
            NonZeroUsize::new(1).unwrap(),
            NonZeroUsize::new(4).unwrap(),
            NonZeroUsize::new(8).unwrap(),
            NonZeroUsize::new(4096).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            BatchDispatcher::try_new(ZeroCapPool, QuarantineFlaggedOp, limits),
            Err(Error::InvalidInput(_))
        ));
    });

    // 5. LocalPool::prewarm 中 factory() 触发 panic 时必须回滚全部已预留槽位（零泄漏）。
    #[cfg(panic = "unwind")]
    run_local(async {
        let pool: LocalPool<TcpTransport, ()> =
            LocalPool::try_new(NonZeroUsize::new(3).unwrap(), 0, PoolReuse::VerifyOnRelease)
                .unwrap();
        let calls = Cell::new(0_usize);
        let panicked = catch_unwind(AssertUnwindSafe(|| {
            let mut fut = pin!(pool.prewarm(|| {
                let n = calls.get();
                calls.set(n + 1);
                if n == 1 {
                    panic!("模拟预热工厂 panic");
                }
                async {
                    Err::<PoolEntry<TcpTransport, ()>, PrewarmFailure<Error>>(
                        PrewarmFailure::WrongRuntime,
                    )
                }
            }));
            let mut cx = Context::from_waker(Waker::noop());
            drop(fut.as_mut().poll(&mut cx));
        }));
        assert!(panicked.is_err());
        let occ = pool.occupancy();
        assert_eq!(
            occ.connecting, 0,
            "factory panic 后不得残留 connecting 槽位"
        );
        assert_eq!(
            occ.ready + occ.leased + occ.quarantined,
            0,
            "factory panic 后全部 3 个槽位均应保持空闲"
        );
        pool.close().await.unwrap();
    });

    // 6. 池关闭后调用 Replacement::install 必须返回 Err(Error::Broken)。
    run_local(async {
        let peer = MockPeer::start_multi(2, |_idx, sock| {
            complete_pg19_startup(sock)?;
            // c1 通过 close_local() 退役，c2 在 install 返回 Broken 后释放，对端收到 EOF 均属正常。
            drop(read_frontend_msg(sock));
            Ok(())
        });
        let pool: LocalPool<TcpTransport, ()> =
            LocalPool::try_new(NonZeroUsize::new(1).unwrap(), 0, PoolReuse::VerifyOnRelease)
                .unwrap();
        let c1 = Connection::connect_tcp(peer.config()).await.unwrap();
        pool.install(PoolEntry::new(c1, ())).unwrap();

        let lease = pool.try_acquire().unwrap().unwrap();
        let _ = lease.release(SessionHygiene::Quarantine);
        let maint = pool.try_acquire_quarantined().unwrap().unwrap();
        let replacement = maint.retire_for_replacement().await.unwrap();

        pool.close().await.unwrap();

        let c2 = Connection::connect_tcp(peer.config()).await.unwrap();
        assert_eq!(pool.occupancy().connecting, 1);
        let err = replacement.install(PoolEntry::new(c2, ())).unwrap_err();
        assert!(matches!(err, Error::Broken));
        assert_eq!(pool.occupancy().connecting, 0);
        peer.join();
    });
}

#[test]
fn prewarm_preserves_first_error_across_runtime_change() {
    struct ObserveDrop {
        pool: LocalPool<TcpTransport>,
        dropped: Rc<Cell<bool>>,
    }
    impl Drop for ObserveDrop {
        fn drop(&mut self) {
            drop(self.pool.try_acquire());
            self.dropped.set(true);
        }
    }

    let owner = compio::runtime::Runtime::new().unwrap();
    let other = compio::runtime::Runtime::new().unwrap();
    let pool = owner
        .enter(|| LocalPool::try_new(NonZeroUsize::new(2).unwrap(), 0, PoolReuse::IdleOnly))
        .unwrap();
    let dropped = Rc::new(Cell::new(false));
    let mut first = Some(ObserveDrop {
        pool: pool.clone(),
        dropped: dropped.clone(),
    });
    let mut prewarm = Box::pin(pool.prewarm(|| {
        let error = first.take();
        async move {
            if let Some(error) = error {
                Err(PrewarmFailure::NotConnected(error))
            } else {
                std::future::pending().await
            }
        }
    }));
    assert!(
        owner
            .enter(|| prewarm
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())))
            .is_pending()
    );
    assert_eq!(pool.occupancy().connecting, 1);
    let error = other.enter(|| {
        match prewarm
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            Poll::Ready(Err(err)) => err,
            _ => panic!("改变 runtime 后预热应结束"),
        }
    });
    assert!(matches!(error.first_error, PrewarmFailure::NotConnected(_)));
    assert!(!dropped.get());
    assert_eq!(pool.occupancy().connecting, 0);
    drop(error);
    assert!(dropped.get());
}

#[cfg(panic = "unwind")]
#[test]
fn prewarm_finalizes_reservation_before_completed_future_drops() {
    struct Failed;
    impl Future for Failed {
        type Output = Result<PoolEntry<TcpTransport>, PrewarmFailure<()>>;
        fn poll(self: std::pin::Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Self::Output> {
            Poll::Ready(Err(PrewarmFailure::NotConnected(())))
        }
    }
    impl Drop for Failed {
        fn drop(&mut self) {
            std::panic::resume_unwind(Box::new(()));
        }
    }

    run_local(async {
        let pool = LocalPool::try_new(NonZeroUsize::MIN, 0, PoolReuse::IdleOnly).unwrap();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut prewarm = std::pin::pin!(pool.prewarm(|| Failed));
            let _ = prewarm
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()));
        }));
        assert!(result.is_err());
        assert_eq!(pool.occupancy().connecting, 0);
        let retry = pool
            .prewarm(|| async { Err(PrewarmFailure::NotConnected(())) })
            .await;
        assert!(matches!(
            retry,
            Err(compio_postgres::service::PrewarmError {
                first_error: PrewarmFailure::NotConnected(()),
                ..
            })
        ));
    });
}

#[test]
fn pool_close_wakes_overlapping_prewarm_calls() {
    run_local(async {
        let pool: LocalPool<TcpTransport> =
            LocalPool::try_new(NonZeroUsize::new(2).unwrap(), 0, PoolReuse::IdleOnly).unwrap();
        let first_pool = pool.clone();
        let first = compio::runtime::spawn(async move {
            let mut calls = 0;
            first_pool
                .prewarm(|| {
                    calls += 1;
                    let fail = calls == 1;
                    async move {
                        if fail {
                            Err(PrewarmFailure::NotConnected(()))
                        } else {
                            std::future::pending().await
                        }
                    }
                })
                .await
        });
        compio::runtime::Runtime::with_current(|rt| rt.run());
        assert_eq!(pool.occupancy().connecting, 1);
        let second_pool = pool.clone();
        let second = compio::runtime::spawn(async move {
            second_pool
                .prewarm(std::future::pending::<Result<_, PrewarmFailure<()>>>)
                .await
        });
        compio::runtime::Runtime::with_current(|rt| rt.run());
        assert_eq!(pool.occupancy().connecting, 2);

        pool.close().await.unwrap();
        compio::runtime::Runtime::with_current(|rt| rt.run());
        assert_eq!(pool.occupancy().connecting, 0);
        let error = first.await.unwrap().unwrap_err();
        assert_eq!(error.installed, 0);
        assert!(matches!(
            error.first_error,
            PrewarmFailure::NotConnected(())
        ));
        let second_err = second.await.unwrap().unwrap_err();
        assert_eq!(second_err.installed, 0);
        assert!(matches!(second_err.first_error, PrewarmFailure::Closed));
    });
}

#[test]
fn dispatcher_shutdown_releases_waiting_workers_and_requests() {
    let limits = DispatchLimits::pipelined(
        NonZeroUsize::MIN,
        NonZeroUsize::MIN,
        NonZeroUsize::MIN,
        NonZeroUsize::new(16).unwrap(),
    )
    .unwrap();
    run_local(async {
        let pool = LocalPool::try_new(NonZeroUsize::MIN, 1, PoolReuse::IdleOnly).unwrap();
        let op = ScalarBatchOp::default();
        let retained = Rc::downgrade(&op.batches_run);
        let dispatcher = BatchDispatcher::try_new(pool.clone(), op, limits).unwrap();
        let request = dispatcher.try_submit(1).unwrap();
        compio::runtime::Runtime::with_current(|rt| {
            rt.run();
        });
        assert_eq!(pool.occupancy().waiters, 1);
        let another = dispatcher.clone();
        drop(dispatcher);
        assert_eq!(pool.occupancy().waiters, 1);
        drop(another);
        assert!(matches!(request.await, Err(DispatchError::Closed)));
        compio::runtime::Runtime::with_current(|rt| {
            rt.run();
        });
        assert_eq!(pool.occupancy().waiters, 0);
        assert!(retained.upgrade().is_none());

        let dispatcher =
            BatchDispatcher::try_new(pool.clone(), ScalarBatchOp::default(), limits).unwrap();
        let request = dispatcher.try_submit(2).unwrap();
        pool.close().await.unwrap();
        compio::runtime::Runtime::with_current(|rt| {
            rt.run();
        });
        assert_eq!(dispatcher.occupancy().queued_items, 0);
        assert!(matches!(
            request.await,
            Err(DispatchError::WorkerUnavailable)
        ));
    });
}

#[test]
fn cancelling_last_queued_requests_returns_all_pool_waiters() {
    run_local(async {
        let workers = NonZeroUsize::new(4).unwrap();
        let limits = DispatchLimits::pipelined(
            workers,
            NonZeroUsize::MIN,
            workers,
            NonZeroUsize::new(64).unwrap(),
        )
        .unwrap();
        let pool = LocalPool::try_new(workers, 4, PoolReuse::IdleOnly).unwrap();
        let dispatcher =
            BatchDispatcher::try_new(pool.clone(), ScalarBatchOp::default(), limits).unwrap();
        let requests = (0..4)
            .map(|v| dispatcher.try_submit(v).unwrap())
            .collect::<Vec<_>>();
        compio::runtime::Runtime::with_current(|rt| {
            rt.run();
        });
        assert_eq!(pool.occupancy().waiters, 4);
        drop(requests);
        compio::runtime::Runtime::with_current(|rt| {
            rt.run();
        });
        assert_eq!(pool.occupancy().waiters, 0);
        assert_eq!(dispatcher.occupancy().used_reply_slots, 0);

        let next = dispatcher.try_submit(42).unwrap();
        compio::runtime::Runtime::with_current(|rt| {
            rt.run();
        });
        assert_eq!(pool.occupancy().waiters, 1);
        drop(next);
        compio::runtime::Runtime::with_current(|rt| {
            rt.run();
        });
        assert_eq!(pool.occupancy().waiters, 0);
        pool.close().await.unwrap();
        // 醒来的一个 worker 发现池关闭后，应由剩余 worker 接手或完成队列中的拒绝通知。
        assert!(matches!(
            dispatcher.try_submit(99).unwrap().await,
            Err(DispatchError::WorkerUnavailable)
        ));
        assert_eq!(dispatcher.occupancy().spawned_workers, 0);
    });
}

#[test]
fn returned_lease_releases_connection_after_pool_close() {
    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            Ok(())
        });
        let pool = LocalPool::try_new(NonZeroUsize::MIN, 0, PoolReuse::IdleOnly).unwrap();
        let state = Rc::new(());
        let retained = Rc::downgrade(&state);
        pool.install(PoolEntry::new(
            Connection::connect_tcp(peer.config()).await.unwrap(),
            state,
        ))
        .unwrap();
        let lease = pool.acquire().await.unwrap();
        pool.close().await.unwrap();
        assert_eq!(
            lease.release(SessionHygiene::Verified),
            compio_postgres::service::ReleaseOutcome::Retired
        );
        assert_eq!(pool.occupancy().quarantined, 0);
        assert!(retained.upgrade().is_none());
        peer.join();
    });
}

#[test]
fn custom_pool_may_observe_dispatcher_during_sizing_and_dispatch() {
    use compio_postgres::service::{Lease, LocalPoolBackend, PoolLease};
    use std::cell::RefCell;

    type Observe = Rc<RefCell<Option<Box<dyn Fn()>>>>;
    #[derive(Clone)]
    struct ObservedPool {
        pool: LocalPool<TcpTransport, PreparedStatement>,
        observe: Observe,
        before_wait: Observe,
    }
    impl std::fmt::Debug for ObservedPool {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("ObservedPool")
        }
    }
    struct ObservedLease(Lease<TcpTransport, PreparedStatement>);
    impl PoolLease<TcpTransport, PreparedStatement> for ObservedLease {
        fn connection_and_state(
            &mut self,
        ) -> (&mut Connection<TcpTransport>, &mut PreparedStatement) {
            self.0.connection_and_state()
        }
        fn release(self, hygiene: SessionHygiene) {
            self.0.release(hygiene);
        }
    }
    impl LocalPoolBackend<TcpTransport, PreparedStatement> for ObservedPool {
        type Lease = ObservedLease;

        fn capacity(&self) -> usize {
            self.pool.capacity()
        }
        fn try_acquire(&self) -> Result<Option<Self::Lease>, Error> {
            Ok(self.pool.try_acquire()?.map(ObservedLease))
        }
        async fn acquire(&self) -> Result<Self::Lease, Error> {
            if let Some(probe) = self.before_wait.borrow().as_ref() {
                probe();
            }
            self.pool.acquire().await.map(ObservedLease)
        }
        fn ready_connections(&self) -> usize {
            if let Some(probe) = self.observe.borrow().as_ref() {
                probe();
            }
            self.pool.ready_connections()
        }
        fn check_owner(&self) -> Result<(), Error> {
            self.pool.check_owner()
        }
    }
    run_local(async {
        let peer = MockPeer::start(serve_scalar_connection);
        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let stmt = conn.prepare("SELECT $1::int4").await.unwrap();
        let size = NonZeroUsize::new(2).unwrap();
        let pool = LocalPool::try_new(size, 2, PoolReuse::IdleOnly).unwrap();
        pool.install(PoolEntry::new(conn, stmt)).unwrap();
        let observe: Observe = Rc::new(RefCell::new(None));
        let op = ScalarBatchOp::default();
        let sized = op.sized.clone();
        // 深度配置远大于可用回复槽时，worker 与下游流水线均只按有效在途深度分配。
        let limits = DispatchLimits {
            max_batch_size: NonZeroUsize::new(1 << (usize::BITS - 3)).unwrap(),
            max_reply_slots: size,
            ..DispatchLimits::pipelined(size, size, size, NonZeroUsize::new(64).unwrap()).unwrap()
        };
        let disp = BatchDispatcher::try_new(
            ObservedPool {
                pool: pool.clone(),
                observe: observe.clone(),
                before_wait: Rc::default(),
            },
            op,
            limits,
        )
        .unwrap();
        let other = compio::runtime::Runtime::new().unwrap();
        other.enter(|| {
            let rejected = disp.try_submit(13).unwrap_err();
            assert_eq!(
                (rejected.reason, rejected.item),
                (RejectReason::WrongRuntime, 13)
            );
        });
        assert_eq!(sized.get(), 0);
        let d = disp.clone();
        let calls = Rc::new(Cell::new(0u32));
        let count = calls.clone();
        *observe.borrow_mut() = Some(Box::new(move || {
            let _ = d.occupancy();
            count.set(count.get() + 1);
        }));
        assert_eq!(disp.try_submit(11).unwrap().await.unwrap(), 11);
        assert!(calls.get() >= 2);
        let closing = disp.clone();
        *observe.borrow_mut() = Some(Box::new(move || closing.close().unwrap()));
        assert!(matches!(
            disp.try_submit(13).unwrap().await,
            Err(DispatchError::Closed)
        ));
        observe.borrow_mut().take();
        disp.close().unwrap();
        pool.close().await.unwrap();
        peer.join();
    });

    // 外部池开始等待时可同步关闭派发器或撤回最后的请求，两种情况都应及时撤回租借。
    for close in [true, false] {
        run_local(async {
            let one = NonZeroUsize::MIN;
            let pool = LocalPool::try_new(one, 1, PoolReuse::IdleOnly).unwrap();
            let before_wait: Observe = Rc::default();
            let dispatcher = BatchDispatcher::try_new(
                ObservedPool {
                    pool: pool.clone(),
                    observe: Rc::default(),
                    before_wait: before_wait.clone(),
                },
                ScalarBatchOp::default(),
                DispatchLimits::pipelined(one, one, one, NonZeroUsize::new(4).unwrap()).unwrap(),
            )
            .unwrap();
            let response = Rc::new(Cell::new(Some(dispatcher.try_submit(1).unwrap())));
            let pending = response.clone();
            let observed = dispatcher.clone();
            *before_wait.borrow_mut() = Some(Box::new(move || {
                if close {
                    observed.close().unwrap();
                } else {
                    drop(pending.take());
                }
            }));
            compio::runtime::Runtime::with_current(|rt| rt.run());
            let waiters = pool.occupancy().waiters;
            before_wait.borrow_mut().take();
            dispatcher.close().unwrap();
            pool.close().await.unwrap();
            assert_eq!(waiters, 0);
            if let Some(response) = response.take() {
                assert!(matches!(response.await, Err(DispatchError::Closed)));
            }
        });
    }
}

#[test]
fn replacing_acquire_and_submit_wakers_drops_them_outside_the_borrow() {
    use std::{cell::RefCell, sync::Arc, task::Wake};
    thread_local! {static ON_DROP: RefCell<Option<Box<dyn FnOnce()>>> = const {RefCell::new(None)};}
    struct Observer(Arc<std::sync::atomic::AtomicUsize>);
    impl Wake for Observer {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
    impl Drop for Observer {
        fn drop(&mut self) {
            let callback = ON_DROP.with_borrow_mut(Option::take);
            if let Some(callback) = callback {
                callback();
            }
        }
    }
    fn register_then_replace<F: Future>(
        mut f: std::pin::Pin<&mut F>,
        callback: impl FnOnce() + 'static,
    ) {
        let wakes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        ON_DROP.with_borrow_mut(|slot| *slot = Some(Box::new(callback)));
        {
            let old = Waker::from(Arc::new(Observer(wakes.clone())));
            assert!(f.as_mut().poll(&mut Context::from_waker(&old)).is_pending());
        }
        assert!(
            f.as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        assert!(ON_DROP.with_borrow(|slot| slot.is_none()));
        assert_eq!(wakes.load(std::sync::atomic::Ordering::Relaxed), 0);
    }
    run_local(async {
        let pool = LocalPool::<TcpTransport, PreparedStatement>::try_new(
            NonZeroUsize::MIN,
            1,
            PoolReuse::IdleOnly,
        )
        .unwrap();
        let observed = pool.clone();
        let mut acquire = Box::pin(pool.acquire());
        register_then_replace(acquire.as_mut(), move || {
            assert_eq!(observed.occupancy().waiters, 1);
        });
        drop(acquire);
        let limits = DispatchLimits::pipelined(
            NonZeroUsize::MIN,
            NonZeroUsize::MIN,
            NonZeroUsize::MIN,
            NonZeroUsize::new(32).unwrap(),
        )
        .unwrap();
        let dispatcher =
            BatchDispatcher::try_new(pool.clone(), ScalarBatchOp::default(), limits).unwrap();
        let observed = dispatcher.clone();
        let mut submit = Box::pin(dispatcher.try_submit(5).unwrap());
        register_then_replace(submit.as_mut(), move || {
            assert_eq!(observed.occupancy().queued_items, 1);
        });
        drop(submit);
        dispatcher.close().unwrap();
        pool.close().await.unwrap();
    });
}

/// 低填充多路复用（`K < C * D`）下 `BatchDispatcher` + 协作流水线在多活跃连接间保持公平均衡、
/// 持续保窗不按波次抖动退租，并在业务流量停止后洁净归还全部连接租约。
#[test]
fn batch_dispatcher_underfilled_multiplexing_balances_and_retains_window() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    #[derive(Debug, Clone)]
    struct CooperativeBatchOp {
        batches_run: Rc<Cell<usize>>,
        sync_mode: compio_postgres::SyncMode,
        quantum: NonZeroUsize,
    }

    impl BatchOperation<TcpTransport, PreparedStatement> for CooperativeBatchOp {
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
            self.batches_run.set(self.batches_run.get() + 1);
            let scheduling = ExecutionScheduling::cooperative(self.quantum);
            let opts = match self.sync_mode {
                compio_postgres::SyncMode::PerStatement => {
                    PipelineOptions::per_statement(deliverer.max_batch_size(), scheduling)
                }
                compio_postgres::SyncMode::Group => {
                    PipelineOptions::group(deliverer.max_batch_size(), scheduling)
                }
                compio_postgres::SyncMode::GroupStream => {
                    PipelineOptions::group_stream(deliverer.max_batch_size(), scheduling)
                }
            };
            let last_val = Cell::new(None::<i32>);
            let res = connection
                .pipeline_window(
                    opts,
                    |stage| match deliverer.try_pull() {
                        Some(v) => stage.push(stmt, &[Parameter::from(v)]),
                        None => Ok(PipelineSupply::Pending),
                    },
                    |_idx, row| {
                        last_val.set(Some(row.get::<i32>(0)?));
                        Ok(PipelineControl::Continue)
                    },
                    |idx, event| {
                        match event {
                            PipelineMemberEvent::Completed(_) => {
                                let v = last_val.take().unwrap_or(-1);
                                assert!(deliverer.deliver(idx, Ok(v)));
                            }
                            PipelineMemberEvent::DatabaseError(e) => {
                                assert!(deliverer.deliver(idx, Err(Error::Database(e))));
                            }
                            PipelineMemberEvent::Skipped => {
                                assert!(deliverer.deliver(idx, Err(Error::Broken)));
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

    // 1. PerStatement 低填充多路复用：4 连接 × D=16（总容量 64），仅 16 个闭环协程各串行发起 20 次请求。
    run_local(async {
        const CONNS: usize = 4;
        const DEPTH: usize = 16;
        const TASKS: usize = 16;
        const WAVES: usize = 20;

        let per_conn = Arc::new(std::array::from_fn::<_, CONNS, _>(|_| AtomicUsize::new(0)));
        let counters = Arc::clone(&per_conn);
        let wave1_barrier = Arc::new(TimedBarrier::new(CONNS));
        let peer_barrier = Arc::clone(&wave1_barrier);
        let peer = MockPeer::start_multi(CONNS, move |idx, sock| {
            complete_pg19_startup(sock)?;
            for expected in *b"PDS" {
                if read_frontend_msg(sock)?.0 != expected {
                    return Ok(());
                }
            }
            let mut prep = Vec::new();
            prep.extend_from_slice(&msg_parse_complete());
            prep.extend_from_slice(&msg_param_desc(&[Oid::INT4]));
            prep.extend_from_slice(&msg_row_desc(&[("v", Oid::INT4, Format::Binary)]));
            prep.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&prep)?;

            let mut last_param = 0_i32;
            let mut synced_wave1 = false;
            loop {
                let Ok((tag, payload)) = read_frontend_msg(sock) else {
                    return Ok(());
                };
                match tag {
                    b'B' => {
                        if payload.len() >= 12 {
                            let start = payload.len() - 8;
                            if let Ok(bytes) = payload[start..start + 4].try_into() {
                                last_param = i32::from_be_bytes(bytes);
                            }
                        }
                    }
                    b'E' => {}
                    b'S' => {
                        counters[idx].fetch_add(1, Ordering::Relaxed);
                        if !synced_wave1 {
                            synced_wave1 = true;
                            peer_barrier.wait()?;
                        }
                        let mut reply = Vec::new();
                        reply.extend_from_slice(&msg_bind_complete());
                        reply.extend_from_slice(&msg_data_row(&[Some(&last_param.to_be_bytes())]));
                        reply.extend_from_slice(&msg_command_complete("SELECT 1"));
                        reply.extend_from_slice(&msg_ready(b'I'));
                        sock.write_all(&reply)?;
                    }
                    b'X' => return Ok(()),
                    _ => return Ok(()),
                }
            }
        });

        let cfg = peer.config();
        let pool: LocalPool<TcpTransport, PreparedStatement> = LocalPool::try_new(
            NonZeroUsize::new(CONNS).unwrap(),
            CONNS,
            PoolReuse::VerifyOnRelease,
        )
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

        let op = CooperativeBatchOp {
            batches_run: Rc::new(Cell::new(0)),
            sync_mode: compio_postgres::SyncMode::PerStatement,
            quantum: NonZeroUsize::new(32).unwrap(),
        };
        let limits = DispatchLimits::pipelined(
            NonZeroUsize::new(CONNS).unwrap(),
            NonZeroUsize::new(DEPTH).unwrap(),
            NonZeroUsize::new(TASKS * 2).unwrap(),
            NonZeroUsize::new(TASKS * 16).unwrap(),
        )
        .unwrap();
        let dispatcher = BatchDispatcher::try_new(pool.clone(), op.clone(), limits).unwrap();

        let mut handles = Vec::with_capacity(TASKS);
        for task_id in 0..TASKS {
            let disp = dispatcher.clone();
            handles.push(compio::runtime::spawn(async move {
                for wave in 0..WAVES {
                    let expected = i32::try_from(task_id * 100 + wave).unwrap();
                    let got = disp.try_submit(expected).unwrap().await.unwrap();
                    assert_eq!(got, expected);
                }
            }));
        }
        for handle in handles {
            handle.await.unwrap();
        }

        // 等待全部 worker 完成一次协作让出并洁净归还连接到本地池。
        let idle_deadline = std::time::Instant::now() + support::IO_DEADLINE;
        while (pool.occupancy().ready != CONNS || pool.occupancy().leased != 0)
            && std::time::Instant::now() < idle_deadline
        {
            compio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        let counts: Vec<usize> = per_conn.iter().map(|c| c.load(Ordering::Relaxed)).collect();
        assert_eq!(counts.iter().sum::<usize>(), TASKS * WAVES);
        for (idx, &count) in counts.iter().enumerate() {
            assert!(
                count > 0,
                "连接 {idx} 未分担任何请求（{counts:?}），多活跃连接公平均衡未生效"
            );
        }
        assert!(
            op.batches_run.get() <= CONNS * 3,
            "协作续投应持续保持流水线窗口而非按波次退租，实际 execute_batch 次数 = {}",
            op.batches_run.get()
        );
        assert_eq!(pool.occupancy().ready, CONNS);
        assert_eq!(pool.occupancy().leased, 0);

        dispatcher.close().unwrap();
        pool.close().await.unwrap();
        peer.join();
    });

    // 2. GroupStream 模式对称验证：协作续投让出同样能在连续波次间保持窗口并在空闲后洁净退租。
    run_local(async {
        let peer = MockPeer::start_multi(2, |_idx, sock| {
            complete_pg19_startup(sock)?;
            for expected in *b"PDS" {
                if read_frontend_msg(sock)?.0 != expected {
                    return Ok(());
                }
            }
            let mut prep = Vec::new();
            prep.extend_from_slice(&msg_parse_complete());
            prep.extend_from_slice(&msg_param_desc(&[Oid::INT4]));
            prep.extend_from_slice(&msg_row_desc(&[("v", Oid::INT4, Format::Binary)]));
            prep.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&prep)?;

            let mut queued_params = Vec::new();
            loop {
                let Ok((tag, payload)) = read_frontend_msg(sock) else {
                    return Ok(());
                };
                match tag {
                    b'B' => {
                        if payload.len() >= 12 {
                            let start = payload.len() - 8;
                            if let Ok(bytes) = payload[start..start + 4].try_into() {
                                queued_params.push(i32::from_be_bytes(bytes));
                            }
                        }
                    }
                    b'E' => {}
                    b'S' => {
                        let mut reply = Vec::new();
                        for &p in &queued_params {
                            reply.extend_from_slice(&msg_bind_complete());
                            reply.extend_from_slice(&msg_data_row(&[Some(&p.to_be_bytes())]));
                            reply.extend_from_slice(&msg_command_complete("SELECT 1"));
                        }
                        queued_params.clear();
                        reply.extend_from_slice(&msg_ready(b'I'));
                        sock.write_all(&reply)?;
                    }
                    b'X' => return Ok(()),
                    _ => return Ok(()),
                }
            }
        });
        let cfg = peer.config();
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

        let op = CooperativeBatchOp {
            batches_run: Rc::new(Cell::new(0)),
            sync_mode: compio_postgres::SyncMode::GroupStream,
            quantum: NonZeroUsize::new(16).unwrap(),
        };
        let limits = DispatchLimits::pipelined(
            NonZeroUsize::new(2).unwrap(),
            NonZeroUsize::new(8).unwrap(),
            NonZeroUsize::new(16).unwrap(),
            NonZeroUsize::new(128).unwrap(),
        )
        .unwrap();
        let dispatcher = BatchDispatcher::try_new(pool.clone(), op.clone(), limits).unwrap();
        let mut handles = Vec::new();
        for task_id in 0..4_usize {
            let disp = dispatcher.clone();
            handles.push(compio::runtime::spawn(async move {
                for wave in 0..10_usize {
                    let expected = i32::try_from(task_id * 100 + wave).unwrap();
                    let got = disp.try_submit(expected).unwrap().await.unwrap();
                    assert_eq!(got, expected);
                }
            }));
        }
        for handle in handles {
            handle.await.unwrap();
        }
        let group_idle_deadline = std::time::Instant::now() + support::IO_DEADLINE;
        while (pool.occupancy().ready != 2 || pool.occupancy().leased != 0)
            && std::time::Instant::now() < group_idle_deadline
        {
            compio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        assert!(
            op.batches_run.get() <= 6,
            "GroupStream 协作模式同样应保持窗口连续，实际 execute_batch 次数 = {}",
            op.batches_run.get()
        );
        assert_eq!(pool.occupancy().ready, 2);
        assert_eq!(pool.occupancy().leased, 0);

        dispatcher.close().unwrap();
        pool.close().await.unwrap();
        peer.join();
    });
}

/// `Occupancy::maintenance` 在借出维护/修复归还/替换退役/丢弃退回全周期守恒，
/// `PrewarmFailure::Quarantined` 显式上报非空闲连接，以及 `BatchDispatcher` 跨 runtime 校验与二次轮询契约。
#[test]
fn pool_maintenance_accounting_prewarm_quarantined_and_dispatcher_contracts() {
    use std::pin::pin;

    // 1. Occupancy::maintenance 全生命周期守恒 + PrewarmFailure::Quarantined。
    run_local(async {
        let peer = MockPeer::start_multi(3, |idx, sock| {
            complete_pg19_startup(sock)?;
            if idx == 0 {
                // 正常维护修复后关闭。
                assert_eq!(read_frontend_msg(sock)?.0, b'X');
            } else if idx == 2 {
                // 开启事务而不提交，使连接处于非空闲态以测试 PrewarmFailure::Quarantined。
                assert_eq!(read_frontend_msg(sock)?.0, b'Q');
                sock.write_all(&[msg_command_complete("BEGIN"), msg_ready(b'T')].concat())?;
                assert_eq!(read_frontend_msg(sock)?.0, b'X');
            } else {
                drop(read_frontend_msg(sock));
            }
            Ok(())
        });

        let pool: LocalPool<TcpTransport, ()> =
            LocalPool::try_new(NonZeroUsize::new(3).unwrap(), 3, PoolReuse::VerifyOnRelease)
                .unwrap();
        let cfg = peer.config();
        for _ in 0..2 {
            let conn = Connection::connect_tcp(cfg.clone()).await.unwrap();
            pool.install(PoolEntry::new(conn, ())).unwrap();
        }
        assert_eq!(pool.occupancy().ready, 2);
        assert_eq!(pool.occupancy().maintenance, 0);

        // 借出两条连接并主动隔离。
        let l1 = pool.try_acquire().unwrap().unwrap();
        let l2 = pool.try_acquire().unwrap().unwrap();
        l1.release(SessionHygiene::Quarantine);
        l2.release(SessionHygiene::Quarantine);
        assert_eq!(pool.occupancy().quarantined, 2);
        assert_eq!(pool.occupancy().maintenance, 0);

        // 取出第一条进入维护：maintenance == 1，丢弃后回退到 quarantined == 2, maintenance == 0。
        {
            let _pending = pool.try_acquire_quarantined().unwrap().unwrap();
            assert_eq!(pool.occupancy().quarantined, 1);
            assert_eq!(pool.occupancy().maintenance, 1);
        }
        assert_eq!(pool.occupancy().quarantined, 2);
        assert_eq!(pool.occupancy().maintenance, 0);

        // 修复第一条归还就绪队列，替换退役第二条。
        let m1 = pool.try_acquire_quarantined().unwrap().unwrap();
        let m2 = pool.try_acquire_quarantined().unwrap().unwrap();
        assert_eq!(pool.occupancy().maintenance, 2);
        assert_eq!(pool.occupancy().quarantined, 0);
        m1.return_repaired().unwrap();
        assert_eq!(pool.occupancy().ready, 1);
        assert_eq!(pool.occupancy().maintenance, 1);
        let replacement = m2.retire_for_replacement().await.unwrap();
        assert_eq!(pool.occupancy().maintenance, 0);
        assert_eq!(pool.occupancy().connecting, 1);
        drop(replacement);
        assert_eq!(pool.occupancy().connecting, 0);

        // prewarm 返回处于非空闲态（未提交事务）的连接必须报 PrewarmFailure::Quarantined。
        let mut conn3 = Connection::connect_tcp(cfg).await.unwrap();
        let _ = conn3.begin().await.unwrap();
        let mut slot = Some(conn3);
        let err = pool
            .prewarm(|| {
                let c = slot.take();
                async move {
                    match c {
                        Some(conn) => Ok::<_, PrewarmFailure<Error>>(PoolEntry::new(conn, ())),
                        None => Err(PrewarmFailure::NotConnected(Error::Broken)),
                    }
                }
            })
            .await
            .unwrap_err();
        assert_eq!(err.installed, 0);
        assert!(matches!(err.first_error, PrewarmFailure::Quarantined));

        pool.close().await.unwrap();
        peer.join();
    });

    // 2. BatchDispatcher：跨 runtime 构造/关闭返回 WrongRuntime，ReplyFuture 就绪后再次 poll 返回 MissingReply。
    let foreign_pool = run_local(async {
        LocalPool::<TcpTransport, PreparedStatement>::try_new(
            NonZeroUsize::MIN,
            1,
            PoolReuse::IdleOnly,
        )
        .unwrap()
    });
    let limits = DispatchLimits::pipelined(
        NonZeroUsize::MIN,
        NonZeroUsize::MIN,
        NonZeroUsize::new(4).unwrap(),
        NonZeroUsize::new(64).unwrap(),
    )
    .unwrap();
    // 在无 runtime 或不同 runtime 上调用 BatchDispatcher::try_new 必须返回 WrongRuntime。
    assert!(matches!(
        BatchDispatcher::try_new(foreign_pool.clone(), ScalarBatchOp::default(), limits),
        Err(Error::WrongRuntime)
    ));
    run_local(async {
        assert!(matches!(
            BatchDispatcher::try_new(foreign_pool, ScalarBatchOp::default(), limits),
            Err(Error::WrongRuntime)
        ));
    });

    // 同 runtime 构造后，跨 runtime close 必须返回 WrongRuntime；已就绪 ReplyFuture 再次 poll 返回 MissingReply。
    let foreign_disp = run_local(async {
        let pool = LocalPool::<TcpTransport, PreparedStatement>::try_new(
            NonZeroUsize::MIN,
            1,
            PoolReuse::IdleOnly,
        )
        .unwrap();
        let disp =
            BatchDispatcher::try_new(pool.clone(), ScalarBatchOp::default(), limits).unwrap();
        let mut fut = pin!(disp.try_submit(7).unwrap());
        disp.close().unwrap();
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            fut.as_mut().poll(&mut cx),
            Poll::Ready(Err(DispatchError::Closed))
        ));
        assert!(matches!(
            fut.as_mut().poll(&mut cx),
            Poll::Ready(Err(DispatchError::MissingReply))
        ));
        pool.close().await.unwrap();
        disp
    });
    assert!(matches!(foreign_disp.close(), Err(Error::WrongRuntime)));

    let ring = BatchRing::<i32, i32, Error>::try_new(
        BatchRingLimits::new(
            NonZeroUsize::new(8).unwrap(),
            NonZeroUsize::new(8).unwrap(),
            NonZeroUsize::new(4).unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(ring.max_batch_size(), 4);
}

/// 并发任务数低于 `C * D` 时（`fair_cap < D`），协作式流水线窗口在连续突发响应到达期间
/// 仍应按合并阈值提前让出并续投新请求，所有并发任务完整收到精确结果、持续保窗不抖动退租且连接保持健康可复用。
#[test]
fn batch_dispatcher_partial_load_cooperative_refill_under_burst_responses() {
    #[derive(Debug, Clone)]
    struct CooperativeBurstOp {
        batches_run: Rc<Cell<usize>>,
        quantum: NonZeroUsize,
    }

    impl BatchOperation<TcpTransport, PreparedStatement> for CooperativeBurstOp {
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
            self.batches_run.set(self.batches_run.get() + 1);
            let opts = PipelineOptions::per_statement(
                deliverer.max_batch_size(),
                ExecutionScheduling::cooperative(self.quantum),
            );
            let last_val = Cell::new(None::<i32>);
            let res = connection
                .pipeline_window(
                    opts,
                    |stage| match deliverer.try_pull() {
                        Some(v) => stage.push(stmt, &[Parameter::from(v)]),
                        None => Ok(PipelineSupply::Pending),
                    },
                    |_idx, row| {
                        last_val.set(Some(row.get::<i32>(0)?));
                        Ok(PipelineControl::Continue)
                    },
                    |idx, event| {
                        match event {
                            PipelineMemberEvent::Completed(_) => {
                                let v = last_val.take().unwrap_or(-1);
                                assert!(deliverer.deliver(idx, Ok(v)));
                            }
                            PipelineMemberEvent::DatabaseError(e) => {
                                assert!(deliverer.deliver(idx, Err(Error::Database(e))));
                            }
                            PipelineMemberEvent::Skipped => {
                                assert!(deliverer.deliver(idx, Err(Error::Broken)));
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

    run_local(async {
        let peer = MockPeer::start_multi(2, |_idx, sock| {
            complete_pg19_startup(sock)?;
            for expected in *b"PDS" {
                if read_frontend_msg(sock)?.0 != expected {
                    return Ok(());
                }
            }
            let mut prep = Vec::new();
            prep.extend_from_slice(&msg_parse_complete());
            prep.extend_from_slice(&msg_param_desc(&[Oid::INT4]));
            prep.extend_from_slice(&msg_row_desc(&[("v", Oid::INT4, Format::Binary)]));
            prep.extend_from_slice(&msg_ready(b'I'));
            sock.write_all(&prep)?;

            // 按 4 条合并突发回写响应（增量缓冲读，避免 2 ms 静默超时截断半帧破坏流对齐）。
            use std::io::Read as _;
            let mut pending = Vec::new();
            let mut last_param = 0_i32;
            let mut rx_buf = Vec::with_capacity(1024);
            let mut tmp = [0_u8; 512];
            let flush_pending =
                |sock: &mut std::net::TcpStream, pending: &mut Vec<i32>| -> std::io::Result<()> {
                    if pending.is_empty() {
                        return Ok(());
                    }
                    let mut burst = Vec::new();
                    for val in pending.drain(..) {
                        burst.extend_from_slice(&msg_bind_complete());
                        burst.extend_from_slice(&msg_data_row(&[Some(&val.to_be_bytes())]));
                        burst.extend_from_slice(&msg_command_complete("SELECT 1"));
                        burst.extend_from_slice(&msg_ready(b'I'));
                    }
                    sock.write_all(&burst)
                };
            loop {
                // 先消费 rx_buf 中全部已收齐的完整前端帧。
                let mut offset = 0_usize;
                while rx_buf.len().saturating_sub(offset) >= 5 {
                    let tag = rx_buf[offset];
                    let len = usize::try_from(u32::from_be_bytes([
                        rx_buf[offset + 1],
                        rx_buf[offset + 2],
                        rx_buf[offset + 3],
                        rx_buf[offset + 4],
                    ]))
                    .unwrap();
                    let total = len.saturating_add(1);
                    if rx_buf.len().saturating_sub(offset) < total {
                        break;
                    }
                    let payload = &rx_buf[offset + 5..offset + total];
                    offset += total;
                    match tag {
                        b'B' => {
                            if payload.len() >= 12 {
                                let start = payload.len() - 8;
                                if let Ok(bytes) = payload[start..start + 4].try_into() {
                                    last_param = i32::from_be_bytes(bytes);
                                }
                            }
                        }
                        b'E' => {}
                        b'S' => {
                            pending.push(last_param);
                            if pending.len() >= 4 {
                                flush_pending(sock, &mut pending)?;
                            }
                        }
                        _ => {
                            drop(flush_pending(sock, &mut pending));
                            return Ok(());
                        }
                    }
                }
                if offset > 0 {
                    rx_buf.drain(..offset);
                }

                if !pending.is_empty() {
                    sock.set_read_timeout(Some(std::time::Duration::from_millis(2)))?;
                } else {
                    sock.set_read_timeout(Some(support::IO_DEADLINE))?;
                }
                match sock.read(&mut tmp) {
                    Ok(0) => {
                        drop(flush_pending(sock, &mut pending));
                        return Ok(());
                    }
                    Ok(n) => rx_buf.extend_from_slice(&tmp[..n]),
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) && !pending.is_empty() =>
                    {
                        flush_pending(sock, &mut pending)?;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => return Ok(()),
                }
            }
        });
        let cfg = peer.config();

        let cap = NonZeroUsize::new(2).unwrap();
        let depth = NonZeroUsize::new(16).unwrap();
        let pool: LocalPool<TcpTransport, PreparedStatement> =
            LocalPool::try_new(cap, 32, PoolReuse::VerifyOnRelease).unwrap();
        let built = pool
            .prewarm(|| {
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
        assert_eq!(built, 2);

        let limits = DispatchLimits::pipelined(
            cap,
            depth,
            NonZeroUsize::new(64).unwrap(),
            NonZeroUsize::new(1024).unwrap(),
        )
        .unwrap();
        let op = CooperativeBurstOp {
            batches_run: Rc::new(Cell::new(0)),
            quantum: NonZeroUsize::new(64).unwrap(),
        };
        let dispatcher = BatchDispatcher::try_new(pool.clone(), op.clone(), limits).unwrap();

        // K = 12 < C * D = 32（每连接 fair_cap = 6，coalesce_target = 4），每个任务连续执行 20 轮。
        let mut handles = Vec::new();
        for task_id in 0_i32..12 {
            let disp = dispatcher.clone();
            handles.push(compio::runtime::spawn(async move {
                for round in 0_i32..20 {
                    let input = task_id * 100 + round;
                    let value = disp.try_submit(input).unwrap().await.unwrap();
                    assert_eq!(value, input);
                }
            }));
        }
        for handle in handles {
            handle.await.unwrap();
        }

        assert!(
            op.batches_run.get() <= 12,
            "协作式窗口应在突发响应期间持续保窗续投而非逐波次退租，实际 execute_batch 次数 = {}",
            op.batches_run.get()
        );
        dispatcher.close().unwrap();
        let drain_deadline = std::time::Instant::now() + support::LOCAL_DEADLINE;
        loop {
            let pool_occ = pool.occupancy();
            if pool_occ.ready == 2 && pool_occ.leased == 0 {
                break;
            }
            assert!(
                std::time::Instant::now() < drain_deadline,
                "等待突发协作流后台 worker 归还全部连接超时：{pool_occ:?}"
            );
            compio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        let occ = dispatcher.occupancy();
        assert_eq!(occ.queued_items, 0);
        assert_eq!(occ.used_reply_slots, 0);
        let pool_occ = pool.occupancy();
        assert_eq!(
            pool_occ.quarantined, 0,
            "突发协作流结束后所有连接必须保持健康未隔离"
        );
        assert_eq!(
            pool_occ.ready, 2,
            "突发协作流结束后所有连接必须正常归还就绪池"
        );
        pool.close().await.unwrap();
        peer.join();
    });
}

#[test]
fn batch_ring_empty_sq_drive_streaming_validates_member_limits() {
    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });
        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let limits = BatchRingLimits::new(
            NonZeroUsize::new(4).unwrap(),
            NonZeroUsize::new(4).unwrap(),
            NonZeroUsize::new(4).unwrap(),
        )
        .unwrap();
        let mut ring: BatchRing<i32, i32, Error> = BatchRing::try_new(limits).unwrap();
        let mut state = ();

        let mut invalid_opts = PipelineOptions::per_statement(
            NonZeroUsize::new(4).unwrap(),
            ExecutionScheduling::Uninterrupted,
        );
        invalid_opts.member_limits.max_control_messages = 0;

        let err = ring
            .drive_streaming(
                &mut conn,
                &mut state,
                invalid_opts,
                |_, _, _| panic!("空 SQ 不应触发流式回调"),
                |_, _, _| panic!("空 SQ 不应触发流式回调"),
                |_, _, _| panic!("空 SQ 不应触发流式回调"),
                |_, _| panic!("空 SQ 不应触发流式回调"),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, Error::InvalidInput(_)));

        let valid_opts = PipelineOptions::per_statement(
            NonZeroUsize::new(4).unwrap(),
            ExecutionScheduling::Uninterrupted,
        );
        let done = ring
            .drive_streaming(
                &mut conn,
                &mut state,
                valid_opts,
                |_, _, _| panic!("空 SQ 不应触发流式回调"),
                |_, _, _| panic!("空 SQ 不应触发流式回调"),
                |_, _, _| panic!("空 SQ 不应触发流式回调"),
                |_, _| panic!("空 SQ 不应触发流式回调"),
            )
            .await
            .unwrap();
        assert_eq!(done, 0);

        conn.close().await.unwrap();
        peer.join();
    });
}

/// 验证 `BatchDeliverer::fail_remaining`、`in_flight_len`、遗漏回复触发 `MissingReply`、
/// `PoolEntry::into_parts`、`Lease::slot_index` 与 `BatchRingLimits::high_throughput` / `BatchRingSubmitter` 契约。
#[test]
fn service_deliverer_fail_remaining_missing_reply_and_ring_submitter_contracts() {
    #[derive(Debug, Clone)]
    struct FailRemainingOp {
        mode: &'static str,
        saw_inflight: Rc<Cell<usize>>,
    }

    impl BatchOperation<TcpTransport, ()> for FailRemainingOp {
        type Request = i32;
        type Response = i32;
        type Error = &'static str;

        fn request_bytes(&self, _request: &Self::Request) -> usize {
            4
        }

        async fn execute_batch(
            &self,
            _connection: &mut Connection<TcpTransport>,
            _state: &mut (),
            deliverer: &BatchDeliverer<Self::Request, Self::Response, Self::Error>,
        ) -> SessionHygiene {
            let mut pulled = Vec::new();
            while let Some(v) = deliverer.try_pull() {
                pulled.push(v);
            }
            self.saw_inflight.set(deliverer.in_flight_len());
            if self.mode == "fail_remaining" {
                assert!(deliverer.deliver(0, Ok(pulled[0] * 10)));
                deliverer.fail_remaining(|| "batch_aborted");
            }
            // mode == "omit" 时故意不交付任何已拉取请求，验证自动回落 DispatchError::MissingReply。
            SessionHygiene::Verified
        }
    }

    run_local(async {
        let peer = MockPeer::start_multi(2, |idx, sock| {
            if idx == 1 {
                return serve_scalar_connection(sock);
            }
            complete_pg19_startup(sock)?;
            drop(read_frontend_msg(sock));
            Ok(())
        });

        // 1. PoolEntry::into_parts 与 Lease::slot_index。
        let c0 = Connection::connect_tcp(peer.config()).await.unwrap();
        let entry = PoolEntry::new(c0, 77_u32);
        let (c0, state) = entry.into_parts();
        assert_eq!(state, 77);
        let pool: LocalPool<TcpTransport, ()> =
            LocalPool::try_new(NonZeroUsize::MIN, 2, PoolReuse::VerifyOnRelease).unwrap();
        pool.install(PoolEntry::new(c0, ())).unwrap();
        let lease = pool.try_acquire().unwrap().unwrap();
        assert_eq!(lease.slot_index(), 0);
        lease.release(SessionHygiene::Verified);

        // 2. BatchDeliverer::fail_remaining 与 in_flight_len。
        let limits = DispatchLimits::pipelined(
            NonZeroUsize::MIN,
            NonZeroUsize::new(4).unwrap(),
            NonZeroUsize::new(8).unwrap(),
            NonZeroUsize::new(1024).unwrap(),
        )
        .unwrap();
        let saw = Rc::new(Cell::new(0));
        let disp = BatchDispatcher::try_new(
            pool.clone(),
            FailRemainingOp {
                mode: "fail_remaining",
                saw_inflight: Rc::clone(&saw),
            },
            limits,
        )
        .unwrap();
        let f0 = disp.try_submit(1).unwrap();
        let f1 = disp.try_submit(2).unwrap();
        let f2 = disp.try_submit(3).unwrap();
        assert_eq!(f0.await.unwrap(), 10);
        assert!(matches!(
            f1.await,
            Err(DispatchError::Operation("batch_aborted"))
        ));
        assert!(matches!(
            f2.await,
            Err(DispatchError::Operation("batch_aborted"))
        ));
        assert_eq!(saw.get(), 3);
        disp.close().unwrap();

        // 3. Worker 遗漏交付时必须自动返回 DispatchError::MissingReply。
        let disp_omit = BatchDispatcher::try_new(
            pool.clone(),
            FailRemainingOp {
                mode: "omit",
                saw_inflight: Rc::clone(&saw),
            },
            limits,
        )
        .unwrap();
        let f_omit = disp_omit.try_submit(9).unwrap();
        assert!(matches!(f_omit.await, Err(DispatchError::MissingReply)));
        disp_omit.close().unwrap();

        // 4. BatchRingLimits::high_throughput 预设与 BatchRingSubmitter::sq_len / 双背压路径校验。
        let ht = BatchRingLimits::high_throughput();
        assert!(ht.validate().is_ok());
        let mut conn2 = Connection::connect_tcp(peer.config()).await.unwrap();
        let mut stmt2 = conn2.prepare("SELECT $1::int4").await.unwrap();

        // 4a. sq_capacity=2, cq_capacity=2, max_inflight=2：首个成员完成时仍有 1 项在途，
        // 补推第 1 条成功（sq_len == 1），再推第 2 条触发 CompletionBackpressure。
        let mut ring_cq_bp: BatchRing<i32, i32, Error> = BatchRing::try_new(
            BatchRingLimits::new(
                NonZeroUsize::new(2).unwrap(),
                NonZeroUsize::new(2).unwrap(),
                NonZeroUsize::new(2).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        ring_cq_bp.try_push(1, 10).unwrap();
        ring_cq_bp.try_push(2, 20).unwrap();
        let last_v = Cell::new(None::<i32>);
        let mut saw_cq_bp = false;
        let mut observed_cq = Vec::new();
        let done_cq_bp = ring_cq_bp
            .drive_streaming(
                &mut conn2,
                &mut stmt2,
                PipelineOptions::per_statement(
                    NonZeroUsize::new(2).unwrap(),
                    ExecutionScheduling::Uninterrupted,
                ),
                |s, &req, stage| stage.push(s, &[Parameter::from(req)]),
                |_s, _i, row| {
                    last_v.set(Some(row.get::<i32>(0)?));
                    Ok(PipelineControl::Continue)
                },
                |_s, _i, ev| match ev {
                    PipelineMemberEvent::Completed(_) => Ok(Ok(last_v.take().unwrap())),
                    PipelineMemberEvent::DatabaseError(e) => Ok(Err(Error::Database(e))),
                    PipelineMemberEvent::Skipped => Ok(Err(Error::Broken)),
                },
                |sub, cq| {
                    observed_cq.push((cq.user_data, cq.result.unwrap()));
                    if cq.user_data == 1 {
                        assert_eq!(sub.sq_len(), 0);
                        sub.try_push(3, 30).unwrap();
                        assert_eq!(sub.sq_len(), 1);
                        let rej = sub.try_push(4, 40).unwrap_err();
                        assert_eq!(rej.reason, RejectReason::CompletionBackpressure);
                        assert_eq!(rej.item.user_data, 4);
                        saw_cq_bp = true;
                    }
                    PipelineControl::Continue
                },
            )
            .await
            .unwrap();
        assert_eq!(done_cq_bp, 3);
        assert!(saw_cq_bp);
        assert_eq!(observed_cq, [(1, 10), (2, 20), (3, 30)]);

        // 4b. sq_capacity=1, cq_capacity=2, max_inflight=1：成员完成时 in_flight == 0，
        // 补推第 1 条填满 SQ，再推第 2 条触发 QueueFull。
        let mut ring_sq_bp: BatchRing<i32, i32, Error> = BatchRing::try_new(
            BatchRingLimits::new(
                NonZeroUsize::MIN,
                NonZeroUsize::new(2).unwrap(),
                NonZeroUsize::MIN,
            )
            .unwrap(),
        )
        .unwrap();
        ring_sq_bp.try_push(10, 100).unwrap();
        let mut saw_sq_bp = false;
        let done_sq_bp = ring_sq_bp
            .drive_streaming(
                &mut conn2,
                &mut stmt2,
                PipelineOptions::per_statement(
                    NonZeroUsize::MIN,
                    ExecutionScheduling::Uninterrupted,
                ),
                |s, &req, stage| stage.push(s, &[Parameter::from(req)]),
                |_s, _i, row| {
                    last_v.set(Some(row.get::<i32>(0)?));
                    Ok(PipelineControl::Continue)
                },
                |_s, _i, ev| match ev {
                    PipelineMemberEvent::Completed(_) => Ok(Ok(last_v.take().unwrap())),
                    PipelineMemberEvent::DatabaseError(e) => Ok(Err(Error::Database(e))),
                    PipelineMemberEvent::Skipped => Ok(Err(Error::Broken)),
                },
                |sub, cq| {
                    if cq.user_data == 10 {
                        assert_eq!(sub.sq_len(), 0);
                        sub.try_push(11, 110).unwrap();
                        assert_eq!(sub.sq_len(), 1);
                        let rej = sub.try_push(12, 120).unwrap_err();
                        assert_eq!(rej.reason, RejectReason::QueueFull);
                        assert_eq!(rej.item.request, 120);
                        saw_sq_bp = true;
                    }
                    PipelineControl::Continue
                },
            )
            .await
            .unwrap();
        assert_eq!(done_sq_bp, 2);
        assert!(saw_sq_bp);

        conn2.close().await.unwrap();
        pool.close().await.unwrap();
        peer.join();
    });
}

/// 验证 `BatchRing::drive_streaming` 在途报错中断时自动清理已发布项的头部关联标识，
/// 保持未发布的剩余 SQ 请求与关联标识精确对齐，且支持稳定版 `!` 永不失败单条结果类型。
#[test]
fn batch_ring_drive_streaming_error_preserves_unpublished_alignment_and_never_error_type() {
    run_local(async {
        let peer = MockPeer::start(serve_scalar_connection);
        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let mut stmt = conn.prepare("SELECT $1::int4").await.unwrap();

        let limits = BatchRingLimits::streaming(
            NonZeroUsize::new(8).unwrap(),
            NonZeroUsize::new(8).unwrap(),
        )
        .unwrap();
        let mut ring: BatchRing<i32, i32, !> = BatchRing::try_new(limits).unwrap();
        // 压入 4 条：流式窗口深度设为 2，因此前 2 条发布在途，后 2 条仍作为未发布项留在 SQ 中。
        for (uid, req) in [(100_u64, 10_i32), (200, 20), (300, 30), (400, 40)] {
            ring.try_push(uid, req).unwrap();
        }

        let opts_depth_2 = PipelineOptions::per_statement(
            NonZeroUsize::new(2).unwrap(),
            ExecutionScheduling::Uninterrupted,
        );
        // 第 1 条回调主动返回上层错误，此时第 2 条仍在途、第 3/4 条尚未发布。
        let err = ring
            .drive_streaming(
                &mut conn,
                &mut stmt,
                opts_depth_2,
                |s, &req, stage| stage.push(s, &[Parameter::from(req)]),
                |_s, _idx, _row| Err(Error::InvalidInput("人为中断流式回调")),
                |_s, _idx, _ev| Ok(Ok(0)),
                |_sub, _cq| PipelineControl::Continue,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, Error::InvalidInput("人为中断流式回调")));
        assert_eq!(ring.sq_len(), 2, "尚未发布的后 2 条请求必须完好留在 SQ 中");

        // 新建正常连接继续驱动同一个 ring，验证剩余 2 条请求的 user_data (300, 400) 与载荷 (30, 40) 严格一一对应。
        conn.close_local().await.unwrap();
        peer.join();

        let peer2 = MockPeer::start(serve_scalar_connection);
        let mut conn2 = Connection::connect_tcp(peer2.config()).await.unwrap();
        let mut stmt2 = conn2.prepare("SELECT $1::int4").await.unwrap();
        let last_val = Cell::new(None::<i32>);
        let mut recovered = Vec::new();
        let done = ring
            .drive_streaming(
                &mut conn2,
                &mut stmt2,
                opts_depth_2,
                |s, &req, stage| stage.push(s, &[Parameter::from(req)]),
                |_s, _idx, row| {
                    last_val.set(Some(row.get::<i32>(0)?));
                    Ok(PipelineControl::Continue)
                },
                |_s, _idx, _ev| Ok(Ok(last_val.take().unwrap_or(-1))),
                |_sub, cq| {
                    let Ok(value) = cq.result;
                    recovered.push((cq.user_data, value));
                    PipelineControl::Continue
                },
            )
            .await
            .unwrap();
        assert_eq!(done, 2);
        assert_eq!(recovered, vec![(300, 30), (400, 40)]);
        assert_eq!(ring.sq_len(), 0);

        conn2.close().await.unwrap();
        peer2.join();
    });
}

#[test]
fn batch_dispatcher_submit_borrowed_future_rejections_cancellation_and_waker_replace() {
    use compio_postgres::service::SubmitError;
    use std::{
        pin::pin,
        sync::{Arc, atomic::AtomicUsize},
        task::{Context, Poll, Wake, Waker},
    };

    struct CountWake(Arc<AtomicUsize>);
    impl Wake for CountWake {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    run_local(async {
        let peer = MockPeer::start(serve_scalar_connection);
        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let stmt = conn.prepare("SELECT $1::int4").await.unwrap();
        let one = NonZeroUsize::MIN;
        let pool = LocalPool::try_new(one, 2, PoolReuse::IdleOnly).unwrap();
        pool.install(PoolEntry::new(conn, stmt)).unwrap();

        let limits = DispatchLimits::pipelined(
            one,
            one,
            NonZeroUsize::new(2).unwrap(),
            NonZeroUsize::new(8).unwrap(),
        )
        .unwrap();
        let disp =
            BatchDispatcher::try_new(pool.clone(), ScalarBatchOp::default(), limits).unwrap();

        // 1. 正常借用式 submit 往返。
        assert_eq!(disp.submit(123).await.unwrap(), 123);

        // 2. 跨 runtime 首轮 poll 拒绝并原样归还请求载荷。
        let other = compio::runtime::Runtime::new().unwrap();
        other.enter(|| {
            let mut fut = pin!(disp.submit(77));
            let mut cx = Context::from_waker(Waker::noop());
            match fut.as_mut().poll(&mut cx) {
                Poll::Ready(Err(SubmitError::Rejected(rej))) => {
                    assert_eq!((rej.reason, rej.item), (RejectReason::WrongRuntime, 77));
                }
                other_out => panic!("预期 WrongRuntime 拒绝，实际 {other_out:?}"),
            }
        });

        // 3. 挂起连接占住 worker 时测试队满拒绝、O(1) 中段取消与 Waker 替换，以及就绪后二次 poll。
        let held = pool.try_acquire().unwrap().unwrap();
        let mut f1 = pin!(disp.submit(10));
        let mut noop_cx = Context::from_waker(Waker::noop());
        assert!(f1.as_mut().poll(&mut noop_cx).is_pending());
        let mut f2_opt = Some(disp.submit(20));
        assert!(
            std::pin::Pin::new(f2_opt.as_mut().unwrap())
                .poll(&mut noop_cx)
                .is_pending()
        );
        let mut f3 = pin!(disp.submit(30));
        match f3.as_mut().poll(&mut noop_cx) {
            Poll::Ready(Err(SubmitError::Rejected(rej))) => {
                assert_eq!((rej.reason, rej.item), (RejectReason::QueueFull, 30));
            }
            other_out => panic!("预期 QueueFull 拒绝，实际 {other_out:?}"),
        }

        // 替换 f1 的 Waker 后取消 f2，确认排队计数精准减至 1 且新 Waker 正常收到唤醒。
        let wakes = Arc::new(AtomicUsize::new(0));
        let custom_waker = Waker::from(Arc::new(CountWake(wakes.clone())));
        assert!(
            f1.as_mut()
                .poll(&mut Context::from_waker(&custom_waker))
                .is_pending()
        );
        drop(f2_opt.take());
        assert_eq!(disp.occupancy().queued_items, 1);

        let _ = held.release(SessionHygiene::Verified);
        // 让出给 I/O 驱动与后台 worker 执行交付，使其唤醒已替换安装的 custom_waker（而非被 .await 覆盖）。
        let wake_deadline = std::time::Instant::now() + support::LOCAL_DEADLINE;
        while wakes.load(std::sync::atomic::Ordering::Relaxed) == 0 {
            assert!(
                std::time::Instant::now() < wake_deadline,
                "等待派发器唤醒替换后的 custom_waker 超时"
            );
            compio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        assert!(matches!(
            f1.as_mut().poll(&mut noop_cx),
            Poll::Ready(Ok(10))
        ));
        assert!(matches!(
            f1.as_mut().poll(&mut noop_cx),
            Poll::Ready(Err(SubmitError::Dispatch(DispatchError::MissingReply)))
        ));

        // 4. 关闭后 submit 原样退回请求。
        disp.close().unwrap();
        match disp.submit(99).await {
            Err(SubmitError::Rejected(rej)) => {
                assert_eq!((rej.reason, rej.item), (RejectReason::Closed, 99));
            }
            other_out => panic!("预期 Closed 拒绝，实际 {other_out:?}"),
        }

        pool.close().await.unwrap();
        peer.join();
    });
}

#[test]
fn batch_ring_drain_submitter_helpers_and_pool_close_handed_waiter_contracts() {
    use std::pin::pin;

    // 1. RejectReason Display 对称覆盖。
    for reason in [
        RejectReason::Closed,
        RejectReason::QueueFull,
        RejectReason::BytesExceeded,
        RejectReason::CompletionBackpressure,
        RejectReason::WrongRuntime,
    ] {
        assert!(!reason.to_string().is_empty());
    }

    run_local(async {
        let peer = MockPeer::start(serve_scalar_connection);
        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let mut stmt = conn.prepare("SELECT $1::int4").await.unwrap();

        // 2. BatchRing::drain（零分配 CqDrain 半消费析构清零）与 BatchRingSubmitter 容量/批量提交辅助接口。
        let mut ring: BatchRing<i32, i32, Error> = BatchRing::try_new(
            BatchRingLimits::new(
                NonZeroUsize::new(8).unwrap(),
                NonZeroUsize::new(8).unwrap(),
                NonZeroUsize::new(4).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        let mut init_iter = (1_i32..=4).map(|v| SqEntry {
            user_data: u64::try_from(v).unwrap(),
            request: v,
        });
        assert_eq!(ring.push_batch(&mut init_iter), 4);
        assert_eq!(ring.sq_len(), 4);

        let last_val = Cell::new(None::<i32>);
        let mut pushed_via_sub = false;
        let streamed = ring
            .drive_streaming(
                &mut conn,
                &mut stmt,
                PipelineOptions::per_statement(
                    NonZeroUsize::new(4).unwrap(),
                    ExecutionScheduling::Uninterrupted,
                ),
                |s, &req, stage| stage.push(s, &[Parameter::from(req)]),
                |_s, _i, row| {
                    last_val.set(Some(row.get::<i32>(0)?));
                    Ok(PipelineControl::Continue)
                },
                |_s, _i, ev| match ev {
                    PipelineMemberEvent::Completed(_) => Ok(Ok(last_val.take().unwrap())),
                    PipelineMemberEvent::DatabaseError(err) => Ok(Err(Error::Database(err))),
                    PipelineMemberEvent::Skipped => Ok(Err(Error::Broken)),
                },
                |sub, cq| {
                    assert_eq!(sub.sq_capacity(), 8);
                    let _ = cq.result.unwrap();
                    if !pushed_via_sub && sub.sq_available() >= 2 {
                        pushed_via_sub = true;
                        let mut extra = [
                            SqEntry {
                                user_data: 5,
                                request: 5,
                            },
                            SqEntry {
                                user_data: 6,
                                request: 6,
                            },
                        ]
                        .into_iter();
                        assert_eq!(sub.push_batch(&mut extra), 2);
                    }
                    PipelineControl::Continue
                },
            )
            .await
            .unwrap();
        assert_eq!(streamed, 6);

        // 再经 drive_once 产生 3 条完成项，仅用 CqDrain 取走 1 条后丢弃迭代器，验证剩余 2 条自动清空。
        struct SimpleRingOp;
        impl BatchRingOp<TcpTransport, PreparedStatement> for SimpleRingOp {
            type Request = i32;
            type Response = i32;
            type Error = Error;

            async fn execute_ring_batch(
                &mut self,
                connection: &mut Connection<TcpTransport>,
                s: &mut PreparedStatement,
                batch: &mut SqBatch<'_, Self::Request>,
                completer: &mut BatchRingCompleter<'_, Self::Response, Self::Error>,
            ) -> Result<(), Error> {
                for (idx, (_, &req)) in (&*batch).into_iter().enumerate() {
                    let v: i32 = connection
                        .query_one(s, &[Parameter::from(req)])
                        .await
                        .unwrap();
                    assert!(completer.complete(idx, Ok(v)));
                }
                Ok(())
            }
        }
        for v in 10_i32..13 {
            ring.try_push(u64::try_from(v).unwrap(), v).unwrap();
        }
        ring.drive_once(&mut conn, &mut stmt, &mut SimpleRingOp)
            .await
            .unwrap();
        assert_eq!(ring.cq_len(), 3);
        {
            let mut drain = ring.drain();
            assert_eq!(drain.len(), 3);
            let first = drain.next().unwrap();
            assert_eq!(first.user_data, 10);
            assert_eq!(first.result.unwrap(), 10);
            assert_eq!(drain.len(), 2);
        }
        assert_eq!(ring.cq_len(), 0);

        // 3. LocalPool::close() 回收已移交等待者但尚未被轮询领取的连接，并令后续轮询返回 Error::Broken。
        let pool: LocalPool<TcpTransport, PreparedStatement> =
            LocalPool::try_new(NonZeroUsize::new(1).unwrap(), 1, PoolReuse::VerifyOnRelease)
                .unwrap();
        let _ = pool.install(PoolEntry::new(conn, stmt)).unwrap();

        let held = pool.try_acquire().unwrap().unwrap();
        let mut cx = Context::from_waker(Waker::noop());
        let mut waiter = pin!(pool.acquire());
        assert!(waiter.as_mut().poll(&mut cx).is_pending());

        // 归还连接会直接移交给排队中的 waiter；此时不轮询 waiter 而直接调用 pool.close()，
        // 池关闭必须主动取回该已移交连接发送 Terminate，随后 waiter 轮询返回 Err(Error::Broken)。
        let _ = held.release(SessionHygiene::Verified);
        pool.close().await.unwrap();
        assert!(matches!(
            waiter.as_mut().poll(&mut cx),
            Poll::Ready(Err(Error::Broken))
        ));
        peer.join();
    });
}

/// 验证：
/// 1. `BatchDispatcher` 在自定义重入式 `Wake` / `Drop` 钩子内重入读取派发器状态绝不触发 `BorrowMutError`；
/// 2. `PendingMaintenance::entry`、`LocalPool` 状态观测与 `BatchRing::drain_completions` 自定义分配器容器 `Vec::new_in(Global)`。
#[test]
fn batch_dispatcher_reentrant_waker_clone_and_batch_ring_custom_allocator_contracts() {
    use std::{cell::RefCell, pin::pin, sync::Arc};

    use compio_postgres::service::CqEntry;

    type HookFn = Box<dyn Fn()>;

    thread_local! {
        static REENTRANT_HOOK: RefCell<Option<HookFn>> = const { RefCell::new(None) };
    }

    struct HookGuard;
    impl Drop for HookGuard {
        fn drop(&mut self) {
            REENTRANT_HOOK.with(|slot| {
                drop(slot.borrow_mut().take());
            });
        }
    }

    struct ReentrantWake;

    impl ReentrantWake {
        fn fire() {
            REENTRANT_HOOK.with(|slot| {
                let borrowed = slot.borrow();
                if let Some(cb) = borrowed.as_ref() {
                    cb();
                }
            });
        }
    }

    impl std::task::Wake for ReentrantWake {
        fn wake(self: Arc<Self>) {
            Self::fire();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            Self::fire();
        }
    }

    impl Drop for ReentrantWake {
        fn drop(&mut self) {
            Self::fire();
        }
    }

    run_local(async {
        let peer = MockPeer::start(serve_scalar_connection);
        let pool: LocalPool<TcpTransport, PreparedStatement> =
            LocalPool::try_new(NonZeroUsize::new(1).unwrap(), 2, PoolReuse::VerifyOnRelease)
                .unwrap();
        assert!(!pool.is_closed());
        pool.check_owner().unwrap();
        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let stmt = conn.prepare("SELECT $1::int4").await.unwrap();
        let _ = pool.install(PoolEntry::new(conn, stmt)).unwrap();
        assert_eq!(pool.ready_connections(), 1);

        // 先隔离连接再验证 PendingMaintenance::entry(&self) 只读入口。
        let lease = pool.try_acquire().unwrap().unwrap();
        let _ = lease.release(SessionHygiene::Quarantine);
        let maint = pool.try_acquire_quarantined().unwrap().unwrap();
        assert_eq!(
            maint.entry().connection.reuse_state(),
            ReuseState::ProtocolIdle
        );
        maint.return_repaired().unwrap();

        #[derive(Debug, Clone)]
        struct EchoOneOp;
        impl BatchOperation<TcpTransport, PreparedStatement> for EchoOneOp {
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
                let mut i = 0_usize;
                while let Some(v) = deliverer.try_pull() {
                    let res = connection
                        .query_one::<i32>(stmt, &[Parameter::from(v)])
                        .await;
                    assert!(deliverer.deliver(i, res));
                    i += 1;
                }
                SessionHygiene::Verified
            }
        }

        // 先租出唯一连接使 dispatcher 入队请求挂起，并在替换/取消/交付唤醒期间触发重入钩子。
        let held = pool.try_acquire().unwrap().unwrap();
        let limits = DispatchLimits::pipelined(
            NonZeroUsize::MIN,
            NonZeroUsize::new(4).unwrap(),
            NonZeroUsize::new(8).unwrap(),
            NonZeroUsize::new(1024).unwrap(),
        )
        .unwrap();
        let disp = BatchDispatcher::try_new(pool.clone(), EchoOneOp, limits).unwrap();
        assert!(!disp.is_closed());
        let disp_in_hook = disp.clone();
        let fires = Rc::new(Cell::new(0_usize));
        let fires_in_hook = Rc::clone(&fires);
        REENTRANT_HOOK.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                fires_in_hook.set(fires_in_hook.get().saturating_add(1));
                let occ = disp_in_hook.occupancy();
                let _ = (occ.queued_items, disp_in_hook.is_closed());
            }));
        });
        let hook_guard = HookGuard;
        {
            let mut reply_fut = pin!(disp.try_submit(11).unwrap());
            {
                let w1 = Waker::from(Arc::new(ReentrantWake));
                let mut cx1 = Context::from_waker(&w1);
                assert!(reply_fut.as_mut().poll(&mut cx1).is_pending());
            }
            // 用新 Waker 二次轮询触发槽位内旧 ReentrantWake 析构（须在 RefCell 借用作用域外执行）。
            let mut noop_cx = Context::from_waker(Waker::noop());
            assert!(reply_fut.as_mut().poll(&mut noop_cx).is_pending());

            let mut submit_fut = pin!(disp.submit(22));
            {
                let w2 = Waker::from(Arc::new(ReentrantWake));
                let mut cx2 = Context::from_waker(&w2);
                assert!(submit_fut.as_mut().poll(&mut cx2).is_pending());
            }
            {
                let w3 = Waker::from(Arc::new(ReentrantWake));
                let mut cx3 = Context::from_waker(&w3);
                assert!(submit_fut.as_mut().poll(&mut cx3).is_pending());
            }
            assert!(fires.get() >= 2);
        }
        // 丢弃 submit_fut 取消槽位时亦在借用外析构 ReentrantWake。
        assert!(fires.get() >= 3);

        // 再挂入一条带 ReentrantWake 的请求，验证业务交付 wake() 同样在借用外重入安全。
        let mut wake_fut = pin!(disp.try_submit(33).unwrap());
        {
            let w4 = Waker::from(Arc::new(ReentrantWake));
            let mut cx4 = Context::from_waker(&w4);
            assert!(wake_fut.as_mut().poll(&mut cx4).is_pending());
        }
        let before_deliver_fires = fires.get();
        let _ = held.release(SessionHygiene::Verified);
        assert_eq!(wake_fut.await.unwrap(), 33);
        assert!(fires.get() > before_deliver_fires);
        drop(hook_guard);
        disp.close().unwrap();
        assert!(disp.is_closed());

        // 验证 BatchRing 自定义分配器容器 Vec::new_in(std::alloc::Global) drain_completions。
        let mut lease = pool.try_acquire().unwrap().unwrap();
        let (c, s) = lease.connection_and_state();
        let mut ring: BatchRing<i32, i32, Error> = BatchRing::try_new(
            BatchRingLimits::new(
                NonZeroUsize::new(4).unwrap(),
                NonZeroUsize::new(4).unwrap(),
                NonZeroUsize::new(4).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        assert!(ring.sq_is_empty() && ring.cq_is_empty());
        ring.try_push(1, 7).unwrap();
        ring.try_push(2, 8).unwrap();
        struct TwoItemOp;
        impl BatchRingOp<TcpTransport, PreparedStatement> for TwoItemOp {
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
                for (i, (_, &r)) in (&*batch).into_iter().enumerate() {
                    let v: i32 = connection.query_one(stmt, &[Parameter::from(r)]).await?;
                    assert!(completer.complete(i, Ok(v)));
                }
                Ok(())
            }
        }
        ring.drive_once(c, s, &mut TwoItemOp).await.unwrap();
        assert_eq!(ring.cq_len(), 2);

        let mut custom_out: Vec<CqEntry<i32, Error>, std::alloc::Global> =
            Vec::new_in(std::alloc::Global);
        assert_eq!(ring.drain_completions(&mut custom_out).unwrap(), 2);
        assert_eq!(custom_out.len(), 2);
        assert!(ring.cq_is_empty());

        let _ = lease.release(SessionHygiene::Verified);
        pool.close().await.unwrap();
        assert!(pool.is_closed());
        peer.join();
    });
}

#[test]
fn batch_ring_caps_max_inflight_and_overload_submit_skips_waker_clone() {
    use std::{
        sync::Arc,
        task::{Context, Poll, Waker},
    };

    use compio_postgres::{
        ExecutionScheduling, PipelineControl, PipelineOptions,
        service::{
            BatchDeliverer, BatchDispatcher, BatchOperation, BatchRing, BatchRingLimits,
            DispatchLimits, LocalPool, PoolEntry, PoolReuse, RejectReason, SessionHygiene,
            SubmitError,
        },
    };

    struct CountingWake {
        wakes: std::sync::atomic::AtomicUsize,
    }

    impl std::task::Wake for CountingWake {
        fn wake(self: Arc<Self>) {
            self.wakes
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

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
            for expected in *b"BES" {
                assert_eq!(read_frontend_msg(sock)?.0, expected);
            }
            sock.write_all(
                &[
                    msg_bind_complete(),
                    msg_data_row(&[Some(&777_i32.to_be_bytes())]),
                    msg_command_complete("SELECT 1"),
                    msg_ready(b'I'),
                ]
                .concat(),
            )?;
            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let mut stmt = conn.prepare("SELECT $1::int4").await.unwrap();

        // 1. 空 SQ 与非空 SQ 下传入 NonZeroUsize::MAX 均由环自身可用容量自动封顶。
        let ring_cap = NonZeroUsize::new(8).unwrap();
        let mut ring = BatchRing::<i32, i32>::try_new(
            BatchRingLimits::new(ring_cap, ring_cap, ring_cap).unwrap(),
        )
        .unwrap();
        let uncapped_opts =
            PipelineOptions::per_statement(NonZeroUsize::MAX, ExecutionScheduling::Uninterrupted);
        let completed_empty = ring
            .drive_streaming(
                &mut conn,
                &mut stmt,
                uncapped_opts,
                |s, &r, stage| stage.push(s, &[Parameter::from(r)]),
                |_, _, _| Ok(PipelineControl::Continue),
                |_, _, _| Ok(Ok(0)),
                |_, _| PipelineControl::Continue,
            )
            .await
            .unwrap();
        assert_eq!(completed_empty, 0);

        ring.try_push(42, 777).unwrap();
        let row_cell = Cell::new(0_i32);
        let mut delivered = Vec::new();
        let completed_non_empty = ring
            .drive_streaming(
                &mut conn,
                &mut stmt,
                uncapped_opts,
                |s, &r, stage| stage.push(s, &[Parameter::from(r)]),
                |_, _, row| {
                    row_cell.set(row.get::<i32>(0)?);
                    Ok(PipelineControl::Continue)
                },
                |_, _, _| Ok(Ok(row_cell.get())),
                |_, cq| {
                    delivered.push((cq.user_data, cq.result.unwrap()));
                    PipelineControl::Continue
                },
            )
            .await
            .unwrap();
        assert_eq!(completed_non_empty, 1);
        assert_eq!(delivered, vec![(42, 777)]);

        // 2. 队列已满拒绝入队时，SubmitFuture 不得克隆调用方 Waker。
        #[derive(Debug, Clone)]
        struct NoopOp;
        impl BatchOperation<TcpTransport, ()> for NoopOp {
            type Request = i32;
            type Response = i32;
            type Error = Error;
            fn request_bytes(&self, _: &i32) -> usize {
                4
            }
            async fn execute_batch(
                &self,
                _: &mut Connection<TcpTransport>,
                _: &mut (),
                _: &BatchDeliverer<i32, i32>,
            ) -> SessionHygiene {
                SessionHygiene::Verified
            }
        }

        let pool = LocalPool::try_new(NonZeroUsize::new(1).unwrap(), 1, PoolReuse::VerifyOnRelease)
            .unwrap();
        let _ = pool.install(PoolEntry::new(conn, ())).unwrap();
        let held = pool.try_acquire().unwrap().unwrap();
        let limits = DispatchLimits::pipelined(
            NonZeroUsize::MIN,
            NonZeroUsize::new(4).unwrap(),
            NonZeroUsize::new(1).unwrap(),
            NonZeroUsize::new(64).unwrap(),
        )
        .unwrap();
        let dispatcher = BatchDispatcher::try_new(pool.clone(), NoopOp, limits).unwrap();

        let wake_arc = Arc::new(CountingWake {
            wakes: std::sync::atomic::AtomicUsize::new(0),
        });
        let waker = Waker::from(Arc::clone(&wake_arc));
        assert_eq!(Arc::strong_count(&wake_arc), 2);
        let mut cx = Context::from_waker(&waker);
        {
            let mut first_fut = std::pin::pin!(dispatcher.submit(1));
            assert!(first_fut.as_mut().poll(&mut cx).is_pending());
            assert_eq!(
                Arc::strong_count(&wake_arc),
                3,
                "首次挂起排队应克隆 1 次 Waker"
            );

            let mut overflow_fut = std::pin::pin!(dispatcher.submit(2));
            let res = overflow_fut.as_mut().poll(&mut cx);
            assert!(matches!(
                res,
                Poll::Ready(Err(SubmitError::Rejected(ref r))) if r.reason == RejectReason::QueueFull
            ));
            assert_eq!(
                Arc::strong_count(&wake_arc),
                3,
                "满队列立即拒绝时不得触发多余的 Waker::clone"
            );
        }
        assert_eq!(Arc::strong_count(&wake_arc), 2);

        let _ = held.release(SessionHygiene::Verified);
        dispatcher.close().unwrap();
        pool.close().await.unwrap();
        peer.join();
    });
}

/// 验证 `BatchRing::drive_streaming` 在 `OnError::DrainToReady` 复用、`OnError::RecoverExplicitly` 显式排空、
/// 中途取消 `Future` 与 `OnError::Discard` 丢弃连接四条路径下的双环对齐及连接状态转换。
#[test]
fn batch_ring_drive_streaming_error_policies_and_mid_await_drop() {
    use std::sync::mpsc::sync_channel;

    use compio_postgres::OnError;

    run_local(async {
        let (tx_peer_read, rx_peer_read) = sync_channel::<()>(1);
        let (tx_send_reply, rx_send_reply) = sync_channel::<()>(1);

        let peer = MockPeer::start(move |sock| {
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

            let read_one_bes_i32 = |s: &mut std::net::TcpStream| -> std::io::Result<i32> {
                let (b_tag, b_payload) = read_frontend_msg(s)?;
                assert_eq!(b_tag, b'B');
                let start = b_payload.len() - 8;
                let val = i32::from_be_bytes(b_payload[start..start + 4].try_into().unwrap());
                assert_eq!(read_frontend_msg(s)?.0, b'E');
                assert_eq!(read_frontend_msg(s)?.0, b'S');
                Ok(val)
            };
            let write_scalar_reply = |s: &mut std::net::TcpStream, v: i32| -> std::io::Result<()> {
                s.write_all(
                    &[
                        msg_bind_complete(),
                        msg_data_row(&[Some(&v.to_be_bytes())]),
                        msg_command_complete("SELECT 1"),
                        msg_ready(b'I'),
                    ]
                    .concat(),
                )
            };

            // 1. DrainToReady：2 条在途请求，第 1 条回调报错后客户端自动排空第 2 条，随后继续正常复用。
            let v1 = read_one_bes_i32(sock)?;
            let v2 = read_one_bes_i32(sock)?;
            write_scalar_reply(sock, v1)?;
            write_scalar_reply(sock, v2)?;
            // 验证复用：随后执行 1 条请求成功。
            let v_reuse = read_one_bes_i32(sock)?;
            write_scalar_reply(sock, v_reuse)?;

            // 2. RecoverExplicitly：max_inflight=1 仅发布 1 条，回调报错保留未发布的第 2 条于 SQ。
            let v_exp1 = read_one_bes_i32(sock)?;
            write_scalar_reply(sock, v_exp1)?;
            // recover_to_ready 后继续驱动保留的 SQ 第 2 条。
            let v_exp2 = read_one_bes_i32(sock)?;
            write_scalar_reply(sock, v_exp2)?;

            // 3. 中途取消 drive_streaming Future（同步确认对端已读完 BES，避免 Windows IOCP 重叠发送竞争）。
            let v_drop1 = read_one_bes_i32(sock)?;
            tx_peer_read.send(()).map_err(std::io::Error::other)?;
            rx_send_reply
                .recv_timeout(support::IO_DEADLINE)
                .map_err(std::io::Error::other)?;
            write_scalar_reply(sock, v_drop1)?;
            // recover_to_ready 后驱动留在 SQ 内的下一条。
            let v_drop2 = read_one_bes_i32(sock)?;
            write_scalar_reply(sock, v_drop2)?;

            // 4. OnError::Discard：回调报错后立即标记 DiscardOnly 并直接本地关闭，不发送 Terminate。
            let v_disc = read_one_bes_i32(sock)?;
            write_scalar_reply(sock, v_disc)?;
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let mut stmt = conn.prepare("SELECT $1::int4").await.unwrap();
        let mut ring = BatchRing::<i32, i32>::try_new(
            BatchRingLimits::streaming(
                NonZeroUsize::new(8).unwrap(),
                NonZeroUsize::new(8).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();

        // 1) OnError::DrainToReady 自动排空并保持连接与 BatchRing 可复用。
        ring.try_push(101, 10).unwrap();
        ring.try_push(102, 20).unwrap();
        let drain_opts = PipelineOptions::per_statement(
            NonZeroUsize::new(2).unwrap(),
            ExecutionScheduling::Uninterrupted,
        )
        .with_on_error(OnError::DrainToReady);
        let err_drain = ring
            .drive_streaming(
                &mut conn,
                &mut stmt,
                drain_opts,
                |s, &req, stage| stage.push(s, &[Parameter::from(req)]),
                |_, _, _| Err(Error::InvalidInput("halt_drain")),
                |_, _, _| Ok(Ok(0)),
                |_, _| PipelineControl::Continue,
            )
            .await
            .unwrap_err();
        assert!(matches!(err_drain, Error::InvalidInput("halt_drain")));
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);
        assert!(ring.sq_is_empty());

        ring.try_push(103, 25).unwrap();
        let last_row = Cell::new(0_i32);
        let mut got_cq = Vec::new();
        let done_reuse = ring
            .drive_streaming(
                &mut conn,
                &mut stmt,
                drain_opts,
                |s, &req, stage| stage.push(s, &[Parameter::from(req)]),
                |_, _, row| {
                    last_row.set(row.get::<i32>(0)?);
                    Ok(PipelineControl::Continue)
                },
                |_, _, _| Ok(Ok(last_row.get())),
                |_, cq| {
                    got_cq.push((cq.user_data, cq.result.unwrap()));
                    PipelineControl::Continue
                },
            )
            .await
            .unwrap();
        assert_eq!(done_reuse, 1);
        assert_eq!(got_cq, vec![(103, 25)]);

        // 2) OnError::RecoverExplicitly + conn.recover_to_ready() 保留未发布的后续 SQ 请求及关联 user_data。
        ring.try_push(201, 30).unwrap();
        ring.try_push(202, 40).unwrap();
        let explicit_opts =
            PipelineOptions::per_statement(NonZeroUsize::MIN, ExecutionScheduling::Uninterrupted)
                .with_on_error(OnError::RecoverExplicitly);
        let err_exp = ring
            .drive_streaming(
                &mut conn,
                &mut stmt,
                explicit_opts,
                |s, &req, stage| stage.push(s, &[Parameter::from(req)]),
                |_, _, _| Err(Error::InvalidInput("halt_explicit")),
                |_, _, _| Ok(Ok(0)),
                |_, _| PipelineControl::Continue,
            )
            .await
            .unwrap_err();
        assert!(matches!(err_exp, Error::InvalidInput("halt_explicit")));
        assert_eq!(conn.reuse_state(), ReuseState::Recoverable);
        assert_eq!(ring.sq_len(), 1);
        conn.recover_to_ready().await.unwrap();
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

        got_cq.clear();
        assert_eq!(
            ring.drive_streaming(
                &mut conn,
                &mut stmt,
                drain_opts,
                |s, &req, stage| stage.push(s, &[Parameter::from(req)]),
                |_, _, row| {
                    last_row.set(row.get::<i32>(0)?);
                    Ok(PipelineControl::Continue)
                },
                |_, _, _| Ok(Ok(last_row.get())),
                |_, cq| {
                    got_cq.push((cq.user_data, cq.result.unwrap()));
                    PipelineControl::Continue
                },
            )
            .await
            .unwrap(),
            1
        );
        assert_eq!(got_cq, vec![(202, 40)]);

        // 3) 中途在 `.await` 挂起处丢弃 drive_streaming Future，随后 recover_to_ready 并继续驱动剩余 SQ。
        ring.try_push(301, 60).unwrap();
        ring.try_push(302, 70).unwrap();
        let drop_opts =
            PipelineOptions::per_statement(NonZeroUsize::MIN, ExecutionScheduling::Uninterrupted)
                .with_on_error(OnError::RecoverExplicitly);
        {
            let mut fut = std::pin::pin!(ring.drive_streaming(
                &mut conn,
                &mut stmt,
                drop_opts,
                |s, &req, stage| stage.push(s, &[Parameter::from(req)]),
                |_, _, _| Ok(PipelineControl::Continue),
                |_, _, _| Ok(Ok(0)),
                |_, _| PipelineControl::Continue,
            ));
            let deadline = std::time::Instant::now() + support::IO_DEADLINE;
            loop {
                let step =
                    compio::time::timeout(std::time::Duration::from_millis(2), fut.as_mut()).await;
                assert!(
                    step.is_err(),
                    "对端放行响应前 drive_streaming 必须保持 Pending"
                );
                if rx_peer_read.try_recv().is_ok() {
                    break;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "等待模拟对端读取在途流式请求超时"
                );
            }
        }
        assert_eq!(conn.reuse_state(), ReuseState::Recoverable);
        assert_eq!(ring.sq_len(), 1);
        tx_send_reply.send(()).unwrap();
        conn.recover_to_ready().await.unwrap();
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

        got_cq.clear();
        assert_eq!(
            ring.drive_streaming(
                &mut conn,
                &mut stmt,
                drain_opts,
                |s, &req, stage| stage.push(s, &[Parameter::from(req)]),
                |_, _, row| {
                    last_row.set(row.get::<i32>(0)?);
                    Ok(PipelineControl::Continue)
                },
                |_, _, _| Ok(Ok(last_row.get())),
                |_, cq| {
                    got_cq.push((cq.user_data, cq.result.unwrap()));
                    PipelineControl::Continue
                },
            )
            .await
            .unwrap(),
            1
        );
        assert_eq!(got_cq, vec![(302, 70)]);

        // 4) OnError::Discard 遇到本地回调错误后直接标记连接 DiscardOnly。
        ring.try_push(401, 80).unwrap();
        let discard_opts =
            PipelineOptions::per_statement(NonZeroUsize::MIN, ExecutionScheduling::Uninterrupted)
                .with_on_error(OnError::Discard);
        let err_disc = ring
            .drive_streaming(
                &mut conn,
                &mut stmt,
                discard_opts,
                |s, &req, stage| stage.push(s, &[Parameter::from(req)]),
                |_, _, _| Err(Error::InvalidInput("halt_discard")),
                |_, _, _| Ok(Ok(0)),
                |_, _| PipelineControl::Continue,
            )
            .await
            .unwrap_err();
        assert!(matches!(err_disc, Error::InvalidInput("halt_discard")));
        assert_eq!(conn.reuse_state(), ReuseState::DiscardOnly);
        conn.close_local().await.unwrap();
        peer.join();
    });
}

/// 验证 `BatchRing` 在 `max_batch_size = 66`（超出 64 位内联去重掩码）下跨两轮 `drive_once` 的溢出位图去重与复位。
#[test]
fn batch_ring_overflow_dedup_bitmap_across_drive_once_rounds() {
    struct OverflowDedupOp;

    impl BatchRingOp<TcpTransport, PreparedStatement> for OverflowDedupOp {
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
            assert_eq!(batch.len(), 66);
            assert_eq!(completer.len(), 66);
            assert!(!completer.is_empty());
            let depth = NonZeroUsize::new(batch.len()).unwrap();
            let opts = PipelineOptions::per_statement(depth, ExecutionScheduling::Uninterrupted);
            let mut next_idx = 0_usize;
            let row_val = Cell::new(0_i32);
            connection
                .pipeline_window(
                    opts,
                    |stage| {
                        if let Some(&req) = batch.request(next_idx) {
                            next_idx += 1;
                            stage.push(stmt, &[Parameter::from(req)])
                        } else {
                            Ok(PipelineSupply::Exhausted)
                        }
                    },
                    |_idx, row| {
                        row_val.set(row.get::<i32>(0)?);
                        Ok(PipelineControl::Continue)
                    },
                    |idx, _ev| {
                        let val = row_val.get();
                        assert!(
                            completer.complete(idx, Ok(val)),
                            "第 {idx} 项首次交付必须返回 true"
                        );
                        if matches!(idx, 0 | 63 | 64 | 65) {
                            assert!(
                                !completer.complete(idx, Ok(val)),
                                "第 {idx} 项重复交付必须被位图拦截并返回 false"
                            );
                        }
                        Ok(PipelineControl::Continue)
                    },
                )
                .await?;
            assert!(!completer.complete(66, Ok(0)), "越界下标必须返回 false");
            Ok(())
        }
    }

    run_local(async {
        let peer = MockPeer::start(serve_scalar_connection);
        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let mut stmt = conn.prepare("SELECT $1::int4").await.unwrap();

        let limits = BatchRingLimits::new(
            NonZeroUsize::new(70).unwrap(),
            NonZeroUsize::new(70).unwrap(),
            NonZeroUsize::new(66).unwrap(),
        )
        .unwrap();
        let mut ring: BatchRing<i32, i32, Error> = BatchRing::try_new(limits).unwrap();
        assert_eq!(ring.sq_capacity(), 70);
        assert_eq!(ring.cq_capacity(), 70);
        assert_eq!(ring.max_batch_size(), 66);

        let mut op = OverflowDedupOp;
        for round in 0_u64..2 {
            let base_id = (round + 1) * 1000;
            for offset in 0_u64..66 {
                let req = i32::try_from(base_id + offset).unwrap();
                ring.try_push(base_id + offset, req).unwrap();
            }
            assert_eq!(
                ring.drive_once(&mut conn, &mut stmt, &mut op)
                    .await
                    .unwrap(),
                66
            );
            assert_eq!(ring.cq_len(), 66);
            for offset in 0_u64..66 {
                let entry = ring.try_pop().unwrap();
                assert_eq!(entry.user_data, base_id + offset);
                assert_eq!(
                    entry.result.unwrap(),
                    i32::try_from(base_id + offset).unwrap()
                );
            }
            assert!(ring.cq_is_empty());
        }

        conn.close().await.unwrap();
        peer.join();
    });
}

/// 验证 `Lease::{connection, state, state_mut}` 与跨物理环尾的 `SqBatch::{user_data, request_mut, get, get_mut}` 访问契约。
#[test]
fn lease_state_accessors_and_sq_batch_indexed_accessors() {
    struct InspectBatchOp;

    impl BatchRingOp<TcpTransport, PreparedStatement> for InspectBatchOp {
        type Request = String;
        type Response = String;
        type Error = Error;

        async fn execute_ring_batch(
            &mut self,
            connection: &mut Connection<TcpTransport>,
            stmt: &mut PreparedStatement,
            batch: &mut SqBatch<'_, Self::Request>,
            completer: &mut BatchRingCompleter<'_, Self::Response, Self::Error>,
        ) -> Result<(), Error> {
            assert_eq!(batch.user_data(batch.len()), None);
            assert_eq!(batch.request_mut(batch.len()), None);
            assert_eq!(batch.get(batch.len()), None);
            assert_eq!(batch.get_mut(batch.len()), None);

            for idx in 0..batch.len() {
                let uid = batch.user_data(idx).unwrap();
                {
                    let (got_id, got_ref) = batch.get(idx).unwrap();
                    assert_eq!(got_id, uid);
                    assert!(!got_ref.is_empty());
                }
                {
                    let req_mut = batch.request_mut(idx).unwrap();
                    req_mut.push_str("-mut");
                }
                let (got_id, taken) = {
                    let (id, req_mut) = batch.get_mut(idx).unwrap();
                    (id, std::mem::take(req_mut))
                };
                assert_eq!(got_id, uid);
                let echoed: i32 = connection
                    .query_one(stmt, &[Parameter::from(i32::try_from(idx).unwrap())])
                    .await?;
                assert_eq!(usize::try_from(echoed).unwrap(), idx);
                assert!(completer.complete(idx, Ok(taken)));
            }
            Ok(())
        }
    }

    run_local(async {
        let peer = MockPeer::start(serve_scalar_connection);
        let pool: LocalPool<TcpTransport, (usize, PreparedStatement)> =
            LocalPool::try_new(NonZeroUsize::MIN, 1, PoolReuse::VerifyOnRelease).unwrap();
        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let stmt = conn.prepare("SELECT $1::int4").await.unwrap();
        pool.install(PoolEntry::new(conn, (10, stmt))).unwrap();

        let mut lease = pool.try_acquire().unwrap().unwrap();
        assert_eq!(lease.connection().reuse_state(), ReuseState::ProtocolIdle);
        assert_eq!(lease.state().0, 10);
        lease.state_mut().0 += 5;
        assert_eq!(lease.state().0, 15);
        let _ = lease.release(SessionHygiene::Verified);

        let mut lease = pool.try_acquire().unwrap().unwrap();
        assert_eq!(lease.connection().reuse_state(), ReuseState::ProtocolIdle);
        assert_eq!(lease.state().0, 15);
        let (c, (_, s)) = lease.connection_and_state();

        // 容量 4 的环先推进 2 项令物理游标位于 2，再压入 3 项制造跨物理环尾的双段 SqBatch。
        let mut ring = BatchRing::<String, String, Error>::try_new(
            BatchRingLimits::new(
                NonZeroUsize::new(4).unwrap(),
                NonZeroUsize::new(4).unwrap(),
                NonZeroUsize::new(4).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        let mut op = InspectBatchOp;
        ring.try_push(1, "a".to_owned()).unwrap();
        ring.try_push(2, "b".to_owned()).unwrap();
        assert_eq!(ring.drive_once(c, s, &mut op).await.unwrap(), 2);
        assert_eq!(ring.drain().count(), 2);

        ring.try_push(10, "head0".to_owned()).unwrap();
        ring.try_push(20, "head1".to_owned()).unwrap();
        ring.try_push(30, "tail0".to_owned()).unwrap();
        assert_eq!(ring.drive_once(c, s, &mut op).await.unwrap(), 3);
        let collected: Vec<(u64, String)> = ring
            .drain()
            .map(|e| (e.user_data, e.result.unwrap()))
            .collect();
        assert_eq!(
            collected,
            vec![
                (10, "head0-mut".to_owned()),
                (20, "head1-mut".to_owned()),
                (30, "tail0-mut".to_owned()),
            ]
        );

        let _ = lease.release(SessionHygiene::Verified);
        pool.close().await.unwrap();
        peer.join();
    });
}

/// 验证：
/// 1. `BatchRing::drive_streaming` 在发包前置校验失败（非法 `member_limits`、跨 runtime 连接、连接处于 `Recoverable` / `DiscardOnly`）时完整保留 SQ 请求与 `user_data`；
/// 2. `SqBatchIter`、`SqBatchIterMut` 与 `CqDrain` 在跨物理环尾双段布局下的 `next_back` 双向迭代；
/// 3. `LocalPool::install` 的空槽耗尽（`Error::Limit`）、非空闲连接自动隔离（`InstallOutcome::Quarantined`）、跨 runtime 与已关闭拒绝边界。
#[test]
fn batch_ring_streaming_precheck_wraparound_double_ended_and_pool_install_boundaries() {
    use compio_postgres::{OnError, QueryLimits, QueryOptions, service::InstallOutcome};

    struct WrapReverseOp {
        check_three: bool,
    }

    impl BatchRingOp<TcpTransport, PreparedStatement> for WrapReverseOp {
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
            if self.check_three {
                // 验证只读 SqBatchIter 跨物理环尾的双向迭代。
                let mut it = batch.iter();
                assert_eq!(it.len(), 3);
                assert_eq!(it.next_back(), Some((30, &300)));
                assert_eq!(it.len(), 2);
                assert_eq!(it.next(), Some((10, &100)));
                assert_eq!(it.len(), 1);
                assert_eq!(it.next_back(), Some((20, &200)));
                assert_eq!(it.len(), 0);
                assert_eq!(it.next(), None);
                assert_eq!(it.next_back(), None);

                // 验证可变 SqBatchIterMut 跨物理环尾的双向迭代与原地修改。
                let mut it_mut = batch.iter_mut();
                let (id_back, v_back) = it_mut.next_back().unwrap();
                assert_eq!(id_back, 30);
                *v_back += 3;
                let (id_front, v_front) = it_mut.next().unwrap();
                assert_eq!(id_front, 10);
                *v_front += 1;
                let (id_mid, v_mid) = it_mut.next_back().unwrap();
                assert_eq!(id_mid, 20);
                *v_mid += 2;
                assert!(it_mut.next_back().is_none());
            }

            for (idx, (_, &req)) in batch.iter().enumerate() {
                let v: i32 = connection.query_one(stmt, &[Parameter::from(req)]).await?;
                assert!(completer.complete(idx, Ok(v)));
            }
            Ok(())
        }
    }

    // 1 & 2. drive_streaming 前置错误保留 SQ，以及跨物理环尾 SqBatchIter / CqDrain 双向迭代。
    let rt_other = compio::runtime::Runtime::new().unwrap();
    let (mut foreign_conn, foreign_peer) = block_on_local(&rt_other, async {
        let peer = MockPeer::start(complete_pg19_startup);
        let conn = Connection::connect_tcp(peer.config()).await.unwrap();
        (conn, peer)
    });

    run_local(async {
        let peer = MockPeer::start(serve_scalar_connection);
        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let mut stmt = conn.prepare("SELECT $1::int4").await.unwrap();

        let cap4 = NonZeroUsize::new(4).unwrap();
        let mut ring =
            BatchRing::<i32, i32, Error>::try_new(BatchRingLimits::new(cap4, cap4, cap4).unwrap())
                .unwrap();
        ring.try_push(1, 10).unwrap();
        ring.try_push(2, 20).unwrap();

        let bad_opts = PipelineOptions::per_statement(cap4, ExecutionScheduling::Uninterrupted)
            .with_member_limits(QueryLimits {
                max_control_messages: 0,
                ..QueryLimits::short_queries()
            });
        let bad_err = ring
            .drive_streaming(
                &mut conn,
                &mut stmt,
                bad_opts,
                |s, &r, stage| stage.push(s, &[Parameter::from(r)]),
                |_, _, _| Ok(PipelineControl::Continue),
                |_, _, _| Ok(Ok(0)),
                |_, _| PipelineControl::Continue,
            )
            .await
            .unwrap_err();
        assert!(matches!(bad_err, Error::InvalidInput(_)));
        assert_eq!(ring.sq_len(), 2, "非法限额前置拒绝后 SQ 必须原样保留");

        let ok_opts = PipelineOptions::per_statement(cap4, ExecutionScheduling::Uninterrupted);
        let wrong_rt_err = ring
            .drive_streaming(
                &mut foreign_conn,
                &mut stmt,
                ok_opts,
                |s, &r, stage| stage.push(s, &[Parameter::from(r)]),
                |_, _, _| Ok(PipelineControl::Continue),
                |_, _, _| Ok(Ok(0)),
                |_, _| PipelineControl::Continue,
            )
            .await
            .unwrap_err();
        assert!(matches!(wrong_rt_err, Error::WrongRuntime));
        assert_eq!(ring.sq_len(), 2, "WrongRuntime 前置拒绝后 SQ 必须原样保留");

        // 连接处于 Recoverable（未排空挂起交换）时，drive_streaming 必须返回 Error::Busy 且保留 SQ。
        let recover_opts = QueryOptions::new(
            QueryLimits::short_queries(),
            ExecutionScheduling::Uninterrupted,
            OnError::RecoverExplicitly,
        );
        drop(
            conn.query_for_each_with(&stmt, &[Parameter::from(77_i32)], recover_opts, |_| {
                Err(Error::InvalidInput("halt_precheck"))
            })
            .await
            .unwrap_err(),
        );
        assert_eq!(conn.reuse_state(), ReuseState::Recoverable);
        let busy_err = ring
            .drive_streaming(
                &mut conn,
                &mut stmt,
                ok_opts,
                |s, &r, stage| stage.push(s, &[Parameter::from(r)]),
                |_, _, _| Ok(PipelineControl::Continue),
                |_, _, _| Ok(Ok(0)),
                |_, _| PipelineControl::Continue,
            )
            .await
            .unwrap_err();
        assert!(matches!(busy_err, Error::Busy));
        assert_eq!(ring.sq_len(), 2, "Recoverable 前置拒绝后 SQ 必须原样保留");
        conn.recover_to_ready().await.unwrap();
        assert_eq!(conn.reuse_state(), ReuseState::ProtocolIdle);

        // 连接处于 DiscardOnly 时，drive_streaming 必须返回 Error::Broken 且保留 SQ。
        let discard_peer = MockPeer::start(serve_scalar_connection);
        let mut discard_conn = Connection::connect_tcp(discard_peer.config())
            .await
            .unwrap();
        let mut discard_stmt = discard_conn.prepare("SELECT $1::int4").await.unwrap();
        let discard_opts = QueryOptions::new(
            QueryLimits::short_queries(),
            ExecutionScheduling::Uninterrupted,
            OnError::Discard,
        );
        drop(
            discard_conn
                .query_for_each_with(
                    &discard_stmt,
                    &[Parameter::from(88_i32)],
                    discard_opts,
                    |_| Err(Error::InvalidInput("discard_precheck")),
                )
                .await
                .unwrap_err(),
        );
        assert_eq!(discard_conn.reuse_state(), ReuseState::DiscardOnly);
        let broken_err = ring
            .drive_streaming(
                &mut discard_conn,
                &mut discard_stmt,
                ok_opts,
                |s, &r, stage| stage.push(s, &[Parameter::from(r)]),
                |_, _, _| Ok(PipelineControl::Continue),
                |_, _, _| Ok(Ok(0)),
                |_, _| PipelineControl::Continue,
            )
            .await
            .unwrap_err();
        assert!(matches!(broken_err, Error::Broken));
        assert_eq!(ring.sq_len(), 2, "DiscardOnly 前置拒绝后 SQ 必须原样保留");
        discard_conn.close_local().await.unwrap();
        discard_peer.join();

        // 排空这 2 项，验证前置错误未损坏已入环的请求载荷与关联 user_data。
        let last_val = Cell::new(0_i32);
        let mut pre_delivered = Vec::new();
        let driven_2 = ring
            .drive_streaming(
                &mut conn,
                &mut stmt,
                ok_opts,
                |s, &r, stage| stage.push(s, &[Parameter::from(r)]),
                |_, _, row| {
                    last_val.set(row.get::<i32>(0)?);
                    Ok(PipelineControl::Continue)
                },
                |_, _, _| Ok(Ok(last_val.get())),
                |_, cq| {
                    pre_delivered.push((cq.user_data, cq.result.unwrap()));
                    PipelineControl::Continue
                },
            )
            .await
            .unwrap();
        assert_eq!(driven_2, 2);
        assert_eq!(pre_delivered, vec![(1, 10), (2, 20)]);

        // 新建容量 4 的双环，先通过 drive_once + drain 推进 2 项，使 SQ 与 CQ 物理头尾游标均精确停在下标 2。
        let mut op = WrapReverseOp { check_three: false };
        let mut wrap_ring =
            BatchRing::<i32, i32, Error>::try_new(BatchRingLimits::new(cap4, cap4, cap4).unwrap())
                .unwrap();
        wrap_ring.try_push(3, 30).unwrap();
        wrap_ring.try_push(4, 40).unwrap();
        assert_eq!(
            wrap_ring
                .drive_once(&mut conn, &mut stmt, &mut op)
                .await
                .unwrap(),
            2
        );
        assert_eq!(wrap_ring.drain().count(), 2);

        // 压入 3 项同时制造 SQ 与 CQ 跨物理环尾 [2, 3] + [0] 双段布局。
        op.check_three = true;
        wrap_ring.try_push(10, 100).unwrap();
        wrap_ring.try_push(20, 200).unwrap();
        wrap_ring.try_push(30, 300).unwrap();
        assert_eq!(
            wrap_ring
                .drive_once(&mut conn, &mut stmt, &mut op)
                .await
                .unwrap(),
            3
        );
        assert_eq!(wrap_ring.cq_len(), 3);
        {
            let mut drain = wrap_ring.drain();
            assert_eq!(drain.len(), 3);
            let b1 = drain.next_back().unwrap();
            assert_eq!((b1.user_data, b1.result.unwrap()), (30, 303));
            let f1 = drain.next().unwrap();
            assert_eq!((f1.user_data, f1.result.unwrap()), (10, 101));
            let b2 = drain.next_back().unwrap();
            assert_eq!((b2.user_data, b2.result.unwrap()), (20, 202));
            assert!(drain.next().is_none());
            assert!(drain.next_back().is_none());
        }
        assert!(wrap_ring.cq_is_empty());

        conn.close().await.unwrap();
        peer.join();
    });

    // 3. LocalPool::install 边界：跨 runtime、非空闲连接自动隔离、满池拒绝与已关闭拒绝。
    run_local(async {
        let peer1 = MockPeer::start(complete_pg19_startup);
        let peer2 = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            assert_eq!(read_frontend_msg(sock)?.0, b'Q');
            sock.write_all(&[msg_command_complete("BEGIN"), msg_ready(b'T')].concat())?;
            assert_eq!(read_frontend_msg(sock)?.0, b'Q');
            sock.write_all(&[msg_command_complete("ROLLBACK"), msg_ready(b'I')].concat())?;
            assert_eq!(read_frontend_msg(sock)?.0, b'X');
            Ok(())
        });

        let pool: LocalPool<TcpTransport, ()> =
            LocalPool::try_new(NonZeroUsize::MIN, 0, PoolReuse::VerifyOnRelease).unwrap();

        // 跨 runtime 连接安装必须返回 WrongRuntime，且不消耗空槽。
        assert!(matches!(
            pool.install(PoolEntry::new(foreign_conn, ())),
            Err(Error::WrongRuntime)
        ));
        assert_eq!(pool.occupancy().ready, 0);

        let conn1 = Connection::connect_tcp(peer1.config()).await.unwrap();
        let mut conn2 = Connection::connect_tcp(peer2.config()).await.unwrap();
        {
            let _tx = conn2.begin().await.unwrap();
        }
        assert_eq!(conn2.reuse_state(), ReuseState::Recoverable);

        // 非空闲连接安装进空槽必须自动归入隔离区（InstallOutcome::Quarantined）。
        assert_eq!(
            pool.install(PoolEntry::new(conn2, ())).unwrap(),
            InstallOutcome::Quarantined
        );
        assert_eq!(pool.occupancy().ready, 0);
        assert_eq!(pool.occupancy().quarantined, 1);

        // 容量 1 的池已被该隔离连接占满，再次 install 必须返回 Error::Limit。
        assert!(matches!(
            pool.install(PoolEntry::new(conn1, ())),
            Err(Error::Limit(_))
        ));

        // 取出隔离连接显式回滚修复后归还，变为 ready = 1。
        let mut maint = pool.try_acquire_quarantined().unwrap().unwrap();
        maint.entry_mut().connection.rollback().await.unwrap();
        maint.return_repaired().unwrap();
        assert_eq!(pool.occupancy().ready, 1);
        assert_eq!(pool.occupancy().quarantined, 0);

        pool.close().await.unwrap();
        // 已关闭的池调用 install 必须返回 Error::Broken。
        let peer3 = MockPeer::start(complete_pg19_startup);
        let conn3 = Connection::connect_tcp(peer3.config()).await.unwrap();
        assert!(matches!(
            pool.install(PoolEntry::new(conn3, ())),
            Err(Error::Broken)
        ));

        peer1.join();
        peer2.join();
        peer3.join();
    });

    block_on_local(&rt_other, async {
        foreign_peer.join();
    });
}
