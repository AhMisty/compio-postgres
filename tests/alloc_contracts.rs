//! 稳态堆分配契约测试（独占进程 `#[global_allocator]`，验证关键热路径零/有界堆分配）。
//!
//! 模拟对端预先准备响应，并在测量期间使用栈缓冲收发。进程计数包含客户端及 Compio 驱动的分配。
//!
//! 运行命令：
//!
//! ```sh
//! cargo test --locked --release --test alloc_contracts -- --ignored --test-threads=1
//! ```
#![expect(
    clippy::unwrap_used,
    clippy::panic,
    reason = "集成测试断言允许直接解包"
)]

mod support;

use std::{
    alloc::{GlobalAlloc, Layout, System},
    io::{Read, Write},
    sync::atomic::{AtomicUsize, Ordering},
};

use compio_postgres::{
    AllocationPolicy, CommandTagText, Connection, Executor, OwnedBatch,
    protocol::{
        BackendMessage, FrameParse, encode_copy_data_batch, encode_flush, encode_simple_query,
        encode_sync, parse_backend, parse_command_tag, parse_frame,
    },
    types::{Decode, Format, Oid, Parameter, RawValue},
};
use support::{
    MockPeer, complete_pg19_startup, msg_bind_complete, msg_command_complete, msg_data_row,
    msg_param_desc, msg_parse_complete, msg_ready, msg_row_desc, read_frontend_msg, run_local,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AllocStats {
    allocations: usize,
    deallocations: usize,
    reallocations: usize,
    bytes_allocated: usize,
    bytes_deallocated: usize,
    bytes_reallocated: isize,
}

struct CountingAlloc {
    allocations: AtomicUsize,
    deallocations: AtomicUsize,
    reallocations: AtomicUsize,
    bytes_allocated: AtomicUsize,
    bytes_deallocated: AtomicUsize,
    bytes_reallocated_pos: AtomicUsize,
    bytes_reallocated_neg: AtomicUsize,
}

impl CountingAlloc {
    const fn new() -> Self {
        Self {
            allocations: AtomicUsize::new(0),
            deallocations: AtomicUsize::new(0),
            reallocations: AtomicUsize::new(0),
            bytes_allocated: AtomicUsize::new(0),
            bytes_deallocated: AtomicUsize::new(0),
            bytes_reallocated_pos: AtomicUsize::new(0),
            bytes_reallocated_neg: AtomicUsize::new(0),
        }
    }

    fn snapshot(&self) -> (usize, usize, usize, usize, usize, usize, usize) {
        std::sync::atomic::fence(Ordering::SeqCst);
        let snap = (
            self.allocations.load(Ordering::SeqCst),
            self.deallocations.load(Ordering::SeqCst),
            self.reallocations.load(Ordering::SeqCst),
            self.bytes_allocated.load(Ordering::SeqCst),
            self.bytes_deallocated.load(Ordering::SeqCst),
            self.bytes_reallocated_pos.load(Ordering::SeqCst),
            self.bytes_reallocated_neg.load(Ordering::SeqCst),
        );
        std::sync::atomic::fence(Ordering::SeqCst);
        snap
    }
}

#[expect(
    unsafe_code,
    reason = "Rust 标准库 GlobalAlloc 为 unsafe trait，仅用于集成测试进程级堆分配契约统计"
)]
// SAFETY: CountingAlloc 将全部内存分配与释放操作原样委托给标准库 std::alloc::System，
// 仅在调用前后更新 SeqCst 原子统计计数，不修改指针、对齐或生命周期契约。
unsafe impl GlobalAlloc for CountingAlloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: 由调用方保证 layout 满足 GlobalAlloc::alloc 非零前置条件，原样转发给 System。
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            self.allocations.fetch_add(1, Ordering::SeqCst);
            self.bytes_allocated
                .fetch_add(layout.size(), Ordering::SeqCst);
        }
        ptr
    }

    #[inline]
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: 由调用方保证 layout 满足 GlobalAlloc::alloc_zeroed 非零前置条件，原样转发给 System。
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            self.allocations.fetch_add(1, Ordering::SeqCst);
            self.bytes_allocated
                .fetch_add(layout.size(), Ordering::SeqCst);
        }
        ptr
    }

    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        self.deallocations.fetch_add(1, Ordering::SeqCst);
        self.bytes_deallocated
            .fetch_add(layout.size(), Ordering::SeqCst);
        // SAFETY: ptr 与 layout 来自同一底层 System 分配器并满足 GlobalAlloc::dealloc 前置条件。
        unsafe { System.dealloc(ptr, layout) };
    }

    #[inline]
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: ptr、layout 与 new_size 由调用方保证满足 GlobalAlloc::realloc 前置条件。
        let out = unsafe { System.realloc(ptr, layout, new_size) };
        if !out.is_null() {
            self.reallocations.fetch_add(1, Ordering::SeqCst);
            if new_size >= layout.size() {
                self.bytes_reallocated_pos
                    .fetch_add(new_size - layout.size(), Ordering::SeqCst);
            } else {
                self.bytes_reallocated_neg
                    .fetch_add(layout.size() - new_size, Ordering::SeqCst);
            }
        }
        out
    }
}

struct Region<'a> {
    alloc: &'a CountingAlloc,
    before: (usize, usize, usize, usize, usize, usize, usize),
}

impl<'a> Region<'a> {
    fn new(alloc: &'a CountingAlloc) -> Self {
        Self {
            alloc,
            before: alloc.snapshot(),
        }
    }

    fn change(&self) -> AllocStats {
        let after = self.alloc.snapshot();
        let pos = after.5.wrapping_sub(self.before.5);
        let neg = after.6.wrapping_sub(self.before.6);
        let bytes_reallocated = if pos >= neg {
            isize::try_from(pos - neg).unwrap_or(isize::MAX)
        } else {
            -isize::try_from(neg - pos).unwrap_or(isize::MAX)
        };
        AllocStats {
            allocations: after.0.wrapping_sub(self.before.0),
            deallocations: after.1.wrapping_sub(self.before.1),
            reallocations: after.2.wrapping_sub(self.before.2),
            bytes_allocated: after.3.wrapping_sub(self.before.3),
            bytes_deallocated: after.4.wrapping_sub(self.before.4),
            bytes_reallocated,
        }
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc::new();

/// 单次完成式套接字往返中 Compio 底层驱动自身的分配上界：
/// - Linux `io_uring` 与 Windows IOCP 复用完成队列缓冲，单次往返不超过 4 次 `RawOp` 级分配；
/// - macOS / BSD `polling`（`kqueue`）后端每次 `Proactor::poll` 额外构造一次临时 `polling::Events` 缓冲，单次往返不超过 6 次驱动分配。
const COMPIO_DRIVER_ALLOCS_PER_ROUNDTRIP: usize = if cfg!(any(target_os = "linux", windows)) {
    4
} else {
    6
};

/// 零堆分配读取一条短前端消息（固定栈缓冲），避免模拟对端污染进程级分配统计。
fn read_frontend_zero_alloc(sock: &mut impl Read, scratch: &mut [u8; 256]) -> std::io::Result<u8> {
    let mut hdr = [0_u8; 5];
    sock.read_exact(&mut hdr)?;
    let [tag, b1, b2, b3, b4] = hdr;
    let len = usize::try_from(u32::from_be_bytes([b1, b2, b3, b4])).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "前端消息长度超出 usize")
    })?;
    let body_len = len.checked_sub(4).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "前端消息长度小于 4")
    })?;
    let dst = scratch.get_mut(..body_len).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "前端消息载荷超出零分配栈缓冲上限",
        )
    })?;
    sock.read_exact(dst)?;
    Ok(tag)
}

#[test]
#[ignore = "独占进程级分配器统计，须使用 -- --ignored --test-threads=1 运行"]
fn encode_copy_data_batch_steady_state_zero_allocations() {
    let chunks: &[&[u8]] = &[b"row-1\n", b"row-2\n", b"row-3\n", b"row-4\n"];
    let mut dst = Vec::with_capacity(256);
    // 预热。
    let _ = encode_copy_data_batch(&mut dst, chunks, 256).unwrap();

    let region = Region::new(&GLOBAL);
    for _ in 0..100 {
        dst.clear();
        let written = encode_copy_data_batch(&mut dst, chunks, 256).unwrap();
        assert_eq!(written, 24);
        assert_eq!(dst.len(), 44);
    }
    let stats = region.change();
    assert_eq!(
        (stats.allocations, stats.reallocations),
        (0, 0),
        "预分配缓冲下的 encode_copy_data_batch 稳态必须严格零堆分配，实际 {stats:?}"
    );
}

#[test]
#[ignore = "独占进程级分配器统计，须使用 -- --ignored --test-threads=1 运行"]
fn protocol_codec_command_tag_and_owned_batch_fixed_zero_allocations() {
    let data_frame = msg_data_row(&[Some(&42_i32.to_be_bytes())]);
    let cmd_frame = msg_command_complete("INSERT 0 18446744073709551615");
    let mut batch = OwnedBatch::with_capacity(4096, 1024, 16, AllocationPolicy::Fixed).unwrap();
    let mut tx_buf = Vec::with_capacity(256);

    // 预热静态路径。
    batch.clear_for_reuse();
    drop(CommandTagText::new("SELECT 1"));

    let region = Region::new(&GLOBAL);
    for _ in 0..200 {
        tx_buf.clear();
        encode_simple_query(&mut tx_buf, "SELECT 1", 256).unwrap();
        encode_flush(&mut tx_buf, 256).unwrap();
        encode_sync(&mut tx_buf, 256).unwrap();

        let frame = match parse_frame(&data_frame, 4096).unwrap() {
            FrameParse::Complete { frame, .. } => frame,
            FrameParse::Incomplete => panic!("预期完整 DataRow 帧"),
        };
        let row = match parse_backend(frame).unwrap() {
            BackendMessage::DataRow(r) => r,
            other => panic!("预期 DataRow，实际 {other:?}"),
        };
        let field = row.iter().next().unwrap();
        let val = i32::decode(RawValue {
            oid: Oid::INT4,
            format: Format::Binary,
            bytes: field,
        })
        .unwrap();
        assert_eq!(val, 42);

        let c_frame = match parse_frame(&cmd_frame, 4096).unwrap() {
            FrameParse::Complete { frame, .. } => frame,
            FrameParse::Incomplete => panic!("预期完整 CommandComplete 帧"),
        };
        let tag_str = match parse_backend(c_frame).unwrap() {
            BackendMessage::CommandComplete(t) => t,
            other => panic!("预期 CommandComplete，实际 {other:?}"),
        };
        let parsed = parse_command_tag(tag_str).unwrap();
        assert_eq!(parsed.rows_affected(), Some(u64::MAX));
        let owned_tag = CommandTagText::new(tag_str);
        assert_eq!(owned_tag.as_str(), "INSERT 0 18446744073709551615");

        batch.clear_for_reuse();
    }
    let stats = region.change();
    assert_eq!(
        (stats.allocations, stats.reallocations),
        (0, 0),
        "协议编解码、标量解码、内联 CommandTagText 与 OwnedBatch::clear_for_reuse 必须严格零堆分配，实际 {stats:?}"
    );
}

#[test]
#[ignore = "独占进程级分配器统计，须使用 -- --ignored --test-threads=1 运行"]
fn scalar_query_and_owned_batch_reuse_zero_steady_allocations() {
    run_local(async {
        const ROUNDS: usize = 32;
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

            // 预构造稳态复用响应字节，稳态循环全程零堆分配！
            let mut static_reply = Vec::new();
            static_reply.extend_from_slice(&msg_bind_complete());
            static_reply.extend_from_slice(&msg_data_row(&[Some(&42_i32.to_be_bytes())]));
            static_reply.extend_from_slice(&msg_command_complete("SELECT 1"));
            static_reply.extend_from_slice(&msg_ready(b'I'));
            let mut scratch = [0_u8; 256];

            for _ in 0..(2 + ROUNDS * 2) {
                for expected in *b"BES" {
                    assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, expected);
                }
                sock.write_all(&static_reply)?;
            }

            assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, b'X');
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let stmt = conn.prepare("SELECT $1::int4 AS v").await.unwrap();
        let mut batch = OwnedBatch::with_capacity(4096, 1024, 16, AllocationPolicy::Fixed).unwrap();

        // 预热，完成收发缓冲、OwnedBatch 与对端状态稳定。
        let _: i32 = conn
            .query_one(&stmt, &[Parameter::from(0_i32)])
            .await
            .unwrap();
        drop(
            conn.query_collect_into(&stmt, &[Parameter::from(1_i32)], &mut batch)
                .await
                .unwrap(),
        );

        let region = Region::new(&GLOBAL);
        for i in 0_i32..i32::try_from(ROUNDS).unwrap() {
            let v: i32 = conn.query_one(&stmt, &[Parameter::from(i)]).await.unwrap();
            assert_eq!(v, 42);
            let comp = conn
                .query_collect_into(&stmt, &[Parameter::from(i)], &mut batch)
                .await
                .unwrap();
            assert_eq!(comp.rows_returned, 1);
            assert_eq!(batch.rows().next().unwrap().get::<i32>(0).unwrap(), 42);
        }
        let stats = region.change();
        assert_eq!(
            stats.reallocations, 0,
            "稳态标量查询与 OwnedBatch Fixed 复用不得发生任何缓冲重分配，实际 {stats:?}"
        );
        assert_eq!(
            stats.allocations, stats.deallocations,
            "稳态查询不得残留未释放堆分配，实际 {stats:?}"
        );
        // 预算仅包含 Compio 底层驱动自身的收发提交与平台事件轮询开销。
        assert!(
            stats.allocations <= ROUNDS * 2 * COMPIO_DRIVER_ALLOCS_PER_ROUNDTRIP,
            "稳态 64 次查询堆分配超过 Compio 驱动有界预算（<= {}），实际 {stats:?}",
            ROUNDS * 2 * COMPIO_DRIVER_ALLOCS_PER_ROUNDTRIP
        );

        conn.close().await.unwrap();
        peer.join();
    });
}

#[cfg(feature = "service")]
#[test]
#[ignore = "独占进程级分配器统计，须使用 -- --ignored --test-threads=1 运行"]
fn batch_ring_construction_has_zero_scratch_overhead_and_exact_overflow_bitmap() {
    use compio_postgres::service::{BatchRing, BatchRingLimits};
    use std::num::NonZeroUsize;
    let allocated = |capacity: usize, batch: usize| {
        let capacity = NonZeroUsize::new(capacity).unwrap();
        let limits =
            BatchRingLimits::new(capacity, capacity, NonZeroUsize::new(batch).unwrap()).unwrap();
        let region = Region::new(&GLOBAL);
        let ring = std::hint::black_box(BatchRing::<u32, u32, ()>::try_new(limits).unwrap());
        let stats = region.change();
        assert_eq!(stats.reallocations, 0, "双环构造不应触发重分配");
        let bytes = stats.bytes_allocated;
        drop(ring);
        bytes
    };
    // SoA 零拷贝双段借用无需暂存批缓冲或单批 ID 拷贝缓冲，64 项以内使用内联 u64 位图去重（0 额外字节）。
    let batch_64 = allocated(4096, 64);
    let batch_1 = allocated(4096, 1);
    assert_eq!(
        batch_64, batch_1,
        "64 项以内单批上限不应引入任何暂存缓冲开销：{batch_64} vs {batch_1}"
    );
    let batch_192 = allocated(4096, 192);
    assert_eq!(
        batch_192 - batch_64,
        2 * size_of::<u64>(),
        "超出 64 项的部分仅按每 64 项分配 1 个 u64 去重字"
    );
    // 请求额外一个槽不应让两个环一起翻倍；留出分配器向上取整的余量。
    let base = allocated(4096, 1);
    let next = allocated(4097, 1);
    assert!(
        next >= base && next - base < base / 2,
        "越过二次幂边界时双环分配从 {base} 字节增加至 {next} 字节",
    );
}

#[cfg(feature = "service")]
#[test]
#[ignore = "独占进程级分配器统计，须使用 -- --ignored --test-threads=1 运行"]
fn batch_ring_sq_cq_steady_state_zero_allocations() {
    use std::num::NonZeroUsize;

    use compio_postgres::{
        Error, ExecutionScheduling, PipelineControl, PipelineMemberEvent, PipelineOptions,
        PipelineSupply, PreparedStatement, TcpTransport,
        service::{BatchRing, BatchRingCompleter, BatchRingLimits, BatchRingOp, CqEntry, SqBatch},
    };

    struct ZeroAllocRingOp;

    impl BatchRingOp<TcpTransport, PreparedStatement> for ZeroAllocRingOp {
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
                NonZeroUsize::new(4).unwrap(),
                ExecutionScheduling::Uninterrupted,
            );
            let val = std::cell::Cell::new(None::<i32>);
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
                        if let PipelineMemberEvent::Completed(_) = ev {
                            assert!(completer.complete(i, Ok(val.take().unwrap_or(-1))));
                        }
                        Ok(PipelineControl::Continue)
                    },
                )
                .await
        }
    }

    run_local(async {
        const ROUNDS: usize = 20;
        const BATCH: usize = 4;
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

            // 预构造整批静态合并响应，模拟真实流水线同包回传且稳态对端零分配。
            let mut single_reply = Vec::new();
            single_reply.extend_from_slice(&msg_bind_complete());
            single_reply.extend_from_slice(&msg_data_row(&[Some(&77_i32.to_be_bytes())]));
            single_reply.extend_from_slice(&msg_command_complete("SELECT 1"));
            single_reply.extend_from_slice(&msg_ready(b'I'));
            let mut batch_reply = Vec::with_capacity(single_reply.len() * BATCH);
            for _ in 0..BATCH {
                batch_reply.extend_from_slice(&single_reply);
            }
            let mut scratch = [0_u8; 256];

            for _ in 0..(ROUNDS + 2) {
                for _ in 0..BATCH {
                    assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, b'B');
                    assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, b'E');
                    assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, b'S');
                }
                sock.write_all(&batch_reply)?;
            }
            assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, b'X');
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let mut stmt = conn.prepare("SELECT $1::int4").await.unwrap();
        let limits = BatchRingLimits::new(
            NonZeroUsize::new(8).unwrap(),
            NonZeroUsize::new(8).unwrap(),
            NonZeroUsize::new(BATCH).unwrap(),
        )
        .unwrap();
        let mut ring: BatchRing<i32, i32, Error> = BatchRing::try_new(limits).unwrap();
        let mut op = ZeroAllocRingOp;
        let mut out: Vec<CqEntry<i32, Error>> = Vec::with_capacity(BATCH);

        // 预热 2 轮，确保底层 Compio 运行时任务/I/O 槽位与连接缓冲完全稳定。
        for _ in 0..2 {
            for b in 0..BATCH {
                ring.try_push(u64::try_from(b).unwrap(), i32::try_from(b).unwrap())
                    .unwrap();
            }
            ring.drive_once(&mut conn, &mut stmt, &mut op)
                .await
                .unwrap();
            out.clear();
            ring.drain_completions(&mut out).unwrap();
        }

        // 验证 SQ 压入与 CQ 收割本身严格 0 堆分配，驱动全过程零重分配且分配严格有界。
        let mut ring_ops_allocs = 0_usize;
        let region_total = Region::new(&GLOBAL);
        for round in 0..ROUNDS {
            let push_region = Region::new(&GLOBAL);
            for b in 0..BATCH {
                ring.try_push(
                    u64::try_from(round * BATCH + b).unwrap(),
                    i32::try_from(b).unwrap(),
                )
                .unwrap();
            }
            ring_ops_allocs += push_region.change().allocations;

            let driven = ring
                .drive_once(&mut conn, &mut stmt, &mut op)
                .await
                .unwrap();
            assert_eq!(driven, BATCH);

            let pop_region = Region::new(&GLOBAL);
            out.clear();
            let drained = ring.drain_completions(&mut out).unwrap();
            ring_ops_allocs += pop_region.change().allocations;
            assert_eq!(drained, BATCH);
            for (b, item) in out.iter().enumerate() {
                assert_eq!(item.user_data, u64::try_from(round * BATCH + b).unwrap());
                assert_eq!(*item.result.as_ref().unwrap(), 77);
            }
        }
        let stats = region_total.change();
        assert_eq!(
            ring_ops_allocs, 0,
            "BatchRing SQ 压入与 CQ 批量收割必须严格零堆分配"
        );
        assert_eq!(
            stats.reallocations, 0,
            "BatchRing 稳态驱动不得发生任何缓冲重分配，实际 {stats:?}"
        );
        // 流水线在途追踪与命令完成标签均已稳态零分配，整批合包收发仅产生常数级 Compio 驱动 I/O 分配（与 BATCH 无关）。
        assert!(
            stats.allocations <= ROUNDS * 6,
            "BatchRing 稳态分配超出与批宽无关的常规模态预算（<= {}），实际 {stats:?}",
            ROUNDS * 6
        );

        conn.close().await.unwrap();
        peer.join();
    });
}

#[cfg(feature = "service")]
#[test]
#[ignore = "独占进程级分配器统计，须使用 -- --ignored --test-threads=1 运行"]
fn batch_ring_drive_streaming_steady_state_zero_reallocations() {
    use std::num::NonZeroUsize;

    use compio_postgres::{
        Error, ExecutionScheduling, PipelineControl, PipelineMemberEvent, PipelineOptions,
        service::{BatchRing, BatchRingLimits},
    };

    run_local(async {
        const WINDOW: usize = 4;
        const WARMUP_TOTAL: usize = 8;
        const MEASURED_TOTAL: usize = 64;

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

            let mut single_reply = Vec::new();
            single_reply.extend_from_slice(&msg_bind_complete());
            single_reply.extend_from_slice(&msg_data_row(&[Some(&99_i32.to_be_bytes())]));
            single_reply.extend_from_slice(&msg_command_complete("SELECT 1"));
            single_reply.extend_from_slice(&msg_ready(b'I'));
            let mut scratch = [0_u8; 256];

            for _ in 0..(WARMUP_TOTAL + MEASURED_TOTAL) {
                assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, b'B');
                assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, b'E');
                assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, b'S');
                sock.write_all(&single_reply)?;
            }
            assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, b'X');
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        let mut stmt = conn.prepare("SELECT $1::int4").await.unwrap();
        let limits = BatchRingLimits::new(
            NonZeroUsize::new(8).unwrap(),
            NonZeroUsize::new(8).unwrap(),
            NonZeroUsize::new(WINDOW).unwrap(),
        )
        .unwrap();
        let mut ring: BatchRing<i32, i32, Error> = BatchRing::try_new(limits).unwrap();
        let opts = PipelineOptions::per_statement(
            NonZeroUsize::new(WINDOW).unwrap(),
            ExecutionScheduling::Uninterrupted,
        );

        // 预热流式双环，稳定内部请求映射槽与连接收发缓冲。
        let mut pushed_w = 0_usize;
        for _ in 0..WINDOW.min(WARMUP_TOTAL) {
            ring.try_push(
                u64::try_from(pushed_w).unwrap(),
                i32::try_from(pushed_w).unwrap(),
            )
            .unwrap();
            pushed_w += 1;
        }
        let last_w = std::cell::Cell::new(None::<i32>);
        let done_w = ring
            .drive_streaming(
                &mut conn,
                &mut stmt,
                opts,
                |s, &req, stage| stage.push(s, &[Parameter::from(req)]),
                |_s, _idx, row| {
                    last_w.set(Some(row.get::<i32>(0)?));
                    Ok(PipelineControl::Continue)
                },
                |_s, _idx, ev| match ev {
                    PipelineMemberEvent::Completed(_) => Ok(Ok(last_w.take().unwrap())),
                    PipelineMemberEvent::DatabaseError(e) => Ok(Err(Error::Database(e))),
                    PipelineMemberEvent::Skipped => Ok(Err(Error::Broken)),
                },
                |sub, cq| {
                    assert_eq!(cq.result.unwrap(), 99);
                    if pushed_w < WARMUP_TOTAL {
                        sub.try_push(
                            u64::try_from(pushed_w).unwrap(),
                            i32::try_from(pushed_w).unwrap(),
                        )
                        .unwrap();
                        pushed_w += 1;
                    }
                    PipelineControl::Continue
                },
            )
            .await
            .unwrap();
        assert_eq!(done_w, WARMUP_TOTAL);

        // 构造全新 BatchRing（未经预热）验证首次 drive_streaming 即零重分配、零惰性扩容。
        let mut ring: BatchRing<i32, i32, Error> = BatchRing::try_new(
            BatchRingLimits::streaming(
                NonZeroUsize::new(7).unwrap(),
                NonZeroUsize::new(9).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        let region = Region::new(&GLOBAL);
        let mut pushed_m = 0_usize;
        let mut expected_uid = 0_u64;
        for _ in 0..WINDOW.min(MEASURED_TOTAL) {
            ring.try_push(
                u64::try_from(pushed_m).unwrap(),
                i32::try_from(pushed_m).unwrap(),
            )
            .unwrap();
            pushed_m += 1;
        }
        let last_m = std::cell::Cell::new(None::<i32>);
        let done_m = ring
            .drive_streaming(
                &mut conn,
                &mut stmt,
                opts,
                |s, &req, stage| stage.push(s, &[Parameter::from(req)]),
                |_s, _idx, row| {
                    last_m.set(Some(row.get::<i32>(0)?));
                    Ok(PipelineControl::Continue)
                },
                |_s, _idx, ev| match ev {
                    PipelineMemberEvent::Completed(_) => Ok(Ok(last_m.take().unwrap())),
                    PipelineMemberEvent::DatabaseError(e) => Ok(Err(Error::Database(e))),
                    PipelineMemberEvent::Skipped => Ok(Err(Error::Broken)),
                },
                |sub, cq| {
                    assert_eq!(cq.user_data, expected_uid);
                    expected_uid += 1;
                    assert_eq!(cq.result.unwrap(), 99);
                    if pushed_m < MEASURED_TOTAL {
                        sub.try_push(
                            u64::try_from(pushed_m).unwrap(),
                            i32::try_from(pushed_m).unwrap(),
                        )
                        .unwrap();
                        pushed_m += 1;
                    }
                    PipelineControl::Continue
                },
            )
            .await
            .unwrap();
        let stats = region.change();
        assert_eq!(done_m, MEASURED_TOTAL);
        assert_eq!(
            stats.reallocations, 0,
            "BatchRing::drive_streaming 稳态流式驱动不得发生任何缓冲重分配，实际 {stats:?}"
        );
        assert!(
            stats.allocations <= MEASURED_TOTAL * COMPIO_DRIVER_ALLOCS_PER_ROUNDTRIP,
            "BatchRing::drive_streaming 稳态分配超过 Compio I/O 驱动上界，实际 {stats:?}"
        );

        conn.close().await.unwrap();
        peer.join();
    });
}

#[test]
#[ignore = "独占进程级分配器统计，须使用 -- --ignored --test-threads=1 运行"]
fn copy_column_formats_inline_zero_allocations() {
    use compio_postgres::CopyColumnFormats;

    let formats = [Format::Text, Format::Binary, Format::Text, Format::Binary];
    drop(CopyColumnFormats::from(formats.as_slice()));

    let region = Region::new(&GLOBAL);
    for _ in 0..200 {
        let compact = CopyColumnFormats::from(formats.as_slice());
        assert_eq!(compact.len(), 4);
        assert_eq!(compact.as_slice(), formats.as_slice());
    }
    let stats = region.change();
    assert_eq!(
        (stats.allocations, stats.reallocations),
        (0, 0),
        "32 列以内的 CopyColumnFormats 构造必须严格零堆分配，实际 {stats:?}"
    );
}

#[test]
#[ignore = "独占进程级分配器统计，须使用 -- --ignored --test-threads=1 运行"]
fn server_info_and_multi_row_collect_into_steady_state_zero_reallocations() {
    run_local(async {
        const ROUNDS: usize = 16;
        const ROWS_PER_QUERY: usize = 16;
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

            // 预构造单包 16 行响应，验证 query_collect_into 连续批排空稳态零重分配。
            let mut reply = Vec::new();
            reply.extend_from_slice(&msg_bind_complete());
            for row_id in 0_i32..i32::try_from(ROWS_PER_QUERY).unwrap() {
                reply.extend_from_slice(&msg_data_row(&[Some(&row_id.to_be_bytes())]));
            }
            reply.extend_from_slice(&msg_command_complete("SELECT 16"));
            reply.extend_from_slice(&msg_ready(b'I'));
            let mut scratch = [0_u8; 256];

            for _ in 0..(1 + ROUNDS) {
                for expected in *b"BES" {
                    assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, expected);
                }
                sock.write_all(&reply)?;
            }
            assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, b'X');
            Ok(())
        });

        let mut conn = Connection::connect_tcp(peer.config()).await.unwrap();
        // ServerInfo / SessionParameters 读取与遍历全程零堆分配。
        let info_region = Region::new(&GLOBAL);
        for _ in 0..200 {
            let info = conn.server_info();
            assert!(!info.server_version().is_empty());
            assert_eq!(info.client_encoding(), "UTF8");
            assert!(!info.in_hot_standby());
            assert_eq!(info.parameters.iter().count(), info.parameters.len());
        }
        let info_stats = info_region.change();
        assert_eq!(
            (info_stats.allocations, info_stats.reallocations),
            (0, 0),
            "ServerInfo 与 SessionParameters 读取和遍历必须严格零堆分配，实际 {info_stats:?}"
        );

        let stmt = conn.prepare("SELECT $1::int4 AS v").await.unwrap();
        let mut batch = OwnedBatch::with_capacity(4096, 1024, 32, AllocationPolicy::Fixed).unwrap();
        // 预热。
        drop(
            conn.query_collect_into(&stmt, &[Parameter::from(0_i32)], &mut batch)
                .await
                .unwrap(),
        );

        let region = Region::new(&GLOBAL);
        for round in 0_i32..i32::try_from(ROUNDS).unwrap() {
            let comp = conn
                .query_collect_into(&stmt, &[Parameter::from(round)], &mut batch)
                .await
                .unwrap();
            assert_eq!(comp.rows_returned, ROWS_PER_QUERY);
            let sum: i32 = batch.rows().map(|r| r.get::<i32>(0).unwrap()).sum();
            assert_eq!(
                sum,
                (0..i32::try_from(ROWS_PER_QUERY).unwrap()).sum::<i32>()
            );
        }
        let stats = region.change();
        assert_eq!(
            stats.reallocations, 0,
            "多行 query_collect_into 批排空稳态不得发生缓冲重分配，实际 {stats:?}"
        );
        assert_eq!(
            stats.allocations, stats.deallocations,
            "多行 query_collect_into 稳态不得残留未释放堆分配，实际 {stats:?}"
        );
        assert!(
            stats.allocations <= ROUNDS * COMPIO_DRIVER_ALLOCS_PER_ROUNDTRIP,
            "多行 query_collect_into 稳态分配应与行数无关且受 Compio 驱动常数上界约束，实际 {stats:?}"
        );

        conn.close().await.unwrap();
        peer.join();
    });
}

#[cfg(feature = "service")]
#[test]
#[ignore = "独占进程级分配器统计，须使用 -- --ignored --test-threads=1 运行"]
fn local_pool_steady_state_zero_allocations() {
    use std::{
        num::NonZeroUsize,
        pin::pin,
        task::{Context, Poll, Waker},
    };

    use compio_postgres::{
        Error,
        service::{LocalPool, PoolEntry, PoolReuse, PrewarmFailure, SessionHygiene},
    };

    run_local(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            let mut scratch = [0_u8; 256];
            assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, b'X');
            Ok(())
        });

        let pool: LocalPool<_, ()> =
            LocalPool::try_new(NonZeroUsize::MIN, 4, PoolReuse::VerifyOnRelease).unwrap();
        let cfg = peer.config();
        pool.prewarm(|| {
            let cfg = cfg.clone();
            async move {
                let conn = Connection::connect_tcp(cfg)
                    .await
                    .map_err(PrewarmFailure::NotConnected)?;
                Ok::<_, PrewarmFailure<Error>>(PoolEntry::new(conn, ()))
            }
        })
        .await
        .unwrap();

        let cx_waker = Waker::noop();
        let mut cx = Context::from_waker(cx_waker);

        // 预热无争用借还、争用交接与中段取消三条路径。
        let lease = pool.acquire().await.unwrap();
        let _ = lease.release(SessionHygiene::Verified);

        let region = Region::new(&GLOBAL);
        for _ in 0..128 {
            // 路径 1：无争用借还。
            let lease = pool.acquire().await.unwrap();
            let _ = lease.release(SessionHygiene::Verified);

            // 路径 2：有争用等待槽直接交接。
            let held = pool.try_acquire().unwrap().unwrap();
            let mut waiter = pin!(pool.acquire());
            assert!(matches!(waiter.as_mut().poll(&mut cx), Poll::Pending));
            let _ = held.release(SessionHygiene::Verified);
            let Poll::Ready(Ok(handed)) = waiter.as_mut().poll(&mut cx) else {
                panic!("等待槽应立即收到释放交接的租约");
            };
            let _ = handed.release(SessionHygiene::Verified);

            // 路径 3：等待队列中段取消后首尾正常交接。
            let held = pool.try_acquire().unwrap().unwrap();
            let mut w1 = pin!(pool.acquire());
            let mut w3 = pin!(pool.acquire());
            {
                let mut w2 = pin!(pool.acquire());
                assert!(matches!(w1.as_mut().poll(&mut cx), Poll::Pending));
                assert!(matches!(w2.as_mut().poll(&mut cx), Poll::Pending));
                assert!(matches!(w3.as_mut().poll(&mut cx), Poll::Pending));
            }
            let _ = held.release(SessionHygiene::Verified);
            let Poll::Ready(Ok(l1)) = w1.as_mut().poll(&mut cx) else {
                panic!("队首等待者应收到租约");
            };
            let _ = l1.release(SessionHygiene::Verified);
            let Poll::Ready(Ok(l3)) = w3.as_mut().poll(&mut cx) else {
                panic!("中段取消后队尾等待者应收到租约");
            };
            let _ = l3.release(SessionHygiene::Verified);
        }
        let stats = region.change();
        assert_eq!(
            (stats.allocations, stats.reallocations),
            (0, 0),
            "LocalPool 稳态无争用借还、争用交接与中段取消必须严格零堆分配，实际 {stats:?}"
        );

        pool.close().await.unwrap();
        peer.join();
    });
}

#[cfg(feature = "service")]
#[test]
#[ignore = "独占进程级分配器统计，须使用 -- --ignored --test-threads=1 运行"]
fn batch_dispatcher_steady_state_zero_allocations() {
    use std::num::NonZeroUsize;

    use compio_postgres::{
        Error, TcpTransport,
        service::{
            BatchDeliverer, BatchDispatcher, BatchOperation, DispatchLimits, LocalPool, PoolEntry,
            PoolReuse, PrewarmFailure, SessionHygiene,
        },
    };

    #[derive(Debug, Clone)]
    struct EchoDispatchOp;

    impl BatchOperation<TcpTransport, ()> for EchoDispatchOp {
        type Request = i32;
        type Response = i32;
        type Error = Error;

        fn request_bytes(&self, _request: &Self::Request) -> usize {
            size_of::<i32>()
        }

        async fn execute_batch(
            &self,
            _connection: &mut Connection<TcpTransport>,
            _state: &mut (),
            deliverer: &BatchDeliverer<Self::Request, Self::Response, Self::Error>,
        ) -> SessionHygiene {
            let mut idx = 0_usize;
            while let Some(v) = deliverer.try_pull() {
                assert!(deliverer.deliver(idx, Ok(v + 1)));
                idx += 1;
            }
            SessionHygiene::Verified
        }
    }

    // 不套用 compio::time::timeout，避免 TimerRuntime::wake 在每次驱动轮询时调用 BTreeMap::split_off 干扰进程级零分配观测。
    let runtime = compio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        let peer = MockPeer::start(|sock| {
            complete_pg19_startup(sock)?;
            let mut scratch = [0_u8; 256];
            assert_eq!(read_frontend_zero_alloc(sock, &mut scratch)?, b'X');
            Ok(())
        });

        let pool: LocalPool<TcpTransport, ()> =
            LocalPool::try_new(NonZeroUsize::MIN, 2, PoolReuse::VerifyOnRelease).unwrap();
        let cfg = peer.config();
        pool.prewarm(|| {
            let cfg = cfg.clone();
            async move {
                let conn = Connection::connect_tcp(cfg)
                    .await
                    .map_err(PrewarmFailure::NotConnected)?;
                Ok::<_, PrewarmFailure<Error>>(PoolEntry::new(conn, ()))
            }
        })
        .await
        .unwrap();

        let limits = DispatchLimits::pipelined(
            NonZeroUsize::MIN,
            NonZeroUsize::new(8).unwrap(),
            NonZeroUsize::new(16).unwrap(),
            NonZeroUsize::new(4096).unwrap(),
        )
        .unwrap();
        let disp = BatchDispatcher::try_new(pool.clone(), EchoDispatchOp, limits).unwrap();

        // 预热 worker 常驻任务与 runtime 唤醒队列。
        for round in 0..4_i32 {
            let base = round * 10;
            let f0 = disp.try_submit(base).unwrap();
            let f1 = disp.try_submit(base + 1).unwrap();
            let f2 = disp.try_submit(base + 2).unwrap();
            let f3 = disp.try_submit(base + 3).unwrap();
            let f4 = disp.try_submit(base + 4).unwrap();
            let f5 = disp.try_submit(base + 5).unwrap();
            let f6 = disp.try_submit(base + 6).unwrap();
            let f7 = disp.try_submit(base + 7).unwrap();
            drop(f1);
            drop(f3);
            drop(f5);
            assert_eq!(f0.await.unwrap(), base + 1);
            assert_eq!(f2.await.unwrap(), base + 3);
            assert_eq!(f4.await.unwrap(), base + 5);
            assert_eq!(f6.await.unwrap(), base + 7);
            assert_eq!(f7.await.unwrap(), base + 8);
        }

        const ROUNDS: usize = 64;
        // 对照组 1：每轮提交 2 项、取消 1 项、交付 1 项。
        let region_small = Region::new(&GLOBAL);
        for round in 0..i32::try_from(ROUNDS).unwrap() {
            let base = round * 10;
            let f0 = disp.try_submit(base).unwrap();
            let f1 = disp.try_submit(base + 1).unwrap();
            drop(f1);
            assert_eq!(f0.await.unwrap(), base + 1);
        }
        let stats_small = region_small.change();

        // 对照组 2：相同轮数下每轮提交 8 项（4 倍）、中段取消 3 项（3 倍）、交付 5 项（5 倍）。
        let region_large = Region::new(&GLOBAL);
        for round in 0..i32::try_from(ROUNDS).unwrap() {
            let base = round * 10;
            let f0 = disp.try_submit(base).unwrap();
            let f1 = disp.try_submit(base + 1).unwrap();
            let f2 = disp.try_submit(base + 2).unwrap();
            let f3 = disp.try_submit(base + 3).unwrap();
            let f4 = disp.try_submit(base + 4).unwrap();
            let f5 = disp.try_submit(base + 5).unwrap();
            let f6 = disp.try_submit(base + 6).unwrap();
            let f7 = disp.try_submit(base + 7).unwrap();
            drop(f1);
            drop(f3);
            drop(f5);
            assert_eq!(f0.await.unwrap(), base + 1);
            assert_eq!(f2.await.unwrap(), base + 3);
            assert_eq!(f4.await.unwrap(), base + 5);
            assert_eq!(f6.await.unwrap(), base + 7);
            assert_eq!(f7.await.unwrap(), base + 8);
        }
        let stats_large = region_large.change();

        assert_eq!(
            (stats_small.reallocations, stats_large.reallocations),
            (0, 0),
            "BatchDispatcher 稳态不得发生任何重分配，实际 small={stats_small:?}, large={stats_large:?}"
        );
        // 无论底层驱动（如 macOS kqueue polling::Events）每轮事件循环是否产生固定轮询缓冲，
        // 请求数放大 4 倍、取消数放大 3 倍、交付数放大 5 倍的边际堆分配与字节数必须严格为 0。
        assert_eq!(
            (stats_large.allocations, stats_large.bytes_allocated),
            (stats_small.allocations, stats_small.bytes_allocated),
            "BatchDispatcher 提交、拉取、交付、唤醒与中段取消的边际堆分配必须严格为 0，实际 small={stats_small:?}, large={stats_large:?}"
        );
        if cfg!(any(target_os = "linux", windows)) {
            assert_eq!(
                stats_large.allocations, 0,
                "Linux io_uring 与 Windows IOCP 下 BatchDispatcher 全进程稳态必须严格零堆分配，实际 {stats_large:?}"
            );
        } else {
            assert!(
                stats_large.allocations <= ROUNDS,
                "polling 驱动下每轮事件循环至多产生 1 次平台 Events 轮询缓冲分配，实际 {stats_large:?}"
            );
        }

        disp.close().unwrap();
        pool.close().await.unwrap();
        peer.join();
    });
}
